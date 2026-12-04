# Architecture

This file is for "what is in the box and how does it talk to itself."
For "how do I run it," see `README.md`.

## Components

```
crates/
  loupe-core      shared types: Finding, Severity, Verdict, RepoSpec,
                  ReportingDestination
  loupe-proto     wire-format DTOs + protocol versioning
  loupe-http      shared bounded response transport for worker, CLI, web
  loupe-tls       internal CA + cert minting + fingerprint helpers
  loupe-storage   SQLCipher-encrypted SQLite DAO surface, FTS5 index,
                  migrations, secrets table
  loupe-server    daemon binary + mTLS routes + reporters + scheduler/reaper
  loupe-worker    worker binary + scanner trait + LLM backend + sandbox
                  + host-side model/MCP brokers (model-proxy and mcp-proxy)
  loupe-cli       loupectl admin CLI
  loupe-web       loupe-web local operator dashboard (loopback HTTP,
                  proxies the same admin RPCs as loupectl)
```

Four deployable binaries: `loupe-server`, `loupe-worker`, `loupectl`, and
`loupe-web`. The model and MCP brokers run *in the worker process*, on the
trusted side of the sandbox boundary. The agent reaches them through
credential-free bridges (`loupe-worker model-proxy` and `mcp-proxy`) backed
by distinct per-invocation Unix sockets. Provider credentials, the fixed
model/effort policy, and server/job authority stay in those host brokers.
`loupe-web` is an optional operator
convenience: it
holds the same admin certificate `loupectl` uses and proxies the same
routes, so it adds no new authority to the system and no new trust root.
It binds loopback only, for the reasons in README §9.

### Client response budget

The worker, CLI, and web clients share `loupe-http::MAX_RESPONSE_BYTES =
16 * 1024 * 1024` (16 MiB) for successful and error responses. The transport
reader rejects an oversized declared length before reading and checks each
streamed chunk before copying it. Neither buffer length nor requested buffer
capacity exceeds the budget. HTTP framing buffers and decoded DTO allocations
are separate from this collected-body budget. JSON decoding stays in the
clients, so `loupe-proto` remains independent of HTTP transport.

This is an explicit transport budget: there is no finite largest legitimate
response today. Admin lists can grow without bound, and even a worker search
limited to 100 findings can exceed it because legacy summary fields have no
uniform size cap. Oversized responses fail explicitly without truncation;
pagination remains future work.

A conservative single-object fixture reserves 262,144 bytes each for a PoC
and patch and 16,384 description characters. With six-byte JSON escaping of
every character, those fields occupy 3,244,032 bytes before metadata
(`6 * (262144 + 262144 + 16384)`). Strict LLM submissions have a tighter
combined description/PoC limit of 60,000 characters. The 16 MiB budget gives
this conservative fixture room for metadata and lease repository/scanner
configuration; arbitrarily large configuration is still subject to the same
transport budget. Transport boundary regressions use valid JSON with trailing
whitespace at the exact budget and one byte over, including chunked responses
without Content-Length.

### Git credential delivery

The worker keeps the Git CLI for bare clone and fetch. A PAT stays in its
shared `Arc<Secret<String>>` owner and is available only to a private,
operation-scoped host helper. The helper socket lives in a random 0700 host
`/tmp` directory with a 0600 socket, outside the cache, worktrees and sandbox
binds. The internal `git-credential` worker mode loads no worker configuration
or tracing. Only socket metadata enters its arguments; credential bytes cross
the socket and Git's helper stdout pipe.

PAT delivery requires HTTPS and an exact normalized host, effective port and
decoded repository path. HTTP(S) userinfo and ambiguous/control-bearing URLs
are rejected. Git's credential context already decodes paths, so the helper
does not decode it again. `store` and `erase` discard input without persistence.
Protocol buffers have a fixed 16 KiB limit and wipe on drop; PATs are at most
8 KiB. Each helper exchange has a three-second I/O deadline, and an operation
accepts at most 16 connections. These are helper limits, not a network-transfer
timeout for the Git child.

For a credentialed operation, a bounded local Git query resolves the current
URL's rewrite without a helper or network access. A unique invocation-only
transport alias pins that exact validated spelling through Git's single rewrite
pass. Exact HTTP settings reject redirects even when inherited URL-specific
settings allow them. Command-owned config keys and values are separate so an
`=` in the URL cannot alter a config key. Inherited helpers, askpass, config
environment and Git/curl tracing are reset. Clone skips templates and resets
the merged origin URL list, explicitly selecting the `origin` remote; fetch
uses the explicit transport alias with the
three branch/remote-HEAD refspecs, pruning and tags.

The rewrite projection validates borrowed bytes before placing the resolved
URL in command metadata. It rejects URI userinfo after one percent-decoding
pass, malformed authority escapes, controls, ambiguous delimiters and brackets.
Native SSH's unusual cross-path bracketed-host syntax is also refused. SCP
syntax stays literal; local paths with a slash before the first colon retain
Git's local-path interpretation, including names containing `@`. Accepted URL
spelling remains unchanged.

Every cached fetch first replaces all local origin URL values from the current
clean lease URL, including leases without a PAT. Clone restores that clean URL
before returning. Neither path reads an old credential-bearing origin to derive
its replacement. The blocking operation owns its repository lock, cache pin,
helper and token until the real Git child exits, even if its async waiter is
cancelled or the helper reaches its connection limit. Git, TLS and kernel
copies are outside Loupe's owned-buffer erasure guarantee; cleanup of current
origin contents does not erase filesystem snapshots or forensic remnants.

## Component diagram

```
                       ┌────────────────────────┐
                       │        operator        │
                       │       (loupectl)       │
                       └────────────┬───────────┘
                                    │ admin mTLS
                                    │ /v1/repos, /v1/findings, …
                                    ▼
                       ┌────────────────────────┐           ┌────────────────────┐
                       │      loupe-server      │ ─HTTPS──► │ api.github.com     │
                       │                        │ (PAT/App) │ (GitHub Issues)    │
                       │  ┌──────────────────┐  │           └────────────────────┘
                       │  │ SQLCipher DB     │  │ ─sendmail─► local MTA
                       │  │ • repos          │  │
                       │  │ • jobs           │  │
                       │  │ • findings       │  │
                       │  │ • finding_fts    │  │ FTS5 over title +
                       │  │ • PATs, app key  │  │ description + path
                       │  │ • workers        │  │
                       │  └──────────────────┘  │
                       │  ┌──────────────────┐  │
                       │  │ scheduler+reaper │  │
                       │  └──────────────────┘  │
                       └─────────┬─────┬────────┘
                                 │     │
        worker mTLS              │     │ worker mTLS (long-poll)
    (lease, heartbeat,           │     │ POST /v1/jobs/lease
     submit_findings, complete,  │     │
     submit_verdict,             │     │
     search_findings)            │     │
                                 ▼     ▼
                       ┌────────────────────────┐
                       │      loupe-worker      │
                       │  ┌──────────────────┐  │
                       │  │ repo cache       │  │   repo clone/fetch
                       │  │ (LRU bare clones)│  │
                       │  └──────────────────┘  │
                       │  ┌──────────────────┐  │
                       │  │ scanners:        │  │
                       │  │ • regex-secrets  │  │
                       │  │ • llm-code-review│  │
                       │  │ • llm-verifier   │  │
                       │  └────────┬─────────┘  │
                       └───────────┬────────────┘
                                   │ spawns inside bwrap
                                   ▼
              ┌──────────────────────────────────────────────────────────────┐
              │                        agent sandbox                         │
              │ read-only /workdir; fresh /tmp and $HOME                     │
              │                                                              │
              │ agent ──HTTP loopback──► model-proxy                         │
              │   ├────stdio MCP───────► mcp-proxy                           │
              │   └────stdio MCP───────► bkb-mcp (optional)                  ├──HTTP──► BKB API
              └───────────────┬─────────────────────────────┬────────────────┘
                              │ Unix socket                 │ Unix socket
              ────────────────┼─────────────────────────────┼───────────────── trust boundary
                              ▼                             ▼
                  ┌───────────────────────┐     ┌───────────────────────┐
                  │ host-side model broker│     │ host-side MCP broker  │
                  │                       │     │                       │
                  │ provider/model/effort │     │ worker client +       │
                  │ limits + credential   │     │ repo/job capability   │
                  └───────────┬───────────┘     └───────────┬───────────┘
                              │ HTTPS                       │ mTLS
                              ▼                             ▼
                        provider API                  loupe-server
```

The `bkb-mcp` branch is optional: the worker attaches it to the per-call
MCP configuration only when `bkb-mcp` is
on PATH at startup. Workers that don't have it installed run without
that branch and the agent's prompt makes no mention of bkb tools.

The host-side MCP broker exposes a phase-specific tool catalogue. Its
**discovery mode** is used for scan jobs. A verify-mode session (spawned for a
`kind=verify` job) exposes a different surface: `query_prior_findings`
and `get_finding_by_id` carry over, while `submit_finding` /
`validate_poc` are replaced with `submit_verdict`, `submit_patch`,
and `validate_patch` — the verifier records a
`confirm | dismiss | inconclusive` verdict and may optionally attach
a minimally-invasive candidate fix. See
`crates/loupe-worker/src/mcp.rs` `tool_definitions()` for the
canonical mode-split.

## Data lifecycle

A finding's journey from "agent saw something" to "human looked at it":

```
   walk worktree                         │
   produce file list                     │
                                         │  loupe-worker
   ┌─────────────────────────────────┐   │
   │ for each file in parallel:      │   │
   │   spawn agent in bwrap          │   │
   │   prompt: DISCOVERY             │   │
   │   ┌── one agent session ──────┐ │   │   agent fan-out
   │   │ • read /workdir/{file}    │ │   │
   │   │ • enumerate every real    │ │   │
   │   │   bug, severity-ordered   │ │   │
   │   │ for each candidate:       │ │   │
   │   │   • query_prior_findings  │ │   │   (semantic dedup;
   │   │   • get_finding_by_id     │ │   │    dup → skip *this* one,
   │   │     (on a hit)            │ │   │    keep iterating)
   │   │   • generate PoC diff     │ │   │
   │   │   • validate_poc          │ │   │   (`git apply --check`)
   │   │   • submit_finding ───────┼─┼───┼─── Unix-socket JSON-RPC
   │   └───────────────────────────┘ │   │   to host-side MCP broker
   │   wait for session exit         │   │
   │ scanner returns Vec::new()      │   │
   │   (submission already happened) │   │
   └─────────────────────────────────┘   │
                  │
                  ▼
   ┌─────────────────────────────────┐
   │ host-side MCP broker:           │
   │   build LlmFindingSubmission    │     loupe-worker
   │     from MCP args + worktree    │
   │     (read source window, hash)  │
   └─────────────────────────────────┘
                  │ mTLS + X-Loupe-Job-Capability
                  ▼ POST /v1/jobs/{id}/llm-findings
                    (one call per finding; multiple per session OK)
                                         ┴───────────── network hop ─────────
   ┌─────────────────────────────────┐
   │ strict LLM finding handler:     │
   │   validate submission           │
   │   stamp scanner identity        │
   │   INSERT OR IGNORE on findings  │     loupe-server
   │   on UNIQUE(repo_id,            │
   │             fingerprint)        │
   │   → state = pending             │
   └─────────────────────────────────┘
                  │
                  ▼ POST /v1/jobs/{id}/complete  (no findings batch — broker
                                                  already submitted them)
   ┌─────────────────────────────────┐
   │ if verification_required = 0:   │
   │   pending → confirmed           │     scan complete handler
   │   (or → awaiting_approval if    │
   │    require_approval is on)      │
   │ if verification_required <> 0:  │
   │   pending → validating          │
   │   enqueue verify jobs           │
   └─────────────────────────────────┘
                  │
                  ▼ (verify lease → verifier scanner → POST /verdict)
   ┌─────────────────────────────────┐
   │ rollup: any dismissed →         │
   │   dismissed.                    │     verdict rollup
   │ else any confirmed →            │
   │   confirmed (or awaiting_       │
   │   approval).                    │
   │ else stay validating until      │
   │   reaper deadline.              │
   └─────────────────────────────────┘
                  │
                  ▼ (when state = confirmed)
   ┌─────────────────────────────────┐
   │ dispatch:                       │
   │   GithubIssue → POST issue as   │
   │     the App bot (per-repo       │
   │     installation token) or      │
   │     with the repo's PAT +       │
   │     stamp reported_at           │     dispatch
   │   Email → sendmail +            │
   │     stamp reported_at           │
   │   Manual → no external call;    │
   │     stamp reported_at anyway    │
   └─────────────────────────────────┘
                  │
                  ▼ (operator triage)
   ┌─────────────────────────────────┐
   │ POST /v1/findings/:id/approve → │
   │   confirmed → reported          │     human-in-the-loop
   │ POST /v1/findings/:id/reject  → │     (only relevant when
   │   awaiting_approval → dismissed │      require_approval = on)
   └─────────────────────────────────┘
```

States the finding row passes through, in their possible orderings:

```
                   pending
                     │
       ┌─────────────┴──────────────┐
       │                            │
  (verify off)                 (verify on)
       │                            │
       ▼                            ▼
   confirmed                   validating
       │                            │
       │       ┌──────────────┬─────┴──────┬───────────────┐
       │       ▼              ▼            ▼               │
       │  confirmed       awaiting     dismissed       (deadline)
       │                  approval                     reaper →
       │                      │                        dismissed
       │  ┌───────────────────┘
       ▼  ▼
  (require_approval gate, server-default or per-repo)
       │
       ├── off ──► (continue to dispatch)
       └── on  ──► awaiting_approval
                         │
                  ┌──────┴───────┐
                  ▼              ▼
              approved        rejected
                  │              │
                  ▼              ▼
              dispatch       dismissed
                  │
                  ▼
               reported
```

## TLS topology

Every connection in the system is mTLS. The CA is internal — minted
by `loupe-server init` and trusted nowhere outside this loupe
instance. There are three client cert "roles":

- **server**: server's leaf cert, presented when clients connect
  (DNS / IP SANs are populated from `--hostname` at init time).
- **admin**: minted once at init, used by `loupectl` and by `loupe-web`.
  Authorized for the `admin_only` route group (CRUD on repos / workers /
  jobs, approve/reject, ad-hoc scan triggers). Note that a client cert
  does not encode its role — `admin` versus `worker` is decided solely by
  the `kind` column in the `workers` table, so only the server can tell
  them apart. Anything that terminates a connection *outside* the server
  therefore cannot authorize by chain validation alone; this is why
  `loupe-web` gates on a local token rather than on a presented cert. The
  browser keeps that token in origin-scoped session storage and presents
  it only in a dedicated API header; a cookie would leak across loopback
  ports.
- **worker**: minted at `loupectl worker register` time. Authorized
  for the `worker_only` group (lease, heartbeat, submit_findings,
  submit_verdict, complete) plus the shared `authed` group (FTS
  search). Workers are recorded in the `workers` table by SHA-256
  fingerprint of their cert; an unrecognised fingerprint (or one
  whose row is `revoked_at != NULL`) gets a 401.

```
                       ┌───────────────────┐
                       │   loupe-server    │    CA (host of trust)
                       │   ┌───────────┐   │    │
                       │   │ server    │   │    ├── server.pem (leaf)
                       │   │ cert      │   │    ├── admin.pem (leaf, kind=admin)
                       │   └───────────┘   │    └── worker-N.pem (leaf, kind=worker)
                       └─────────┬─────────┘
                                 │
           ┌─────────────────────┼─────────────────────┐
           │                     │                     │
           ▼                     ▼                     ▼
  ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐
  │ admin           │   │ worker A        │   │ worker B        │
  │ (loupectl)      │   │ + scanners      │   │ + verifier      │
  └─────────────────┘   └────────┬────────┘   └─────────────────┘
                                 │
                                 │ (the worker cert never
                                 │  crosses into bwrap; only
                                 │  a Unix socket is bound in)
                                 ▼
                        ┌─────────────────┐
                        │ loupe-worker    │    in the bwrap sandbox,
                        │ mcp-proxy       │    forwards stdio to the
                        │ (no cert, no    │    broker in the trusted
                        │ URL, no id)     │    parent process
                        └─────────────────┘
```

A compromised agent therefore cannot reach `loupe-server` at all: it
holds no certificate, and does not even learn the server URL. Every
call it makes is mediated by the broker, which pins the request to one
repository and one live lease through the job capability issued with
that lease.

The sandbox does not inherit the host `/etc` tree. It receives only the
public loader, account lookup, resolver, and CA-certificate inputs needed
by the agent runtime; Loupe configuration and worker TLS material remain
outside the namespace even when a bare-metal deployment stores them under
`/etc/loupe`.

All secrets at rest in the SQLite DB (PATs, the GitHub App key,
finding bodies, repo metadata) are sealed by SQLCipher under the
operator's master key — the same key the server gets at startup via
`LOUPE_MASTER_KEY` (or a file). See README's "Bootstrap the data
directory" + "Run the server" sections for the master-key sourcing
rules.

GitHub App authentication keeps JWTs and installation tokens in guarded
allocations. Cached tokens share one guarded owner across concurrent dispatches;
the cache still expires them after 50 minutes and refreshes once after an App
401. PAT dispatch borrows its stored allocation and never retries a 401.
The private HTTP bearer adapter reserves the complete `Bearer ` buffer and
retains its guard through sensitive header clones. Token-mint HTTP responses
have a separate 256 KiB streaming limit, checked against both Content-Length
and received chunks; exact-limit bodies remain accepted. The collector reserves
that capacity once and wipes it on completion, error, or cancellation. This
does not change the pure GitHub response decoder or the 16 MiB Loupe API limit.

Returned private DER is wiped after RSA parsing through its actual zeroization
implementation. JWT signature and output scratch are guarded, with base64
written into the final reserved output. These guarantees cover Loupe's current
owned buffers. PEM/serde parser scratch, opaque ring signing state, codec or
compiler temporaries, HTTP/TLS encoding, and kernel/receiver copies remain
outside that guarantee; a redacted holder does not erase those allocations.

## Storage layout for the review harness

Schema v7 and the B4 server support the pre-proof review API: prepared surveys,
assigned-lead drilldowns and canonical-finding verification. A worker
advertises `review:survey:v1` with a survey agent, `review:drilldown:v1`
with a drilldown agent and `review:verify:v1` with a verifier agent (see
[Survey worker](#survey-worker), [Drilldown worker](#drilldown-worker) and
[Verification worker](#verification-worker)). Production triggers remain
legacy until cutover. Explicit phase
advertisements never inherit legacy `verify:*` authority. Successor
generations are built and activated (see
[Successor generations](#successor-generations)); full re-review
(reconciliation) and corroboration remain B8-held; proof infrastructure
remains Stage C. The startup guard rejects persisted kinds absent from
`job_kinds`; registered unsupported future kinds remain readable but ineligible.

| Modules | Responsibility |
| --- | --- |
| `campaigns`, `generations`, `inventory` | Lifecycle, terminal snapshots, pinned paths, coverage preconditions |
| `review_units`, `review_unit_results` | Review scopes, assignment epochs, append-only evidence |
| `leads`, `lead_observations`, `identity` | Semantic identity, collision outcomes, preserved observations |
| `checkpoints`, `terminal_receipt` | Operation-qualified replay and capability-bound terminal replay |
| `finding_details`, `proofs` | Canonical review metadata and project-scoped proof rows |
| `ownership`, `transaction` | In-transaction scope checks and standalone transaction boundaries |
| `host_preparation`, `inventory_disposition` | Complete sealed manifest, immutable profile, attempt checkout and independent entry checkpoints |
| `review_intents`, `unit_holds` | Pending handoffs, canonical verification obligations and exact continuation reservations |
| `admission_candidates`, `admission_claim`, `admission` | Global ranked backlog, transactional first claim and monotonic protected budget |
| `terminal_payloads`, `review_coverage` | Retained typed finalization evidence and shared current-result coverage validation |

### Survey worker

`[agents] survey` (or `--survey-agent` / `LOUPE_SURVEY_AGENT`) selects the
agent for survey leases as `scan` and `verify` are selected, with the same
default `auto`, which prefers Codex, then Claude. `[agents] drilldown` (or
`--drilldown-agent` / `LOUPE_DRILLDOWN_AGENT`) selects the agent for
drilldown leases in the same way. `[agents] verify` (or `--verify-agent` /
`LOUPE_VERIFY_AGENT`) selects the agent for legacy and campaign verification
alike. The keys choose a backend; the model is
configured once per backend, and nothing enforces a difference between
phases, so on `auto` all three resolve to the same backend. The runner holds
one backend per phase and sends in `review_capabilities`, beside its legacy
scanner tags, `review:survey:v1`, `review:drilldown:v1` and
`review:verify:v1` for the phases that have one. The runner dispatches a
lease by payload, so legacy jobs never reach phase code and the leases of a
phase without its backend fail closed.

A survey lease (`crates/loupe-worker/src/review/`) runs in three steps:

1. **Prepare on the host.** Check out the target, pin it, enumerate the
   tracked tree from the bare cache clone and upload it in deterministic
   chunks, seal the manifest, then read `/limits`. Modes are canonicalised
   as Git does (regular files `100644`/`100755` by the executable bit,
   symlinks `120000`, gitlinks `160000`; trees are not entries), and the
   digest covers the canonical modes. An entry the manifest rejects, or a
   tree over 1 000 000 entries, fails the job with a fixed reason.
2. **Run one agent invocation** against the survey MCP catalog (protocol
   version 2): limits, profile publication for bootstrap recipes, unit
   proposals, leads, unit results, inventory dispositions, same-project
   candidate queries and `finalize_survey`. A pure gate admits each call
   from host state, and every tool result ends with a host-authored status
   line (seconds to `submit_by` and to the hard deadline, remaining unit
   and lead capacity).
3. **End the attempt.** A sealed terminal receipt from `finalize_survey`
   ends the job. An invocation that ends without one is an execution
   failure: the host sends `complete{failed}` with a fixed reason and the
   server's retry policy decides. The host never finalizes on the agent's
   behalf.

Retries. A phase HTTP call that fails by timeout, connection error, 429 or
5xx is re-sent with identical bytes, at most three tries with 1 s and 4 s
pauses, never past `hard_deadline_at`; every phase write replays by key or
digest. 400, 403, 409 and 413 are never retried. Once the tries are spent
the agent sees an error telling it to retry under the same client key.

A retried bootstrap starts blind: the lease carries only the pinned
generation and published profile, not the earlier attempt's units. The
prompt states the remaining unit and lead capacity read from `/limits`
and, from the second attempt on, that earlier units are picked up by later
coverage jobs, that low capacity is expected and that `finalize_survey` is
the answer to exhausted capacity.

Deadlines. The worker uses `submit_by` as the point to stop opening new
inquiry and does not read `soft_deadline_at`. The prompt carries absolute
and remaining times. After `submit_by` the gate refuses
`propose_review_unit` and `query_same_project_lead_candidates`; leads,
results, dispositions and `finalize_survey` stay open, so a lease that
arrives past `submit_by` still runs to flush and finalize. The invocation
is killed 30 s before `hard_deadline_at`; a lease with less time left fails
without launching the agent. The broker's token ceiling is the smaller of
the configured ceiling and the lease's token budget.

### Drilldown worker

A drilldown lease investigates one lead of a sealed generation. It shares
the survey's preparation core, retry, deadlines, heartbeat and failure
report, and runs in three steps:

1. **Prepare on the host.** Fail closed past the hard deadline before any
   repository access, check out the generation commit, pin it, then read
   `/limits`. No inventory is taken; the profile comes from the pin
   response, else from the lease.
2. **Run one agent invocation** against the drilldown MCP catalog
   (protocol version 2): `get_job_limits`,
   `query_same_project_lead_candidates`, `submit_sibling_lead` and
   `finalize_drilldown` with one of five dispositions (promote, reject,
   duplicate, hardening, defer). The prompt carries the job context, the
   assigned lead and the profile as labelled data. Each tool result ends
   with a status line (seconds to `submit_by` and to the hard deadline,
   remaining sibling and candidate-query capacity). Server refusals map to
   fixed texts: an identity conflict asks the agent to query candidates and
   finalize as `duplicate`, use a distinct instance key, or `defer`;
   "revalidation required" asks it to resubmit with `revalidation`.
3. **End the attempt.** A sealed receipt from `finalize_drilldown` ends
   the job. Otherwise the host sends `complete{failed}` with a fixed reason
   and the server's retry policy decides; the host never finalizes on the
   agent's behalf.

After `submit_by` only `submit_sibling_lead` is closed; candidate queries
and `finalize_drilldown` stay open so that a `duplicate` finalize remains
reachable. After a sealed receipt only `get_job_limits` and an identical
finalize replay are admitted. A retried drilldown starts blind: the prompt
states the remaining sibling and query capacity from `/limits` and, from
the second attempt on, that earlier attempts may already have stored
sibling leads. Each accepted sibling lead gets its own drilldown.

### Verification worker

A verify lease tests one promoted finding of a sealed generation. It shares
the drilldown's preparation, retry, deadlines, heartbeat and failure report,
and runs in three steps:

1. **Prepare on the host.** As for a drilldown: check out the generation
   commit, pin it and read `/limits`. The lease carries the finding and the
   drilldown's whole L2 evidence; there is no further read route.
2. **Run one agent invocation** against the verification MCP catalog
   (protocol version 2): `get_job_limits` and `finalize_verification` with
   one of three verdicts (verified, rejected, inconclusive). The prompt
   presents the drilldown's argument as an unverified claim to refute or
   re-derive from the checkout. Server refusals map to fixed texts, and
   every 403 means lost authority and ends the session, as a verify call
   carries no reference the server could refuse.
3. **End the attempt.** A sealed receipt from `finalize_verification` ends
   the job, whatever the agent does afterwards. Otherwise the host sends
   `complete{failed}` with a fixed reason and the server's retry policy
   decides; after the last attempt the finding stays `validating`.

No command is run and no artifact is stored, so `verified` is reachable only
at evidence rung L2 for a finding to which end-to-end proof does not apply.
The host supplies that rung and that applicability; the agent gives the
rationale and its own evidence. A finding that does need a proof is finalized
`inconclusive` with `awaiting_proof_infrastructure`, whose blocker text the
host supplies, and stays `validating`. A `verified` verdict moves the finding
to `confirmed` and reports it after commit, or to `awaiting_approval` when the
repository requires approval; `rejected` moves it to `dismissed`.

`submit_by` closes neither tool. After a sealed receipt the server answers an
identical finalize with the same receipt, refuses a different one and refuses
`/limits`, which ends the session. A retried attempt and a
continuation job start blind: neither sees an earlier attempt's blocker,
partial evidence or notes.

Independence is limited. The server requires the verifier's own evidence but
does not compare it with the drilldown's. Claim ordering prefers another
worker, by enrolled certificate, than one that ran the finding's drilldown;
it is a preference and never a hard filter, so a single worker verifies its
own findings. Nothing compares agents or models, and the server knows neither.

The server owns HTTP and recipe policy; storage owns SQL authority and
transactions and depends on core, never on server or wire DTOs. One ranked
relation compares queued retries/preparation with pending leads, findings,
exact continuations and ordinary coverage. Children are created only by the
winning claim. Candidate validation, lease, assignments, charge, fairness and
complete bounded response conversion share one storage-owned transaction.
The credential encoder counts actual JSON escaping before allocating its
wiping response buffer. Classified permanent defects roll back tentative
claim effects before durable quarantine and bounded reranking; unexpected
SQL or callback errors roll back the transaction.

Independent maintenance examines work hidden by readiness or worker-capability
filters. A bounded scan must finish before normal campaign completion.
Its opaque cursor is tied to the database owner and advances only after
commit; restarting safely rescans. Deadline and execution control do not
depend on decoding damaged domain content.

Bootstrap publishes its immutable profile after sealing the complete tracked
manifest, before source-backed agent writes. Every attempt confirms its actual
checkout. Checkpoints are independent and durable; single-entry disposition
updates do not replace a prior bulk snapshot. Exact continuation holds are
scheduling reservations, not coverage. Managed coverage uses typed canonical
evidence, digest/projection agreement, current source/profile, producer/epoch
ownership and current manifest references through one storage predicate.

Terminal transactions retain their complete typed evidence and a small receipt.
Promotion creates canonical mandatory verification intent even when admission
is unavailable. Execution failure, exhausted budgets and missing infrastructure
never become security verdicts. A newly confirmed transition reports only after
commit; replay does not redeliver, and existing admin report retry handles the
commit-before-dispatch gap. Phase reports render accepted prose inertly.

The explicit quiescent admin reset discards only an incompatible rebuildable
generation graph. Findings/evidence/reports, job audit/replay history and
mandatory verification intent survive. A minimal retired identity stub prevents
reset-ID reuse within a repository lifetime; later normal bootstrap rebuilds
coverage. Resetting an active generation abandons its building successors
unless one has live work. There is no automatic GC.

Public workflows expose narrow synchronous scope/transaction callbacks, not raw
SQLite connections. Private helpers share their owning transaction and never
commit independently. A callback error, including bounded response conversion
failure, rolls back the whole operation. Domain writes and their checkpoints or
terminal receipt commit together. Scoped checkpoint replay returns the original
response without rerunning the domain body; terminal receipt replay remains
available independently of mutable domain readiness.

Ownership is checked before mutation, including relations where a foreign
key proves existence but not repository or generation scope. An explicit
job generation cannot be overridden by a same-repository campaign link;
the campaign fallback applies only to jobs without a generation. Unit
carry-forward requires explicitly remapped dependency IDs. Assignment
claims compare and bump the epoch and exclude active competing assignments.
Lead identity collisions append the submitted observation even for closed
leads; only stale-closed identities can create a successor.

### Successor generations

When a campaign of a repository with an active generation pins another
commit, it builds a successor generation instead of starting over.

**Pin.** The preparation job (job recipe `prepare_successor`) gets a
`resolve_target` lease that names the baseline (the active generation and
its commit) and, on a retry or a pinned open, the pinned target. The worker
checks out the target and reports `baseline_ancestry`: `descendant` for the
same commit or a descendant, `not_descendant`, or `unknown` when the clone
lacks the baseline. Host and operator pins share one generation choice: the
active generation at its own commit; otherwise the `building` successor of
that commit is resumed (a fresh campaign never resumes one built without
it), and every other building generation is abandoned. The pin response
marks the successor (`upload`, or `continue_bootstrap` when its inventory is
already sealed for a fresh basis), and the worker uploads and seals its
inventory as for bootstrap. Highlighted entries are force-all files
(dependency manifests, lockfiles, build scripts) and security-model sources
(`SECURITY.md` at any depth, case-insensitive), from two closed lists in
`loupe-core::impact_paths`.

**Seal.** The seal decides and records the generation's `carry_basis`; the
first matching row wins:

| Basis | When |
| --- | --- |
| `fresh_requested` | the campaign was opened fresh |
| `fresh_interval` | the repository's fresh review was due at open |
| `fresh_ancestry` | ancestry is `not_descendant` or `unknown` |
| `fresh_manifest` | the predecessor has no usable sealed manifest or profile |
| `fresh_limit` | more than `[review] carry_change_limit_percent` (default 10) of the paths differ; a move counts once |
| `fresh_security_model` | a security-model source differs |
| `carried` | otherwise |

The diff is computed on the server from the two sealed manifests (added,
changed, deleted, exact moves) and stops early once the limit is exceeded.

**Carried basis.** In the seal transaction the server copies the profile,
records the path changes, and re-creates every unit that is not retired.
An untouched unit (no ref, inspected path or dependency touched) keeps its
latest conclusive result verbatim, with its origin, carry depth, base
commit, current refs and original time recorded; coverage judges such a
row against its origin. A touched unit opens with `impact_state='pending'`
and its removed refs set aside; refs of exact moves are rewritten. A
changed force-all file sends every unit to re-review without an agent.
Dependencies are remapped and retired ones dropped. Dispositions and
mappings of unchanged and moved entries are carried; other entries stay
unresolved. Open and deferred leads are re-created at the successor commit:
closed `stale` when no ref remains, `needs_revalidation` when a ref was
lost or moved or their unit is touched; an unfinished drilldown intent
becomes a first handoff unless its job is still live on the predecessor.
The successor then activates in the same transaction, retiring the
predecessor, and every unfinished verification intent of the repository
is rebound to it (lifecycle and successor waits become pending; waits on
proof infrastructure or an external dependency stay blocked). The job ends
with a `successor_prepared` receipt; no agent runs.

**Impact surveys.** While units are pending or changed paths unhandled,
the active successor admits impact surveys (survey recipe `impact`) of up
to 32 units. The lease names generation, predecessor, profile, assignments
with removed and moved refs, dependants and prior conclusion, and at most
256 changed paths with a `truncated` flag. The agent's catalog adds
`classify_review_unit` (`carry` with current refs and rationale,
`re_review`, `retire` with rationale), `list_changed_paths`,
`list_carried_review_units` and `reopen_carried_review_unit`; it keeps
`propose_review_unit`, `submit_inventory_disposition` (any added, changed
or moved path) and `query_same_project_lead_candidates`, and cannot record
leads, results or a profile. The server only widens: a carry needs refs
that exist, and a replacement after lost refs; re-review, retirement and
reopening invalidate the carried results of declared dependants. Coverage
surveys skip pending units. A unit left unclassified by finalize, exhausted
attempts, quarantine, campaign end, deadline or budget is reviewed again.
An impact job that ends without finalizing (exhausted, quarantined,
cancelled) also marks the generation's changed paths handled, as its
finalize would, so they stop asking for another impact survey; paths it
left unresolved stay unresolved inventory for coverage work.

**Fresh basis.** The preparation job continues as the successor's
bootstrap survey (seal outcome `continue_bootstrap`). The new profile takes
the predecessor's version plus one. Its finalize activates the successor
and retires the predecessor; for the fallback bases (ancestry, manifest,
limit, security model) it first re-creates open leads flagged for
revalidation, while a requested or periodic fresh review carries none.
Findings always stay.

**Fresh campaigns.** A campaign opened with `fresh` set is fresh on
request. Otherwise, when the repository has an active generation, it is
fresh by interval once the last fresh review is at least the repository's
`fresh_review_interval_seconds` old (else `[review]
fresh_review_interval_seconds`, default 56 days), or was never recorded. A
first review and a requested or periodic fresh review set
`last_fresh_review_at`; the fallback bases do not. A fresh campaign pinning
the active commit builds a fresh successor of that commit.

**Follow-ups.** A request that meets an active campaign is noted on it
(reference, kind and fresh intent), also before its pin; a scheduled
trigger writes no note. Once the campaign has finished, the next tick opens
the noted campaign once under the frozen policy; a cancelled campaign's
note is not honoured, and a `full_review` note is held. A pinned follow-up
for the reviewed commit with no pending work and no fresh review due opens
nothing; a branch follow-up that pins the active generation with nothing
pending ends at the pin with a `nothing_to_do` deferral, without an agent,
and finishes its campaign. Blocked work does not count as pending.

Held for later slices: full re-review (`reconciliation`) and staleness
limits (B8b), corroboration (B8c), cleanup of retired and abandoned
generations (B8d). No production trigger opens campaigns yet.

### Text and digest boundaries

`loupe-core::text` provides private, policy-bound values with a source type.
Named ingress validators retain original input spans and attach their actual
source; designated finding content carried through worker, sandbox, server or
database input remains `Agent`. Repository paths and Git revisions retain
`Repo`, configuration retains `Config`, and database metadata retains `Db`.
Source labels remain on DTOs and domain values through storage and rendering;
validation does not make their text trusted. IDs, times and capability hashes
are separate scalar or guarded host values.
Proof-command `argv` and `env_names` are agent-authored requests: they pass
the payload policy *before* the host executes them, so the recorded command
is byte-for-byte the executed one (an argument with a control character or
trailing whitespace is refused, not normalized after the fact). `limits` is
host-authored but shares the bounded JSON shape.
Semantic text is NFC-normalized and rejects invisible/control characters,
unsafe whitespace, and oversized values. Validation errors report field,
rule, and offending code point without echoing the payload.

| Policy | Character / byte cap | Fields |
| --- | --- | --- |
| `ClientKey`, `Family`, `Label`, `JsonKey` | 128, 64, 64, 64 ASCII bytes | Replay/unit keys, identity family, artifact label, JSON object keys |
| `Title`, `Objective` | 200 / 400; 2000 / 4000 | Unit title/objective, receipt title |
| `Reason`, `Argument` | 1000 / 2000; 4000 / 8000 | Lifecycle explanations; evidence and closure arguments |
| `Symbol`, `AnchorText`, `InstanceKey` | 256 / 512; 300 / 600; 200 / 400 | Source symbols and normalized semantic identity |
| `JsonLeaf`, `Payload` | 4000 / 8000 per string; 64 KiB, depth 16, 4096 nodes per document | Bounded canonical JSON, rejecting duplicate keys |
| `RepoPath` | 512 bytes, exact spelling | Relative source paths, without dot components or normalization |
| `SourceRefs<32/64>` | 32 unit / 64 inspected refs, 64 KiB | Canonical structured arrays preserving path bytes, unlike generic JSON leaves |
| `proofs::MediaType`, `OriginalName` | 100 / 200; 512 / 1024 | Single-line artifact metadata; names are display-only |

Proof working directories use an explicit `Root` variant (stored as
`.`) or a validated `RepoPath`; this does not relax source-path rules.
Inventory ingestion preserves both composed and decomposed Git names.
Unrepresentable names become excluded percent-encoded display entries,
never referenceable paths; real names take precedence within a bulk batch.
Reference checks require byte-exact membership once an inventory exists.

`loupe-core::canonical` is the single JSON renderer: sorted object keys,
compact UTF-8, serde_json number rendering, array order preserved.
BLAKE3-256 of these bytes compares retransmissions and attests payloads;
it is not a deduplication identity. Semantic identities instead hash the
versioned, NUL-delimited family/anchor/instance tuple. Storage supplies the
repository or generation uniqueness scope. Proof blobs separately use
SHA-256 derived from their captured content, deduplicated only within one
repository; artifact length and hash are copied from that blob.

Text validation does not prevent prompt injection expressed as ordinary
prose. Newtypes have redacted `Debug`; rendering requires explicit
`.expose()`. The worker's `PromptBuilder` accepts static instructions and
source-labelled text, JSON and paths. Its closed finding projections select
the content required by verification and prior-finding tools without exposing
audit fields. Output is bounded to 16 MiB and 64 parts before allocation.

Initial prompt renders draw 128-bit random boundaries and reject a candidate
found in any original or encoded data field. Three collisions or unavailable
entropy fail rendering. Delimited mode retains exact bytes; Marked mode
doubles literal U+241E and inserts U+241E followed by a period after every
32 original Unicode scalars when more remain. The inverse recovers exact
UTF-8, including CRLF and decomposed Unicode.

The runner creates a separate tool boundary once per job and carries it
through every file invocation and MCP session. Prior-finding tool results
use this fixed boundary and return a fixed error on collision. Their existing
JSON-RPC envelope, repository scope and result limits remain enforced.
Both CLI adapters write complete prompts to stdin while draining output;
failed writes, cancellation and timeout close stdin and reap the child.
Prompts do not enter process arguments.

These boundaries establish data framing and provenance, not model obedience.
Files read directly by external CLI tools and BKB results remain outside this
renderer. The boundary-selection Kani harness exhausted its bounded attempts
and is explicitly listed as no verdict; runtime and fuzz evidence are not a
substitute proof. CLI terminal rendering separately escapes control characters.
Searching for formatting sites is an audit aid, not proof of sink safety.

Report builders accept labelled fields and paths. GitHub diffs and agent
snippets use backtick fences longer than every run in the input; identifiers
and paths use literal code spans. GitHub links mentions, references and commits
after Markdown parsing, so escaping cannot contain prose. Description and title
words therefore stay plain only when a letter-based allowlist admits them, and
every other token becomes inline code. Rendered prose normalizes whitespace; the
stored finding keeps the exact bytes. Complete
issue bodies, including their framing, must fit 65,536 Unicode scalars and
262,144 bytes. Email indents multi-line agent text so it cannot pose as a host field, and
uses a fixed host layout and selected stored settings
for headers; finding text belongs in the body. Each complete header line is
limited to 8,192 bytes, the header section to 65,536 bytes and the complete
message to 16 MiB. Rejected output is not truncated into a different report.

### Sandbox operands and job containment

Sandbox arguments and environment values come from static literals, numerical
ports, admitted nonsecret configuration or concrete path owners. Configuration
captures the host PATH once. Mounted paths and path-valued environment entries
retain their checkout, binary, broker or scratch owners through the prepared
command and child lifetime. The public prepared command exposes lifecycle and
stdio operations; it cannot append arbitrary arguments or environment values.

Every worker job owns a random fake credential in a read-only sandbox file.
MCP records and model-broker requests are checked for that value and selected
host credentials in raw bytes and valid JSON string runs. A match publishes
irreversible quarantine and cancellation before emitting a closed security
event. Pending broker work stops, further job operations are refused, and the
host can still report failed completion. This detects exact watched values,
including JSON escapes; it does not detect every possible encoding or prove
that a model follows instructions.

Finding citations must match exact, nonempty fenced bytes within the submitted
inclusive line range. One opened regular-file descriptor supplies the check
and fingerprint; special-file opening is nonblocking before descriptor
admission. An 8 KiB streaming reader checks UTF-8 and cancellation while
retaining the existing fingerprint normalization, including Unicode lowercase
context. Citation matching itself preserves original whitespace, line endings
and Unicode bytes. Failures expose a closed reason and numerical location,
without source paths or quoted text.

### Transaction and delivery authority

The storage crate owns raw SQLite connections. Public repository DAOs take a
`RepoScope` borrowed from a synchronous transaction callback. Authenticated
Operator authority selects a repository, job or finding; worker operations
receive an `AssignmentScope` only after checking the exact worker, capability,
job and expiry under an IMMEDIATE transaction. Scopes cannot be constructed,
cloned, deserialized or retained beyond that callback. Queries and mutations
also retain explicit repository predicates. Global scheduling, recovery and
registration have named storage owners instead of a public SQL callback.

Report preparation selects owned content, destination settings and credentials
inside the same transaction. Its completion receipt remains inactive until
commit and binds the original database, repository and exact finding
incarnations. Delivery then runs without the transaction or database mutex.
GitHub marks each successful issue separately; a later failure preserves those
completed rows. Email marks the selected batch atomically after successful
sendmail exit. Rollback, a different database, a nonmember or a replaced row
cannot authorize completion. A failed or oversized report remains available
for explicit retry, and size rejections emit a closed `report_output` budget
event without including report contents.

Phase endpoints cap HTTP bodies before deserialization, validate typed field
semantics and frozen per-job limits, and recheck authority inside the write
transaction. They serialize bounded, non-cacheable responses before committing.
Canonical evidence uses destination-specific payload bounds without relaxing
generic JSON policies. Proof capture and automatic garbage collection remain
unimplemented; pre-proof finalization is storage-owned and literal reporting
is dispatched by the server after commit.

## Cross-references

- Finding state machine and report completion:
  `crates/loupe-storage/src/reports.rs` owns the scoped transitions and
  receipts; `crates/loupe-server/src/routes/jobs.rs` dispatches the committed
  results after the transaction ends.
- Sandbox mount layout (which host paths get bind-mounted where):
  `crates/loupe-worker/src/sandbox.rs` module docs.
- MCP tool catalogue: `crates/loupe-worker/src/mcp.rs` —
  `tool_definitions()` is the canonical list; `LOUPE_MCP_PROTOCOL_VERSION`
  versions the worker-agent tool-call surface.
- Wire-format DTOs + protocol-version handling:
  `crates/loupe-proto/src/lib.rs`.
- Storage schema versioning: `crates/loupe-storage/src/migrations.rs`
  records `schema_meta.version` and mirrors it to SQLite
  `PRAGMA user_version`.
