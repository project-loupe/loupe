# Fuzzing

The rule the harness enforces:

> Every function that consumes bytes which originated outside the
> process has a fuzz target, and the target is written in the same
> change as the function.

"Outside the process" for Loupe means: a worker's request to the server
(and the agent text inside it), an operator's request, a server's
response to a worker, everything that crosses the sandbox boundary (the
MCP socket, the model-proxy socket, the CLI's output, the export
directory), the repository under review (file contents, paths, `git`
output), model-provider and report-destination responses, rows read
back from the database, and configuration. Being authenticated does not
make a source trusted: a worker that logged in is still a host that can
be compromised, and the agent text it relays is hostile by definition.

Layout:

- `fuzz/` (this crate, `loupe-fuzz`): one module per target in `src/`,
  each exposing `do_test(&[u8])`, `<name>_test(&[u8], Output)` and an
  `extern "C" <name>_run` for external fuzzers.
- `fuzz/runners/` (`loupe-fuzz-runners`): one generated binary per
  target in `src/bin/`, selecting the engine by feature:
  `afl_fuzz`, `honggfuzz_fuzz`, `libfuzzer_fuzz`, `stdin_fuzz`.
- `fuzz/src/bin/gen_target.sh` and `target_template.txt`: generate the
  runner binaries. CI fails if the generated files are stale.
- `fuzz/test_cases/<target>/`: committed inputs. Every runner binary has
  a `#[test]` that replays them, so `cargo test` in `runners/` is the
  regression suite for every crash ever found.
- `fuzz/src/utils/`: `test_logger` (output sinks), `input` (a bounded
  byte cursor for stateful targets), `arb` (structure-aware input over
  Loupe's own types) and `redact` (comparison with a fixed redacted
  rendering for the same public metadata).
- `fuzz/targets.h`: C prototypes of the `_run` entry points, for
  fuzzers driving the static library directly.

## Running

Corpus commands below run from `fuzz/`; `ci/` commands run from the repository
root. The `fuzzing` cfg is required so product
crates can swap deterministic stand-ins for randomness and time when
they need to.

Set `CARGO_TARGET_DIR` to a task-specific directory under `/tmp` before
running Cargo directly. The `ci/` wrappers choose one when it is unset.
`sh test-harness.sh` checks the generated C header, removal of stale
runners, and refusal to replay a missing corpus. It uses a private copy
under `/tmp` and never moves the real seeds.

Replay committed cases (this is also what CI's `fuzz-replay` job runs):

```sh
RUSTFLAGS="--cfg=fuzzing" cargo test --lib
RUSTFLAGS="--cfg=fuzzing" cargo test --manifest-path runners/Cargo.toml --features stdin_fuzz --bins
```

libFuzzer needs nightly and cargo-fuzz. This host uses the installed tool in
`/tmp/cargo-home/bin`. From the repository root:

```sh
export PATH="/tmp/cargo-home/bin:$PATH"
ci/fuzz.sh core_text_bounded_target 120
```

Run short campaigns through `ci/fuzz.sh <name>_target [seconds]`: it takes the
machine-wide fuzz lock, seeds from
`test_cases/`, and applies the RSS and wall-time caps. If the link step
fails under the release profile's LTO, `ci/fuzz.sh` already sets
`CARGO_PROFILE_RELEASE_LTO=false`. Run one campaign at a time.

Continuous fuzzing: `ci/fuzz-continuous.sh [branch]` cycles through
every target on the branch in a fixed rotation with an equal time slice
each (`LOUPE_FUZZ_SLICE`, 300 s), resuming where it stopped, with a
persistent corpus per target under `$LOUPE_LOCAL/fuzz-continuous/`. It
is pinned to one CPU core (`LOUPE_FUZZ_CPU`, default the last) at the
lowest priority and does not take the fuzz lock. New crash inputs are
listed in `FOUND.log`; each one is triaged and fixed with a regression
test and the input committed as a seed, in one commit, on the branch
where it was found. The campaign starts as soon as the first targets
exist and keeps running while the rest of the work goes on.

The runner refreshes the committed branch tip and target list between slices;
uncommitted integration work is never its input. Restart the process after
changing its scripts. Its singleton lock prevents a second continuous process
for this repository. Keep the default shared lock directory; choosing another
directory would bypass host coordination.

### Continuous runbook

The initial implementation uses branch `2026-10-security-first`, worktree
`/home/tnull/worktrees/loupe/2026-10-security-harness`, CPU15, nice19 and
300-second slices. Before starting on another host, select an available CPU.
From that worktree, the detached launch used is:

```sh
export PATH="/tmp/cargo-home/bin:$PATH"
mkdir -p .local
setsid -f bash -c '
  echo $$ > .local/fuzz-continuous.pid
  exec env CARGO_TARGET_DIR=/tmp/cargo-target-loupe-fuzz-continuous-2026-10-security-first \
    LOUPE_FUZZ_CPU=15 LOUPE_FUZZ_SLICE=300 \
    ci/fuzz-continuous.sh 2026-10-security-first
' </dev/null >>.local/fuzz-launch.log 2>&1
```

The PID file identifies the launch. Check its current command before sending
a signal, since an old PID file can outlive its process:

```sh
campaign_pid=$(cat .local/fuzz-continuous.pid)
ps -p "$campaign_pid" -o pid,psr,ni,args
# After verifying that this is the campaign shown above:
kill -TERM "$campaign_pid"
```

The wrapper terminates its active child process group too. Wait for it to exit
before relaunching. Logs and corpus survive; do not delete them to obtain a
clean status. The active paths under the worktree are:

| Path | Contents |
|---|---|
| `.local/fuzz-continuous/progress.log` | Commit, target, result and log for completed slices |
| `.local/fuzz-continuous/FOUND.log` | Newly discovered crash artifacts, if any |
| `.local/fuzz-continuous/FAILED.log` | Timeouts, build failures and other unsuccessful slices |
| `.local/fuzz-continuous/last-<target>.log` | Most recent build and execution output for that target |
| `.local/fuzz-continuous/corpus/<target>/` | Persistent seed and generated corpus |
| `.local/fuzz-continuous/crashes/<target>/` | Preserved crashing inputs |
| `.local/wt/fuzz-2026-10-security-first/` | Detached checkout of the committed input |

Record the commit and exact input for each finding. Reproduce it through the
stdin runner, distinguish product bugs from bad test oracles, and preserve the
failing input and pre-fix assertion before repairing it. A TIMEOUT is not a
clean run: the whole-command watchdog includes initial compilation. Preserve
its log before a retry overwrites `last-<target>.log`, then repeat the slice
after determining whether compilation or the input exhausted the budget.

### Other engines and reproduction

honggfuzz and AFL++ work through the same runner features
(`cargo hfuzz run`, `cargo afl fuzz`); see the engines' own
documentation. honggfuzz needs binutils development headers (`bfd.h`).

From `fuzz/`, reproduce a crash from bytes, no files needed:

```sh
printf '\x02\x05\x00\x01' | RUSTFLAGS="--cfg=fuzzing" \
  cargo run --manifest-path runners/Cargo.toml --features stdin_fuzz --bin smoke_target
```

Panics abort the process (`panic = "abort"`), so a non-zero exit is the
signal. To keep a crash as a regression test, write the bytes to
`test_cases/<name>/<anything>` and commit it.

## Adding a target

1. Copy `src/smoke.rs` to `src/<name>.rs`, replace `smoke` with
   `<name>` in the three function names, write `do_test`.
2. Add `pub mod <name>;` to `src/lib.rs`, and the product crate to
   `Cargo.toml` if it is new.
3. Add `GEN_TEST <name>` to `src/bin/gen_target.sh` (alphabetical) and
   run it.
4. Put at least one valid input and one malformed input under
   `test_cases/<name>/`.
5. Add the file to `ci/unsafe-allow.txt` (the C entry point is
   `unsafe`), and run `ci/fuzz.sh <name>_target 120` before committing;
   record the run in the commit message ("fuzzed clean: N runs, M
   edges").

Names are `<crate>_<thing>` (`core_text_bounded`, `worker_mcp_rpc`).

## What a target should assert

Beyond "no panic": round trip (decode, re-encode, decode again,
compare), bounded output (output size is a function of input size with
a known constant), redaction (`format!("{:?}")` of a decoded value
matches its documented redacted rendering: `utils::redact::assert_redacted`),
and for renderers "no escape" (agent text appears only inside its
delimited block or fence). For stateful targets, that every state
transition is reachable only through the documented API. A target that
only checks for crashes is the minimum, not the goal.

For a fixed metadata shape, `Redaction::baseline` stores the exact expected
rendering. This avoids accidental matches between a payload and fixed text
such as `[redacted]`, and detects an extra leaked copy of those same bytes.
Types with variable public metadata must construct a matching baseline or
check their documented output directly. Do not exclude payload substrings
merely because those substrings also occur in the fixed template.

Two input shapes: a byte cursor (`utils::input::ByteSource`) for
parsers, where the attacker controls bytes; and `arbitrary` over
Loupe's own types (`utils::arb`) for typed, stateful targets
(transition sequences, policy snapshots, tool calls), which the fuzzer
mutates far better when it sees the structure. Both read the same raw
bytes, so corpus files stay plain files.

## Dependencies

The fuzz workspace is not a product workspace: `ci/gates.sh
gate_no_tool_deps` refuses a product crate that depends on it. Its own
dependencies are `arbitrary` (structure-aware input; maintained by the
rust-fuzz organisation, the same as `cargo-fuzz` and `libfuzzer-sys`)
and `serde_json` (already a product dependency). Anything else needs a
sentence here saying why.

`unicode-general-category` and `unicode-normalization` let text targets
independently check character categories and NFC instead of calling the
validator being tested. They use the same Unicode data as the product.

`blake3` cross-checks digest bytes. `serde_json/preserve_order` is enabled
only in the fuzz workspace to expose insertion order: otherwise its sorted
map would mask a missing sort in the production canonicalizer.

`serde` supports independent duplicate-preserving JSON trees in the budget
oracle, before any map insertion could discard repeated keys.

`loupe-storage` is a path dependency so the source-reference target exercises
the persisted aggregate's actual constructor and parser, without opening a
database. Symbol and canonicalization behavior compose the core validators
already covered by their own independent targets.

`loupe-proto` exercises the actual public wire DTOs and protocol negotiation.
`subtle` compares capability bytes in constant time; capability-bearing DTOs
compare their public fields only after replacing both capabilities with a
fixed public value. Debug checks compare exact field-matched baselines.

`loupe-tls` exercises the production certificate, key and trust-root loaders.
`sha2` checks that worker fingerprints hash the exact supplied DER bytes.
`base64` provides a reference decoder/encoder for guarded PEM input and export
byte transfers; that comparison does not independently verify base64 itself.
The PEM pair in `fixtures/` is deliberately public test material, never an
authentication credential. Seeds vary each PEM field independently.

`loupe-server` exposes the pure parsers used by its actual request handlers.
`http` constructs capability headers independently of the route machinery;
header admission includes HTAB and exactly 43 bytes, without an alphabet
restriction. Accepted bytes are checked against their BLAKE3 hash.

`tempfile` isolates the actual configuration loader's files. `toml` supplies
an independent value tree for checking relative path resolution and accepted
root keys after that loader succeeds.

`loupe-http` owns the shared 16 MiB response-body budget. `loupe-worker`,
`reqwest` and `tokio` let the response target call real worker client methods
against loopback chunked HTTP. It checks all four typed responses and errors,
including exact-budget and oversized streams without Content-Length.

`loupe-cli` exposes the actual terminal renderer for plain and colored detail,
list and search output. Its oracle permits only intentional styling and
layout controls, while requiring visible spellings of input controls.

`loupe-web`, `axum` and `tower` exercise the dashboard's actual router with
an isolated loopback upstream. The target verifies capability and browser
header guards, counts upstream requests, and requires variable diagnostics
to remain inside JSON envelopes.

The canonical target found a float parsing drift on
`-9223372036855078478`: parsing serialized bytes changed their next
serialization and digest. The product enables `serde_json/float_roundtrip`
to make retransmission stable. The original input and a unit regression
remain committed; existing integer and canonical fixed vectors still apply.

The initial lockfile uses `arbitrary` 1.5.0 and `libfuzzer-sys` 0.4.13.
`arbitrary` is confined to this unpublished workspace: derive it for local
input models that select product operations, rather than adding fuzz-only
traits to production types. For parsers, pass the original bytes directly;
for a sequence of operations, consume `ByteSource` or `Unstructured` until
exhaustion, with an explicit operation/allocation bound.

The first verified toolchain was stable Rust 1.95.0, nightly 1.97.0
(`b954122bb`, 2026-05-20), and cargo-fuzz 0.13.2. This host installs Cargo
tools in `/tmp/cargo-home/bin`, which must be on `PATH`; it has no `bfd.h`,
so libFuzzer is the active engine. Corpus replay needs neither that engine
nor nightly. The smoke campaign completed 7,554,177 runs with 34 covered
edges, and malformed-corpus checks were verified to fail before repair.

The ingress backlog below was checked against main `db99745` before adding
targets. The source inventory includes response accounting, repository
metadata, source discovery and network command output; these are parsing
boundaries even when their producer is authenticated or runs locally.

## Targets and coverage

The fuzz lockfile pins serde, serde_json and Clap (including their companion
packages) to the product lockfile's versions. Keep these aligned when updating
dependencies so direct parser campaigns exercise the parser versions we ship.
Fuzz-only feature unification is still separate from normal per-crate checks;
both remain required validation inputs.

Implemented targets (each corpus includes valid and malformed inputs):

| Target | Assertions |
|---|---|
| `cli_config_input` | Actual twelve native Clap callbacks; independent exact text admission, closed default without mint, native path bytes, uncapped PEM/PAT input and live PAT sharing/export/formatter observations |
| `cli_ingress_response` | Actual thirteen response decoders plus discard; independent old DTO schema and field policies, original-token append ledger, Agent versus Server typed observations, reporting depth/tags, exact optional/positional/credential outputs |
| `cli_render` | Control escaping, exact visible text, intentional ANSI styling, row/column integrity and extreme timestamps |
| `core_canonical` | Independent sorted serialization, reordered/whitespace-equivalent JSON, idempotence, bounded output and BLAKE3 digest |
| `core_inventory_diff` | Inventory differences against unordered maps: one class per path, one-to-one moves of unambiguous content, limit fraction, path fates, file lists and the carry plan against a dependency fixed point |
| `core_inventory_manifest` | Inventory manifest admission: independent path/entry policy, limits, duplicate rejection and canonical bytes |
| `core_json_string` | Original JSON string tokens versus serde, exact decoded bytes, byte/scalar limits and error order, borrowed/owned output and fixed diagnostics |
| `core_review_candidates` | Review candidate decoding and ordering against an independent admission model and caps |
| `core_review_payload` | All seven typed evidence/terminal payloads: decode, canonical round trip, field and aggregate byte caps, sized acceptance exactly at each cap |
| `core_review_priority` | Impact/access/reachability through the agent evidence decoder: string-only closed spellings, map/null forms refused |
| `core_state_machine` | Independent adjacency/precedence tables, terminal exits only through documented operator retries; SQL permutation/scope invariant covered in storage tests |
| `core_text_bounded` | All ten policies: exact admission, raw/normalized caps, NFC, character categories, whitespace and metadata-only diagnostics |
| `core_text_exact` | All 17 source-aware exact policies: independent admission, decoded caps, unchanged UTF-8/wire bytes, named policy combinations and redacted diagnostics |
| `core_text_ident` | Four policies: independent byte recognizers, length/spacing limits, exact spelling and metadata-only diagnostics |
| `core_text_json` | Duplicate-preserving reference tree, depth/node/byte budgets, composed key/leaf rules, entry-point equivalence and redaction |
| `core_text_repo_path` | Strict path invariants and independent legacy DTO/MCP acceptance, preserving documented disagreements |
| `proto_dto` | All 36 public DTO types and enum variants, field-preserving round trips, capability redaction and independent LLM submission admission |
| `proto_review_api` | Pin, inventory batch, seal and profile request decoders plus control responses against independent JSON: canonical re-decode, unknown fields, version pins, array form |
| `proto_review_compatibility` | Generation reset decoder: exact `{"protocol_version":4}` admission; array form refused |
| `proto_review_drilldown` | Drilldown terminal request decoder and receipt response; shared request oracle and sized payloads |
| `proto_review_evidence` | Lead and unit-result checkpoint decoders; shared request oracle and evidence byte caps |
| `proto_review_inventory` | Inventory disposition decoder; shared request oracle |
| `proto_review_lease` | Worker phase-lease validator for survey, drilldown and verify payloads; closed worker errors, carried-text-free Debug |
| `proto_review_lifecycle` | Phase failure and heartbeat decoders; shared request oracle |
| `proto_review_responses_checkpoints` | Worker decoders for unit, lead, result, disposition, terminal, candidate, limits and control responses and the error envelope; exact re-serialization, error code classification |
| `proto_review_responses_drilldown` | Worker decoder for drilldown terminal receipts with every disposition and continuation shape; exact re-serialization |
| `proto_review_responses_host` | Worker decoders for pin-target, manifest progress and published profile responses; Agent carry of profile and assignment text |
| `proto_review_responses_verification` | Worker decoder for verification terminal receipts with every verdict and continuation shape; exact re-serialization, 16 KiB body cap |
| `proto_review_terminal` | Survey terminal decoder and receipt response; sized payloads at the 32 KiB cap |
| `proto_review_units` | Review unit decoder; shared request oracle |
| `proto_review_verification` | Verification terminal decoder and receipt response; shared request oracle |
| `proto_version` | Inclusive protocol windows, inverted-window rejection and exact mismatch fields and diagnostics |
| `server_capability_header` | Exact header-text/length admission, unchanged hash bytes and closed denial diagnostics |
| `server_config` | Actual file loader; independent owner policy and budget admission, exact owner/path spelling, closed error chains and compact owner-cap controls |
| `server_github_response` | All five production Reporter validators via fixed cfg-only fixtures; independent exact slug policy and raw schema oracles, compact escaped/unescaped 2 MiB boundary recipes, fixed errors and token redaction. Legacy status helpers remain separate compatibility controls; actual HTTP collection belongs to transport tests. |
| `server_ingress_requests` | All six Worker/eight Operator body decoders and three queries; independent exact fields, Unicode/path/secret policies, original Agent spans and closed diagnostics |
| `server_ingress_transport` | Actual request collection, live wipe and final-owner lifetime; authenticated router ordering and byte debt; all five Reporter HTTP consumers with caps, status precedence and retry counts |
| `server_report_email` | Independent header admission, literal body fields, finding-content isolation, header budgets and complete-message byte cap |
| `server_report_github` | Title normalization, scalar/byte budgets, exact literal framing and containment of finding text and paths |
| `server_request_parsers` | Protocol headers, state/kind filters, legacy clone URLs and exact FTS stripping/token admission |
| `server_review_authority` | Closed recipe-support decision over the whole fact domain against an independent authority table |
| `storage_admission_policy` | Campaign policy V2 admission, reserve capacity rule, delays and the priority band/score table against independent oracles |
| `storage_identity` | Independent anchor recognition, equivalent spelling, metadata-only diagnostics, explicit identity framing and reference BLAKE3 |
| `storage_policy_snapshot` | Independent campaign-policy admission, capped retry arithmetic, phase mapping and redacted conflict errors |
| `storage_scope_sequence` | Real scope and report operations against an independent row-incarnation model; lease expiry, cross-repository/database rejection, rollback, reused IDs and atomic delivery failure |
| `storage_source_refs` | Independent path admission, 32/64-item limits, raw and canonical byte budgets, preserved path bytes, aggregate Debug redaction |
| `tls_fingerprint` | Exact SHA-256 of arbitrary DER bytes and repeatability |
| `tls_input` | Actual guarded file/base64/argument owners, exact bytes, UTF-8 admission, fixed errors and redacted formatting |
| `tls_pem` | Certificate/key/root parsing, successful CA reload, direct-loader controls and shared reqwest admission against its previous constructor |
| `web_api` | Actual browser guards, no upstream call on rejected headers, JSON-enclosed diagnostics and bounded responses |
| `worker_broker_policy` | Actual Sandbox request owner, both provider policies, independent denial precedence, exact rewritten output and request headers |
| `worker_broker_usage` | Actual Provider chunk admission, capture and counters; independent JSON/SSE accounting, reservation overflow and response header filtering |
| `worker_canary_observe` | Original raw bytes and every valid quoted scalar run; independent serde scalar decoding, duplicate fields, malformed neighbors and exact Unicode bytes |
| `worker_citation` | Actual post-admission validator versus an independent whole-window oracle: fences, exact ranged quotes, UTF-8, Unicode fingerprint normalization, bounded reads and cancellation; excludes file admission, job authority and egress |
| `worker_client_ingress` | Six actual private Server decoders, original Agent token spans, independent schema/field admission, leased scanner compatibility and exact host outcomes |
| `worker_config` | Actual Config file and native Clap owners, independent policy/error oracle, exact argument caps and native path bytes |
| `worker_extract_json` | Independent character-based balanced-span oracle, quoted braces, escapes and malformed JSON |
| `worker_inventory_chunks` | Actual inventory chunker over admissible entry sizes: entry, canonical-byte and body limits per batch, complete in-order coverage and a deterministic split |
| `worker_mcp_ingress` | Actual bounded record framer and private Sandbox decoder, all seven tools, original Agent token spans, syntax/policy precedence and 16 MiB record edges |
| `worker_mcp_rpc` | Real dispatcher/catalogues, original record and field-policy admission, request IDs, notifications, stateful verdict/patch order and metadata-only logs |
| `worker_mcp_submission` | Actual original-record finding projection, independent lexical admission, containment, symlink rejection, unchanged ranges and snippet clamping |
| `worker_mcp_drilldown_ingress` | Actual drilldown-catalog decoder over original Sandbox records, four tools plus foreign names: Agent carries stay inside the record, rejections never echo content, nested finalize objects admit only their own members, admitted arguments serialize as valid phase requests |
| `worker_mcp_survey_ingress` | Actual survey-catalog decoder over original Sandbox records, all eight tools: Agent carries stay inside the record, rejections never echo content, admitted arguments serialize as valid phase requests |
| `worker_mcp_verify_ingress` | Actual verify-catalog decoder over original Sandbox records, two tools plus foreign names: Agent carries stay inside the record, rejections never echo content, fields the host supplies are refused as arguments and fixed in the request, admitted arguments serialize as valid phase requests |
| `worker_network_host` | RFC 1123 hostname boundaries, IPv4 acceptance and complete allowlist/public nft rule templates |
| `worker_network_parsers` | Actual PID, uid_map, route and address parsers, typed-serde PID forms, identity-pair and complete-set checks |
| `worker_prompt_render` | Actual labelled prompt renderer, independent inverse for both data modes, boundary collisions, exact bytes and output limits; the same bytes as survey assignment, drilldown lead hypothesis, verify finding and profile text under host-authored phase context |
| `worker_regex_secrets` | Actual scanner walk and Repo finding observation, native path admission with legitimate siblings, independent matches/lines/hash and redacted Debug |
| `worker_repo_cache` | Actual Repo cursor decoder and file reads, independent exact policy and caps, plus git origin status/UTF-8/whitespace behavior |
| `worker_repo_observations` | Six actual private Repo validators: native paths, file bytes, fingerprint windows, Git diagnostics, binary OIDs and gitlink bytes |
| `worker_sandbox_args` | Exact namespace/safety flags, supervisor framing, explicit environment names and bind operands, including flag-shaped values |
| `worker_server_response` | Actual clients over chunked HTTP, independent private-decoder admission, exact byte budget and bounded errors |
| `worker_source_discovery` | Actual Repo manifest/glob/exclusion parsing, independent exclusion admission, native names, containment and exact filtered fixture selection |

`storage_source_refs` takes one policy byte (even: 32 items, odd: 64),
followed by JSON reference bytes. Inputs up to 128 KiB exercise both sides of
the 64 KiB raw and canonical limits. The corpus includes item-count, path-byte
and serialized-size boundaries, malformed JSON and decomposed path spelling.

`storage_scope_sequence` consumes at most 64 four-byte operations over two
databases, two repositories per database and four retained report batches.
The storage-owned fixture keeps SQL access and synthetic authority private.
An independent model checks receipt membership, row incarnations and lease
state after each operation, and snapshots pin unrelated rows. The seven seeds
cover cross-database use, nonmembers, reused IDs, partial delivery, expired or
revoked leases, rollback, malformed stored identities and incomplete framing.

`storage_policy_snapshot` takes a little-endian u32 attempt count followed
by policy JSON. `BoundedJson<Payload>` applies the raw input and JSON budgets
before snapshot decoding. The oracle checks validated retry delays in u128
at the supplied count and fixed overflow boundaries; unknown job kinds must
never acquire a phase policy. This uses the same storage path dependency.

`storage_identity` takes JSON with `family`, `anchor` and optional `instance`
strings, capped at 64 KiB. Both anchor policies pass through normalization
before fingerprinting. A separate byte recognizer checks transient IDs and
location/hash exclusions; Unicode helpers check NFC, case and whitespace.
Equivalent spellings must share fingerprints, while different families must
have different framed bytes. The target does not assume collision freedom.

`proto_dto` takes one selector byte modulo 36 followed by up to 512 KiB of
JSON. The corpus covers every public DTO and enum variant, malformed JSON,
capability collisions with public Debug text, and semantic finding limits.
The independent finding oracle records the existing lexical path and diff
rules rather than imposing a new validation policy.

`proto_version` consumes six little-endian bytes for the client, minimum
and maximum u16 versions. A widened interval oracle checks both endpoints,
inverted windows and integer boundaries; shorter inputs are ignored.

`core_text_repo_path` preserves the legacy validators' different contracts.
Its corpus records nine legacy-accepted classes rejected by strict RepoPath,
plus whitespace-only input accepted by strict RepoPath but rejected by both
legacy validators. MCP's lexical core remains on the actual submission path;
filesystem containment stays separate. This target adds no path tightening.

`worker_canary_observe` takes one watched-length byte modulo 65, those watched
bytes and an original record of at most 4,096 bytes. The reference uses a
separate JSON implementation for scalar decoding and checks raw matches, quoted
runs, malformed-unit barriers, surrogate recovery and unclosed strings. It
performs neither recursive decoding nor Unicode normalization. Its controls
include empty watches and hits in ignored duplicate fields; it does not admit
records or exercise job quarantine lifecycle, which has separate worker tests.

`worker_citation` bounds source bytes to 32 KiB, description bytes to 16 KiB
and file text to 256 bytes. Its independent oracle uses complete lines and
whole-string Unicode lowercasing to check the streaming implementation. It
also checks exact read counts and 8 KiB read requests, including cancellation
before a read, during a read and at EOF. The 54 seeds include delimiter and
range failures, split/invalid UTF-8, contextual sigma, CRLF and decomposed
Unicode. Path/text admission, regular-file descriptors, PoC applicability,
quarantine and network effects remain separate worker integration checks.

`worker_extract_json` takes raw UTF-8 text and checks the first balanced brace
span against an independent character-based quote and escape oracle. Balanced
invalid JSON remains accepted by this retained helper, which has no production
caller. This uses the existing `loupe-worker` dependency without new libraries.

`worker_mcp_rpc` drives the actual session over bounded request bytes and
models both discovery and verification tool catalogues. Independent checks
cover valid fixture paths and line ranges, finding fields, tool identifiers,
notifications, protocol refusal, verdict/patch ordering and closed log schemas.
The corpus retains ordinary and side-fixture files, inside/outside symlinks,
malformed requests, and the two former fixture-path oracle counterexamples.
Patch admission separately models finding decode rejection and prompt boundary
collisions: an admitted description can prevent rendering while still allowing
a patch. The report budget counts Unicode scalars across the selected
description, fixture PoC, and proposed patch. Tests cover both sides of the
aggregate limit, rejected submissions followed by retries, and single-slot
state. A minimized bidi-description crash and a valid boundary-containing
description remain in the request corpus; mode bit 6 selects the latter.

`worker_prompt_render` uses raw UTF-8 payload bytes and keeps the shared
injection inputs in `test_cases/worker_prompt_render/injection-*`. Prompt and
MCP checks share those original fixtures and the independent inverse oracle;
they compare decoded values without treating JSON spelling as payload bytes.
The generated runner registers this target for corpus replay and continuous
campaign rotation through the same target list as the other worker targets.

`worker_mcp_submission` consumes little-endian u32 start/end lines, a
little-endian u16 path length capped at 2048 bytes, UTF-8 path bytes and the
remaining file content. Fresh temporary directories contain an ordinary file,
an internal symlink and an escaping symlink. Fuzzed names are materialized only
inside the fixture. The existing `tempfile` and `loupe-worker` dependencies
exercise actual containment and submission code without a server or sandbox.

`server_request_parsers` selects one of five parsers with byte zero and sends
the remaining bytes to it. Bit 7 selects an absent protocol/state/kind field.
Protocol versions allow the existing unsigned-decimal leading plus; clone
URLs retain their permissive legacy grammar. See [server target contracts](SERVER-TARGETS.md)
for these parsers, configuration and reporting boundaries, including the
GitHub response target.

`server_ingress_requests` uses byte zero modulo 17 to select six Worker bodies,
eight Operator bodies, Worker/Operator search or the Operator job query. Remaining
bytes are original JSON or a URI, capped at 64 KiB for ordinary harness inputs.
Legacy DTOs supply the schema oracle; independent rules check exact admitted
text, paths, secrets and closed errors before any legacy projection. A compact
`[255, 'S', mode]` recipe records expected Agent token positions while appending
the original message, including equal-content unused/neighbor tokens, escaped
keys, NFD and surrogate pairs. `[255, 'B', field, edge, encoding]` generates
literal or escaped cap-minus-one/exact/plus-one fields (2 MiB text/credential or
512-byte path). These are pure decoder boundaries, distinct from the HTTP
collector's 2 MiB cap. The target does not exercise authentication, budget
charging, stream cancellation or cleanup; those require actual transport checks.

`server_ingress_transport` selects collector, router, real leased heartbeat or
Reporter HTTP recipes. Raw collector prefixes are limited to 64 KiB; compact
recipes reach actual 2 MiB request, 16 MiB Reporter and 256 KiB token boundaries.
Small empty/one-byte/changing schedules remain; large schedules use bounded
chunks. Cleanup observes zeroed allocations while still live, including growth,
stream failure and cancellation. Router fixtures authenticate real test peers
against fresh database rows. Reporter cases share a persistent loopback listener
but reset caches/counters and join every task per iteration. Expected early
socket closure is distinct from a task panic. These fixtures cover actual
consumer calls, not TLS handshakes or every allocator/dependency copy.

`server_config` ordinarily consumes TOML bytes unchanged. Two-byte inputs
`[255, edge]` generate one owner at cap-1/cap/cap+1; this fixture bound adds no
whole-file product limit. The wire schema is a compatibility oracle, with
independent post-parse owner/budget rules and exact fixed error-chain checks.
Binary argv/environment/PEM precedence remains covered by process-owner tests.

The report targets pass JSON findings through committed report fixtures to
the actual renderers. Independent framing oracles preserve exact field bytes
inside adaptive literal delimiters, including paths and closing-fence payloads.
GitHub titles are capped at 100 Unicode scalar values; complete bodies admit
at most 65,536 scalars and 262,144 bytes, including framing. Email input also
supplies `from`, `to` and `subject`; the oracle checks prohibited characters,
header/body separation, 8,192-byte header lines, a 65,536-byte header section
and a 16 MiB complete-message limit. Static `escape-*` seeds and admitted
companions exercise containment and destination admission. Process delivery
and transaction authority remain separate integration-test responsibilities.

`worker_regex_secrets` interprets byte zero as cancellation and exact/over
one-MiB file-size modes; the remaining bytes supply file content and a bounded
safe filename. Inputs are capped at 64 KiB before boundary-mode padding.
An independent byte recognizer checks every match and line number. `.git`
and escaping symlink controls must remain excluded, and finding Debug must
contain only severity and line metadata even when the filename is a secret.

`worker_source_discovery` uses byte zero for inside/outside source-root and
build-script symlinks; remaining NUL-separated fields contain root/member
Cargo manifests and an exclusion pattern. Bit 3 instead passes all remaining
bytes directly to the root manifest. A 64 KiB input cap bounds fixture work.
Every exclusion reaches the real scanner decoder; an independent text oracle
checks admission before the adapter handles rejection. Valid inputs retain
all walking assertions, with positive controls for nonempty filters and
Unicode patterns whose surrounding spaces must remain significant.
Known fixtures assert complete legitimate selection as well as containment;
the canonical check does not make concurrent filesystem changes atomic.
`runner::submodule_paths` remains owned by runner integration tests, including
`checkout_tolerates_submodule_gitlinks`; generated git2 tree cases remain in
that integration-test backlog.

`worker_repo_cache` passes raw bytes through the persisted cursor decoder
and the actual git-origin output parser. It preserves legacy opaque SHA and
URL strings, including the origin parser's lossy UTF-8 and whitespace trim.
It adds no stronger URL or hash grammar.

`worker_config` writes raw TOML, capped at 128 KiB, to an absolute temporary
path and calls the real loader. Independent checks cover its merge and
validation decisions, relative path resolution, host policy and resource
limits. The `url` dependency checks the configured provider endpoint's URL
shape; sandbox startup and process environment behavior remain integration
test responsibilities.

`worker_network_host` takes raw UTF-8 hosts up to 16 KiB and derives typed
IPv4 addresses/routes from the same bytes. Hostnames have at most 253 bytes,
labels of 1..63 bytes, alphanumeric edges and alphanumeric/hyphen interiors.
The complete nft output must match the golden rule template. Its tabs,
quotes and underscores belong to the fixed syntax, including the table name
and loopback rule; dynamic fields contain only typed addresses and routes.

`worker_network_parsers` uses byte zero modulo four to select PID JSON,
uid_map, connected routes or host addresses. The remaining input is capped
at 64 KiB; uid_map starts with a little-endian u32 identity. The PID oracle
independently models one required u32 field or a one-element sequence,
including duplicate refusal and ignored-field syntax. Complete route/address
sets and both uid identity columns must match their separate oracles.

The broker policy target interprets raw bytes as provider JSON, header lines
and up to 129 little-endian u64 words for output reservations. Its 128 KiB
input cap bounds harness work; widened arithmetic independently checks the
remaining output budget. The usage target accepts JSON/SSE up to the default
32 MiB output ceiling and walks parsed values iteratively to check the
saturating maximum of total tokens and input-plus-output tokens. Header
fixtures use `hyper`; `tracing` and `tracing-subscriber` capture diagnostics
and require the pure accounting and filtering paths to emit none.

`worker_sandbox_args` projects raw JSON through a cfg-only observer of the actual
typed builder, without spawning or exposing a prepared command. Independent
oracles check Config host text and complete network-policy admission, then the
complete option/operand sequence, supervisor and bubblewrap separators,
explicit environment variables and binary binds. Private synthetic operands
retain the original path/argument/required-host domain without adding production
constructors for unchecked values. A
separate fixture directory keeps arbitrary entrypoint names from colliding
with the package installation. Flag-shaped values remain operands in the
oracle; the target does not mistake those values for security options.

All 49 main-surface targets plus smoke are registered. S3 adds direct process
ingress, guarded TLS input, exact text/JSON policies, prompt rendering,
canary/citation checks and stateful storage-scope coverage to the S1 targets.
The text target exercises the final source-bearing policies through its
fixed Agent fixture; its independent oracle remains. Each real target has
a retained corpus, a clean short campaign and a detected guard mutation.
The broader ingress gaps below remain separate from this named target set.

## Remaining ingress and later work

The source inventory includes custom boundaries beyond the named S1 targets.
The table identifies their owners and limits; it does not claim complete
coverage merely because a nearby parser is fuzzed. Unassigned malformed-input
or resource-limit coverage remains an explicit gap in the broad ingress rule.

| Surface | Existing owner and remaining scope |
|---|---|
| git2 submodule extraction | [runner.rs](../crates/loupe-worker/src/runner.rs), `checkout_tolerates_submodule_gitlinks`, owns real gitlink-tree tests as assigned by S1 target 24b. Generated malformed-tree cases remain an integration-test backlog. |
| Clone/fetch/checkout and Git failures | [repo_cache.rs](../crates/loupe-worker/src/repo_cache.rs) and runner tests cover fetch/reclone/checkout behavior. The cursor/origin target does not cover all Git transport failures or filesystem effects; S3 owns Repo provenance and diagnostic sinks. Arbitrary failure-output coverage remains unassigned. |
| Raw database rows and secret BLOB reads | Storage round-trip/migration tests own database fixtures. The three storage targets cover named value parsers, not every row decoder or corruption error. S2 owns scope decisions; S3 owns secret holders and Db decoding. General corrupt-row parser coverage remains unassigned. |
| CLI/env/startup loaders | CLI, web-config, server-main and provider-auth tests own PEM/base64 precedence and credential loading. `tls_input` covers the shared guarded readers, not combined argv/env behavior. S3 owns Config minting and Secret migration; arbitrary combined-loader coverage remains unassigned. |
| Sendmail status/stderr and pipe interaction | [email_dispatch.rs](../crates/loupe-server/tests/email_dispatch.rs) covers successful stdin delivery; renderer tests reject header injection. No dedicated failure/backpressure target or process-output budget is specified. S3's renderer/log work alone does not establish those properties. |
| Reporter HTTP collection | `server_ingress_transport` reaches all five actual HTTP consumers, including ordinary 16 MiB and token 256 KiB collection, status precedence, ignored bodies and authentication retry counts. TLS handshakes and dependency-owned copies remain outside this target. |
| CLI collection and Git diagnostics | Both CLI backend tests exercise L5's one-MiB retention, drain, head/tail and deadlines. L2 tests UTF-8-safe Git display truncation after collection, not a Git pipe-allocation limit. S3 owns labels and disclosure; bounded buffers do not imply redacted logs. |
| MCP framing and session resources | `worker_mcp_ingress` reaches the actual 16 MiB record framer with compact at/over-cap, delimiter, EOF and cancellation recipes. The RPC target separately exercises the real session with bounded fixtures. These record limits do not establish an aggregate session-resource bound. |
| Supervisor process output | PID, uid-map, route and address targets bound fixture bytes and cover actual parsers. PID accumulation, command stdout and file reads retain their existing I/O behavior; no production allocation ceiling follows from the harness caps. |
| HTTP/TLS and DAO authorization orchestration | Server auth/health/jobs and storage scope/lease integration tests own full request/database behavior. Header/DTO/TLS targets cover named custom parsers. S2 adds authority/scope proofs while retaining SQL-boundary tests; S3 adds ingress labels. |
| Broker relay and stream effects | [model_broker.rs](../crates/loupe-worker/src/llm/model_broker.rs) tests output termination, token exhaustion, authenticated routing and redirect isolation. Policy/accounting targets complement those tests. S2/S3 add proofs and labels. |

The worker response target reaches four real decoders and errors over chunked
HTTP. L3's shared [loupe-http reader](../crates/loupe-http/src/lib.rs) also
serves CLI and web, whose own regressions cover their response paths. Its
16 MiB limit is a transport budget; valid oversized lists fail explicitly.
Pagination remains future work. `web_api` already reaches the real router,
browser guards and extraction errors; those are not missing S1 targets.

S3 implements prompt data blocks, report containment and destination caps,
labelled logging/Debug, canary scanning and citation checks. The report
`escape-*` seeds and admitted companions are retained regression inputs.
The retained JSON-span helper has no current
production caller and is not evidence about the active MCP verdict path.

Review route request and response caps are pinned per route by
`crates/loupe-server/tests/review_body_caps`, which also checks the cap
table against the mounted routes and the phase/control route classes.
Artifact-export coverage gets an owner when Stage C introduces that boundary.
