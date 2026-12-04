# Changelog

## Unreleased

- Keep model credentials outside agent sandboxes by routing Claude and Codex through a host-side model broker ([#59]).
- Deny provider-side `mcp_servers` connections at the model broker ([#60]).
- Add guarded schema v3 for the v2 review harness, preserving legacy data and queued work; require an offline server upgrade with no leased jobs (see the [upgrade runbook](contrib/upgrading-schema-v3.md)) ([#61]).
- Reject unknown persisted job kinds at startup and explain incompatible schema versions ([#61]).
- Add typed, transactional review-harness storage with bounded text, semantic identities, replay records, and project-scoped proof metadata; keep unsupported job kinds readable but inert ([#62]).
- Log the database schema version and runtime image revision at server startup ([#62]).
- Add campaign-aware review scheduling with frozen budgets, resumable survey batches, bounded fair claims, and deadline handling while preserving legacy leasing.
- File GitHub issues through a server-wide GitHub App by default, with repo-scoped short-lived installation tokens, an optional tracker-owner allowlist, and a schema v4 bump; keep per-repo PATs as a fallback.
- Add guarded schema v7 with lossless inventory paths and retained typed review evidence; preserve historical records and source metadata (see the [offline upgrade runbook](contrib/upgrading-schema-v7.md)).
- Expose authenticated pre-proof survey, drilldown and verification APIs with transaction-bound authority, independent checkpoints, bounded context and finishing-worker receipt replay. Production triggers remain legacy.
- Add attempt-bound checkout preparation, resumable lossless manifests and immutable review-profile publication; retain durable deferrals for unsupported successor work.
- Admit pending work by risk at claim time, protect urgent and mandatory verification capacity, and commit validated lease responses with their assignments and one-time charges. Preserve unfinished evidence through retries, cancellation and exhausted budgets.
- Render GitHub reports as readable prose that wraps, keeping agent text inert with inline code instead of per-field code blocks.
- Remove code fences from plain-text email reports and indent multi-line agent text.
- Retain canonical verification evidence and render phase reports literally after commit; preserve operator delivery recovery without redispatching terminal replay.
- Allow explicit quiescent reset of incompatible derived generations without dropping canonical findings, mandatory verification intent or replay history.
- Reject non-string encodings of closed review evidence values.
- Reject the array form of review phase request, phase lease and generation reset objects.
- Run review surveys on workers: a worker with a ready survey agent (`[agents] survey`, `--survey-agent` or `LOUPE_SURVEY_AGENT`, default `auto` like `scan` and `verify`) advertises `review:survey:v1`, pins and inventories the generation's tree, and drives the agent through the survey tool catalog until it finalizes.
- Run review drilldowns on workers: a worker with a ready drilldown agent (`[agents] drilldown`, `--drilldown-agent` or `LOUPE_DRILLDOWN_AGENT`, default `auto`, independent of `survey`) investigates leads and advertises `review:drilldown:v1`. Each drilldown pins the generation commit, may record sibling leads, and ends by promoting, rejecting, deduplicating, marking as hardening or deferring its lead through `finalize_drilldown`.
- Run campaign verifications on workers: a worker advertises `review:verify:v1` and verifies promoted findings with the agent that `[agents] verify` (`--verify-agent` or `LOUPE_VERIFY_AGENT`) selects for legacy verification. The key now selects the agent for both. Each verification pins the generation commit and ends as verified, rejected or inconclusive through `finalize_verification`; without proof execution, `verified` is limited to findings to which end-to-end proof does not apply.
- Decode worker-side review responses strictly, rejecting malformed or unexpected server replies instead of ignoring them.
- Raise the HTTP wire protocol to version 4 for successor generations, impact surveys and the fresh-review setting; legacy shapes are unchanged. Upgrade server, workers, CLI and web together: a version 3 peer is refused (see the [protocol rollout runbook](contrib/upgrading-protocol-v4.md)).
- Add schema v8 with storage for successor generations: carry provenance on results and leads, impact state on review units, fresh-review settings, and the paths changed between generations. Existing values are preserved; a repository's last fresh review is backfilled from its active generation (see the [offline upgrade runbook](contrib/upgrading-schema-v8.md)).
- Review later commits as successor generations: the worker reports ancestry at pin and uploads the new inventory, and the server either carries untouched units, results, inventory dispositions and leads forward and activates the successor at seal, or rebuilds it as a fresh bootstrap when ancestry is unknown, the predecessor's manifest is unusable, more than `[review] carry_change_limit_percent` (default 10) of the paths differ or a `SECURITY.md` changed. Touched units go to impact surveys, whose agent may carry, re-review or retire them and pull carried units back, never narrow; units left unclassified are reviewed again. Unfinished verification is rebound to the activated successor.
- Review a repository afresh on request or once its fresh-review interval has passed (`[review] fresh_review_interval_seconds`, default 56 days; per repository with `loupectl repo add/update --fresh-review-interval`), keeping findings but no units, results or leads.
- Open a campaign noted during another one once that campaign finishes, unless there is nothing to do; scheduled triggers note nothing, and full-review requests stay held.
- Let resetting an active generation abandon its half-built successors.

## v0.1 — 2026-09-07

First release of Loupe, a security-scanning harness for source repositories.
Initial development established the server, workers, and admin CLI; mutual TLS;
encrypted storage; scheduled scans; Claude and Codex agents; finding
deduplication and verification; and GitHub, email, or manual reporting.

- Fix formatting and lint failures in CI ([#3]).
- Preserve base64 padding when loading deployment secrets ([#4]).
- Fix DNS resolution inside agent sandboxes ([#6]).
- Fix documentation formatting flagged by Clippy ([#7]).
- Add Docker deployment support for servers and workers ([#8]).
- Bundle trusted TLS roots so GitHub reporting works out of the box ([#9]).
- Add token and server certificate rotation, and retries for failed reports ([#10]).
- Improve per-finding GitHub reports, including PoCs and suggested fixes ([#11]).
- Add a configurable verification default for newly registered repositories ([#12]).
- Add worker configuration files and configurable agent settings ([#13]).
- Improve source discovery across project layouts, exclusions, and large files ([#14]).
- Terminate agent subprocesses when their requests time out ([#15]).
- Restrict permissions on worker credential bundles ([#16]).
- Show the newest results last in CLI lists ([#17]).
- Prioritize verification jobs over new scans ([#18]).
- Remove severity prefixes from GitHub issue titles ([#19]).
- Create namespaced severity labels for GitHub reports ([#20]).
- Document LLM usage costs and the impact of scanning large repositories ([#21]).
- Recover missing verification jobs and discard partial findings from failed scans ([#23]).
- Support Codex API-key authentication in workers and deployment helpers ([#24]).
- Discover in-repository Cargo packages outside workspace membership ([#25]).
- Extend verification retries to stalled and deadline-dismissed findings ([#26]).
- Include the reviewed revision in reports and document the project Discord ([#27]).
- Refresh repositories before checkout and verify findings at their original revision ([#28]).
- Add .NET project support to source discovery ([#29]).
- Centralize job and finding lifecycle transitions in storage ([#30]).
- Include server rejection reasons in worker errors ([#31]).
- Add configurable row limits to CLI list commands ([#32]).
- Allow explicit agent selection for scan and verification jobs ([#33]).
- Harden agent sandboxes, credentials, and tool boundaries against prompt injection ([#34]).
- Allow scans to proceed with unfollowed submodules and symbolic links ([#39]).
- Add a local web dashboard for repository, job, and finding management ([#44]).
- Isolate worker network access and add role-specific Debian host setup ([#55]).
- Include the MIT and Apache 2.0 license texts ([#56]).
- Move the server container to Debian Trixie ([#57]).

[#3]: https://github.com/project-loupe/loupe/pull/3
[#4]: https://github.com/project-loupe/loupe/pull/4
[#6]: https://github.com/project-loupe/loupe/pull/6
[#7]: https://github.com/project-loupe/loupe/pull/7
[#8]: https://github.com/project-loupe/loupe/pull/8
[#9]: https://github.com/project-loupe/loupe/pull/9
[#10]: https://github.com/project-loupe/loupe/pull/10
[#11]: https://github.com/project-loupe/loupe/pull/11
[#12]: https://github.com/project-loupe/loupe/pull/12
[#13]: https://github.com/project-loupe/loupe/pull/13
[#14]: https://github.com/project-loupe/loupe/pull/14
[#15]: https://github.com/project-loupe/loupe/pull/15
[#16]: https://github.com/project-loupe/loupe/pull/16
[#17]: https://github.com/project-loupe/loupe/pull/17
[#18]: https://github.com/project-loupe/loupe/pull/18
[#19]: https://github.com/project-loupe/loupe/pull/19
[#20]: https://github.com/project-loupe/loupe/pull/20
[#21]: https://github.com/project-loupe/loupe/pull/21
[#23]: https://github.com/project-loupe/loupe/pull/23
[#24]: https://github.com/project-loupe/loupe/pull/24
[#25]: https://github.com/project-loupe/loupe/pull/25
[#26]: https://github.com/project-loupe/loupe/pull/26
[#27]: https://github.com/project-loupe/loupe/pull/27
[#28]: https://github.com/project-loupe/loupe/pull/28
[#29]: https://github.com/project-loupe/loupe/pull/29
[#30]: https://github.com/project-loupe/loupe/pull/30
[#31]: https://github.com/project-loupe/loupe/pull/31
[#32]: https://github.com/project-loupe/loupe/pull/32
[#33]: https://github.com/project-loupe/loupe/pull/33
[#34]: https://github.com/project-loupe/loupe/pull/34
[#39]: https://github.com/project-loupe/loupe/pull/39
[#44]: https://github.com/project-loupe/loupe/pull/44
[#55]: https://github.com/project-loupe/loupe/pull/55
[#56]: https://github.com/project-loupe/loupe/pull/56
[#57]: https://github.com/project-loupe/loupe/pull/57
[#59]: https://github.com/project-loupe/loupe/pull/59
[#60]: https://github.com/project-loupe/loupe/pull/60
[#61]: https://github.com/project-loupe/loupe/pull/61
[#62]: https://github.com/project-loupe/loupe/pull/62
