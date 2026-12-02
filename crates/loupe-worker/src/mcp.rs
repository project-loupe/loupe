//! MCP server exposed to the configured agent for the
//! duration of one scan session over one source file.
//!
//! Wire shape: JSON-RPC 2.0 over stdio. The agent is the JSON-RPC
//! client; this module is the server. We hand-roll the protocol to
//! avoid taking a third-party MCP dep — the surface we use is small
//! (`initialize`, `tools/list`, `tools/call`).
//! `initialize` returns both the MCP protocol version and Loupe's own
//! MCP tool protocol version, and every tool schema accepts an optional
//! `protocol_version` argument so workers can reject tool-call
//! shapes they do not understand without mis-parsing them.
//!
//! Tools currently exposed:
//!
//! - `query_prior_findings(query, limit?)` — FTS5 keyword search
//!   over the repo's accumulated findings. Backed by
//!   `loupe-server`'s `GET /v1/repos/{repo_id}/findings/search`
//!   endpoint via the parent worker's mTLS client. The host-side MCP
//!   broker is scoped to one immutable `repo_id`, so the tool doesn't
//!   take repository identity as a parameter.
//! - `get_finding_by_id(id)` — full detail view for one finding.
//!   Used after `query_prior_findings` returns a summary and the
//!   model wants to see the description / PoC of a hit before
//!   deciding whether the new finding is a duplicate.
//! - `submit_finding(severity, title, file, line_start, line_end,
//!   description, poc_unified, cwe?)` — the agent's only path for
//!   reporting a vulnerability. Computes the fingerprint server-
//!   side (reading the source window from `--workdir`) and POSTs
//!   to `/v1/jobs/{job_id}/llm-findings`. Only registered when the
//!   broker has a job id; without one, there's nowhere to attribute
//!   submissions to.
//! - `validate_poc(poc_unified)` — pre-flight check for the PoC
//!   diff the agent is about to attach to a `submit_finding` call.
//!   Runs `git apply --check` against the worktree (`--workdir`)
//!   without writing anything; returns `{applies, error?}`. Use it
//!   to catch path drift, fuzzy-context failures, and malformed
//!   diff hunks before submission so we don't store a finding whose
//!   "regression test" doesn't actually apply.

use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{Context, Result};
pub(crate) use ingress::McpFindingSubmission;
pub use ingress::QueryText;
use loupe_core::security_event::{Broker, Operation};
#[cfg(test)]
use loupe_core::Severity;
use loupe_proto::JobCapability;
#[cfg(test)]
use loupe_proto::PROTOCOL_VERSION;
use loupe_provenance::{Agent, Ingress, Repo, Sandbox, Untrusted};
pub use phase::PhaseTools;
#[cfg(test)]
use serde::Deserialize;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};

use crate::scanners::llm_code_review::SCANNER_ID;
use crate::ServerClient;

/// Identity emitted on `initialize`. The version is the loupe-worker
/// build's protocol intent, not a release version — bumping it is a
/// signal to the agent that the tool surface changed.
const SERVER_NAME: &str = "loupe-mcp";
const SERVER_VERSION: &str = "0.1.0";
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const LEGACY_LOUPE_MCP_PROTOCOL_VERSION: u16 = 1;
const SURVEY_LOUPE_MCP_PROTOCOL_VERSION: u16 = 2;
const DRILLDOWN_LOUPE_MCP_PROTOCOL_VERSION: u16 = 2;
const VERIFY_LOUPE_MCP_PROTOCOL_VERSION: u16 = 2;
#[cfg(test)]
const LOUPE_MCP_PROTOCOL_VERSION: u16 = LEGACY_LOUPE_MCP_PROTOCOL_VERSION;

/// Which tool catalogue one broker session serves, and the Loupe MCP
/// tool protocol version that catalogue speaks.
// debug-ok: Variants carry only host-assigned numeric job and finding ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpMode {
	/// Discovery scan. `job_id` attributes `submit_finding`; without
	/// it the tool is not advertised and the session is read-only.
	LegacyDiscovery { job_id: Option<i64> },
	/// Verification of one finding: `submit_verdict`, `submit_patch`
	/// and `validate_patch` replace the discovery submission tools.
	LegacyVerify { job_id: i64, finding_id: i64 },
	/// Survey phase catalog (Loupe MCP protocol 2). The job, its host
	/// state and the catalog's shape travel separately as a shared
	/// `SurveySession` in [`PhaseTools::Survey`].
	Survey,
	/// Impact survey catalog (Loupe MCP protocol 2): the survey tools an
	/// impact survey keeps and its own. Its host state is the shared
	/// `SurveySession` in [`PhaseTools::Survey`].
	Impact,
	/// Drilldown phase catalog (Loupe MCP protocol 2). Its host state
	/// travels as a shared `DrilldownSession` in [`PhaseTools::Drilldown`].
	Drilldown,
	/// Verify phase catalog (Loupe MCP protocol 2), unlike the legacy
	/// verification catalog. Its host state travels as a shared
	/// `VerifySession` in [`PhaseTools::Verify`].
	Verify,
}

impl McpMode {
	/// Loupe MCP tool protocol version advertised in `_meta` and tool
	/// schemas, and required of any `protocol_version` tool argument.
	pub const fn loupe_protocol_version(self) -> u16 {
		match self {
			Self::LegacyDiscovery { .. } | Self::LegacyVerify { .. } => {
				LEGACY_LOUPE_MCP_PROTOCOL_VERSION
			},
			Self::Survey | Self::Impact => SURVEY_LOUPE_MCP_PROTOCOL_VERSION,
			Self::Drilldown => DRILLDOWN_LOUPE_MCP_PROTOCOL_VERSION,
			Self::Verify => VERIFY_LOUPE_MCP_PROTOCOL_VERSION,
		}
	}

	const fn catalog(self) -> ingress::Catalog {
		match self {
			Self::LegacyDiscovery { .. } | Self::LegacyVerify { .. } => ingress::Catalog::Legacy,
			Self::Survey => ingress::Catalog::Survey,
			Self::Impact => ingress::Catalog::Impact,
			Self::Drilldown => ingress::Catalog::Drilldown,
			Self::Verify => ingress::Catalog::Verify,
		}
	}

	pub const fn job_id(self) -> Option<i64> {
		match self {
			Self::LegacyDiscovery { job_id } => job_id,
			Self::LegacyVerify { job_id, .. } => Some(job_id),
			Self::Survey | Self::Impact | Self::Drilldown | Self::Verify => None,
		}
	}

	pub const fn finding_id(self) -> Option<i64> {
		match self {
			Self::LegacyDiscovery { .. }
			| Self::Survey
			| Self::Impact
			| Self::Drilldown
			| Self::Verify => None,
			Self::LegacyVerify { finding_id, .. } => Some(finding_id),
		}
	}
}

/// What one broker session serves: a legacy catalog with the job (and
/// finding) it attributes submissions to, or a review phase with its
/// shared host state.
#[derive(Clone)]
pub enum McpScope {
	LegacyDiscovery { job_id: Option<i64> },
	LegacyVerify { job_id: i64, finding_id: i64 },
	Phase(PhaseTools),
}

impl McpScope {
	pub fn mode(&self) -> McpMode {
		match self {
			Self::LegacyDiscovery { job_id } => McpMode::LegacyDiscovery { job_id: *job_id },
			Self::LegacyVerify { job_id, finding_id } => {
				McpMode::LegacyVerify { job_id: *job_id, finding_id: *finding_id }
			},
			Self::Phase(phase) => phase.mode(),
		}
	}

	pub fn phase(&self) -> Option<&PhaseTools> {
		match self {
			Self::Phase(phase) => Some(phase),
			Self::LegacyDiscovery { .. } | Self::LegacyVerify { .. } => None,
		}
	}
}

/// How many lines of context to take on each side of the bug-line
/// range when computing the fingerprint window. Two lines is enough
/// to keep the hash stable across `cargo fmt`-style reflows while
/// staying narrow enough that touching the bug body shifts it.
const FINGERPRINT_CONTEXT_LINES: u32 = 2;

fn check_submitted_membership(
	workdir: &Path, file: &loupe_core::text::RepoPath<Agent>,
) -> Result<Option<repo_ingress::ObservedSubmittedPath>> {
	let rel = Path::new(file.expose());
	#[allow(
		clippy::disallowed_methods,
		reason = "MCP membership canonicalizes the trusted checkout root before checking the submitted relative path."
	)]
	let workdir = workdir.canonicalize().context("canonicalizing submitted workdir")?;
	let candidate = workdir.join(rel);
	#[allow(
		clippy::disallowed_methods,
		reason = "MCP membership checks and canonicalizes an existing submitted path before admitting containment."
	)]
	if candidate.exists() {
		let canonical = candidate.canonicalize().context("canonicalizing submitted file")?;
		// SAFETY: native canonical path returned by the actual filesystem.
		#[allow(unsafe_code)]
		let canonical = Untrusted::new(canonical, unsafe { Ingress::<Repo>::new() });
		let observed = canonical
			.validate(repo_ingress::SubmittedPathMembership { workdir: &workdir })
			.context("`file` resolves outside the workdir")?;
		return Ok(Some(observed));
	}
	Ok(None)
}

/// Lexical normalization, independent of filesystem containment.
/// Its acceptance remains distinct from the first `RepoPath` admission.
pub fn normalize_path_component_rules(file: &str) -> Result<String> {
	let stripped = file.strip_prefix("/workdir/").unwrap_or(file);
	let path = Path::new(stripped);
	if stripped.trim().is_empty() {
		anyhow::bail!("`file` must not be empty");
	}
	if path.is_absolute() {
		anyhow::bail!("`file` must be repo-relative or under /workdir");
	}

	let mut rel = PathBuf::new();
	for component in path.components() {
		match component {
			Component::Normal(part) => rel.push(part),
			Component::CurDir => {},
			Component::ParentDir => anyhow::bail!("`file` must not contain `..` components"),
			Component::RootDir | Component::Prefix(_) => {
				anyhow::bail!("`file` must be repo-relative or under /workdir")
			},
		}
	}
	if rel.as_os_str().is_empty() {
		anyhow::bail!("`file` must name a file inside the workdir");
	}

	Ok(rel.to_string_lossy().into_owned())
}

/// Per-call session state that flows into every tool handler. Built
/// once at `run_stdio_server` start from CLI args. Discovery-mode
/// fields are immutable; verify-mode state lives behind a mutex
/// because the agent can issue `submit_verdict` and `submit_patch`
/// across multiple tool calls and the second-call locks need to
/// consult what the first call set.
struct Session {
	security: Arc<crate::canary::JobSecurity>,
	tool_boundary: crate::llm::prompt::JobToolBoundary,
	data_mode: crate::llm::prompt::DataMode,
	client: Arc<ServerClient>,
	job_capability: JobCapability,
	repo_id: i64,
	/// Job id the agent is reporting findings against. `None` means
	/// `submit_finding` is unavailable — the MCP server is in
	/// read-only mode.
	job_id: Option<i64>,
	/// Host worktree the agent is reasoning over. The trusted broker
	/// uses it for fingerprint extraction and diff validation while
	/// the sandbox sees the same checkout read-only at `/workdir`.
	workdir: PathBuf,
	/// Verify-mode state. `Some` flips the tool catalog: hides
	/// `submit_finding` / `validate_poc`, advertises `submit_verdict`
	/// / `submit_patch` / `validate_patch`. `None` keeps the
	/// discovery-mode catalog.
	verify: Option<VerifySessionState>,
	/// The catalog this session serves, with its phase host state.
	scope: McpScope,
}

/// Verify-mode buffer. The agent calls `submit_verdict` first
/// (mandatory, locks for the rest of the session), then optionally
/// `submit_patch` (only valid after a Confirmed verdict). Both
/// tools just write to this buffer — nothing reaches the server
/// until session end, when [`flush_verify_session`] POSTs one
/// `VerdictSubmission` carrying the verdict (with the patch
/// embedded on Confirmed).
///
/// This buffer-and-flush pattern is what enforces the "verdict
/// first, patch maybe" ordering at the protocol level: the agent
/// can't see a "patch_unified row already populated" outcome and
/// then revise its verdict, because nothing has hit the server yet.
struct VerifySessionState {
	finding_id: i64,
	inner: tokio::sync::Mutex<VerifySessionInner>,
}

// debug-ok: Typed Agent verdict and patch fields use their redacted formatters.
#[derive(Debug, Default)]
struct VerifySessionInner {
	/// Locked on first `submit_verdict`. A second call returns an
	/// error so the agent can't revise mid-session.
	verdict: Option<loupe_core::Verdict<Agent>>,
	/// Locked on first `submit_patch`. Held separately from the
	/// verdict's own `patch` field so we can pin "patch tool was
	/// called once" even if the merge into Verdict::Confirmed
	/// happens later, at flush time.
	patch: Option<loupe_core::VerdictPatch<Agent>>,
}

/// JSON-RPC 2.0 envelope shapes. Kept small — we don't need batch
/// requests, notifications-with-body, or any of the optional MCP
/// surface beyond the three methods above.
#[cfg(test)]
// debug-ok: Private cfg(test) synthetic protocol fixture; exact fixture values are assertion diagnostics only.
#[derive(Debug, Deserialize, Serialize)]
struct Request {
	#[allow(dead_code)]
	jsonrpc: String,
	#[serde(default)]
	id: Option<Value>,
	method: String,
	#[serde(default)]
	params: Option<Value>,
}

#[derive(Serialize)]
struct Response {
	jsonrpc: &'static str,
	id: Value,
	#[serde(skip_serializing_if = "Option::is_none")]
	result: Option<Value>,
	#[serde(skip_serializing_if = "Option::is_none")]
	error: Option<RpcError>,
}
impl std::fmt::Debug for Response {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("Response([redacted])")
	}
}

impl Response {
	fn ok(id: Value, result: Value) -> Self {
		Self { jsonrpc: "2.0", id, result: Some(result), error: None }
	}

	fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
		Self {
			jsonrpc: "2.0",
			id,
			result: None,
			error: Some(RpcError { code, message: message.into(), data: None }),
		}
	}
}

#[derive(Serialize)]
struct RpcError {
	code: i64,
	message: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	data: Option<Value>,
}
impl std::fmt::Debug for RpcError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("RpcError").field("code", &self.code).finish_non_exhaustive()
	}
}

/// Immutable authority and filesystem scope for one host-side MCP
/// broker session.
///
/// `repo_id` scopes search/lookup tools to this repo. `scope` selects
/// the tool catalogue (see [`McpScope`]). `workdir` is the path the
/// agent's file references resolve against (`/workdir` inside
/// bwrap, the host worktree path in disable-sandbox mode).
///
/// In verify mode, the verdict (and the optional patch) is buffered
/// during the session and flushed in a single `POST /v1/jobs/:id/
/// verdict` after stdin closes. If the agent never called
/// `submit_verdict`, the function returns an error so the runner
/// posts `complete(failed)` and the validating-deadline reaper
/// later marks the verdict inconclusive.
pub struct McpSessionContext {
	pub security: Arc<crate::canary::JobSecurity>,
	pub tool_boundary: crate::llm::prompt::JobToolBoundary,
	pub client: Arc<ServerClient>,
	pub job_capability: JobCapability,
	pub repo_id: i64,
	pub scope: McpScope,
	pub workdir: PathBuf,
}

/// Run one host-side MCP broker session until the sandbox proxy closes.
pub async fn run_stream_server<R, W>(context: McpSessionContext, reader: R, writer: W) -> Result<()>
where
	R: AsyncBufRead + Unpin,
	W: AsyncWrite + Unpin,
{
	let mode = context.scope.mode();
	let verify = mode.finding_id().map(|finding_id| VerifySessionState {
		finding_id,
		inner: tokio::sync::Mutex::new(VerifySessionInner::default()),
	});
	let session = Arc::new(Session {
		security: context.security,
		tool_boundary: context.tool_boundary,
		data_mode: crate::llm::prompt::DataMode::Delimited,
		client: context.client,
		job_capability: context.job_capability,
		repo_id: context.repo_id,
		job_id: mode.job_id(),
		workdir: context.workdir,
		verify,
		scope: context.scope,
	});
	run_session(session, reader, writer, crate::limits::Limits::default()).await
}

async fn run_session<R, W>(
	session: Arc<Session>, mut reader: R, mut writer: W, limits: crate::limits::Limits,
) -> Result<()>
where
	R: AsyncBufRead + Unpin,
	W: AsyncWrite + Unpin,
{
	loop {
		let record = session
			.security
			.run(Operation::ReadFinding, framing::next_record(&mut reader, limits.mcp_record_bytes))
			.await?;
		let Some(record) = record else { break };
		let line_bytes = record.len();
		session.security.observe(&record, Broker::Mcp);
		// SAFETY: this is the original bounded record just read from this
		// session's sandbox stdin/socket, before UTF-8 or JSON interpretation.
		#[allow(unsafe_code)]
		let record = Untrusted::new(record, unsafe { Ingress::<Sandbox>::new() });
		let request = match record.as_bytes().validate_carrying(ingress::McpRequestDecoder {
			protocol_version: session.scope.mode().loupe_protocol_version(),
			catalog: session.scope.mode().catalog(),
		}) {
			Ok(Some(r)) => r,
			Ok(None) => continue,
			Err(ingress::RecordError::Utf8) => {
				if session.security.is_quarantined() {
					write_response(
						&mut writer,
						&quarantined_response(Value::Null, session.scope.mode()),
					)
					.await?;
					return Err(crate::canary::JobQuarantined.into());
				}
				return Err(std::io::Error::new(
					std::io::ErrorKind::InvalidData,
					"MCP record is not UTF-8",
				)
				.into());
			},
			Err(e) => {
				if session.security.is_quarantined() {
					write_response(
						&mut writer,
						&quarantined_response(Value::Null, session.scope.mode()),
					)
					.await?;
					return Err(crate::canary::JobQuarantined.into());
				}
				tracing::debug!(method = "invalid", line_bytes, "loupe-mcp: received request");
				write_response(
					&mut writer,
					&Response::err(Value::Null, -32700, format!("parse error: {e}")),
				)
				.await?;
				continue;
			},
		};
		tracing::debug!(
			method = request.method.log_label(),
			line_bytes,
			"loupe-mcp: received request"
		);

		// Notifications (no `id`) require no response per JSON-RPC.
		let Some(id) = request.id else { continue };

		let response =
			handle_decoded_request(&session, request.method, request.call, id.into_response_id())
				.await;
		write_response(&mut writer, &response).await?;
	}

	if session.verify.is_some() {
		flush_verify_session(&session).await?;
	}

	Ok(())
}

mod framing;
#[cfg(kani)]
pub(crate) use framing::admitted_record_len;
mod citation;
#[cfg(fuzzing)]
pub use citation::fuzzing as citation_fuzzing;
mod drilldown;
mod drilldown_catalog;
mod evidence_schema;
mod ingress;
#[cfg(test)]
mod legacy_test_api;
pub(crate) mod phase;
mod repo_ingress;
mod survey;
mod survey_catalog;
mod verify;
mod verify_catalog;
#[cfg(test)]
use legacy_test_api::*;

async fn handle_decoded_request(
	session: &Arc<Session>, method: ingress::Method, call: ingress::ToolCall, id: Value,
) -> Response {
	if session.security.is_quarantined() {
		return quarantined_response(id, session.scope.mode());
	}
	match method {
		ingress::Method::Initialize => Response::ok(
			id,
			json!({
				"protocolVersion": MCP_PROTOCOL_VERSION,
				"capabilities": { "tools": { "listChanged": false } },
				"serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
				"_meta": mode_meta(session.scope.mode()),
			}),
		),
		ingress::Method::List => Response::ok(
			id,
			json!({
				"tools": tool_catalog(&session.scope),
				"_meta": mode_meta(session.scope.mode()),
			}),
		),
		ingress::Method::Call => handle_decoded_tool_call(session, call, id).await,
		// Common no-op MCP notifications/requests we just ack.
		ingress::Method::Initialized | ingress::Method::Ping => Response::ok(id, json!({})),
		ingress::Method::Unknown(other) => {
			Response::err(id, -32601, format!("method not found: {other}"))
		},
	}
}

fn quarantined_response(id: Value, mode: McpMode) -> Response {
	// Numeric/null IDs carry no submitted strings. On a security refusal,
	// arbitrary string/compound IDs are never echoed back to the sandbox.
	let id = if id.is_number() { id } else { Value::Null };
	Response::ok(
		id,
		json!({
			"content": [{"type":"text", "text":"injection_suspected"}],
			"isError": true,
			"_meta": mode_meta(mode),
		}),
	)
}

fn mode_meta(mode: McpMode) -> Value {
	json!({ "loupeProtocolVersion": mode.loupe_protocol_version() })
}

/// MCP tool catalogue. Each entry is the JSON Schema the agent uses
/// to decide when to call the tool and what shape arguments to send.
///
/// In [`McpMode::LegacyDiscovery`] without a job to attribute
/// submissions to, `submit_finding` is hidden so the agent can't try
/// to call it.
///
/// [`McpMode::LegacyVerify`] selects a different shape entirely:
/// `submit_finding` and `validate_poc` are hidden; `submit_verdict`,
/// `submit_patch`, and `validate_patch` are advertised instead.
/// `query_prior_findings` and `get_finding_by_id` stay in both
/// modes — they're read-only and useful for the verifier to
/// cross-check the bug it's verifying against the repo's history.
fn tool_catalog(scope: &McpScope) -> Value {
	match scope {
		McpScope::LegacyDiscovery { job_id } => legacy_tool_catalog(job_id.is_some(), false),
		McpScope::LegacyVerify { .. } => legacy_tool_catalog(true, true),
		McpScope::Phase(PhaseTools::Survey(survey)) => survey_catalog::tools(survey),
		McpScope::Phase(PhaseTools::Drilldown(_)) => drilldown_catalog::tools(),
		McpScope::Phase(PhaseTools::Verify(_)) => verify_catalog::tools(),
	}
}

fn legacy_tool_catalog(submissions_enabled: bool, verify_mode: bool) -> Value {
	let mut tools = vec![
		json!({
			"name": "query_prior_findings",
			"description":
				"Keyword search over prior security findings on the repo currently being scanned. \
				 Use this to check whether a vulnerability you're about to report has already been \
				 surfaced in an earlier scan — same bug, possibly different wording. Returns up to \
				 `limit` matches ranked by relevance, with the title, severity, file location, \
				 state (e.g. 'reported', 'awaiting_approval', 'dismissed'), and LUP-prefixed finding id of each. \
				 If a match looks like the same vulnerability you're investigating, do NOT submit \
				 a duplicate — the agent surface is meant to suppress repeats, not amplify them.",
			"inputSchema": {
				"type": "object",
				"required": ["query"],
				"properties": {
					"query": {
						"type": "string",
						"description":
							"Free-form keywords. The server splits on whitespace, drops 1-char \
							 tokens, and requires every term to appear (in title, description, or \
							 file_path). Quote nothing — operators are stripped.",
					},
					"limit": {
						"type": "integer",
						"description": "Max number of hits to return. Defaults to 20.",
						"minimum": 1,
						"maximum": 100,
					},
				},
			},
		}),
		json!({
			"name": "get_finding_by_id",
			"description":
				"Fetch the full detail view for one prior finding — description, PoC unified diff, \
				 patch (if any), CWE, file location, severity, state, audit trail. Use this after \
				 `query_prior_findings` returns a summary and you want to compare bodies before \
				 deciding whether the new finding you're about to report duplicates an existing one. \
				 The id is from a prior `query_prior_findings` hit.",
			"inputSchema": {
				"type": "object",
				"required": ["id"],
				"properties": {
					"id": {
						"description": "The full finding ID from `query_prior_findings`, e.g. LUP-1234. Legacy numeric IDs are also accepted.",
						"anyOf": [
							{ "type": "string", "pattern": "^LUP-[1-9][0-9]*$" },
							{ "type": "integer", "minimum": 1, "maximum": i64::MAX },
						],
					},
				},
			},
		}),
	];
	if verify_mode {
		// Verify-mode catalog. The ordering in the agent's tool list
		// is just a hint, but listing submit_verdict before
		// submit_patch nudges the agent toward the intended phase
		// ordering ("verdict first, patch maybe").
		tools.push(json!({
			"name": "submit_verdict",
			"description":
				"Phase 1 of the verifier flow — MANDATORY, FIRST. Record your verdict on the \
				 finding under review. Locks for the rest of the session: a second call returns \
				 an error. The lock is deliberate so you can't revise the verdict to match a \
				 fix you've already started drafting. Decide on the verdict before calling.",
			"inputSchema": {
				"type": "object",
				"required": ["verdict", "notes"],
				"properties": {
					"verdict": {
						"type": "string",
						"enum": ["confirmed", "dismissed", "inconclusive"],
						"description":
							"`confirmed` — the bug is real and exploitable as described. \
							 `dismissed` — the report is wrong (false positive, misread of the \
							 code, etc.). `inconclusive` — the file's behaviour genuinely \
							 depends on context outside the file itself (downstream caller \
							 invariants, pinned dependency internals you cannot read). Prefer a \
							 definite verdict when you can.",
					},
					"notes": {
						"type": "string",
						"description":
							"One-sentence justification for the verdict. Surfaced to human \
							 reviewers and persisted alongside the verification row.",
					},
				},
			},
		}));
		tools.push(json!({
			"name": "submit_patch",
			"description":
				"Phase 2 of the verifier flow — OPTIONAL. Propose a candidate fix for a \
				 confirmed finding. Only available after `submit_verdict(\"confirmed\", ...)`; \
				 calling before, or after a non-confirmed verdict, returns an error. **Failure \
				 is acceptable**: if you are uncertain how to fix the bug correctly, end the \
				 session without calling this tool — the verdict still stands and the human \
				 reviewer takes it from there. A wrong patch attached to a real bug is worse \
				 than no patch. The patch must be **minimally invasive** (smallest change that \
				 fixes the bug; don't refactor neighbouring code or fix unrelated issues) and \
				 **match the surrounding coding style** of the project (indentation, naming, \
				 error-handling patterns, idioms — read the neighbouring code if unsure). Pre- \
				 flight with `validate_patch` first; the server-side check rejects diffs that \
				 don't apply against the worktree. Original description + PoC + proposed patch \
				 must fit within 60000 characters combined, leaving room in GitHub's 65536-character \
				 body limit for metadata. On a size error, shorten the patch, validate it, and retry; \
				 a rejection does not lock the patch slot.",
			"inputSchema": {
				"type": "object",
				"required": ["patch_unified", "notes"],
				"properties": {
					"patch_unified": {
						"type": "string",
						"description":
							"Unified diff of the proposed fix, in `git diff` format with \
							 `a/`/`b/` prefixes. Touch production code only — the PoC diff \
							 already covers the regression test.",
					},
					"notes": {
						"type": "string",
						"description":
							"1–2 sentence rationale: what the fix does and why this is the \
							 minimal correct change. Surfaced to human reviewers alongside \
							 the diff.",
					},
				},
			},
		}));
		tools.push(json!({
			"name": "validate_patch",
			"description":
				"Pre-flight check for a candidate patch diff. Runs `git apply --check` against \
				 the worktree without writing anything; returns `{applies: true}` when the diff \
				 would cleanly apply, or `{applies: false, error: ...}` with git's stderr. Use \
				 this before `submit_patch` to catch path drift, fuzzy context, and malformed \
				 hunks. Equivalent to discovery's `validate_poc` — same machinery, different \
				 field name to match `submit_patch`'s input.",
			"inputSchema": {
				"type": "object",
				"required": ["patch_unified"],
				"properties": {
					"patch_unified": {
						"type": "string",
						"description":
							"Unified diff to check. Same string you'd pass as `submit_patch`'s \
							 `patch_unified`.",
					},
				},
			},
		}));
		add_tool_protocol_version(&mut tools, LEGACY_LOUPE_MCP_PROTOCOL_VERSION);
		return Value::Array(tools);
	}
	if submissions_enabled {
		tools.push(json!({
			"name": "submit_finding",
			"description":
				"Report a confirmed vulnerability. This is the only path for emitting a finding \
				 from the agent — the worker does not parse findings out of your text response. \
				 Call this once per real, exploitable vulnerability you've found in the file you're \
				 reviewing, only after you've verified the bug is real and (where appropriate) \
				 cross-checked against `query_prior_findings` to avoid duplicating an existing \
				 report. The PoC must be a unified diff that adds a regression test demonstrating \
				 the bug — failing on HEAD, would pass once the bug is fixed. Submitting a finding \
				 you're not confident about is worse than not submitting one. Keep description + \
				 poc_unified under 60000 characters combined, preferably well below to leave room \
				 for a fix. GitHub's complete issue body limit is 65536 characters. On a size \
				 error, shorten the report or diff, validate the changed PoC, and retry the same \
				 finding; rejected submissions are not stored.",
			"inputSchema": {
				"type": "object",
				"required": [
					"severity", "title", "file", "line_start", "line_end",
					"description", "poc_unified",
				],
				"properties": {
					"severity": {
						"type": "string",
						"enum": ["info", "low", "medium", "high", "critical"],
						"description": "Impact level. `critical` for unauthenticated RCE / mass data \
							exposure; `high` for authenticated RCE / privilege escalation / serious \
							data leaks; `medium` for typical exploitable bugs; `low` for hardening \
							issues; `info` for advisory-only.",
					},
					"title": {
						"type": "string",
						"description":
							"Short imperative title (under ~80 chars). E.g. \
							 'Unchecked array index in request handler' — not a CVE-style ID.",
					},
					"file": {
						"type": "string",
						"description":
							"Path to the vulnerable file, relative to the worktree root. \
							 The same path you were asked to inspect in the prompt.",
					},
					"line_start": {
						"type": "integer",
						"description": "First line of the bug (1-indexed).",
						"minimum": 1,
					},
					"line_end": {
						"type": "integer",
						"description":
							"Last line of the bug (1-indexed, inclusive). Equal to line_start \
							 when the bug spans one line.",
						"minimum": 1,
					},
					"description": {
						"type": "string",
						"description":
							"Mechanism + impact + reproduction sketch. Aim for ~200 words. \
							 Mention any prior findings you considered and ruled out using their \
							 full IDs (e.g. LUP-1234), never GitHub-style #1234 references.",
					},
					"poc_unified": {
						"type": "string",
						"description":
							"Unified diff that adds a regression test demonstrating the bug. \
							 The diff must apply against the worktree as it stands and the test \
							 must fail on HEAD; once the bug is fixed the test passes. Use the \
							 repo's existing test framework (`#[test]` for Rust, `pytest` for \
							 Python, etc.).",
					},
					"cwe": {
						"type": "string",
						"description":
							"Optional CWE-NNN string (e.g. 'CWE-129'). Omit if you're not sure.",
					},
				},
			},
		}));
	}
	// Always-on, read-only against the worktree. Useful even when
	// submission is disabled (e.g. the agent might validate a diff
	// for diagnostics) — and harmless to advertise either way since
	// `git apply --check` doesn't write.
	tools.push(json!({
		"name": "validate_poc",
		"description":
			"Pre-flight check for a PoC unified diff. Runs `git apply --check` against the \
			 worktree without writing anything; returns `applies: true` when the diff would \
			 cleanly apply, or `applies: false` with `error` carrying git's stderr (typically \
			 'corrupt patch', 'patch does not apply', fuzz/context warnings, or missing-file \
			 messages). Use this before calling `submit_finding` to catch path drift, fuzzy \
			 context, and malformed hunks — a finding whose PoC doesn't apply is a finding \
			 someone has to reproduce by hand.",
		"inputSchema": {
			"type": "object",
			"required": ["poc_unified"],
			"properties": {
				"poc_unified": {
					"type": "string",
					"description":
						"Unified diff to check, in `git diff` format with `a/`/`b/` prefixes. \
						 Same string you'd pass as `submit_finding`'s `poc_unified`.",
				},
			},
		},
	}));
	add_tool_protocol_version(&mut tools, LEGACY_LOUPE_MCP_PROTOCOL_VERSION);
	Value::Array(tools)
}

fn add_tool_protocol_version(tools: &mut [Value], version: u16) {
	for tool in tools {
		let Some(properties) = tool
			.get_mut("inputSchema")
			.and_then(|schema| schema.get_mut("properties"))
			.and_then(Value::as_object_mut)
		else {
			continue;
		};
		properties.insert(
			"protocol_version".to_owned(),
			json!({
				"type": "integer",
				"const": version,
				"description": format!(
					"Optional Loupe MCP tool protocol version. Current version is {version}."
				),
			}),
		);
	}
}

/// A tool call the session's phase dispatcher serves.
#[derive(Clone, Copy)]
enum PhaseCall<'a> {
	Survey(&'a crate::review::session::SurveySession, crate::review::gate::SurveyTool),
	Drilldown(&'a crate::review::session::DrilldownSession, crate::review::gate::DrilldownTool),
	Verify(&'a crate::review::session::VerifySession, verify::VerifyTool),
}

async fn handle_decoded_tool_call(
	session: &Arc<Session>, call: ingress::ToolCall, id: Value,
) -> Response {
	let tool_name = call.name.log_label();
	let operation = call.name.operation();
	let phase_call = match session.scope.phase() {
		Some(PhaseTools::Survey(survey)) => {
			survey::tool(&call.name).map(|tool| PhaseCall::Survey(survey, tool))
		},
		Some(PhaseTools::Drilldown(drilldown)) => {
			drilldown::tool(&call.name).map(|tool| PhaseCall::Drilldown(drilldown, tool))
		},
		Some(PhaseTools::Verify(verify)) => {
			verify::tool(&call.name).map(|tool| PhaseCall::Verify(verify, tool))
		},
		None => None,
	};
	let result: Result<String> = session
		.security
		.run(operation, async {
			match phase_call {
				Some(PhaseCall::Survey(survey, tool)) => {
					return survey::dispatch(session, survey, tool, call.arguments).await;
				},
				Some(PhaseCall::Drilldown(drilldown, tool)) => {
					return drilldown::dispatch(session, drilldown, tool, call.arguments).await;
				},
				Some(PhaseCall::Verify(verify, tool)) => {
					return verify::dispatch(session, verify, tool, call.arguments).await;
				},
				None => {},
			}
			match call.arguments {
				Err(e) => Err(e),
				Ok(arguments) => match arguments {
					ingress::Arguments::Query(args) => {
						query_prior_findings(
							&session.client,
							&session.job_capability,
							session.repo_id,
							&args.query,
							args.limit,
							session.tool_boundary,
							session.data_mode,
						)
						.await
					},
					ingress::Arguments::Get(finding_id) => {
						get_finding_by_id(
							&session.client,
							&session.job_capability,
							finding_id,
							session.tool_boundary,
							session.data_mode,
						)
						.await
					},
					ingress::Arguments::Finding(args) => tool_submit_finding(session, args).await,
					ingress::Arguments::Poc(diff) => {
						validate_diff(&session.workdir, AgentDiff::Poc(&diff)).await
					},
					ingress::Arguments::Verdict(args) => submit_verdict(session, args).await,
					ingress::Arguments::Patch(args) => submit_patch(session, args).await,
					ingress::Arguments::ValidatePatch(diff) => {
						validate_diff(&session.workdir, AgentDiff::Patch(&diff)).await
					},
					_ => Err(anyhow::anyhow!("tool is not available in this session")),
				},
			}
		})
		.await;
	if session.security.is_quarantined() {
		return quarantined_response(id, session.scope.mode());
	}

	let with_status = |text: String| match phase_call {
		Some(PhaseCall::Survey(survey, _)) => format!("{text}\n{}", survey.status_line()),
		Some(PhaseCall::Drilldown(drilldown, _)) => {
			format!("{text}\n{}", drilldown.status_line())
		},
		Some(PhaseCall::Verify(verify, _)) => format!("{text}\n{}", verify.status_line()),
		None => text,
	};
	match result {
		Ok(text) => Response::ok(
			id,
			json!({
				"content": [{ "type": "text", "text": with_status(text) }],
				"_meta": mode_meta(session.scope.mode()),
			}),
		),
		Err(e) => {
			tracing::warn!(tool = tool_name, "loupe-mcp: tool call failed");
			let text = if e.is::<ingress::UnknownTool>() {
				#[allow(
					clippy::expect_used,
					reason = "UnknownTool is produced only by the Unknown ToolName branch, which owns this response projection."
				)]
				call.name.unknown_tool_response().expect("unknown tool output")
			} else if let Some(error) = e.downcast_ref::<ApplicabilityError>() {
				format!("Error: {}", error.for_tool_response())
			} else {
				format!("Error: {e:#}")
			};
			let text = with_status(text);
			// MCP convention: tool errors flow through `result` with
			// `isError: true`, not the JSON-RPC `error` field (which
			// is reserved for protocol-level failures).
			Response::ok(
				id,
				json!({
					"content": [{ "type": "text", "text": text }],
					"isError": true,
					"_meta": mode_meta(session.scope.mode()),
				}),
			)
		},
	}
}

#[cfg(test)]
fn check_tool_protocol_version(args: &Value) -> Result<()> {
	let Some(value) = args.get("protocol_version") else {
		return Ok(());
	};
	let Some(version) = value.as_u64() else {
		anyhow::bail!("protocol_version must be an integer");
	};
	if version != u64::from(LOUPE_MCP_PROTOCOL_VERSION) {
		anyhow::bail!(
			"unsupported Loupe MCP protocol_version {version}; worker supports {}",
			LOUPE_MCP_PROTOCOL_VERSION
		);
	}
	Ok(())
}

async fn get_finding_by_id(
	client: &Arc<ServerClient>, job_capability: &JobCapability, id: i64,
	boundary: crate::llm::prompt::JobToolBoundary, mode: crate::llm::prompt::DataMode,
) -> Result<String> {
	let detail = client
		.get_finding(id, job_capability)
		.await
		.with_context(|| format!("calling /v1/findings/{id}"))?;
	let rendered = (|| {
		let mut builder = crate::llm::prompt::PromptBuilder::new("").mode(mode);
		builder.prior_detail(&detail)?;
		builder.render_fixed(boundary)
	})();
	rendered.map(crate::llm::prompt::Prompt::into_tool_text).map_err(
		|_: crate::llm::prompt::PromptError| {
			anyhow::anyhow!("tool response cannot be safely framed")
		},
	)
}

async fn query_prior_findings(
	client: &Arc<ServerClient>, job_capability: &JobCapability, repo_id: i64,
	query: &loupe_core::text::BoundedText<QueryText, Agent>, limit: i64,
	boundary: crate::llm::prompt::JobToolBoundary, mode: crate::llm::prompt::DataMode,
) -> Result<String> {
	let resp = client
		.search_findings(repo_id, job_capability, query, limit)
		.await
		.context("calling /v1/repos/:id/findings/search")?;
	let rendered = (|| {
		let mut builder = crate::llm::prompt::PromptBuilder::new("").mode(mode);
		if resp.findings.is_empty() {
			builder.instruction("No prior findings match. Treat this as a novel finding.\n")?;
		}
		builder.data("query", query)?;
		builder.prior_summaries(repo_id, &resp.findings)?;
		builder.render_fixed(boundary)
	})();
	rendered.map(crate::llm::prompt::Prompt::into_tool_text).map_err(
		|_: crate::llm::prompt::PromptError| {
			anyhow::anyhow!("tool response cannot be safely framed")
		},
	)
}

/// Build a mixed-source submission from `submit_finding` arguments.
///
/// Uses the real argument decoder and local membership/fingerprint checks
/// without contacting the server.
#[cfg(test)]
pub(crate) fn build_finding_from_args(
	workdir: &Path, args: &Value,
) -> Result<McpFindingSubmission> {
	ingress::fuzz_support::finding_fixture(workdir, args)
}

async fn tool_submit_finding(
	session: &Arc<Session>, args: ingress::DecodedFindingArgs,
) -> Result<String> {
	session.security.admit(Operation::McpSubmitFinding)?;
	let job_id = session.job_id.context(
		"submit_finding called but the MCP server was started without --job-id; \
		 nowhere to attribute the submission. This is a worker-side configuration \
		 bug — the tool should not have been advertised.",
	)?;
	let mut submission = args.into_pending_submission(&session.workdir)?;
	submission.fingerprint = match validate_local_llm_submission(
		&session.workdir,
		&submission,
		session.security.cancellation(),
	)
	.await
	{
		Ok(fingerprint) => fingerprint,
		Err(error) => {
			if let Some(reason) = error
				.downcast_ref::<citation::CitationError>()
				.and_then(citation::CitationError::reason)
			{
				loupe_core::security_event::emit(
					loupe_core::security_event::SecurityEvent::CitationMismatch {
						context: loupe_core::security_event::EventContext {
							job_id: session.job_id,
							repo_id: Some(session.repo_id),
							..Default::default()
						},
						location_index: 0,
						line_start: Some(submission.line_start),
						line_end: Some(submission.line_end),
						reason,
					},
				);
			}
			return Err(error);
		},
	};
	let fingerprint = submission.fingerprint.for_submission();
	session
		.security
		.run(
			Operation::McpSubmitFinding,
			session.client.submit_llm_finding(job_id, &session.job_capability, &submission),
		)
		.await
		.context("submitting validated finding failed")?;
	tracing::info!(job_id, repo_id = session.repo_id, "loupe-mcp: agent submitted a finding",);
	Ok(format!(
		"Submitted. job={job_id} fingerprint={fingerprint}\n\
		 The server applies UNIQUE(repo_id, fingerprint) on insert; if this finding hash-matches a \
		 prior one, the row was silently skipped — that's the dedup floor and is fine."
	))
}

async fn validate_local_llm_submission(
	workdir: &Path, submission: &McpFindingSubmission, cancel: tokio_util::sync::CancellationToken,
) -> Result<repo_ingress::ComputedFingerprint> {
	if submission.line_start == 0 || submission.line_start > submission.line_end {
		return Err(citation::CitationError::Range.into());
	}
	submission.validate().map_err(anyhow::Error::msg)?;
	// Quarantine propagates into this operation, while dropping its async
	// waiter (including forced broker shutdown) stops the blocking traversal
	// without cancelling other sessions or the shared job security token.
	let cancel = cancel.child_token();
	let _cancel_on_drop = cancel.clone().drop_guard();
	let path = workdir.join(submission.file_path.expose());
	let claim = citation::CitationClaim {
		file: submission.file_path.clone(),
		description: submission.description.clone(),
		start: submission.line_start,
		end: submission.line_end,
		cancel,
	};
	let fingerprint = tokio::task::spawn_blocking(move || {
		use std::os::unix::fs::OpenOptionsExt;
		if claim.cancel.is_cancelled() {
			return Err(citation::CitationError::Cancelled);
		}
		// A special file must not block open before descriptor-based regular-file
		// admission. NONBLOCK does not change reads of admitted regular files.
		#[allow(clippy::disallowed_methods, reason = "Citation ingress opens the contained path once and validates the descriptor as a regular file before reading.")]
		let file = std::fs::OpenOptions::new()
			.read(true)
			.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
			.open(path)
			.map_err(|error| {
				if error.kind() == std::io::ErrorKind::NotFound {
					citation::CitationError::Missing
				} else {
					citation::CitationError::Io
				}
			})?;
		// SAFETY: the actual once-opened repository file, before reading or
		// interpreting its bytes. The named validator retains this descriptor.
		#[allow(unsafe_code)]
		let source = Untrusted::new(file, unsafe { Ingress::<Repo>::new() });
		source.validate(claim)
	})
	.await
	.map_err(|_| citation::CitationError::Task)??;
	match check_diff_applies(workdir, AgentDiff::Poc(&submission.poc_unified)).await? {
		DiffCheck::Applies => Ok(fingerprint),
		DiffCheck::Rejects { stderr } => {
			Err(ApplicabilityError { field: "poc_unified", diagnostic: stderr }.into())
		},
	}
}

/// Shared `git apply --check` runner. Discovery uses it via
/// `validate_poc(poc_unified)`; verify uses it via
/// `validate_patch(patch_unified)`. The field name is the only
/// difference, so both tools dispatch into this with the
/// appropriate `field` argument.
async fn validate_diff(workdir: &Path, diff: AgentDiff<'_>) -> Result<String> {
	let outcome = check_diff_applies(workdir, diff).await?;
	let payload = match outcome {
		DiffCheck::Applies => json!({
			"applies": true,
			"message": "git apply --check accepted the diff",
		}),
		DiffCheck::Rejects { stderr } => json!({
			"applies": false,
			"error": stderr.for_tool_response(),
		}),
	};
	// Tools return a string `text` per MCP convention; serialise the
	// JSON payload so the agent gets a structured-looking response.
	#[allow(
		clippy::expect_used,
		reason = "The fixed tool response schema contains JSON values only, with infallible serialization."
	)]
	Ok(serde_json::to_string(&payload).expect("payload serialises"))
}

async fn submit_verdict(
	session: &Arc<Session>, args: ingress::DecodedVerdictArgs,
) -> Result<String> {
	session.security.admit(Operation::McpSubmitVerdict)?;
	let verify = session.verify.as_ref().context(
		"submit_verdict called but the MCP server is in discovery mode \
		 (no --finding-id was passed). This is a worker-side configuration \
		 bug — the tool should not have been advertised.",
	)?;

	let verdict = args.verdict;
	let verdict_str = match &verdict {
		loupe_core::Verdict::Confirmed { .. } => "confirmed",
		loupe_core::Verdict::Dismissed { .. } => "dismissed",
		loupe_core::Verdict::Inconclusive { .. } => "inconclusive",
	};

	let mut inner = session.security.lock(Operation::McpSubmitVerdict, &verify.inner).await?;
	if inner.verdict.is_some() {
		anyhow::bail!(
			"verdict already locked for this session; cannot submit a second verdict. \
			 The first call's outcome is the one that will reach the server."
		);
	}
	let is_confirmed = matches!(&verdict, loupe_core::Verdict::Confirmed { .. });
	inner.verdict = Some(verdict);

	tracing::info!(
		finding_id = verify.finding_id,
		verdict = verdict_str,
		"loupe-mcp: agent submitted verify verdict",
	);

	if is_confirmed {
		Ok("Verdict locked: confirmed. You may now optionally call `submit_patch` \
		    with a candidate fix; skipping it is fine — the verdict still stands. \
		    If you propose a patch, it must be minimally invasive and match the \
		    project's coding style; abort the patch attempt rather than guessing."
			.into())
	} else {
		Ok(format!(
			"Verdict locked: {verdict_str}. `submit_patch` is not applicable for this \
			 verdict — patches only attach to `confirmed` verdicts. End the session \
			 when you're done."
		))
	}
}

async fn submit_patch(session: &Arc<Session>, args: ingress::DecodedPatchArgs) -> Result<String> {
	session.security.admit(Operation::McpSubmitPatch)?;
	let verify = session.verify.as_ref().context(
		"submit_patch called but the MCP server is in discovery mode \
		 (no --finding-id was passed). This is a worker-side configuration \
		 bug — the tool should not have been advertised.",
	)?;

	let loupe_core::VerdictPatch { patch_unified, notes } = args.patch;

	// Cheap state checks first — verdict shape, then "patch slot
	// already taken." Saves spawning `git apply --check` when the
	// call is going to be rejected on the verdict alone. Hold the
	// lock only during these synchronous checks. Recheck after validation
	// before taking the slot, so no guard survives network or Git I/O.
	let inner = session.security.lock(Operation::McpSubmitPatch, &verify.inner).await?;
	match &inner.verdict {
		None => anyhow::bail!(
			"submit_patch called before submit_verdict. Lock a verdict first, \
			 then propose a patch (only valid after a `confirmed` verdict)."
		),
		Some(loupe_core::Verdict::Confirmed { .. }) => {},
		Some(other) => {
			let kind = match other {
				loupe_core::Verdict::Dismissed { .. } => "dismissed",
				loupe_core::Verdict::Inconclusive { .. } => "inconclusive",
				loupe_core::Verdict::Confirmed { .. } => unreachable!("handled above"),
			};
			anyhow::bail!(
				"submit_patch is only valid after a `confirmed` verdict; current verdict \
				 is `{kind}`. End the session — no patch is applicable."
			);
		},
	}
	if inner.patch.is_some() {
		anyhow::bail!("patch already submitted for this session; one patch per verify session");
	}
	drop(inner);
	// Check the whole report before taking the patch slot. A rejected
	// patch must remain retryable within the same agent session.
	let finding = session
		.security
		.run(
			Operation::ReadFinding,
			session.client.get_finding(verify.finding_id, &session.job_capability),
		)
		.await?;
	loupe_core::report_limits::validate_report_content(
		finding.description.expose(),
		finding.poc_unified.as_ref().map(|v| v.expose()),
		Some(patch_unified.expose()),
	)
	.map_err(anyhow::Error::msg)?;

	// Now the expensive check. The server-side
	// `attach_proposed_patch` won't catch a bad diff because storage
	// doesn't validate; surfacing the failure here gives the agent a
	// chance to revise.
	match session
		.security
		.run(
			Operation::McpSubmitPatch,
			check_diff_applies(&session.workdir, AgentDiff::Patch(&patch_unified)),
		)
		.await?
	{
		DiffCheck::Applies => {},
		DiffCheck::Rejects { stderr } => {
			return Err(ApplicabilityError { field: "patch_unified", diagnostic: stderr }.into());
		},
	}

	let mut inner = session.security.lock(Operation::McpSubmitPatch, &verify.inner).await?;
	if !matches!(inner.verdict, Some(loupe_core::Verdict::Confirmed { .. })) {
		anyhow::bail!("patch requires a buffered confirmed verdict");
	}
	if inner.patch.is_some() {
		anyhow::bail!("patch already submitted for this session; one patch per verify session");
	}
	inner.patch = Some(loupe_core::VerdictPatch { patch_unified, notes });

	tracing::info!(finding_id = verify.finding_id, "loupe-mcp: agent submitted verifier patch",);

	Ok("Patch buffered. End the session when you're done; the verdict and patch \
	    will be POSTed together to the server in a single request."
		.into())
}

// debug-ok: Only a closed outcome or static field label plus an opaque RepoDiffCheck formatter.
#[derive(Debug)]
enum DiffCheck {
	Applies,
	Rejects { stderr: repo_ingress::RepoDiffCheck },
}

/// Run `git apply --check` against `workdir`, feeding `diff` over
/// stdin. `--check` does not modify the worktree, only verifies that
/// the diff would apply — safe to run against the read-only bwrap
/// mount. Errors here are infrastructure-level (couldn't spawn git);
/// a clean "this diff doesn't apply" is a `DiffCheck::Rejects`.
/// Build the `git apply --check` command with the host environment and
/// git configuration neutralized. This validation runs in the
/// trusted worker process (not the sandbox), so config files and
/// environment overrides such as `GIT_CONFIG_COUNT`, `GIT_DIR`, or
/// `GIT_CONFIG_PARAMETERS` must not change whether an agent-supplied
/// diff validates. Clearing the environment also keeps unrelated
/// worker credentials out of the parser subprocess.
fn git_apply_check_command(workdir: &Path) -> tokio::process::Command {
	#[cfg(fuzzing)]
	let mut cmd = tokio::process::Command::new(workdir.join("fuzz-git"));
	#[cfg(not(fuzzing))]
	#[allow(
		clippy::disallowed_methods,
		reason = "MCP applicability owns a fixed git apply --check command with sanitized configuration and typed diff stdin."
	)]
	let mut cmd = tokio::process::Command::new("git");
	configure_git_apply_check_command(&mut cmd, workdir);
	cmd
}

fn configure_git_apply_check_command(cmd: &mut tokio::process::Command, workdir: &Path) {
	cmd.env_clear()
		.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
		.arg("apply")
		.arg("--check")
		// Read the diff from stdin via the conventional `-` filename.
		.arg("-")
		.current_dir(workdir)
		.env("GIT_CONFIG_GLOBAL", "/dev/null")
		.env("GIT_CONFIG_SYSTEM", "/dev/null")
		.env("GIT_CONFIG_NOSYSTEM", "1")
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped());
}

enum AgentDiff<'a> {
	Poc(&'a loupe_core::text::BoundedText<loupe_core::text::policy::PocUnified, Agent>),
	Patch(&'a loupe_core::text::BoundedText<loupe_core::text::policy::PatchUnified, Agent>),
}
impl AgentDiff<'_> {
	fn for_git_stdin(&self) -> &str {
		match self {
			Self::Poc(v) => v.expose(),
			Self::Patch(v) => v.expose(),
		}
	}
}

async fn check_diff_applies(workdir: &Path, diff: AgentDiff<'_>) -> Result<DiffCheck> {
	check_diff_applies_with_command(git_apply_check_command(workdir), diff.for_git_stdin()).await
}

async fn check_diff_applies_with_command(
	mut command: tokio::process::Command, diff: &str,
) -> Result<DiffCheck> {
	#[allow(
		clippy::disallowed_methods,
		reason = "MCP applicability starts only its fixed Git checker and admits original process output as Repo."
	)]
	let mut child = command.spawn().context("spawning `git apply --check`")?;
	{
		let mut stdin = child.stdin.take().context("git apply stdin already taken")?;
		stdin.write_all(diff.as_bytes()).await.context("writing diff to git apply stdin")?;
		stdin.shutdown().await.ok();
	}
	let output = child.wait_with_output().await.context("waiting on git apply")?;
	// SAFETY: actual Git operation output before interpretation. The existing
	// response cap is applied by the decoder; it is not a collection budget.
	#[allow(unsafe_code)]
	let output = Untrusted::new(output, unsafe { Ingress::<Repo>::new() });
	Ok(output.validate(repo_ingress::RepoDiffCheckDecoder)?.into_outcome())
}

// debug-ok: Only a closed outcome or static field label plus an opaque RepoDiffCheck formatter.
#[derive(Debug)]
struct ApplicabilityError {
	field: &'static str,
	diagnostic: repo_ingress::RepoDiffCheck,
}
impl std::fmt::Display for ApplicabilityError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{} does not apply to the reviewed revision", self.field)
	}
}
impl ApplicabilityError {
	/// Original Git diagnostic is restricted to the submitting agent's tool response.
	fn for_tool_response(&self) -> String {
		if self.field == "patch_unified" {
			return format!(
				"patch_unified does not apply against the worktree (`git apply --check` \
			 rejected it). Revise and re-call `validate_patch` first. stderr: {}",
				self.diagnostic.for_tool_response()
			);
		}
		format!(
			"{} does not apply to the reviewed revision: {}",
			self.field,
			self.diagnostic.for_tool_response()
		)
	}
}
impl std::error::Error for ApplicabilityError {}

/// Read `workdir/file` and compute the fingerprint for the bug at
/// `line_start..=line_end`. Falls back to a degenerate-but-safe input
/// when the file can't be read (model hallucinated a path, file is
/// non-UTF-8, etc.) so submission still succeeds — the line range
/// alone is the worst-case fingerprint input.
#[cfg(any(test, fuzzing))]
fn fingerprint_for(
	workdir: &Path, file: &str, line_start: u32, line_end: u32,
) -> repo_ingress::ComputedFingerprint {
	let abs = workdir.join(file);
	let source = match std::fs::File::open(&abs) {
		Ok(s) => {
			// SAFETY: actual repository descriptor before streaming fixture hashing.
			#[allow(unsafe_code)]
			let source = Untrusted::new(s, unsafe { Ingress::<Repo>::new() });
			source
				.validate(citation::FingerprintSource { file, start: line_start, end: line_end })
				.map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))
		},
		Err(error) => Err(error),
	};
	match source {
		Ok(digest) => digest,
		Err(e) => {
			tracing::warn!(
				error_kind = ?e.kind(),
				"fingerprint: could not read worktree file; falling back to line-range-only window",
			);
			repo_ingress::ComputedFingerprint::line_range(file, line_start, line_end)
		},
	}
}

async fn write_response<W: AsyncWrite + Unpin>(w: &mut W, resp: &Response) -> Result<()> {
	// Tool content and original request IDs are separately bounded. JSON can
	// expand each input byte at most sixfold; count the concrete envelope first.
	const RESPONSE_LIMIT: usize =
		6 * (crate::llm::prompt::MAX_TOOL_TEXT_BYTES + 16 * 1024 * 1024) + 4096;
	let mut counted = ResponseWriter { bytes: None, len: 0, limit: RESPONSE_LIMIT };
	serde_json::to_writer(&mut counted, resp)?;
	let mut bytes = Vec::new();
	bytes
		.try_reserve_exact(counted.len)
		.map_err(|_| anyhow::anyhow!("MCP response allocation failed"))?;
	let mut writer = ResponseWriter { bytes: Some(bytes), len: 0, limit: counted.len };
	serde_json::to_writer(&mut writer, resp)?;
	let line = writer.bytes.ok_or_else(|| anyhow::anyhow!("MCP response unavailable"))?;
	tracing::debug!(response_bytes = line.len(), "loupe-mcp: sending response");
	w.write_all(&line).await?;
	w.write_all(b"\n").await?;
	w.flush().await?;
	Ok(())
}

struct ResponseWriter {
	bytes: Option<Vec<u8>>,
	len: usize,
	limit: usize,
}
impl std::io::Write for ResponseWriter {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		self.len = self
			.len
			.checked_add(bytes.len())
			.filter(|n| *n <= self.limit)
			.ok_or_else(|| std::io::Error::other("MCP response size exceeded"))?;
		if let Some(out) = &mut self.bytes {
			out.extend_from_slice(bytes);
		}
		Ok(bytes.len())
	}
	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

/// End-of-session flush for verify mode: take the buffered verdict
/// (and patch, if any), merge them into a single
/// `Verdict::Confirmed { ..., patch }` (or pass through unchanged
/// for non-Confirmed variants), and POST one `VerdictSubmission` to
/// `/v1/jobs/{job_id}/verdict`.
///
/// Errors propagate up through `run_stdio_server`'s return so the
/// runner posts `complete(failed)` and the validating-deadline
/// reaper later marks the verdict inconclusive. In particular: if
/// the agent never called `submit_verdict`, that's a verifier
/// failure — the agent didn't do its job — and we surface the
/// failure rather than silently letting the verify slot stay open.
async fn flush_verify_session(session: &Arc<Session>) -> Result<()> {
	session.security.admit(Operation::SubmitVerdict)?;
	let verify = session.verify.as_ref().context("verify state required")?;
	let job_id = session
		.job_id
		.context("flush_verify_session: verify mode requires --job-id (checked at startup)")?;

	let inner = session.security.lock(Operation::SubmitVerdict, &verify.inner).await?;
	let verdict = inner.verdict.clone().context(
		"verify session ended without `submit_verdict` being called. \
		 The verifier agent didn't produce a verdict — treating as a \
		 session failure so the runner reports the job failed and the \
		 validating-deadline reaper picks up the slack.",
	)?;
	let patch = inner.patch.clone();
	drop(inner);

	// Merge: a buffered patch only attaches to a Confirmed verdict.
	// `submit_patch` already enforces this (it refuses to buffer when
	// the verdict isn't Confirmed), but the merge makes the invariant
	// explicit at flush time too.
	let final_verdict = match verdict {
		loupe_core::Verdict::Confirmed { notes, patch: existing } => {
			loupe_core::Verdict::Confirmed {
				notes,
				// If somehow both fields carry a patch (impossible by the
				// tool plumbing), prefer the buffered one — the in-session
				// `submit_patch` is the path the operator wired the audit
				// columns through.
				patch: patch.or(existing),
			}
		},
		other => other,
	};

	tracing::info!(
		finding_id = verify.finding_id,
		job_id,
		"loupe-mcp: flushing verify session verdict",
	);
	session
		.security
		.run(
			Operation::SubmitVerdict,
			session.client.submit_verdict(
				job_id,
				&session.job_capability,
				&loupe_proto::VerdictSubmission {
					protocol_version: loupe_proto::PROTOCOL_VERSION,
					verdict: final_verdict,
				},
			),
		)
		.await
		.context("POSTing buffered verdict to /v1/jobs/:id/verdict")?;
	Ok(())
}

#[cfg(test)]
mod drilldown_ingress_tests;
#[cfg(test)]
mod drilldown_tests;
#[cfg(test)]
mod impact_ingress_tests;
#[cfg(test)]
mod impact_tests;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod survey_ingress_tests;
#[cfg(test)]
mod survey_tests;
#[cfg(test)]
mod verify_ingress_tests;
#[cfg(test)]
mod verify_tests;

#[cfg(test)]
mod prompt_baseline_tests;

#[cfg(test)]
mod citation_tests;

#[cfg(fuzzing)]
pub mod fuzz_support;

#[cfg(test)]
mod tests {
	#[test]
	fn rpc_debug_omits_wire_content() {
		let sentinel = "private-rpc-diagnostic-sentinel";
		let response = super::Response::ok(json!(sentinel), json!({"text": sentinel}));
		let error =
			super::RpcError { code: -1, message: sentinel.into(), data: Some(json!(sentinel)) };
		assert_eq!(
			(format!("{response:?}").contains(sentinel), format!("{error:?}").contains(sentinel)),
			(false, false),
			"RPC Debug leaked wire content"
		);
		assert_eq!(serde_json::to_value(&response).unwrap()["result"]["text"], sentinel);
		assert_eq!(serde_json::to_value(&error).unwrap()["message"], sentinel);
	}

	#[tokio::test]
	async fn applicability_error_diagnostics_omit_git_stderr() {
		let directory = tempfile::tempdir().unwrap();
		let diff = "--- a/private-applicability-sentinel\n+++ b/private-applicability-sentinel\n@@ -1 +1 @@\n-old\n+new\n";
		let args = json!({"poc_unified": diff});
		let response = tool_validate_diff(directory.path(), &args, "poc_unified").await.unwrap();
		let response: Value = serde_json::from_str(&response).unwrap();
		assert!(
			response["error"].as_str().unwrap().contains("private-applicability-sentinel"),
			"the named tool response must preserve the actual Git diagnostic"
		);
		let DiffCheck::Rejects { stderr } =
			check_diff_applies_with_command(git_apply_check_command(directory.path()), diff)
				.await
				.unwrap()
		else {
			panic!("missing file must reject");
		};
		let expected = format!(
			"poc_unified does not apply to the reviewed revision: {}",
			stderr.for_tool_response()
		);
		let error = ApplicabilityError { field: "poc_unified", diagnostic: stderr };
		assert_eq!(
			error.for_tool_response(),
			expected,
			"the explicit MCP projection preserves every original diagnostic byte"
		);
		let error: anyhow::Error = error.into();
		assert!(
			!format!("{error:#} {error:?}").contains("private-applicability-sentinel"),
			"Git stderr leaked through applicability error formatting"
		);
		let DiffCheck::Rejects { stderr } =
			check_diff_applies_with_command(git_apply_check_command(directory.path()), diff)
				.await
				.unwrap()
		else {
			panic!("missing file must reject");
		};
		let expected = format!("patch_unified does not apply against the worktree (`git apply --check` rejected it). Revise and re-call `validate_patch` first. stderr: {}", stderr.for_tool_response());
		let error = ApplicabilityError { field: "patch_unified", diagnostic: stderr };
		assert_eq!(error.for_tool_response(), expected);
		assert!(!format!("{error} {error:?}").contains("private-applicability-sentinel"));
	}

	use super::*;

	async fn prior_findings_client() -> (Arc<ServerClient>, tokio::task::JoinHandle<()>) {
		use axum::routing::get;
		use axum::{Json, Router};
		let finding = json!({
			"protocol_version": PROTOCOL_VERSION,
			"id": 1234, "repo_id": 1, "job_id": 2,
			"scanner_id": "llm-code-review", "severity": "high",
			"title": "Unchecked index", "description": "See upstream issue #1234.",
			"file_path": "src/lib.rs", "line_start": 4, "line_end": 6,
			"fingerprint": "fp", "state": "reported",
			"verification_required": false, "created_at": 0,
		});
		let summary = finding.clone();
		let app = Router::new()
			.route(
				"/v1/findings/1234",
				get(move || async {
					(
						[(loupe_proto::PROTOCOL_VERSION_HEADER, PROTOCOL_VERSION.to_string())],
						Json(finding),
					)
				}),
			)
			.route(
				"/v1/repos/1/findings/search",
				get(move || async move {
					(
						[(loupe_proto::PROTOCOL_VERSION_HEADER, PROTOCOL_VERSION.to_string())],
						Json(
							json!({ "protocol_version": PROTOCOL_VERSION, "findings": [summary] }),
						),
					)
				}),
			);
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
		let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
		(Arc::new(ServerClient::from_parts(reqwest::Client::new(), url)), task)
	}

	#[tokio::test]
	async fn prior_finding_search_returns_prefixed_ids() {
		let (client, task) = prior_findings_client().await;
		let capability = JobCapability::from_secret("test-capability");
		let text = tool_query_prior_findings(&client, &capability, 1, &json!({"query": "index"}))
			.await
			.unwrap();
		task.abort();
		let data: Value = serde_json::from_str(crate::llm::prompts::prompt_baseline_tests::block(
			&text, "findings", "agent",
		))
		.unwrap();
		assert_eq!(data["findings"][0]["id"], "LUP-1234", "search must return prefixed IDs");
		assert_eq!(data["findings"][0]["severity"], "high");
	}

	#[tokio::test]
	async fn prior_finding_detail_returns_prefixed_id_for_legacy_numeric_input() {
		let (client, task) = prior_findings_client().await;
		let capability = JobCapability::from_secret("test-capability");
		let text = tool_get_finding_by_id(&client, &capability, &json!({"id": 1234}))
			.await
			.expect("legacy numeric IDs must still work");
		task.abort();
		let data: Value = serde_json::from_str(crate::llm::prompts::prompt_baseline_tests::block(
			&text, "finding", "agent",
		))
		.unwrap();
		assert_eq!(data["id"], "LUP-1234", "detail must return a prefixed ID");
		assert_eq!(data["severity"], "high");
		assert!(text.contains("See upstream issue #1234."), "real GitHub references must survive");
	}

	#[tokio::test]
	async fn prior_finding_detail_accepts_prefixed_id() {
		let (client, task) = prior_findings_client().await;
		let capability = JobCapability::from_secret("test-capability");
		let text = tool_get_finding_by_id(&client, &capability, &json!({"id": "LUP-1234"}))
			.await
			.expect("prefixed IDs must resolve through the numeric HTTP endpoint");
		task.abort();
		let data: Value = serde_json::from_str(crate::llm::prompts::prompt_baseline_tests::block(
			&text, "finding", "agent",
		))
		.unwrap();
		assert_eq!(data["id"], "LUP-1234");
		assert_eq!(data["severity"], "high");
	}

	#[tokio::test]
	async fn prior_finding_detail_rejects_malformed_ids() {
		let session = fake_session_for_verify(7);
		for id in [
			json!("#1234"),
			json!("1234"),
			json!("LUP-"),
			json!("LUP-0"),
			json!("LUP-01"),
			json!("LUP--1"),
			json!("LUP-+1"),
			json!("lup-1"),
			json!("LUP-9223372036854775808"),
			json!("LUP-1\n"),
			json!(1.5),
			json!(null),
			json!(0),
			json!(-1),
		] {
			let error = tool_get_finding_by_id(
				&session.client,
				&session.job_capability,
				&json!({"id": id}),
			)
			.await
			.expect_err("malformed ID must be rejected before making an HTTP request");
			assert!(
				error.to_string().contains("LUP-1234"),
				"error must explain the ID format: {error}"
			);
		}
	}

	#[test]
	fn finding_lookup_schema_accepts_prefixed_and_legacy_ids() {
		let tools = tool_definitions(true, false);
		let lookup = tools
			.as_array()
			.unwrap()
			.iter()
			.find(|tool| tool["name"] == "get_finding_by_id")
			.unwrap();
		let schema = &lookup["inputSchema"]["properties"]["id"];
		assert_eq!(schema["anyOf"][0]["type"], "string", "schema must advertise prefixed IDs");
		assert_eq!(schema["anyOf"][0]["pattern"], "^LUP-[1-9][0-9]*$");
		assert_eq!(schema["anyOf"][1]["type"], "integer", "legacy numeric IDs remain supported");
	}

	#[test]
	fn tool_catalogue_round_trips_through_json() {
		// The MCP client (claude) parses tools/list output as JSON
		// against its own schema; pinning it here catches accidental
		// breakage of the shape (e.g. forgetting `inputSchema`).
		let v = tool_definitions(true, false);
		let arr = v.as_array().expect("tools must serialise as an array");
		assert!(!arr.is_empty());
		for t in arr {
			assert!(t.get("name").and_then(|n| n.as_str()).is_some(), "tool needs `name`");
			assert!(
				t.get("description").and_then(|d| d.as_str()).is_some(),
				"tool needs `description`",
			);
			let schema = t.get("inputSchema").expect("tool needs `inputSchema`");
			assert_eq!(schema.get("type").and_then(|t| t.as_str()), Some("object"));
		}
	}

	pub(super) fn valid_local_submission() -> (tempfile::TempDir, McpFindingSubmission) {
		let workdir = tempfile::tempdir().unwrap();
		std::fs::create_dir_all(workdir.path().join("src")).unwrap();
		std::fs::write(workdir.path().join("src/lib.rs"), "fn vulnerable() {}\n").unwrap();
		let submission = build_finding_from_args(workdir.path(), &json!({
			"protocol_version": LOUPE_MCP_PROTOCOL_VERSION,
			"severity": "high",
			"title": "Unchecked operation terminates the service",
			"description": "An attacker-controlled request reaches the vulnerable operation without validation and can reliably terminate the service process.",
			"file": "src/lib.rs",
			"line_start": 1,
			"line_end": 1,
			"cwe": "CWE-20",
			"poc_unified": "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n fn vulnerable() {}\n+#[test] fn demonstrates_failure() {}\n"
		})).unwrap();
		(workdir, submission)
	}

	#[tokio::test]
	async fn r2_final_owner_keeps_spaces_and_rejects_only_the_strict_whitespace_path() {
		let (workdir, valid) = valid_local_submission();
		let mut args = serde_json::to_value(valid).unwrap();
		args["protocol_version"] = json!(LOUPE_MCP_PROTOCOL_VERSION);
		for (file, normalized, strict) in [
			(" /", " ", false),
			(" /./", " ", false),
			(" /a", " /a", true),
			(" a/", " a", true),
			("src/lib.rs", "src/lib.rs", true),
		] {
			args["file"] = json!(file);
			let submission = build_finding_from_args(workdir.path(), &args).unwrap();
			assert_eq!(submission.file_path.expose(), normalized, "first owner changed");
			assert_eq!(submission.validate().is_ok(), strict, "final strict path check: {file:?}");
			if !strict {
				let error =
					validate_local_llm_submission(workdir.path(), &submission, Default::default())
						.await
						.unwrap_err();
				assert_eq!(error.to_string(), "file_path must be a normalized repo-relative path");
			}
		}
		args["file"] = json!(" ");
		assert!(
			build_finding_from_args(workdir.path(), &args).is_err(),
			"raw whitespace fails the first owner"
		);
	}

	#[tokio::test]
	async fn local_llm_validation_checks_revision_and_line_bounds() {
		let (workdir, submission) = valid_local_submission();
		validate_local_llm_submission(workdir.path(), &submission, Default::default())
			.await
			.unwrap();

		let mut args = serde_json::to_value(&submission).unwrap();
		args["protocol_version"] = json!(LOUPE_MCP_PROTOCOL_VERSION);
		args["file"] = json!(submission.file_path.expose());
		let mut out_of_bounds = build_finding_from_args(workdir.path(), &args).unwrap();
		out_of_bounds.line_end = 2;
		let error =
			validate_local_llm_submission(workdir.path(), &out_of_bounds, Default::default())
				.await
				.expect_err("line beyond the reviewed file must fail");
		assert_eq!(error.to_string(), "citation_range_invalid");
		assert_eq!(
			error.downcast_ref::<citation::CitationError>().unwrap().reason(),
			Some(loupe_core::security_event::CitationFailure::RangeInvalid)
		);

		args["poc_unified"] =
			json!(submission.poc_unified.expose().replace("fn vulnerable() {}", "fn other() {}"));
		let non_applying = build_finding_from_args(workdir.path(), &args).unwrap();
		let error =
			validate_local_llm_submission(workdir.path(), &non_applying, Default::default())
				.await
				.expect_err("PoC for different source must fail");
		assert!(error.to_string().contains("does not apply"));
	}

	#[tokio::test]
	async fn mcp_error_preserves_the_servers_report_size_rejection() {
		let app = axum::Router::new().route(
			"/v1/jobs/42/llm-findings",
			axum::routing::post(|| async {
				(axum::http::StatusCode::BAD_REQUEST,
				 "GitHub issue body exceeds 65536 characters including metadata; shorten and retry")
			}),
		);
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let base = format!("http://{}", listener.local_addr().unwrap());
		let stub = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
		let (workdir, submission) = valid_local_submission();
		let session = Arc::new(Session {
			security: crate::canary::JobSecurity::new(Default::default(), Vec::new()).unwrap(),
			tool_boundary: crate::llm::prompt::JobToolBoundary::new().unwrap(),
			data_mode: crate::llm::prompt::DataMode::Delimited,
			client: Arc::new(ServerClient::from_parts(
				reqwest::Client::new(),
				base.parse().unwrap(),
			)),
			job_capability: JobCapability::from_secret("test-capability"),
			repo_id: 1,
			job_id: Some(42),
			workdir: workdir.path().to_owned(),
			verify: None,
			scope: McpScope::LegacyDiscovery { job_id: Some(42) },
		});
		let mut args = serde_json::to_value(&submission).unwrap();
		args["protocol_version"] = json!(LOUPE_MCP_PROTOCOL_VERSION);
		args["file"] = json!(submission.file_path.expose());
		let response = handle_tool_call(
			&session,
			&Request {
				jsonrpc: "2.0".into(),
				id: Some(json!(1)),
				method: "tools/call".into(),
				params: Some(json!({"name": "submit_finding", "arguments": args})),
			},
			json!(1),
		)
		.await;
		let result = response.result.unwrap();
		assert_eq!(result["isError"], true);
		let error = result["content"][0]["text"].as_str().unwrap();
		assert!(
			error.contains("65536") && error.contains("retry"),
			"server size error must reach the agent: {error}"
		);
		stub.abort();
	}

	#[tokio::test]
	async fn oversized_report_is_rejected_by_the_mcp_broker() {
		let (workdir, submission) = valid_local_submission();
		let session = Arc::new(Session {
			security: crate::canary::JobSecurity::new(Default::default(), Vec::new()).unwrap(),
			tool_boundary: crate::llm::prompt::JobToolBoundary::new().unwrap(),
			data_mode: crate::llm::prompt::DataMode::Delimited,
			client: Arc::new(ServerClient::from_parts(
				reqwest::Client::new(),
				"http://127.0.0.1:1".parse().unwrap(),
			)),
			job_capability: JobCapability::from_secret("test-capability"),
			repo_id: 1,
			job_id: Some(42),
			workdir: workdir.path().to_owned(),
			verify: None,
			scope: McpScope::LegacyDiscovery { job_id: Some(42) },
		});
		let mut args = serde_json::to_value(&submission).unwrap();
		args["protocol_version"] = json!(LOUPE_MCP_PROTOCOL_VERSION);
		args["file"] = json!(submission.file_path.expose());
		args["poc_unified"] =
			json!(format!("{}{}", submission.poc_unified.expose(), "x".repeat(60_000)));
		let response = handle_tool_call(
			&session,
			&Request {
				jsonrpc: "2.0".into(),
				id: Some(json!(1)),
				method: "tools/call".into(),
				params: Some(json!({"name": "submit_finding", "arguments": args})),
			},
			json!(1),
		)
		.await;
		let result = response.result.unwrap();
		assert_eq!(result["isError"], true);
		let error = result["content"][0]["text"].as_str().unwrap();
		assert!(
			error.contains("60000") && error.contains("retry"),
			"size error before HTTP: {error}"
		);
	}

	#[test]
	fn git_apply_check_neutralizes_inherited_git_config() {
		use std::ffi::OsStr;
		// The diff check runs `git apply` in the trusted worker
		// process. A host-level `~/.gitconfig` or `/etc/gitconfig`
		// (e.g. `apply.whitespace = error`) must not be able to change
		// whether an agent-supplied diff validates, so the command
		// pins config resolution to empty sources.
		let cmd = git_apply_check_command(Path::new("/tmp"));
		let value = |key: &str| {
			cmd.as_std()
				.get_envs()
				.find(|(k, _)| *k == OsStr::new(key))
				.and_then(|(_, v)| v)
				.map(|v| v.to_owned())
		};
		assert_eq!(
			value("GIT_CONFIG_GLOBAL").as_deref(),
			Some(OsStr::new("/dev/null")),
			"global git config must be pinned so a host ~/.gitconfig cannot alter diff validation",
		);
		assert_eq!(value("GIT_CONFIG_SYSTEM").as_deref(), Some(OsStr::new("/dev/null")));
		assert_eq!(value("GIT_CONFIG_NOSYSTEM").as_deref(), Some(OsStr::new("1")));
	}

	#[tokio::test(flavor = "current_thread")]
	async fn git_apply_check_ignores_inherited_environment_config() {
		let workdir = tempfile::tempdir().unwrap();
		let mut command = tokio::process::Command::new("git");
		command
			.env("GIT_CONFIG_COUNT", "1")
			.env("GIT_CONFIG_KEY_0", "apply.whitespace")
			.env("GIT_CONFIG_VALUE_0", "error");
		configure_git_apply_check_command(&mut command, workdir.path());
		let diff = "diff --git a/whitespace-probe b/whitespace-probe\n\
			new file mode 100644\n\
			--- /dev/null\n\
			+++ b/whitespace-probe\n\
			@@ -0,0 +1 @@\n\
			+trailing \n";

		let outcome = check_diff_applies_with_command(command, diff).await.unwrap();

		assert!(
			matches!(outcome, DiffCheck::Applies),
			"inherited GIT_CONFIG_COUNT changed diff validation: {outcome:?}"
		);
	}

	#[test]
	fn tool_catalogue_exposes_loupe_protocol_version() {
		for v in [tool_definitions(true, false), tool_definitions(true, true)] {
			for t in v.as_array().expect("tools must serialise as an array") {
				let name = t.get("name").and_then(|n| n.as_str()).unwrap_or("<unnamed>");
				let version = t
					.pointer("/inputSchema/properties/protocol_version/const")
					.and_then(Value::as_u64);
				assert_eq!(
					version,
					Some(u64::from(LOUPE_MCP_PROTOCOL_VERSION)),
					"{name} must expose the Loupe MCP tool protocol version",
				);
			}
		}
	}

	#[test]
	fn tool_protocol_version_check_is_backward_compatible_but_rejects_mismatch() {
		check_tool_protocol_version(&json!({})).expect("missing version remains accepted");
		check_tool_protocol_version(&json!({ "protocol_version": LOUPE_MCP_PROTOCOL_VERSION }))
			.expect("current version accepted");
		let err = check_tool_protocol_version(
			&json!({ "protocol_version": LOUPE_MCP_PROTOCOL_VERSION + 1 }),
		)
		.expect_err("future version must be rejected by this worker");
		assert!(err.to_string().contains("unsupported"), "got: {err}");
	}

	#[test]
	fn submit_finding_only_appears_when_job_id_is_set() {
		let with = tool_definitions(true, false);
		let names: Vec<&str> =
			with.as_array().unwrap().iter().filter_map(|t| t.get("name")?.as_str()).collect();
		assert!(names.contains(&"submit_finding"), "got: {names:?}");

		let without = tool_definitions(false, false);
		let names: Vec<&str> =
			without.as_array().unwrap().iter().filter_map(|t| t.get("name")?.as_str()).collect();
		assert!(!names.contains(&"submit_finding"), "got: {names:?}");
		// Read-only tools always advertised.
		assert!(names.contains(&"query_prior_findings"));
		assert!(names.contains(&"get_finding_by_id"));
	}

	pub(super) fn fake_session_for_verify(finding_id: i64) -> Arc<Session> {
		// Locking checks precede the patch budget lookup, so a no-op
		// ServerClient is enough for verdict ordering tests. Tests that
		// reach patch validation replace this client with a real stub.
		let client = Arc::new(ServerClient::from_parts(
			reqwest::Client::new(),
			"http://invalid.example/".parse().unwrap(),
		));
		Arc::new(Session {
			security: crate::canary::JobSecurity::new(Default::default(), Vec::new()).unwrap(),
			tool_boundary: crate::llm::prompt::JobToolBoundary::new().unwrap(),
			data_mode: crate::llm::prompt::DataMode::Delimited,
			client,
			job_capability: JobCapability::from_secret("test-capability"),
			repo_id: 1,
			job_id: Some(42),
			workdir: tempfile::tempdir().unwrap().keep(),
			verify: Some(VerifySessionState {
				finding_id,
				inner: tokio::sync::Mutex::new(VerifySessionInner::default()),
			}),
			scope: McpScope::LegacyVerify { job_id: 42, finding_id },
		})
	}

	#[tokio::test]
	async fn submit_verdict_locks_after_first_call() {
		let session = fake_session_for_verify(7);
		let first =
			tool_submit_verdict(&session, &json!({ "verdict": "confirmed", "notes": "real bug" }))
				.await
				.expect("first verdict accepted");
		assert!(first.contains("locked"), "first call must report the lock; got: {first}");

		let err = tool_submit_verdict(
			&session,
			&json!({ "verdict": "dismissed", "notes": "second thoughts" }),
		)
		.await
		.expect_err("second verdict must be rejected");
		assert!(
			err.to_string().contains("already locked"),
			"second call must mention the lock; got: {err}"
		);
	}

	#[tokio::test]
	async fn oversized_patch_can_be_shortened_and_retried() {
		let detail = json!({
			"protocol_version": PROTOCOL_VERSION, "id": 7, "repo_id": 1, "job_id": 1,
			"scanner_id": "llm-code-review", "severity": "high", "title": "Large report",
			"description": "d".repeat(15_000), "poc_unified": "p".repeat(30_000),
			"fingerprint": "a".repeat(64), "state": "validating",
			"verification_required": true, "created_at": 0
		});
		let app = axum::Router::new().route(
			"/v1/findings/{id}",
			axum::routing::get(move || {
				let detail = detail.clone();
				async move {
					(
						[(loupe_proto::PROTOCOL_VERSION_HEADER, PROTOCOL_VERSION.to_string())],
						axum::Json(detail),
					)
				}
			}),
		);
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let base = format!("http://{}", listener.local_addr().unwrap());
		let stub = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
		let mut session = fake_session_for_verify(7);
		Arc::get_mut(&mut session).unwrap().client =
			Arc::new(ServerClient::from_parts(reqwest::Client::new(), base.parse().unwrap()));
		std::fs::write(session.workdir.join("x"), "old\n").unwrap();
		tool_submit_verdict(&session, &json!({"verdict": "confirmed", "notes": "real bug"}))
			.await
			.unwrap();
		let mut args = json!({"patch_unified": format!("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+{}\n", "x".repeat(21_000)), "notes": "fix"});
		let error =
			tool_submit_patch(&session, &args).await.expect_err("oversized patch must be rejected");
		assert!(
			error.to_string().contains("60000") && error.to_string().contains("retry"),
			"patch budget error: {error:#}"
		);
		assert!(session.verify.as_ref().unwrap().inner.lock().await.patch.is_none());
		args["patch_unified"] = json!("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n");
		tool_submit_patch(&session, &args).await.expect("shorter retry must remain available");
		assert!(session.verify.as_ref().unwrap().inner.lock().await.patch.is_some());
		stub.abort();
	}

	#[tokio::test]
	async fn submit_patch_requires_a_prior_confirmed_verdict() {
		let session = fake_session_for_verify(7);
		// No verdict yet → patch must be rejected.
		let err = tool_submit_patch(
			&session,
			&json!({
				"patch_unified": "--- a/x\n+++ b/x\n@@\n-old\n+new\n",
				"notes": "fix"
			}),
		)
		.await
		.expect_err("patch before verdict must be rejected");
		assert!(
			err.to_string().contains("submit_verdict") || err.to_string().contains("verdict"),
			"got: {err}"
		);

		// Dismissed verdict → patch still rejected (patches only ride
		// on confirmed verdicts).
		tool_submit_verdict(
			&session,
			&json!({ "verdict": "dismissed", "notes": "false positive" }),
		)
		.await
		.expect("verdict accepted");
		let err = tool_submit_patch(
			&session,
			&json!({
				"patch_unified": "--- a/x\n+++ b/x\n@@\n-old\n+new\n",
				"notes": "fix"
			}),
		)
		.await
		.expect_err("patch after dismissed must be rejected");
		assert!(
			err.to_string().to_lowercase().contains("confirmed"),
			"error must mention the `confirmed` requirement; got: {err}"
		);
	}

	#[test]
	fn verify_mode_swaps_the_tool_catalog() {
		// Discovery and verify expose disjoint write tools; each prompt must see
		// only the submissions its session can perform.
		let verify = tool_definitions(true, true);
		let verify_names: Vec<&str> =
			verify.as_array().unwrap().iter().filter_map(|t| t.get("name")?.as_str()).collect();
		assert!(verify_names.contains(&"submit_verdict"), "got: {verify_names:?}");
		assert!(verify_names.contains(&"submit_patch"), "got: {verify_names:?}");
		assert!(verify_names.contains(&"validate_patch"), "got: {verify_names:?}");
		assert!(!verify_names.contains(&"submit_finding"), "got: {verify_names:?}");
		assert!(!verify_names.contains(&"validate_poc"), "got: {verify_names:?}");
		// Read-only tools stay on in verify mode too — useful to
		// cross-check the bug under review against prior findings.
		assert!(verify_names.contains(&"query_prior_findings"));
		assert!(verify_names.contains(&"get_finding_by_id"));

		let discovery = tool_definitions(true, false);
		let discovery_names: Vec<&str> =
			discovery.as_array().unwrap().iter().filter_map(|t| t.get("name")?.as_str()).collect();
		assert!(!discovery_names.contains(&"submit_verdict"));
		assert!(!discovery_names.contains(&"submit_patch"));
		assert!(!discovery_names.contains(&"validate_patch"));
	}

	#[test]
	fn build_finding_extracts_window_and_fingerprints_it() {
		// MCP fingerprints must ignore cosmetic differences in the quoted
		// source window, matching fingerprint::compute's normalization.
		let workdir_a = tempfile::tempdir().unwrap();
		std::fs::create_dir_all(workdir_a.path().join("src")).unwrap();
		std::fs::write(
			workdir_a.path().join("src/lib.rs"),
			"pub fn idx(arr: &[u8], i: usize) -> u8 { arr[i] }\n",
		)
		.unwrap();

		let workdir_b = tempfile::tempdir().unwrap();
		std::fs::create_dir_all(workdir_b.path().join("src")).unwrap();
		std::fs::write(
			workdir_b.path().join("src/lib.rs"),
			"pub fn idx(arr: &[u8], i: usize) -> u8 {  arr[i]  }\n", // extra spaces
		)
		.unwrap();

		let args = json!({
			"severity": "high",
			"title": "oob index",
			"file": "src/lib.rs",
			"line_start": 1,
			"line_end": 1,
			"description": "unchecked index",
			"poc_unified": "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@\n+#[test] fn t() {}\n",
		});
		let f_a = build_finding_from_args(workdir_a.path(), &args).expect("a");
		let f_b = build_finding_from_args(workdir_b.path(), &args).expect("b");
		assert_eq!(
			f_a.fingerprint.for_submission(),
			f_b.fingerprint.for_submission(),
			"whitespace-only difference must not shift the fingerprint",
		);
		assert_eq!(
			f_a.fingerprint.for_submission(),
			crate::fingerprint::compute(
				SCANNER_ID,
				"src/lib.rs",
				"pub fn idx(arr: &[u8], i: usize) -> u8 { arr[i] }"
			)
		);
		assert_eq!(f_a.severity, Severity::High);
		assert_eq!(f_a.file_path.expose(), "src/lib.rs");
		assert!(f_a.poc_unified.expose().contains("#[test]"));
	}

	#[test]
	fn build_finding_strips_sandbox_workdir_prefix() {
		// Agents sometimes echo back the in-sandbox absolute path
		// (`/workdir/src/lib.rs`) instead of the repo-relative one we
		// asked for. Storing the absolute form would confuse
		// downstream consumers (issue trackers, etc.) — strip it.
		let workdir = tempfile::tempdir().unwrap();
		std::fs::create_dir_all(workdir.path().join("src")).unwrap();
		std::fs::write(workdir.path().join("src/lib.rs"), "fn x() {}\n").unwrap();

		let args = json!({
			"severity": "low",
			"title": "t",
			"file": "/workdir/src/lib.rs",
			"line_start": 1,
			"line_end": 1,
			"description": "d",
			"poc_unified": "x",
		});
		let f = build_finding_from_args(workdir.path(), &args).expect("ok");
		assert_eq!(f.file_path.expose(), "src/lib.rs");
	}

	#[test]
	fn build_finding_rejects_path_traversal() {
		let workdir = tempfile::tempdir().unwrap();
		let args = json!({
			"severity": "low",
			"title": "t",
			"file": "../outside.rs",
			"line_start": 1,
			"line_end": 1,
			"description": "d",
			"poc_unified": "x",
		});
		let err = build_finding_from_args(workdir.path(), &args).expect_err("must fail");
		assert!(err.to_string().contains(".."), "got: {err}");
	}

	#[test]
	fn build_finding_rejects_host_absolute_paths() {
		let workdir = tempfile::tempdir().unwrap();
		std::fs::create_dir_all(workdir.path().join("src")).unwrap();
		let host_path = workdir.path().join("src/lib.rs");
		std::fs::write(&host_path, "fn x() {}\n").unwrap();
		let args = json!({
			"severity": "low",
			"title": "t",
			"file": host_path.to_string_lossy(),
			"line_start": 1,
			"line_end": 1,
			"description": "d",
			"poc_unified": "x",
		});
		let err = build_finding_from_args(workdir.path(), &args).expect_err("must fail");
		assert!(err.to_string().contains("repo-relative"), "got: {err}");
	}

	#[cfg(unix)]
	#[test]
	fn build_finding_rejects_symlink_escape() {
		let workdir = tempfile::tempdir().unwrap();
		std::fs::create_dir_all(workdir.path().join("src")).unwrap();
		let outside = tempfile::tempdir().unwrap();
		let outside_file = outside.path().join("outside.rs");
		std::fs::write(&outside_file, "fn outside() {}\n").unwrap();
		std::os::unix::fs::symlink(&outside_file, workdir.path().join("src/link.rs")).unwrap();

		let args = json!({
			"severity": "low",
			"title": "t",
			"file": "src/link.rs",
			"line_start": 1,
			"line_end": 1,
			"description": "d",
			"poc_unified": "x",
		});
		let err = build_finding_from_args(workdir.path(), &args).expect_err("must fail");
		assert!(err.to_string().contains("outside the workdir"), "got: {err}");
	}

	#[test]
	fn build_finding_rejects_missing_required_fields() {
		let workdir = tempfile::tempdir().unwrap();
		let args = json!({
			"severity": "low",
			"file": "src/x.rs",
			"line_start": 1,
			"line_end": 1,
			"description": "d",
			"poc_unified": "x",
		});
		let err = build_finding_from_args(workdir.path(), &args).expect_err("must fail");
		assert!(err.to_string().contains("title"), "got: {err}");
	}

	#[test]
	fn build_finding_rejects_unknown_severity() {
		let workdir = tempfile::tempdir().unwrap();
		let args = json!({
			"severity": "extreme",
			"title": "t",
			"file": "src/x.rs",
			"line_start": 1,
			"line_end": 1,
			"description": "d",
			"poc_unified": "x",
		});
		let err = build_finding_from_args(workdir.path(), &args).expect_err("must fail");
		assert!(err.to_string().to_lowercase().contains("severity"), "got: {err}");
	}

	fn git_present() -> bool {
		std::process::Command::new("git")
			.arg("--version")
			.stdout(Stdio::null())
			.stderr(Stdio::null())
			.status()
			.map(|s| s.success())
			.unwrap_or(false)
	}

	#[tokio::test]
	async fn validate_poc_accepts_a_clean_diff() {
		// `git apply --check` works outside a `.git` repo as long as it
		// can find the file — set up a worktree without a `.git` so
		// the test mirrors the runner's checkout-tree shape (we
		// extract a tree, no .git is created).
		if !git_present() {
			eprintln!("skipping: git not on PATH");
			return;
		}
		let workdir = tempfile::tempdir().unwrap();
		std::fs::write(workdir.path().join("hello.txt"), "hello\nworld\n").unwrap();
		let diff = concat!(
			"diff --git a/hello.txt b/hello.txt\n",
			"--- a/hello.txt\n",
			"+++ b/hello.txt\n",
			"@@ -1,2 +1,3 @@\n",
			" hello\n",
			"+greetings\n",
			" world\n",
		);
		let args = json!({ "poc_unified": diff });
		let result =
			tool_validate_diff(workdir.path(), &args, "poc_unified").await.expect("tool ok");
		let parsed: Value = serde_json::from_str(&result).expect("json");
		assert_eq!(parsed["applies"], json!(true), "expected applies=true, got: {parsed}");
	}

	#[tokio::test]
	async fn validate_poc_rejects_a_diff_against_missing_file() {
		if !git_present() {
			eprintln!("skipping: git not on PATH");
			return;
		}
		let workdir = tempfile::tempdir().unwrap();
		let diff = "\
--- a/nonexistent.txt\n\
+++ b/nonexistent.txt\n\
@@ -1,1 +1,2 @@\n\
 line\n\
+added\n\
";
		let args = json!({ "poc_unified": diff });
		let result =
			tool_validate_diff(workdir.path(), &args, "poc_unified").await.expect("tool ok");
		let parsed: Value = serde_json::from_str(&result).expect("json");
		assert_eq!(parsed["applies"], json!(false), "expected applies=false");
		let err = parsed["error"].as_str().unwrap_or("");
		assert!(!err.is_empty(), "must include git stderr: {parsed}");
	}

	#[tokio::test]
	async fn validate_poc_rejects_corrupt_diff() {
		if !git_present() {
			eprintln!("skipping: git not on PATH");
			return;
		}
		let workdir = tempfile::tempdir().unwrap();
		let args = json!({ "poc_unified": "this is not a unified diff" });
		let result =
			tool_validate_diff(workdir.path(), &args, "poc_unified").await.expect("tool ok");
		let parsed: Value = serde_json::from_str(&result).expect("json");
		assert_eq!(parsed["applies"], json!(false));
	}

	#[test]
	fn validate_poc_is_advertised_regardless_of_submissions_setting() {
		// Even when --job-id is omitted we keep validate_poc on the
		// list — it's read-only against the worktree and useful for
		// diagnostics.
		for enabled in [true, false] {
			let v = tool_definitions(enabled, false);
			let names: Vec<&str> =
				v.as_array().unwrap().iter().filter_map(|t| t.get("name")?.as_str()).collect();
			assert!(
				names.contains(&"validate_poc"),
				"submissions_enabled={enabled}, got: {names:?}"
			);
		}
	}
}

#[cfg(test)]
mod ingress_syntax_tests;

#[cfg(test)]
mod quarantine_tests;
