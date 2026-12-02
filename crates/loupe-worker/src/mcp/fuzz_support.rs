//! Test-only access to the real MCP request loop and filesystem validators.
//! The fuzz harness supplies an HTTP stub and a worktree with `fuzz-git`.

pub use super::ingress::fuzz_support::{
	observe_drilldown_record, observe_impact_record, observe_records, observe_survey_record,
	observe_verify_record, PhaseObservation, RecordObservation, RequestObservation,
};
pub use super::repo_ingress::fuzz_support::{observe_repo, RepoCase, RepoObservation};
use super::*;

pub struct FuzzSession(Arc<Session>);

pub struct SessionOutcome {
	pub reply: Vec<u8>,
	pub completed: bool,
	pub verdict: Option<&'static str>,
	pub patch: bool,
}

impl FuzzSession {
	pub fn new(client: Arc<ServerClient>, workdir: PathBuf, verify: bool) -> Self {
		Self::with_mode(client, workdir, verify, crate::llm::prompt::DataMode::Delimited)
	}
	pub fn with_mode(
		client: Arc<ServerClient>, workdir: PathBuf, verify: bool,
		mode: crate::llm::prompt::DataMode,
	) -> Self {
		Self(Arc::new(Session {
			security: crate::canary::JobSecurity::new(Default::default(), Vec::new())
				.unwrap_or_else(|_| panic!("fuzz job security fixture")),
			tool_boundary: crate::llm::prompt::JobToolBoundary::from_test_bytes([0x11; 16]),
			data_mode: mode,
			client,
			workdir,
			job_capability: JobCapability::from_secret("fuzz-capability"),
			repo_id: 1,
			job_id: Some(1),
			verify: verify.then(|| VerifySessionState {
				finding_id: 1,
				inner: tokio::sync::Mutex::default(),
			}),
			scope: if verify {
				McpScope::LegacyVerify { job_id: 1, finding_id: 1 }
			} else {
				McpScope::LegacyDiscovery { job_id: Some(1) }
			},
		}))
	}

	pub async fn run(&self, input: &[u8]) -> SessionOutcome {
		let mut reply = Vec::new();
		let completed =
			run_session(self.0.clone(), input, &mut reply, crate::limits::Limits::default())
				.await
				.is_ok();
		let (verdict, patch) = if let Some(verify) = &self.0.verify {
			let inner = verify.inner.lock().await;
			let verdict = inner.verdict.as_ref().map(|verdict| match verdict {
				loupe_core::Verdict::Confirmed { .. } => "confirmed",
				loupe_core::Verdict::Dismissed { .. } => "dismissed",
				loupe_core::Verdict::Inconclusive { .. } => "inconclusive",
			});
			(verdict, inner.patch.is_some())
		} else {
			(None, false)
		};
		SessionOutcome { reply, completed, verdict, patch }
	}
}

pub fn normalize(workdir: &Path, file: &str) -> Result<String> {
	let args = json!({"severity":"high","title":"title","file":file,"line_start":1,"line_end":1,"description":"description","poc_unified":"diff"});
	Ok(ingress::fuzz_support::finding_fixture(workdir, &args)?.file_path.expose().to_owned())
}

pub fn fingerprint(workdir: &Path, file: &str, start: u32, end: u32) -> String {
	fingerprint_for(workdir, file, start, end).for_submission().to_owned()
}

// debug-ok: Cfg-only synthetic observation; raw values support independent source and compatibility assertions.
#[derive(Debug)]
pub struct FindingObservation {
	pub file_path: String,
	pub line_start: u32,
	pub line_end: u32,
	pub fingerprint: String,
}
/// Original MCP admission and mixed-source submission construction, before
/// the strict protocol validator.
pub fn finding(workdir: &Path, args: &Value) -> Result<FindingObservation> {
	let finding = ingress::fuzz_support::finding_fixture(workdir, args)?;
	Ok(FindingObservation {
		file_path: finding.file_path.expose().to_owned(),
		line_start: finding.line_start,
		line_end: finding.line_end,
		fingerprint: finding.fingerprint.for_submission().to_owned(),
	})
}

/// The exact final strict validator used before local file/PoC checks.
pub fn validate_finding(workdir: &Path, args: &Value) -> Result<()> {
	ingress::fuzz_support::finding_fixture(workdir, args)?.validate().map_err(anyhow::Error::msg)
}

pub fn catalogue(verify: bool) -> Value {
	tool_catalog(&if verify {
		McpScope::LegacyVerify { job_id: 1, finding_id: 1 }
	} else {
		McpScope::LegacyDiscovery { job_id: Some(1) }
	})
}
