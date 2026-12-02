//! Host preparation of review-phase attempts: the phase-agnostic checkout
//! and pin, the survey's inventory upload, and each phase's limits read. Nothing
//! here runs an agent.

use std::num::NonZeroU32;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use loupe_core::review_metadata::ReviewCommit;
use loupe_core::security_event::Operation;
use loupe_core::RepoSpec;
use loupe_proto::review_api::{
	BaselineAncestry, ManifestProgress, PhaseLimitsResponse, PinTargetRequest, PinTargetResponse,
	ReviewErrorCode, ReviewProtocol, SealOutcome, SuccessorMode,
};
use loupe_proto::review_lease::{
	AssignedReviewFinding, AssignedReviewLead, BootstrapTarget, FrozenReviewProfile,
	OrdinarySurveyRecipe, PreparationTarget, ReviewAssignments, ReviewDrilldownLease,
	ReviewGeneration, ReviewLimits, ReviewProvenance, ReviewSurveyContext, ReviewSurveyLease,
	ReviewVerifyLease,
};
use loupe_proto::{JobCapability, LeaseEnvelope, LeasePayload};
use loupe_provenance::{Agent, Repo, Secret, Server};
use tokio_util::sync::CancellationToken;

use super::inventory::{CommitDecoder, Inventory, InventoryDecoder, InventoryError};
use crate::canary::JobSecurity;
use crate::client::{PhaseError, PhaseJob, ServerClient};
use crate::runner::{
	checkout_latest, checkout_revision, observe_commit, CheckedOutWorktree, LeaseRepo, Runner,
};

/// Why an attempt could not be prepared. Closed and free of repository,
/// server or agent text.
// debug-ok: static classifications and the content-free phase error.
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
	#[error("lease is not a survey this worker runs")]
	UnsupportedLease,
	/// A lease on one subject of a sealed generation carried another payload,
	/// or a pin or seal outcome does not fit the lease.
	#[error("unexpected lease payload or pin outcome")]
	UnexpectedSubject,
	#[error("hard deadline reached")]
	HardDeadline,
	#[error("repository checkout failed")]
	Checkout,
	#[error("checkout exceeds the workdir size cap")]
	WorkdirTooLarge,
	#[error("inventory unsupported: {0}")]
	Inventory(#[from] InventoryError),
	#[error("checkout conflict")]
	CheckoutConflict,
	#[error("server inventory progress does not match this inventory")]
	ManifestMismatch,
	#[error("job quarantined")]
	Quarantined,
	#[error("job cancelled")]
	Cancelled,
	#[error("host task failed")]
	Internal,
	#[error(transparent)]
	Phase(#[from] PhaseError),
}

/// The survey's recipe after preparation.
// debug-ok: closed recipe names only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurveyRecipe {
	Bootstrap,
	ResolveTarget,
	Ordinary(OrdinarySurveyRecipe),
	/// Classifies a successor's touched units; its assignments stay in the
	/// lease context.
	Impact,
}

/// Everything later stages of a survey attempt need.
pub struct PreparedSurvey {
	pub job_id: i64,
	pub job_capability: JobCapability,
	pub repo_id: i64,
	pub recipe: SurveyRecipe,
	pub attempt: NonZeroU32,
	pub campaign_id: i64,
	/// The lease's deadlines and quotas.
	pub limits: ReviewLimits,
	/// The lease context as claimed.
	pub context: ReviewSurveyContext<Agent, Server>,
	/// The generation the pin prepared, and the commit checked out for it.
	pub generation: ReviewGeneration<Server>,
	pub commit: ReviewCommit<Repo>,
	/// The frozen profile, once published.
	pub profile: Option<FrozenReviewProfile<Agent, Server>>,
	/// Ordinary surveys' assignment batch, possibly empty. An impact
	/// survey's assignments are in `context`.
	pub assignments: Option<ReviewAssignments<Agent>>,
	/// Remaining capacity read after the pin.
	pub phase_limits: PhaseLimitsResponse,
	/// The pinned checkout the agent reads.
	pub worktree: CheckedOutWorktree,
}

impl PreparedSurvey {
	/// Whether the generation has a published profile; only a bootstrap can
	/// lack one.
	pub fn profile_published(&self) -> bool {
		self.profile.is_some() || self.recipe != SurveyRecipe::Bootstrap
	}
}

impl std::fmt::Debug for PreparedSurvey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("PreparedSurvey([redacted])")
	}
}

impl PreparedSurvey {
	/// The phase-call context of this attempt, bounded by its hard deadline.
	pub fn phase_job(&self) -> PhaseJob<'_> {
		PhaseJob {
			job_id: self.job_id,
			capability: &self.job_capability,
			deadline: at(self.limits.hard_deadline_at),
		}
	}
}

// debug-ok: redacted survey state or no content.
#[derive(Debug)]
pub enum Preparation {
	Ready(Box<PreparedSurvey>),
	/// The server deferred the pin and already ended the job: there is
	/// nothing to complete.
	Deferred,
	/// The seal carried a successor forward and the server ended the job
	/// with its receipt: there is nothing to complete.
	SuccessorPrepared,
}

/// Prepare one survey attempt for `env`. Corroboration surveys and leases
/// past their hard deadline fail closed before any repository access.
pub async fn prepare(
	runner: &Runner, env: LeaseEnvelope<Agent, Server>, security: &JobSecurity,
	cancel: &CancellationToken,
) -> Result<Preparation, PrepareError> {
	let LeaseEnvelope {
		job_id,
		job_capability,
		repo_id,
		repo,
		head_branch,
		github_pat,
		payload,
		..
	} = env;
	let LeasePayload::ReviewSurvey(lease) = payload else {
		return Err(PrepareError::UnsupportedLease);
	};
	let ReviewSurveyLease { provenance, context } = *lease;
	let recipe = match &context {
		ReviewSurveyContext::Bootstrap { .. } => SurveyRecipe::Bootstrap,
		ReviewSurveyContext::ResolveTarget { .. } => SurveyRecipe::ResolveTarget,
		ReviewSurveyContext::Ordinary { ordinary_recipe, .. } => {
			SurveyRecipe::Ordinary(*ordinary_recipe)
		},
		ReviewSurveyContext::Impact { .. } => SurveyRecipe::Impact,
		ReviewSurveyContext::Corroboration { .. } => return Err(PrepareError::UnsupportedLease),
	};
	let limits = provenance.limits;
	let job =
		PhaseJob { job_id, capability: &job_capability, deadline: at(limits.hard_deadline_at) };
	let revision = match &context {
		ReviewSurveyContext::Bootstrap { target: BootstrapTarget::Pinned { generation, .. } }
		| ReviewSurveyContext::ResolveTarget {
			target: PreparationTarget::Pinned { generation },
			..
		}
		| ReviewSurveyContext::Ordinary { generation, .. }
		| ReviewSurveyContext::Impact { generation, .. } => Some(generation.commit_sha.expose()),
		_ => None,
	};
	let baseline = match &context {
		ReviewSurveyContext::ResolveTarget { baseline: Some(baseline), .. } => {
			Some(baseline.commit_sha.expose())
		},
		_ => None,
	};
	let source = CheckoutSource {
		repo: &repo,
		github_pat,
		branch: head_branch.as_ref().map(|branch| branch.expose()),
		revision,
		baseline,
	};
	let observe =
		if recipe == SurveyRecipe::Bootstrap { Observe::Inventory } else { Observe::Commit };
	let Pinned { worktree, bare, commit, inventory, response } =
		checkout_and_pin(runner, &job, source, observe, security, cancel).await?;
	let (generation, profile, mut assignments, successor) = match response {
		PinTargetResponse::Prepared { generation, profile, assignments, successor, .. } => {
			(generation, profile, assignments, successor.map(|successor| successor.mode))
		},
		PinTargetResponse::Deferred { .. } => return Ok(Preparation::Deferred),
	};

	let client = runner.client();
	let mut recipe = recipe;
	match (recipe, successor) {
		(_, None) => {
			if let Some(inventory) = &inventory {
				let outcome =
					upload(client, &job, security, inventory, Seal::UnlessSealed, cancel).await?;
				if !matches!(outcome, SealOutcome::Sealed {}) {
					return Err(PrepareError::UnexpectedSubject);
				}
			}
		},
		(SurveyRecipe::ResolveTarget, Some(SuccessorMode::Upload)) => {
			let sha = commit.expose().to_owned();
			let inventory =
				tokio::task::spawn_blocking(move || observe_commit(&bare, &sha, InventoryDecoder))
					.await
					.map_err(|_| PrepareError::Internal)??;
			if inventory.commit() != &commit {
				return Err(PrepareError::CheckoutConflict);
			}
			match upload(client, &job, security, &inventory, Seal::Always, cancel).await? {
				SealOutcome::SuccessorPrepared { .. } => return Ok(Preparation::SuccessorPrepared),
				SealOutcome::ContinueBootstrap {} => recipe = SurveyRecipe::Bootstrap,
				SealOutcome::Sealed {} => return Err(PrepareError::UnexpectedSubject),
			}
		},
		(SurveyRecipe::ResolveTarget, Some(SuccessorMode::ContinueBootstrap)) => {
			recipe = SurveyRecipe::Bootstrap;
		},
		(_, Some(_)) => return Err(PrepareError::UnexpectedSubject),
	}
	if matches!(recipe, SurveyRecipe::Bootstrap | SurveyRecipe::Impact) {
		assignments = None;
	}
	let profile = profile.or_else(|| match &context {
		ReviewSurveyContext::Bootstrap {
			target: BootstrapTarget::Pinned { published_profile, .. },
		} => published_profile.clone(),
		ReviewSurveyContext::Impact { profile, .. } => Some(profile.clone()),
		_ => None,
	});
	let phase_limits = client.limits(&job).await?;
	Ok(Preparation::Ready(Box::new(PreparedSurvey {
		job_id,
		job_capability: job_capability.clone(),
		repo_id,
		recipe,
		attempt: provenance.attempt,
		campaign_id: provenance.campaign_id.into(),
		limits,
		context,
		generation,
		commit,
		profile,
		assignments,
		phase_limits,
		worktree,
	})))
}

/// Everything later stages of an attempt on one subject of a sealed
/// generation need: a drilldown's lead or a verification's finding.
pub struct PreparedSubject<T> {
	pub job_id: i64,
	pub job_capability: JobCapability,
	pub repo_id: i64,
	pub attempt: NonZeroU32,
	pub campaign_id: i64,
	/// The lease's deadlines and quotas.
	pub limits: ReviewLimits,
	/// What this job works on, as claimed.
	pub subject: T,
	/// The generation the pin prepared, and the commit checked out for it.
	pub generation: ReviewGeneration<Server>,
	pub commit: ReviewCommit<Repo>,
	/// The pin response's profile, else the lease's.
	pub profile: FrozenReviewProfile<Agent, Server>,
	/// Deadlines and remaining capacity read after the pin.
	pub phase_limits: PhaseLimitsResponse,
	/// The pinned checkout the agent reads.
	pub worktree: CheckedOutWorktree,
}

impl<T> std::fmt::Debug for PreparedSubject<T> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("PreparedSubject([redacted])")
	}
}

impl<T> PreparedSubject<T> {
	/// The phase-call context of this attempt, bounded by its hard deadline.
	pub fn phase_job(&self) -> PhaseJob<'_> {
		PhaseJob {
			job_id: self.job_id,
			capability: &self.job_capability,
			deadline: at(self.limits.hard_deadline_at),
		}
	}
}

/// Prepare one drilldown attempt for `env`.
pub async fn prepare_drilldown(
	runner: &Runner, env: LeaseEnvelope<Agent, Server>, security: &JobSecurity,
	cancel: &CancellationToken,
) -> Result<PreparedSubject<AssignedReviewLead<Agent, Server>>, PrepareError> {
	let open = |payload| match payload {
		LeasePayload::ReviewDrilldown(lease) => {
			let ReviewDrilldownLease { provenance, generation, profile, lead } = *lease;
			Some(SubjectLease { provenance, generation, profile, subject: lead })
		},
		_ => None,
	};
	prepare_subject(runner, env, open, security, cancel).await
}

/// Prepare one verify attempt for `env`.
pub async fn prepare_verify(
	runner: &Runner, env: LeaseEnvelope<Agent, Server>, security: &JobSecurity,
	cancel: &CancellationToken,
) -> Result<PreparedSubject<AssignedReviewFinding<Agent, Server>>, PrepareError> {
	let open = |payload| match payload {
		LeasePayload::ReviewVerify(lease) => {
			let ReviewVerifyLease { provenance, generation, profile, finding } = *lease;
			Some(SubjectLease { provenance, generation, profile, subject: finding })
		},
		_ => None,
	};
	prepare_subject(runner, env, open, security, cancel).await
}

/// The payload of a lease on one subject of a sealed generation.
struct SubjectLease<T> {
	provenance: ReviewProvenance,
	generation: ReviewGeneration<Server>,
	profile: FrozenReviewProfile<Agent, Server>,
	subject: T,
}

/// Check out and pin the generation commit of the lease `open` reads, then
/// read the limits. The generation is already sealed, so no inventory is
/// taken. Leases past their hard deadline fail closed before any repository
/// access.
async fn prepare_subject<T>(
	runner: &Runner, env: LeaseEnvelope<Agent, Server>,
	open: impl FnOnce(LeasePayload<Agent, Server>) -> Option<SubjectLease<T>>,
	security: &JobSecurity, cancel: &CancellationToken,
) -> Result<PreparedSubject<T>, PrepareError> {
	let LeaseEnvelope {
		job_id,
		job_capability,
		repo_id,
		repo,
		head_branch,
		github_pat,
		payload,
		..
	} = env;
	let SubjectLease { provenance, generation: leased, profile, subject } =
		open(payload).ok_or(PrepareError::UnexpectedSubject)?;
	let limits = provenance.limits;
	let job =
		PhaseJob { job_id, capability: &job_capability, deadline: at(limits.hard_deadline_at) };
	let source = CheckoutSource {
		repo: &repo,
		github_pat,
		branch: head_branch.as_ref().map(|branch| branch.expose()),
		revision: Some(leased.commit_sha.expose()),
		baseline: None,
	};
	let Pinned { worktree, commit, response, .. } =
		checkout_and_pin(runner, &job, source, Observe::Commit, security, cancel).await?;
	let PinTargetResponse::Prepared { generation, profile: pinned, .. } = response else {
		return Err(PrepareError::UnexpectedSubject);
	};
	let phase_limits = runner.client().limits(&job).await?;
	Ok(PreparedSubject {
		job_id,
		job_capability: job_capability.clone(),
		repo_id,
		attempt: provenance.attempt,
		campaign_id: provenance.campaign_id.into(),
		limits,
		subject,
		generation,
		commit,
		profile: pinned.unwrap_or(profile),
		phase_limits,
		worktree,
	})
}

/// Where a phase attempt's checkout comes from.
pub(crate) struct CheckoutSource<'a> {
	pub repo: &'a RepoSpec<Server>,
	pub github_pat: Option<Secret<String>>,
	pub branch: Option<&'a str>,
	/// The commit to check out; `None` follows the branch tip.
	pub revision: Option<&'a str>,
	/// The commit whose ancestry the pin reports, if the lease names one.
	pub baseline: Option<&'a str>,
}

/// What to read from the checked-out commit before the pin.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observe {
	Commit,
	Inventory,
}

/// A checkout the server accepted as the job's target.
pub(crate) struct Pinned {
	pub worktree: CheckedOutWorktree,
	/// The bare clone the worktree pins, to observe the commit again.
	pub bare: std::path::PathBuf,
	pub commit: ReviewCommit<Repo>,
	/// Present when [`Observe::Inventory`] was asked for.
	pub inventory: Option<Inventory>,
	/// The pin response; a `Prepared` generation always names `commit`.
	pub response: PinTargetResponse<Agent, Server>,
}

/// Check out the job's target (recloning once on failure), enforce the
/// workdir cap, observe the commit, and pin it. Fails closed past the
/// job's hard deadline before any repository access.
pub(crate) async fn checkout_and_pin(
	runner: &Runner, job: &PhaseJob<'_>, source: CheckoutSource<'_>, observe: Observe,
	security: &JobSecurity, cancel: &CancellationToken,
) -> Result<Pinned, PrepareError> {
	if SystemTime::now() >= job.deadline {
		return Err(PrepareError::HardDeadline);
	}
	let cancelled = || if cancel.is_cancelled() { Err(PrepareError::Cancelled) } else { Ok(()) };
	let CheckoutSource { repo, github_pat, branch, revision: target, baseline } = source;

	cancelled()?;
	let mut cached = LeaseRepo::ensure(runner.cache(), repo, github_pat)
		.await
		.map_err(|_| PrepareError::Checkout)?;
	let checkout = |bare: std::path::PathBuf| async move {
		match target {
			Some(sha) => checkout_revision(&bare, sha).await,
			None => checkout_latest(&bare, branch).await,
		}
	};
	let (worktree, revision) = match checkout(cached.path().to_owned()).await {
		Ok(done) => done,
		Err(_) => {
			cached = cached.reclone().await.map_err(|_| PrepareError::Checkout)?;
			checkout(cached.path().to_owned()).await.map_err(|_| PrepareError::Checkout)?
		},
	};
	runner
		.enforce_workdir_cap(crate::repo_cache::dir_size(worktree.path()))
		.map_err(|_| PrepareError::WorkdirTooLarge)?;

	cancelled()?;
	// Enumerated from the bare clone while this job still holds its pin.
	let bare = cached.path().to_owned();
	let observed = bare.clone();
	let sha = revision.expose().to_owned();
	let baseline = baseline.map(str::to_owned);
	let (commit, inventory, baseline_ancestry) = tokio::task::spawn_blocking(move || {
		let bare = observed;
		let (commit, inventory) = match observe {
			Observe::Inventory => {
				let inventory = observe_commit(&bare, &sha, InventoryDecoder)?;
				(inventory.commit().clone(), Some(inventory))
			},
			Observe::Commit => (observe_commit(&bare, &sha, CommitDecoder)?, None),
		};
		let ancestry = baseline_ancestry(&bare, commit.expose(), baseline.as_deref());
		Ok::<_, InventoryError>((commit, inventory, ancestry))
	})
	.await
	.map_err(|_| PrepareError::Internal)??;
	let worktree = cached.pin(worktree);
	cancelled()?;

	let pin = PinTargetRequest {
		protocol_version: ReviewProtocol,
		commit_sha: commit.clone(),
		baseline_ancestry,
	};
	let response = guarded(security, Operation::PinTarget, runner.client().pin_target(job, &pin))
		.await?
		.map_err(|error| match error {
			PhaseError::Rejected {
				status: 409, code: ReviewErrorCode::CheckoutConflict, ..
			} => PrepareError::CheckoutConflict,
			other => PrepareError::Phase(other),
		})?;
	if let PinTargetResponse::Prepared { generation, .. } = &response
		&& generation.commit_sha.expose() != commit.expose()
	{
		return Err(PrepareError::CheckoutConflict);
	}
	Ok(Pinned { worktree, bare, commit, inventory, response })
}

/// Whether an upload whose batch already reports the manifest sealed still
/// calls seal, to learn the seal outcome.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seal {
	UnlessSealed,
	Always,
}

/// Send chunk 0, continue from the server's received prefix, and seal.
/// A byte-identical chunk inside the received range only reports progress.
/// A batch that reports the manifest sealed skips the seal call under
/// [`Seal::UnlessSealed`], which then reports `sealed`.
async fn upload(
	client: &ServerClient, job: &PhaseJob<'_>, security: &JobSecurity, inventory: &Inventory,
	seal: Seal, cancel: &CancellationToken,
) -> Result<SealOutcome<Server>, PrepareError> {
	let ranges = inventory.chunks();
	let mut next = 0;
	loop {
		if cancel.is_cancelled() {
			return Err(PrepareError::Cancelled);
		}
		let range = ranges.get(next).ok_or(PrepareError::ManifestMismatch)?.clone();
		let batch = inventory.batch(range);
		let progress =
			guarded(security, Operation::UploadInventory, client.inventory_batch(job, &batch))
				.await??;
		check(&progress, inventory)?;
		if progress.sealed {
			if seal == Seal::UnlessSealed {
				return Ok(SealOutcome::Sealed {});
			}
			break;
		}
		if progress.received_entry_count == inventory.len() {
			break;
		}
		let received = usize::try_from(progress.received_entry_count)
			.map_err(|_| PrepareError::ManifestMismatch)?;
		// Each call must extend the prefix to a later chunk boundary.
		next = ranges
			.iter()
			.position(|range| range.start == received)
			.filter(|position| *position > next)
			.ok_or(PrepareError::ManifestMismatch)?;
	}
	let sealed = guarded(security, Operation::SealInventory, client.seal_inventory(job)).await??;
	check(&sealed.progress, inventory)?;
	if !sealed.progress.sealed {
		return Err(PrepareError::ManifestMismatch);
	}
	Ok(sealed.outcome)
}

fn check(progress: &ManifestProgress<Server>, inventory: &Inventory) -> Result<(), PrepareError> {
	if progress.expected_entry_count != inventory.len()
		|| progress.expected_digest.expose() != inventory.digest().expose()
		|| progress.received_entry_count > inventory.len()
	{
		return Err(PrepareError::ManifestMismatch);
	}
	Ok(())
}

/// Run one phase call under the job's security admission, keeping its
/// typed error.
async fn guarded<T>(
	security: &JobSecurity, operation: Operation,
	call: impl std::future::Future<Output = Result<T, PhaseError>>,
) -> Result<Result<T, PhaseError>, PrepareError> {
	security
		.run(operation, async { Ok::<_, std::convert::Infallible>(call.await) })
		.await
		.map_err(|_| PrepareError::Quarantined)
}

/// How `commit` relates to the lease's `baseline` commit in the bare clone
/// at `bare`.
/// The same commit counts as a descendant; a baseline the clone does not
/// hold is unknown.
pub(crate) fn baseline_ancestry(
	bare: &std::path::Path, commit: &str, baseline: Option<&str>,
) -> BaselineAncestry {
	let Some(baseline) = baseline else {
		return BaselineAncestry::None;
	};
	let ancestry = || {
		let repo = git2::Repository::open(bare).ok()?;
		let commit = repo.find_commit(git2::Oid::from_str(commit).ok()?).ok()?.id();
		let baseline = repo.find_commit(git2::Oid::from_str(baseline).ok()?).ok()?.id();
		let descendant = commit == baseline || repo.graph_descendant_of(commit, baseline).ok()?;
		Some(if descendant {
			BaselineAncestry::Descendant
		} else {
			BaselineAncestry::NotDescendant
		})
	};
	ancestry().unwrap_or(BaselineAncestry::Unknown)
}

pub(crate) fn at(epoch_seconds: i64) -> SystemTime {
	UNIX_EPOCH + Duration::from_secs(u64::try_from(epoch_seconds).unwrap_or(0))
}

#[cfg(test)]
mod tests {
	use std::sync::Arc;

	use loupe_proto::LeaseResponse;
	use serde_json::json;

	use super::*;
	use crate::repo_cache::RepoCache;

	fn lease(context: serde_json::Value, hard_deadline_at: i64) -> LeaseEnvelope<Agent, Server> {
		lease_from(context, hard_deadline_at, "file:///nonexistent/missing")
	}

	fn lease_from(
		context: serde_json::Value, hard_deadline_at: i64, clone_url: &str,
	) -> LeaseEnvelope<Agent, Server> {
		let body = json!({"kind":"lease","protocol_version":4,"job_id":1,
			"job_capability":"test-capability","repo_id":1,
			"repo":{"host":"invalid.test","owner":"test","repo":"test","clone_url":clone_url},
			"head_branch":null,"lease_expires_at":200,"scanner_config":null,
			"payload":{"kind":"review_survey","provenance":{"workflow_contract_version":1,
				"campaign_id":2,"attempt":1,"limits":{"soft_deadline_at":100,"submit_by":100,
				"hard_deadline_at":hard_deadline_at,"token_budget":null,"new_unit_limit":32,
				"lead_limit":16,"sibling_limit":4}},"context":context}});
		let LeaseResponse::Lease(env) =
			crate::client::test_lease(body.to_string().as_bytes()).response
		else {
			panic!("lease fixture")
		};
		*env
	}

	#[tokio::test]
	async fn corroboration_and_expired_leases_never_touch_the_repository() {
		let cache_dir = tempfile::tempdir().unwrap();
		let cache = Arc::new(RepoCache::new(cache_dir.path().join("cache"), 1024, None).unwrap());
		let client = Arc::new(ServerClient::from_parts(
			reqwest::Client::new(),
			"http://127.0.0.1:9/".parse().unwrap(),
		));
		let runner = Runner::new(client, cache, Vec::new());
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let future = i64::MAX / 2;
		let corroboration = json!({"recipe":"corroboration",
			"generation":{"generation_id":3,"commit_sha":"a".repeat(40)},"assignments":[]});
		let error =
			prepare(&runner, lease(corroboration, future), &security, &CancellationToken::new())
				.await
				.unwrap_err();
		assert!(matches!(error, PrepareError::UnsupportedLease), "{error}");
		let bootstrap = json!({"recipe":"bootstrap","target":{"kind":"unresolved"}});
		let error = prepare(&runner, lease(bootstrap, 1), &security, &CancellationToken::new())
			.await
			.unwrap_err();
		assert!(matches!(error, PrepareError::HardDeadline), "{error}");
		let cached = std::fs::read_dir(cache_dir.path().join("cache")).map(|dir| dir.count());
		assert!(matches!(cached, Ok(0) | Err(_)), "repository cache was touched");
	}

	/// A one-commit origin on `main`.
	fn origin() -> (tempfile::TempDir, String) {
		let dir = tempfile::tempdir().unwrap();
		let mut options = git2::RepositoryInitOptions::new();
		options.initial_head("main");
		let repo = git2::Repository::init_opts(dir.path().join("origin"), &options).unwrap();
		let blob = repo.blob(b"fn main() {}\n").unwrap();
		let mut tree = repo.treebuilder(None).unwrap();
		tree.insert("main.rs", blob, 0o100644).unwrap();
		let tree = repo.find_tree(tree.write().unwrap()).unwrap();
		let sig = git2::Signature::now("loupe-test", "loupe-test@example.com").unwrap();
		repo.commit(Some("refs/heads/main"), &sig, &sig, "fixture", &tree, &[]).unwrap();
		let url = format!("file://{}", dir.path().join("origin").display());
		(dir, url)
	}

	/// Answers every request with `status` and `body`, counting requests.
	async fn server(
		status: u16, body: String,
	) -> (reqwest::Url, Arc<std::sync::atomic::AtomicUsize>) {
		use tokio::io::{AsyncReadExt, AsyncWriteExt};
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let base = format!("http://{}/", listener.local_addr().unwrap()).parse().unwrap();
		let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
		let seen = count.clone();
		tokio::spawn(async move {
			loop {
				let (mut stream, _) = listener.accept().await.unwrap();
				let mut request = Vec::new();
				loop {
					let mut buf = [0; 8192];
					let read = stream.read(&mut buf).await.unwrap();
					request.extend_from_slice(&buf[..read]);
					let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
						if read == 0 {
							break;
						}
						continue;
					};
					let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
					let length: usize = head
						.lines()
						.find_map(|line| line.strip_prefix("content-length:"))
						.map_or(0, |value| value.trim().parse().unwrap());
					if request.len() >= end + 4 + length || read == 0 {
						break;
					}
				}
				seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
				let response = format!(
					"HTTP/1.1 {status} X\r\nX-Loupe-Protocol: 4\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
					body.len()
				);
				let _ = stream.write_all(response.as_bytes()).await;
			}
		});
		(base, count)
	}

	/// An origin on `main` with a root commit, its child at the tip, and an
	/// unrelated root commit on `other`, returned as `(root, tip, other)`.
	fn history() -> (tempfile::TempDir, String, [String; 3]) {
		let dir = tempfile::tempdir().unwrap();
		let mut options = git2::RepositoryInitOptions::new();
		options.initial_head("main");
		let repo = git2::Repository::init_opts(dir.path().join("origin"), &options).unwrap();
		let sig = git2::Signature::now("loupe-test", "loupe-test@example.com").unwrap();
		let tree = |content: &[u8]| {
			let blob = repo.blob(content).unwrap();
			let mut tree = repo.treebuilder(None).unwrap();
			tree.insert("main.rs", blob, 0o100644).unwrap();
			repo.find_tree(tree.write().unwrap()).unwrap()
		};
		let root = repo.commit(None, &sig, &sig, "root", &tree(b"fn main() {}\n"), &[]).unwrap();
		let parent = repo.find_commit(root).unwrap();
		let tip = repo
			.commit(
				Some("refs/heads/main"),
				&sig,
				&sig,
				"tip",
				&tree(b"fn main() { }\n"),
				&[&parent],
			)
			.unwrap();
		let other = repo
			.commit(Some("refs/heads/other"), &sig, &sig, "other", &tree(b"// other\n"), &[])
			.unwrap();
		let url = format!("file://{}", dir.path().join("origin").display());
		(dir, url, [root, tip, other].map(|oid| oid.to_string()))
	}

	#[test]
	fn ancestry_compares_the_commit_with_the_baseline() {
		let (dir, _url, [root, tip, other]) = history();
		let repo = dir.path().join("origin");
		let missing = "e".repeat(40);
		for (commit, baseline, expected) in [
			(&tip, None, BaselineAncestry::None),
			(&tip, Some(&root), BaselineAncestry::Descendant),
			(&tip, Some(&tip), BaselineAncestry::Descendant),
			(&root, Some(&tip), BaselineAncestry::NotDescendant),
			(&other, Some(&root), BaselineAncestry::NotDescendant),
			(&tip, Some(&missing), BaselineAncestry::Unknown),
		] {
			assert_eq!(
				baseline_ancestry(&repo, commit, baseline.map(String::as_str)),
				expected,
				"{baseline:?}"
			);
		}
	}

	/// Answers each request by the first route whose path suffix matches, in
	/// queue order, and records each request's first line and body.
	type Routes = Arc<std::sync::Mutex<Vec<(&'static str, std::collections::VecDeque<String>)>>>;
	async fn scripted(
		routes: Vec<(&'static str, Vec<String>)>,
	) -> (reqwest::Url, Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>) {
		use tokio::io::{AsyncReadExt, AsyncWriteExt};
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let base = format!("http://{}/", listener.local_addr().unwrap()).parse().unwrap();
		let routes: Routes = Arc::new(std::sync::Mutex::new(
			routes.into_iter().map(|(route, replies)| (route, replies.into())).collect(),
		));
		let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
		let record = seen.clone();
		tokio::spawn(async move {
			loop {
				let (mut stream, _) = listener.accept().await.unwrap();
				let mut request = Vec::new();
				let (head, body) = loop {
					let mut buf = [0; 8192];
					let read = stream.read(&mut buf).await.unwrap();
					request.extend_from_slice(&buf[..read]);
					let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
						continue;
					};
					let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
					let length: usize = head
						.lines()
						.find_map(|line| line.strip_prefix("content-length:"))
						.map_or(0, |value| value.trim().parse().unwrap());
					if request.len() >= end + 4 + length || read == 0 {
						break (head, request[end + 4..].to_vec());
					}
				};
				let line = head.lines().next().unwrap_or("").to_owned();
				let path = line.split(' ').nth(1).unwrap_or("").split('?').next().unwrap_or("");
				let reply = routes
					.lock()
					.unwrap()
					.iter_mut()
					.find(|(route, queue)| path.ends_with(route) && !queue.is_empty())
					.and_then(|(_, queue)| queue.pop_front());
				record
					.lock()
					.unwrap()
					.push((line, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null)));
				let (status, body) = match reply {
					Some(body) => (200, body),
					None => (500, String::new()),
				};
				let response = format!(
					"HTTP/1.1 {status} X\r\nX-Loupe-Protocol: 4\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
					body.len()
				);
				let _ = stream.write_all(response.as_bytes()).await;
			}
		});
		(base, seen)
	}

	fn resolve_target(baseline: Option<&str>, pinned: Option<&str>) -> serde_json::Value {
		let generation = |sha: &str| json!({"generation_id":3,"commit_sha":sha});
		json!({"recipe":"resolve_target","baseline":baseline.map(|sha| json!({"generation_id":2,"commit_sha":sha})),
		"target":match pinned {
			Some(sha) => json!({"kind":"pinned","generation":generation(sha)}),
			None => json!({"kind":"unresolved"}),
		}})
	}

	fn prepared_pin(commit: &str, successor: serde_json::Value) -> String {
		json!({"outcome":"prepared","protocol_version":4,
			"generation":{"generation_id":3,"commit_sha":commit},
			"profile":null,"assignments":[],"successor":successor})
		.to_string()
	}

	#[tokio::test]
	async fn a_resolve_target_pins_with_its_ancestry_against_the_baseline() {
		let (_origin, url, [root, tip, other]) = history();
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		for (baseline, expected) in [
			(None, "none"),
			(Some(&root), "descendant"),
			(Some(&tip), "descendant"),
			(Some(&other), "not_descendant"),
		] {
			let (base, seen) = scripted(vec![
				("/pin-target", vec![prepared_pin(&tip, json!(null))]),
				("/limits", vec![limits()]),
			])
			.await;
			let cache = tempfile::tempdir().unwrap();
			let runner = runner(base, cache.path());
			let lease =
				lease_from(resolve_target(baseline.map(String::as_str), None), i64::MAX / 2, &url);
			let Preparation::Ready(prepared) =
				prepare(&runner, lease, &security, &CancellationToken::new()).await.unwrap()
			else {
				panic!("prepared")
			};
			assert_eq!(prepared.recipe, SurveyRecipe::ResolveTarget);
			let seen = seen.lock().unwrap();
			assert_eq!(seen[0].0, "post /v1/jobs/1/pin-target http/1.1");
			assert_eq!(seen[0].1["commit_sha"], json!(tip));
			assert_eq!(seen[0].1["baseline_ancestry"], json!(expected), "{baseline:?}");
		}
	}

	#[tokio::test]
	async fn a_pinned_resolve_target_checks_out_its_commit() {
		let (_origin, url, [root, tip, _]) = history();
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let (base, seen) = scripted(vec![
			("/pin-target", vec![prepared_pin(&root, json!(null))]),
			("/limits", vec![limits()]),
		])
		.await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, cache.path());
		let lease = lease_from(resolve_target(Some(&tip), Some(&root)), i64::MAX / 2, &url);
		let Preparation::Ready(prepared) =
			prepare(&runner, lease, &security, &CancellationToken::new()).await.unwrap()
		else {
			panic!("prepared")
		};
		assert_eq!(prepared.commit.expose(), root);
		let seen = seen.lock().unwrap();
		assert_eq!(seen[0].1["commit_sha"], json!(root));
		assert_eq!(seen[0].1["baseline_ancestry"], json!("not_descendant"));
	}

	fn progress(inventory: &Inventory, received: u64, sealed: bool) -> serde_json::Value {
		json!({"protocol_version":4,"expected_entry_count":inventory.len(),
			"expected_digest":inventory.digest().expose(),"received_entry_count":received,
			"received_canonical_bytes":0,"sealed":sealed})
	}

	fn sealed(inventory: &Inventory, outcome: serde_json::Value) -> String {
		let mut body = progress(inventory, inventory.len(), true);
		body["outcome"] = outcome;
		body.to_string()
	}

	/// Prepare a resolve-target lease whose pin marks `tip` as a successor of
	/// `root` in `mode`, against `replies` for the other routes.
	async fn successor(
		mode: &str, replies: impl FnOnce(&Inventory, &str) -> Vec<(&'static str, Vec<String>)>,
	) -> (Result<Preparation, PrepareError>, Vec<(String, serde_json::Value)>) {
		let (origin, url, [root, tip, _]) = history();
		let inventory = crate::runner::observe_commit(
			&origin.path().join("origin/.git"),
			&tip,
			InventoryDecoder,
		)
		.unwrap();
		let marker = json!({"predecessor":{"generation_id":2,"commit_sha":root},"mode":mode});
		let mut routes = vec![("/pin-target", vec![prepared_pin(&tip, marker)])];
		routes.extend(replies(&inventory, &tip));
		let (base, seen) = scripted(routes).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, cache.path());
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let lease = lease_from(resolve_target(Some(&root), None), i64::MAX / 2, &url);
		let prepared = prepare(&runner, lease, &security, &CancellationToken::new()).await;
		let seen =
			seen.lock().unwrap().iter().map(|(line, body)| (line.clone(), body.clone())).collect();
		(prepared, seen)
	}

	fn lines(seen: &[(String, serde_json::Value)]) -> Vec<&str> {
		seen.iter().map(|(line, _)| line.as_str()).collect()
	}

	#[tokio::test]
	async fn a_carried_successor_ends_at_seal_without_reading_limits() {
		let (prepared, seen) = successor("upload", |inventory, tip| {
			let outcome = json!({"kind":"successor_prepared",
				"receipt":{"receipt_id":9,"commit_sha":tip}});
			vec![
				(
					"/inventory-batches",
					vec![progress(inventory, inventory.len(), false).to_string()],
				),
				("/seal-inventory", vec![sealed(inventory, outcome)]),
				("/limits", vec![limits()]),
			]
		})
		.await;
		assert!(matches!(prepared, Ok(Preparation::SuccessorPrepared)), "{prepared:?}");
		assert_eq!(
			lines(&seen),
			[
				"post /v1/jobs/1/pin-target http/1.1",
				"post /v1/jobs/1/inventory-batches http/1.1",
				"post /v1/jobs/1/seal-inventory http/1.1"
			]
		);
		assert_eq!(seen[1].1["start_position"], json!(0));
	}

	#[tokio::test]
	async fn a_fresh_successor_seals_even_a_replayed_inventory_and_continues_as_bootstrap() {
		let (prepared, seen) = successor("upload", |inventory, _| {
			vec![
				(
					"/inventory-batches",
					vec![progress(inventory, inventory.len(), true).to_string()],
				),
				("/seal-inventory", vec![sealed(inventory, json!({"kind":"continue_bootstrap"}))]),
				("/limits", vec![limits()]),
			]
		})
		.await;
		let Ok(Preparation::Ready(prepared)) = prepared else { panic!("{prepared:?}") };
		assert_eq!(prepared.recipe, SurveyRecipe::Bootstrap);
		assert!(!prepared.profile_published());
		assert!(prepared.assignments.is_none());
		assert_eq!(
			lines(&seen),
			[
				"post /v1/jobs/1/pin-target http/1.1",
				"post /v1/jobs/1/inventory-batches http/1.1",
				"post /v1/jobs/1/seal-inventory http/1.1",
				"get /v1/jobs/1/limits http/1.1"
			]
		);
	}

	#[tokio::test]
	async fn a_sealed_fresh_successor_continues_as_bootstrap_without_an_upload() {
		let (prepared, seen) =
			successor("continue_bootstrap", |_, _| vec![("/limits", vec![limits()])]).await;
		let Ok(Preparation::Ready(prepared)) = prepared else { panic!("{prepared:?}") };
		assert_eq!(prepared.recipe, SurveyRecipe::Bootstrap);
		assert_eq!(
			lines(&seen),
			["post /v1/jobs/1/pin-target http/1.1", "get /v1/jobs/1/limits http/1.1"]
		);
	}

	#[tokio::test]
	async fn a_successor_seal_without_a_successor_outcome_fails_closed() {
		let (prepared, seen) = successor("upload", |inventory, _| {
			vec![
				(
					"/inventory-batches",
					vec![progress(inventory, inventory.len(), false).to_string()],
				),
				("/seal-inventory", vec![sealed(inventory, json!({"kind":"sealed"}))]),
				("/limits", vec![limits()]),
			]
		})
		.await;
		assert!(matches!(prepared, Err(PrepareError::UnexpectedSubject)), "{prepared:?}");
		assert_eq!(seen.len(), 3, "no limits read after a refused seal outcome");
	}

	pub(crate) fn impact_context(generation: &str, predecessor: &str) -> serde_json::Value {
		json!({"recipe":"impact","generation":{"generation_id":3,"commit_sha":generation},
			"predecessor":{"generation_id":2,"commit_sha":predecessor},
			"profile":{"profile_version":1,"profile_digest":"b".repeat(64),
				"profile":{"purpose":"carried profile"}},
			"assignments":[{"review_unit_id":5,"assignment_epoch":4,"title":"Parser",
				"objective":"Review parsing","source_refs":[{"path":"main.rs"}],
				"removed_refs":[{"path":"gone.rs"}],"moved_refs":[],"dependants":[6],
				"prior_conclusion":{"result_id":8,"disposition":"no_lead_found"}}],
			"changed_paths":{"entries":[{"kind":"changed","old_path":null,"new_path":"main.rs"}],
				"truncated":false}})
	}

	#[tokio::test]
	async fn an_impact_survey_pins_the_generation_commit_and_keeps_its_lease() {
		let (_origin, url, [root, tip, _]) = history();
		let (base, seen) = scripted(vec![
			("/pin-target", vec![prepared_pin(&root, json!(null))]),
			("/limits", vec![limits()]),
		])
		.await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, cache.path());
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let lease = lease_from(impact_context(&root, &tip), i64::MAX / 2, &url);
		let Preparation::Ready(prepared) =
			prepare(&runner, lease, &security, &CancellationToken::new()).await.unwrap()
		else {
			panic!("prepared")
		};
		assert_eq!(prepared.recipe, SurveyRecipe::Impact);
		assert_eq!(prepared.commit.expose(), root);
		assert!(prepared.assignments.is_none());
		assert_eq!(
			prepared.profile.as_ref().unwrap().profile.expose(),
			r#"{"purpose":"carried profile"}"#
		);
		assert!(prepared.profile_published());
		let seen = seen.lock().unwrap();
		assert_eq!(
			lines(&seen),
			["post /v1/jobs/1/pin-target http/1.1", "get /v1/jobs/1/limits http/1.1"]
		);
		assert_eq!(seen[0].1["baseline_ancestry"], json!("none"));
		let parts = crate::review::session::SurveySessionParts::from_prepared(
			&prepared,
			CancellationToken::new(),
		);
		assert_eq!(parts.recipe, crate::review::gate::RecipeClass::Impact);
		assert_eq!(parts.assignments, [(5, 4)]);
	}

	#[tokio::test]
	async fn an_impact_pin_marked_as_a_successor_fails_closed() {
		let (_origin, url, [root, tip, _]) = history();
		let marker = json!({"predecessor":{"generation_id":2,"commit_sha":tip},"mode":"upload"});
		let (base, seen) = scripted(vec![("/pin-target", vec![prepared_pin(&root, marker)])]).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, cache.path());
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let lease = lease_from(impact_context(&root, &tip), i64::MAX / 2, &url);
		let error =
			prepare(&runner, lease, &security, &CancellationToken::new()).await.unwrap_err();
		assert!(matches!(error, PrepareError::UnexpectedSubject), "{error}");
		assert_eq!(seen.lock().unwrap().len(), 1);
	}

	fn runner(base: reqwest::Url, cache: &std::path::Path) -> Runner {
		let cache = Arc::new(RepoCache::new(cache.to_owned(), u64::MAX, None).unwrap());
		Runner::new(
			Arc::new(ServerClient::from_parts(reqwest::Client::new(), base)),
			cache,
			Vec::new(),
		)
	}

	fn unresolved() -> serde_json::Value {
		json!({"recipe":"bootstrap","target":{"kind":"unresolved"}})
	}

	#[tokio::test]
	async fn a_pin_prepared_for_another_commit_is_a_checkout_conflict() {
		let (_origin, url) = origin();
		let other = json!({"outcome":"prepared","protocol_version":4,
			"generation":{"generation_id":3,"commit_sha":"f".repeat(40)},
			"profile":null,"assignments":null,"successor":null});
		let (base, requests) = server(200, other.to_string()).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, cache.path());
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let lease = lease_from(unresolved(), i64::MAX / 2, &url);
		let error =
			prepare(&runner, lease, &security, &CancellationToken::new()).await.unwrap_err();
		assert!(matches!(error, PrepareError::CheckoutConflict), "{error}");
		assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1, "only the pin was sent");
	}

	#[tokio::test]
	async fn a_cancelled_job_stops_before_the_repository_and_the_server() {
		let (_origin, url) = origin();
		let (base, requests) = server(500, String::new()).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, &cache.path().join("cache"));
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let cancel = CancellationToken::new();
		cancel.cancel();
		let lease = lease_from(unresolved(), i64::MAX / 2, &url);
		let error = prepare(&runner, lease, &security, &cancel).await.unwrap_err();
		assert!(matches!(error, PrepareError::Cancelled), "{error}");
		assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
		let cached = std::fs::read_dir(cache.path().join("cache")).map(|dir| dir.count());
		assert!(matches!(cached, Ok(0) | Err(_)), "repository cache was touched");
	}

	/// A lease on `subject` of the generation at `commit`.
	fn subject_lease(
		kind: &str, subject: (&str, serde_json::Value), hard_deadline_at: i64, clone_url: &str,
		commit: &str,
	) -> LeaseEnvelope<Agent, Server> {
		let mut payload = json!({"kind":kind,"provenance":{"workflow_contract_version":1,
				"campaign_id":2,"attempt":2,"limits":{"soft_deadline_at":100,"submit_by":100,
				"hard_deadline_at":hard_deadline_at,"token_budget":null,"new_unit_limit":0,
				"lead_limit":0,"sibling_limit":4}},
			"generation":{"generation_id":3,"commit_sha":commit},
			"profile":{"profile_version":1,"profile_digest":"b".repeat(64),
				"profile":{"purpose":"lease profile"}}});
		payload[subject.0] = subject.1;
		let body = json!({"kind":"lease","protocol_version":4,"job_id":1,
			"job_capability":"test-capability","repo_id":1,
			"repo":{"host":"invalid.test","owner":"test","repo":"test","clone_url":clone_url},
			"head_branch":null,"lease_expires_at":200,"scanner_config":null,"payload":payload});
		let LeaseResponse::Lease(env) =
			crate::client::test_lease(body.to_string().as_bytes()).response
		else {
			panic!("subject lease fixture")
		};
		*env
	}

	fn drilldown_lease(
		hard_deadline_at: i64, clone_url: &str, commit: &str,
	) -> LeaseEnvelope<Agent, Server> {
		let lead = json!({"lead_id":4,"producer_commit_sha":commit,
			"identity_family":"memory-safety","identity_anchor":"request allocation",
			"hypothesis":"Unbounded allocation","source_refs":[{"path":"main.rs"}],
			"next_proof_step":"Trace allocation","counterevidence":"Authentication",
			"proof_gaps":"No reproducer"});
		subject_lease("review_drilldown", ("lead", lead), hard_deadline_at, clone_url, commit)
	}

	fn head(url: &str) -> String {
		let repo = git2::Repository::open(url.trim_start_matches("file://")).unwrap();
		repo.refname_to_id("refs/heads/main").unwrap().to_string()
	}

	#[tokio::test]
	async fn expired_and_cancelled_drilldowns_never_touch_the_repository() {
		let (_origin, url) = origin();
		let (base, requests) = server(500, String::new()).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, &cache.path().join("cache"));
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let commit = head(&url);
		let error = prepare_drilldown(
			&runner,
			drilldown_lease(1, &url, &commit),
			&security,
			&CancellationToken::new(),
		)
		.await
		.unwrap_err();
		assert!(matches!(error, PrepareError::HardDeadline), "{error}");
		let cancel = CancellationToken::new();
		cancel.cancel();
		let lease = drilldown_lease(i64::MAX / 2, &url, &commit);
		let error = prepare_drilldown(&runner, lease, &security, &cancel).await.unwrap_err();
		assert!(matches!(error, PrepareError::Cancelled), "{error}");
		assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
		let cached = std::fs::read_dir(cache.path().join("cache")).map(|dir| dir.count());
		assert!(matches!(cached, Ok(0) | Err(_)), "repository cache was touched");
	}

	#[tokio::test]
	async fn a_survey_lease_is_not_a_drilldown() {
		let (base, requests) = server(500, String::new()).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, &cache.path().join("cache"));
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let lease = lease(unresolved(), i64::MAX / 2);
		let error = prepare_drilldown(&runner, lease, &security, &CancellationToken::new())
			.await
			.unwrap_err();
		assert!(matches!(error, PrepareError::UnexpectedSubject), "{error}");
		assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
	}

	#[tokio::test]
	async fn a_drilldown_pin_conflict_is_a_checkout_conflict() {
		let (_origin, url) = origin();
		let conflict =
			r#"{"protocol_version":4,"error":{"code":"checkout_conflict","detail":null}}"#;
		let (base, requests) = server(409, conflict.to_owned()).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, cache.path());
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let lease = drilldown_lease(i64::MAX / 2, &url, &head(&url));
		let error = prepare_drilldown(&runner, lease, &security, &CancellationToken::new())
			.await
			.unwrap_err();
		assert!(matches!(error, PrepareError::CheckoutConflict), "{error}");
		assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1, "only the pin was sent");
	}

	/// Answers `pin-target` with `pin` and every other request with `rest`,
	/// recording request heads.
	async fn routed(
		pin: String, rest: String,
	) -> (reqwest::Url, Arc<std::sync::Mutex<Vec<String>>>) {
		use tokio::io::{AsyncReadExt, AsyncWriteExt};
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let base = format!("http://{}/", listener.local_addr().unwrap()).parse().unwrap();
		let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
		let seen = heads.clone();
		tokio::spawn(async move {
			loop {
				let (mut stream, _) = listener.accept().await.unwrap();
				let mut request = Vec::new();
				let head = loop {
					let mut buf = [0; 8192];
					let read = stream.read(&mut buf).await.unwrap();
					request.extend_from_slice(&buf[..read]);
					let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
						continue;
					};
					let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
					let length: usize = head
						.lines()
						.find_map(|line| line.strip_prefix("content-length:"))
						.map_or(0, |value| value.trim().parse().unwrap());
					if request.len() >= end + 4 + length || read == 0 {
						break head;
					}
				};
				let body = if head.contains("/pin-target ") { &pin } else { &rest };
				seen.lock().unwrap().push(head.lines().next().unwrap_or("").to_owned());
				let response = format!(
					"HTTP/1.1 200 OK\r\nX-Loupe-Protocol: 4\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
					body.len()
				);
				let _ = stream.write_all(response.as_bytes()).await;
			}
		});
		(base, heads)
	}

	fn limits() -> String {
		json!({"protocol_version":4,"soft_deadline_at":100,"submit_by":100,"hard_deadline_at":200,
			"remaining_seconds":60,"new_units":{"limit":0,"remaining":0},
			"leads":{"limit":0,"remaining":0},"siblings":{"limit":4,"remaining":3},
			"candidate_queries":{"limit":32,"remaining":30},"campaign_jobs_limit":10,
			"campaign_jobs_admitted":2,"campaign_general_remaining":5,
			"campaign_urgent_remaining":1,"campaign_verification_remaining":2,
			"proof_capacity":"unavailable","artifact_capacity":"unavailable",
			"output_capacity":"unavailable","tokens":{"status":"none"}})
		.to_string()
	}

	#[tokio::test]
	async fn a_drilldown_pins_the_generation_commit_then_reads_limits() {
		let (_origin, url) = origin();
		let commit = head(&url);
		let pin = |profile: serde_json::Value| {
			json!({"outcome":"prepared","protocol_version":4,
				"generation":{"generation_id":3,"commit_sha":commit},
				"profile":profile,"assignments":null,"successor":null})
			.to_string()
		};
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let pinned = json!({"profile_version":2,"profile_digest":"c".repeat(64),
			"profile":{"purpose":"pinned profile"}});
		for (profile, version) in [(serde_json::Value::Null, 1), (pinned, 2)] {
			let (base, heads) = routed(pin(profile), limits()).await;
			let cache = tempfile::tempdir().unwrap();
			let runner = runner(base, cache.path());
			let lease = drilldown_lease(i64::MAX / 2, &url, &commit);
			let prepared = prepare_drilldown(&runner, lease, &security, &CancellationToken::new())
				.await
				.unwrap();
			assert_eq!(
				*heads.lock().unwrap(),
				["post /v1/jobs/1/pin-target http/1.1", "get /v1/jobs/1/limits http/1.1"]
			);
			assert_eq!(prepared.commit.expose(), commit);
			assert_eq!(prepared.generation.commit_sha.expose(), commit);
			assert_eq!(i64::from(prepared.subject.lead_id), 4);
			assert_eq!(prepared.attempt.get(), 2);
			assert_eq!(prepared.profile.profile_version.get(), version);
			assert_eq!(prepared.phase_limits.siblings.remaining, 3);
			assert_eq!(prepared.phase_job().deadline, at(i64::MAX / 2));
		}
	}

	fn verify_lease(
		hard_deadline_at: i64, clone_url: &str, commit: &str,
	) -> LeaseEnvelope<Agent, Server> {
		let evidence = json!({"version":1,"l2_argument":{"attacker_source":"Remote request",
			"control":"Request length","sink":"Allocation",
			"reachable_path":"Handler calls allocator","trust_boundary":"Request to memory"},
			"material_locations":[{"role":"sink","file":"main.rs"}],
			"counterevidence":"Authentication","assumptions_gaps":"Defaults",
			"confidence":"medium"});
		let finding = json!({"finding_id":5,"reviewed_commit_sha":commit,"severity":"high",
			"title":"Unbounded allocation","description":"Requests allocate without a limit",
			"identity_family":"memory-safety","identity_anchor":"request allocation",
			"evidence":evidence});
		subject_lease("review_verify", ("finding", finding), hard_deadline_at, clone_url, commit)
	}

	#[tokio::test]
	async fn expired_and_cancelled_verifications_never_touch_the_repository() {
		let (_origin, url) = origin();
		let (base, requests) = server(500, String::new()).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, &cache.path().join("cache"));
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let commit = head(&url);
		let lease = verify_lease(1, &url, &commit);
		let error =
			prepare_verify(&runner, lease, &security, &CancellationToken::new()).await.unwrap_err();
		assert!(matches!(error, PrepareError::HardDeadline), "{error}");
		let cancel = CancellationToken::new();
		cancel.cancel();
		let lease = verify_lease(i64::MAX / 2, &url, &commit);
		let error = prepare_verify(&runner, lease, &security, &cancel).await.unwrap_err();
		assert!(matches!(error, PrepareError::Cancelled), "{error}");
		assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
		let cached = std::fs::read_dir(cache.path().join("cache")).map(|dir| dir.count());
		assert!(matches!(cached, Ok(0) | Err(_)), "repository cache was touched");
	}

	#[tokio::test]
	async fn only_a_verify_lease_prepares_a_verification() {
		let (_origin, url) = origin();
		let (base, requests) = server(500, String::new()).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, cache.path());
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let cancel = CancellationToken::new();
		let commit = head(&url);
		let lease = drilldown_lease(i64::MAX / 2, &url, &commit);
		let error = prepare_verify(&runner, lease, &security, &cancel).await.unwrap_err();
		assert!(matches!(error, PrepareError::UnexpectedSubject), "{error}");
		let lease = verify_lease(i64::MAX / 2, &url, &commit);
		let error = prepare_drilldown(&runner, lease, &security, &cancel).await.unwrap_err();
		assert!(matches!(error, PrepareError::UnexpectedSubject), "{error}");
		assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
	}

	#[tokio::test]
	async fn a_verify_pin_conflict_is_a_checkout_conflict() {
		let (_origin, url) = origin();
		let conflict =
			r#"{"protocol_version":4,"error":{"code":"checkout_conflict","detail":null}}"#;
		let (base, requests) = server(409, conflict.to_owned()).await;
		let cache = tempfile::tempdir().unwrap();
		let runner = runner(base, cache.path());
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let lease = verify_lease(i64::MAX / 2, &url, &head(&url));
		let error =
			prepare_verify(&runner, lease, &security, &CancellationToken::new()).await.unwrap_err();
		assert!(matches!(error, PrepareError::CheckoutConflict), "{error}");
		assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1, "only the pin was sent");
	}

	#[tokio::test]
	async fn a_verification_pins_the_generation_commit_then_reads_limits() {
		let (_origin, url) = origin();
		let commit = head(&url);
		let security = JobSecurity::new(Default::default(), vec![]).unwrap();
		let pinned = json!({"profile_version":2,"profile_digest":"c".repeat(64),
			"profile":{"purpose":"pinned profile"}});
		for (profile, version) in [(serde_json::Value::Null, 1), (pinned, 2)] {
			let pin = json!({"outcome":"prepared","protocol_version":4,
				"generation":{"generation_id":3,"commit_sha":commit},
				"profile":profile,"assignments":null,"successor":null});
			let (base, heads) = routed(pin.to_string(), limits()).await;
			let cache = tempfile::tempdir().unwrap();
			let runner = runner(base, cache.path());
			let lease = verify_lease(i64::MAX / 2, &url, &commit);
			let leased = crate::review::phase::limits(&lease.payload).cloned().unwrap();
			assert_eq!(leased.hard_deadline_at, i64::MAX / 2);
			let prepared =
				prepare_verify(&runner, lease, &security, &CancellationToken::new()).await.unwrap();
			assert_eq!(
				*heads.lock().unwrap(),
				["post /v1/jobs/1/pin-target http/1.1", "get /v1/jobs/1/limits http/1.1"]
			);
			assert_eq!(prepared.limits, leased);
			assert_eq!(prepared.commit.expose(), commit);
			assert_eq!(prepared.generation.commit_sha.expose(), commit);
			assert_eq!(i64::from(prepared.subject.finding_id), 5);
			assert_eq!((prepared.job_id, prepared.repo_id, prepared.campaign_id), (1, 1, 2));
			assert_eq!(prepared.attempt.get(), 2);
			assert_eq!(prepared.profile.profile_version.get(), version);
			assert_eq!(prepared.phase_limits.campaign_verification_remaining, 2);
			assert!(prepared.worktree.path().join("main.rs").is_file());

			let session = crate::review::session::VerifySession::from_prepared(
				&prepared,
				Arc::new(|| at(40)),
				CancellationToken::new(),
			);
			assert_eq!((session.phase().job_id(), session.finding_id()), (1, 5));
			assert_eq!(session.phase().phase_job().deadline, at(i64::MAX / 2));
			assert!(session.phase().limits().is_some());
			let far = i64::MAX / 2;
			assert_eq!(
				session.status_line(),
				format!(
					"[loupe status] submit_by: 60s left (at 100); hard deadline: {}s left (at {far})",
					far - 40
				)
			);
		}
	}
}
