//! DAO for the `jobs` table — including the atomic
//! `queued → leased` transition that backs `POST /v1/jobs/lease`.
//!
//! State strings match `loupe-core::JobState::as_str` /
//! `JobKind::as_str` exactly so callers can shuttle them through SQL
//! without having to define their own constants.

use std::sync::LazyLock;

use loupe_core::text::policy::{JobDiagnostic, RevisionText};
use loupe_core::text::BoundedText;
use loupe_core::{
	initial_job_state, FindingState, JobKind, JobState, JobTransition, StateTransitionError,
};
use loupe_provenance::{Db as DbSource, Source};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Transaction};

/// Lease lifetime in seconds. Worker must heartbeat or complete before
/// `lease_expires_at` or the reaper will reclaim the job.
pub const DEFAULT_LEASE_SECONDS: i64 = 600;

/// Cap on retry attempts. After this many leases-then-failures, the job
/// is moved to `failed` rather than back to `queued`.
pub const MAX_ATTEMPTS: u32 = 3;

pub const JOB_CANCELLED_BY_ADMIN_ERROR: &str = "cancelled by admin";
pub const LEASE_EXPIRED_AFTER_MAX_ATTEMPTS_ERROR: &str = "lease expired after max attempts";

// Numeric durable markers only: absent or unreadable evidence cannot downgrade
// canonical phase work to legacy recovery. Evaluated against `jobs`.
const PHASE_FINDING_TARGET_SQL: &str = "(
 EXISTS(SELECT 1 FROM finding_review_details d WHERE d.finding_id=jobs.target_finding_id)
 OR EXISTS(SELECT 1 FROM finding_verification_intents i WHERE i.finding_id=jobs.target_finding_id)
 OR EXISTS(SELECT 1 FROM findings f JOIN jobs p ON p.id=f.job_id WHERE f.id=jobs.target_finding_id AND p.campaign_id IS NOT NULL))";

pub(crate) fn targets_phase_finding(conn: &Connection, repo: i64, job: i64) -> crate::Result<bool> {
	Ok(conn.query_row(&format!("SELECT EXISTS(SELECT 1 FROM jobs WHERE id=?1 AND repo_id=?2 AND {PHASE_FINDING_TARGET_SQL})"), params![job,repo], |row| row.get(0))?)
}

/// Job kinds supported by this binary. Phase claims still require explicit
/// review capabilities and the transactional review admission owner.
pub const RUNTIME_KINDS: &[JobKind<DbSource>] =
	&[JobKind::Scan, JobKind::Survey, JobKind::Drilldown, JobKind::Verify];

/// Only these kinds may enter legacy enqueue, lease, or control paths.
pub const LEGACY_RUNTIME_KINDS: &[JobKind<DbSource>] = &[JobKind::Scan, JobKind::Verify];

fn legacy_kinds_sql() -> &'static str {
	static SQL: LazyLock<String> = LazyLock::new(|| {
		LEGACY_RUNTIME_KINDS
			.iter()
			.map(|kind| format!("'{}'", kind.as_str()))
			.collect::<Vec<_>>()
			.join(",")
	});
	&SQL
}

pub(crate) const JOB_COLUMNS: &str = "id, repo_id, kind, state, incremental, since_sha, head_sha,
        parent_job_id, target_finding_id, worker_id, lease_expires_at,
        attempts, enqueued_at, started_at, finished_at, error,
        campaign_id, generation_id, assigned_lead_id, continuation_of_job_id,
        scheduling_band, effective_priority, eligible_at, soft_deadline_at,
        hard_deadline_at, submit_by, token_budget, recipe, workflow_contract_version";

// debug-ok: content members delegate to redacted typed owners; other members are numeric identifiers or closed states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRow {
	pub id: i64,
	pub repo_id: i64,
	pub kind: JobKind<DbSource>,
	pub state: JobState,
	pub incremental: bool,
	pub since_sha: Option<BoundedText<RevisionText, DbSource>>,
	pub head_sha: Option<BoundedText<RevisionText, DbSource>>,
	pub parent_job_id: Option<i64>,
	pub target_finding_id: Option<i64>,
	pub worker_id: Option<i64>,
	pub lease_expires_at: Option<i64>,
	pub attempts: u32,
	pub enqueued_at: i64,
	pub started_at: Option<i64>,
	pub finished_at: Option<i64>,
	pub error: Option<BoundedText<JobDiagnostic, DbSource>>,
	pub campaign_id: Option<i64>,
	pub generation_id: Option<i64>,
	pub assigned_lead_id: Option<i64>,
	pub continuation_of_job_id: Option<i64>,
	pub scheduling_band: Option<crate::scheduler::Band>,
	pub effective_priority: Option<i64>,
	pub eligible_at: Option<i64>,
	pub soft_deadline_at: Option<i64>,
	pub hard_deadline_at: Option<i64>,
	pub submit_by: Option<i64>,
	pub token_budget: Option<u64>,
	pub recipe: Option<loupe_core::text::BoundedJson<loupe_core::text::policy::Payload, DbSource>>,
	pub workflow_contract_version: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct LeaseIdentity<'a> {
	pub job_id: i64,
	pub worker_id: i64,
	pub capability_hash: &'a [u8],
}
impl std::fmt::Debug for LeaseIdentity<'_> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("LeaseIdentity")
			.field("job_id", &self.job_id)
			.field("worker_id", &self.worker_id)
			.field("capability_hash", &"[redacted]")
			.finish()
	}
}

// debug-ok: content members delegate to redacted typed owners; other members are numeric identifiers or closed states.
#[derive(Debug, Clone, Copy)]
pub struct ActiveLease<'a> {
	pub identity: LeaseIdentity<'a>,
	pub now: i64,
}

/// Operator work input. Repository authority comes only from the scope.
pub struct QueuedJob<S: Source> {
	pub kind: JobKind<S>,
	pub incremental: bool,
	pub since_sha: Option<BoundedText<RevisionText, S>>,
	pub parent_job_id: Option<i64>,
	pub target_finding_id: Option<i64>,
}

pub fn get(scope: &crate::scope::RepoScope<'_>, id: i64) -> crate::Result<Option<JobRow>> {
	get_scoped_raw(scope.conn, scope.repo_id, id)
}
pub(crate) fn get_scoped_raw(
	conn: &Connection, repo: i64, id: i64,
) -> crate::Result<Option<JobRow>> {
	Ok(conn
		.query_row(
			&format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id=?1 AND repo_id=?2"),
			params![id, repo],
			row_to_job,
		)
		.optional()?)
}

pub fn enqueue<S: Source>(
	scope: &crate::scope::RepoScope<'_>, new: &QueuedJob<S>, now: i64,
) -> crate::Result<i64> {
	scope.require_operator()?;
	if let Some(parent) = new.parent_job_id
		&& get(scope, parent)?.is_none()
	{
		return Err(crate::Error::ScopeDenied);
	}
	if let Some(target) = new.target_finding_id
		&& crate::findings::get(scope, target)?.is_none()
	{
		return Err(crate::Error::ScopeDenied);
	}
	enqueue_raw(
		scope.conn,
		&NewJob {
			repo_id: scope.repo_id,
			kind: new.kind.clone(),
			incremental: new.incremental,
			since_sha: new.since_sha.clone(),
			parent_job_id: new.parent_job_id,
			target_finding_id: new.target_finding_id,
		},
		now,
	)
}

pub fn catalog<S: Source>(
	db: &crate::Db, _operator: &loupe_provenance::Ingress<loupe_provenance::Operator>,
	filter: &JobFilter<S>,
) -> crate::Result<Vec<JobRow>> {
	db.with_conn(|conn| Ok(list(conn, filter)?))
}

/// Preliminary authentication facts; authority is rechecked by the issuer.
pub fn active_lease_facts(
	db: &crate::Db, worker: i64, hash: &[u8], now: i64,
) -> crate::Result<Option<JobRow>> {
	db.with_conn(|conn| Ok(get_active_by_capability_hash(conn, worker, hash, now)?))
}

pub fn extend_lease(
	scope: &crate::scope::AssignmentScope<'_>, seconds: i64,
) -> crate::Result<Option<i64>> {
	heartbeat(
		scope.repo.conn,
		scope.job.id,
		scope.lease.identity.worker_id,
		scope.lease.now,
		seconds,
		scope.lease.identity.capability_hash,
	)
	.map_err(Into::into)
}

pub fn has_verdict(scope: &crate::scope::AssignmentScope<'_>) -> crate::Result<bool> {
	Ok(scope.repo.conn.query_row("SELECT EXISTS(SELECT 1 FROM finding_verifications v JOIN findings f ON f.id=v.finding_id WHERE v.job_id=?1 AND f.repo_id=?2)", params![scope.job.id,scope.repo.repo_id], |row| row.get(0))?)
}

// debug-ok: content members delegate to redacted typed owners; other members are numeric identifiers or closed states.
#[derive(Debug)]
pub(crate) struct NewJob<S: Source> {
	pub repo_id: i64,
	pub kind: JobKind<S>,
	pub incremental: bool,
	pub since_sha: Option<BoundedText<RevisionText, S>>,
	pub parent_job_id: Option<i64>,
	pub target_finding_id: Option<i64>,
}

impl<S: Source> Clone for NewJob<S> {
	fn clone(&self) -> Self {
		Self {
			repo_id: self.repo_id,
			kind: self.kind.clone(),
			incremental: self.incremental,
			since_sha: self.since_sha.clone(),
			parent_job_id: self.parent_job_id,
			target_finding_id: self.target_finding_id,
		}
	}
}

// debug-ok: content members delegate to redacted typed owners; other members are numeric identifiers or closed states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelOutcome {
	Cancelled(Box<JobRow>),
	NotFound,
	NotCancellable(JobState),
	UnsupportedKind,
}

// debug-ok: retry conflicts are composed only from fixed host phrases, integer IDs and closed job states; JobRow redacts content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryOutcome {
	Retried(Box<JobRow>),
	NotFound,
	Conflict(String),
	UnsupportedKind,
}

/// Insert a `queued` job, returning the new id.
pub(crate) fn enqueue_raw<S: Source>(
	conn: &Connection, new: &NewJob<S>, now: i64,
) -> crate::Result<i64> {
	// NewJob is also the public legacy input, so enforce this at runtime.
	// Match the enum, not its text: Unknown("scan") is still unknown.
	if !matches!(new.kind, JobKind::Scan | JobKind::Verify) {
		return Err(
			loupe_core::text::Error::new("job_kind", loupe_core::text::Rule::Identifier).into()
		);
	}
	let initial_state =
		initial_job_state(JobTransition::Enqueue).map_err(sql_state_transition_error)?;
	conn.execute(
		"INSERT INTO jobs
		   (repo_id, kind, state, incremental, since_sha,
		    parent_job_id, target_finding_id, enqueued_at)
		 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
		params![
			new.repo_id,
			new.kind.as_str(),
			initial_state.as_str(),
			new.incremental as i64,
			new.since_sha.as_ref().map(BoundedText::expose),
			new.parent_job_id,
			new.target_finding_id,
			now,
		],
	)?;
	Ok(conn.last_insert_rowid())
}

/// Extend a lease. Returns `Ok(None)` if the job isn't currently and
/// actively leased to `worker_id` (which means the caller's token is
/// stale and they should drop the work).
pub(crate) fn heartbeat(
	conn: &Connection, job_id: i64, worker_id: i64, now: i64, lease_seconds: i64,
	job_capability_hash: &[u8],
) -> rusqlite::Result<Option<i64>> {
	let lease_until = now + lease_seconds;
	let leased_state =
		JobState::Leased.apply(JobTransition::Heartbeat).map_err(sql_state_transition_error)?;
	let n = conn.execute(
		&format!(
			"UPDATE jobs
		   SET lease_expires_at = ?1
		 WHERE id = ?2 AND state = ?3 AND worker_id = ?4
		   AND job_capability_hash = ?5
		   AND lease_expires_at >= ?6
		   AND kind IN ({})",
			legacy_kinds_sql()
		),
		params![lease_until, job_id, leased_state.as_str(), worker_id, job_capability_hash, now],
	)?;
	Ok(if n > 0 { Some(lease_until) } else { None })
}

/// Mark a leased job as complete. Caller picks the new state
/// (`succeeded` or `failed`).
pub(crate) fn complete<RevisionS: Source, DiagnosticS: Source>(
	conn: &Connection, lease: LeaseIdentity<'_>, new_state: JobState,
	head_sha: Option<&BoundedText<RevisionText, RevisionS>>,
	error: Option<&BoundedText<JobDiagnostic, DiagnosticS>>, now: i64,
) -> rusqlite::Result<bool> {
	let transition = match new_state {
		JobState::Succeeded => JobTransition::CompleteSucceeded,
		JobState::Failed => JobTransition::CompleteFailed,
		other => {
			return Err(rusqlite::Error::InvalidParameterName(format!(
				"job completion target must be succeeded or failed, got {}",
				other.as_str()
			)));
		},
	};
	let target_state = JobState::Leased.apply(transition).map_err(sql_state_transition_error)?;
	let n = conn.execute(
		&format!(
			"UPDATE jobs
		   SET state = ?1,
		       head_sha = COALESCE(?2, head_sha),
		       error = ?3,
		       finished_at = ?4,
		       lease_expires_at = NULL,
		       job_capability_hash = NULL
		 WHERE id = ?5 AND state = ?6 AND worker_id = ?7
		   AND job_capability_hash = ?8
		   AND lease_expires_at >= ?9
		   AND kind IN ({})",
			legacy_kinds_sql()
		),
		params![
			target_state.as_str(),
			head_sha.map(BoundedText::expose),
			error.map(BoundedText::expose),
			now,
			lease.job_id,
			JobState::Leased.as_str(),
			lease.worker_id,
			lease.capability_hash,
			now,
		],
	)?;
	Ok(n > 0)
}

/// Cancel queued or leased work. Scan jobs may have inserted pending
/// findings while leased; remove those so a later scan retry is not
/// blocked by fingerprint deduplication.
pub(crate) fn cancel(
	conn: &mut Connection, job_id: i64, now: i64,
) -> rusqlite::Result<CancelOutcome> {
	let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
	let Some(row) = get_raw(&tx, job_id)? else { return Ok(CancelOutcome::NotFound) };
	if !LEGACY_RUNTIME_KINDS.contains(&row.kind) {
		return Ok(CancelOutcome::UnsupportedKind);
	}
	let target_state = match row.state.apply(JobTransition::Cancel) {
		Ok(state) => state,
		Err(_) => return Ok(CancelOutcome::NotCancellable(row.state)),
	};

	let updated = tx.execute(
		&format!(
			"UPDATE jobs
		   SET state = ?2,
		       worker_id = NULL,
		       lease_expires_at = NULL,
		       job_capability_hash = NULL,
		       finished_at = ?3,
		       error = ?4
		 WHERE id = ?1 AND repo_id=?5 AND state IN ('queued','leased') AND kind IN ({})",
			legacy_kinds_sql()
		),
		(job_id, target_state.as_str(), now, JOB_CANCELLED_BY_ADMIN_ERROR, row.repo_id),
	)?;
	if updated == 0 {
		let state = get_raw(&tx, job_id)?.map(|row| row.state).unwrap_or(JobState::Cancelled);
		return Ok(CancelOutcome::NotCancellable(state));
	}
	if row.kind == JobKind::Scan {
		tx.execute(
			"DELETE FROM findings WHERE job_id=?1 AND repo_id=?2 AND state='pending'",
			params![job_id, row.repo_id],
		)?;
	}
	let row = get_raw(&tx, job_id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
	tx.commit()?;
	Ok(CancelOutcome::Cancelled(Box::new(row)))
}

pub(crate) fn enqueue_verify_jobs_for_scan(
	conn: &Connection, repo_id: i64, scan_job_id: i64, now: i64,
) -> rusqlite::Result<usize> {
	let initial_state =
		initial_job_state(JobTransition::Enqueue).map_err(sql_state_transition_error)?;
	conn.execute(
		"INSERT INTO jobs
		   (repo_id, kind, state, incremental, parent_job_id,
		    target_finding_id, enqueued_at)
		 SELECT ?1, ?2, ?3, 0, ?4, id, ?5
		 FROM findings
		 WHERE job_id = ?4 AND repo_id=?1 AND state = ?6
		   AND EXISTS (SELECT 1 FROM jobs WHERE id = ?4 AND repo_id = ?1 AND kind = 'scan')",
		params![
			repo_id,
			JobKind::<DbSource>::Verify.as_str(),
			initial_state.as_str(),
			scan_job_id,
			now,
			FindingState::Validating.as_str(),
		],
	)
}

pub(crate) fn retry_failed(
	conn: &mut Connection, job_id: i64, now: i64, validating_deadline: i64,
) -> rusqlite::Result<RetryOutcome> {
	let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
	if tx.query_row(&format!("SELECT EXISTS(SELECT 1 FROM jobs WHERE id=?1 AND (campaign_id IS NOT NULL OR {PHASE_FINDING_TARGET_SQL}))"),[job_id],|r|r.get::<_,bool>(0))? {
		return Ok(RetryOutcome::Conflict("phase work requires typed recovery; legacy retry cannot reset its frozen attempt budget".into()));
	}
	let Some(row) = get_raw(&tx, job_id)? else { return Ok(RetryOutcome::NotFound) };
	if !LEGACY_RUNTIME_KINDS.contains(&row.kind) {
		return Ok(RetryOutcome::UnsupportedKind);
	}
	if row.state != JobState::Failed {
		return Ok(RetryOutcome::Conflict(format!("job {job_id} is {:?}, not failed", row.state)));
	}
	if row.kind == JobKind::Verify {
		let Some(finding_id) = row.target_finding_id else {
			return Ok(RetryOutcome::Conflict(format!(
				"verify job {job_id} has no target finding"
			)));
		};
		let Some(finding) = crate::findings::get_raw(&tx, finding_id)? else {
			return Ok(RetryOutcome::Conflict(format!(
				"verify job {job_id} target finding {finding_id} no longer exists"
			)));
		};
		if finding.repo_id != row.repo_id {
			return Ok(RetryOutcome::Conflict("verify target repository mismatch".into()));
		}
		match finding.state {
			FindingState::Validating => {},
			FindingState::Dismissed => {
				if !crate::findings::is_deadline_dismissed_without_terminal_verdict(
					&tx, finding_id,
				)? {
					return Ok(RetryOutcome::Conflict(format!(
						"verify job {job_id} target finding {finding_id} is dismissed by a terminal verdict"
					)));
				}
			},
			other => {
				return Ok(RetryOutcome::Conflict(format!(
					"verify job {job_id} target finding {finding_id} is {other}, not validating"
				)));
			},
		}
		// Schema v3 enforces one active verify job per finding with a partial
		// unique index, and legacy data may already hold a queued sibling.
		// Answer with the endpoint's usual conflict instead of letting the
		// requeue surface the index violation as an internal error.
		let active_verify: Option<i64> = tx
			.query_row(
				"SELECT id FROM jobs
				  WHERE kind = 'verify'
				    AND target_finding_id = ?1
				    AND state IN ('queued','leased')
				    AND id <> ?2
				  ORDER BY id LIMIT 1",
				params![finding_id, job_id],
				|r| r.get(0),
			)
			.optional()?;
		if let Some(active_verify) = active_verify {
			return Ok(RetryOutcome::Conflict(format!(
				"verify job {job_id} target finding {finding_id} already has active verify job {active_verify}"
			)));
		}
		if !crate::findings::retry_verification(&tx, row.repo_id, finding_id, validating_deadline)?
		{
			return Ok(RetryOutcome::Conflict(format!(
				"verify job {job_id} target finding {finding_id} changed before retry"
			)));
		}
	}

	let Some(row) = requeue_failed(&tx, row.repo_id, job_id, now)? else {
		return Ok(RetryOutcome::Conflict(format!("job {job_id} changed before retry")));
	};
	tx.commit()?;
	Ok(RetryOutcome::Retried(Box::new(row)))
}

pub(crate) fn requeue_failed(
	conn: &Connection, repo_id: i64, job_id: i64, now: i64,
) -> rusqlite::Result<Option<JobRow>> {
	let target_state =
		JobState::Failed.apply(JobTransition::Retry).map_err(sql_state_transition_error)?;
	let updated = conn.execute(
		&format!(
			"UPDATE jobs
		   SET state = ?1,
		       worker_id = NULL,
		       lease_expires_at = NULL,
		       job_capability_hash = NULL,
		       attempts = 0,
		       started_at = NULL,
		       finished_at = NULL,
		       error = NULL,
		       head_sha = NULL,
		       enqueued_at = ?2
		 WHERE id = ?3 AND state = ?4 AND repo_id=?5
		   AND kind IN ({})",
			legacy_kinds_sql()
		),
		(target_state.as_str(), now, job_id, JobState::Failed.as_str(), repo_id),
	)?;
	if updated == 0 {
		return Ok(None);
	}
	conn.query_row(
		&format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id=?1 AND repo_id=?2"),
		params![job_id, repo_id],
		row_to_job,
	)
	.optional()
}

pub(crate) fn get_raw(conn: &Connection, id: i64) -> rusqlite::Result<Option<JobRow>> {
	conn.query_row(
		&format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id = ?1"),
		params![id],
		row_to_job,
	)
	.optional()
}

/// Optional narrowing for job listings. `Default` means "everything, newest
/// first".
///
/// `states` is a set rather than a single value because the useful
/// grouping for an operator is "finished", which spans three states.
/// Asking for them together is one query against the shared connection
/// instead of three.
// debug-ok: content members delegate to redacted typed owners; other members are numeric identifiers or closed states.
#[derive(Debug)]
pub struct JobFilter<S: Source> {
	/// Empty means "any state".
	pub states: Vec<JobState>,
	pub kind: Option<JobKind<S>>,
	pub limit: Option<i64>,
}
impl<S: Source> Clone for JobFilter<S> {
	fn clone(&self) -> Self {
		Self { states: self.states.clone(), kind: self.kind.clone(), limit: self.limit }
	}
}
impl<S: Source> Default for JobFilter<S> {
	fn default() -> Self {
		Self { states: Vec::new(), kind: None, limit: None }
	}
}

/// Resolve an opaque capability to its one exact, live legacy lease.
/// Campaign verification shares the verify kind but never legacy authority.
pub(crate) fn get_active_by_capability_hash(
	conn: &Connection, worker_id: i64, job_capability_hash: &[u8], now: i64,
) -> rusqlite::Result<Option<JobRow>> {
	conn.query_row(
		&format!(
			"SELECT {JOB_COLUMNS} FROM jobs
			 WHERE worker_id = ?1
			   AND job_capability_hash = ?2
			   AND state = 'leased'
			   AND lease_expires_at IS NOT NULL
			   AND lease_expires_at >= ?3
			   AND campaign_id IS NULL
			   AND kind IN ({runtime})",
			runtime = legacy_kinds_sql(),
		),
		params![worker_id, job_capability_hash, now],
		row_to_job,
	)
	.optional()
}

/// Run a legacy mutation in one transaction tied to the exact lease the
/// caller previously authorized. Returning `None` means that legacy lease is
/// no longer active and the mutation was not run.
#[cfg(test)]
pub(crate) fn with_active_lease_transaction<T>(
	conn: &mut Connection, lease: ActiveLease<'_>,
	mutate: impl FnOnce(&Transaction<'_>, &JobRow) -> crate::Result<T>,
) -> crate::Result<Option<T>> {
	let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
	let Some(row) = get_active_by_capability_hash(
		&tx,
		lease.identity.worker_id,
		lease.identity.capability_hash,
		lease.now,
	)?
	else {
		return Ok(None);
	};
	if row.id != lease.identity.job_id {
		return Ok(None);
	}
	let value = mutate(&tx, &row)?;
	tx.commit()?;
	Ok(Some(value))
}

pub(crate) fn list<S: Source>(
	conn: &Connection, filter: &JobFilter<S>,
) -> rusqlite::Result<Vec<JobRow>> {
	let mut clauses: Vec<String> = Vec::new();
	let mut args: Vec<Value> = Vec::new();

	if !filter.states.is_empty() {
		let placeholders = vec!["?"; filter.states.len()].join(", ");
		clauses.push(format!("state IN ({placeholders})"));
		args.extend(filter.states.iter().map(|s| Value::Text(s.as_str().to_owned())));
	}
	if let Some(kind) = &filter.kind {
		clauses.push("kind = ?".to_owned());
		args.push(Value::Text(kind.as_str().to_owned()));
	}

	let where_sql = if clauses.is_empty() {
		String::new()
	} else {
		format!(" WHERE {}", clauses.join(" AND "))
	};
	let limit_sql = match filter.limit {
		Some(limit) => {
			args.push(Value::Integer(limit));
			" LIMIT ?"
		},
		None => "",
	};

	let sql = format!(
		"SELECT {JOB_COLUMNS}
		 FROM jobs{where_sql}
		 ORDER BY enqueued_at DESC, id DESC{limit_sql}"
	);

	let mut stmt = conn.prepare(&sql)?;
	let rows = stmt
		.query_map(params_from_iter(args), row_to_job)?
		.collect::<rusqlite::Result<Vec<_>>>()?;
	Ok(rows)
}

/// Count scan jobs for `repo_id` that are still queued or leased.
/// Used by the scheduler to avoid piling up duplicate scans for the
/// same repo.
pub(crate) fn count_active_scans_for_repo(
	conn: &Connection, repo_id: i64,
) -> rusqlite::Result<i64> {
	conn.query_row(
		"SELECT COUNT(*) FROM jobs
		 WHERE repo_id = ?1 AND kind = 'scan' AND state IN ('queued','leased')",
		params![repo_id],
		|r| r.get(0),
	)
}

/// Whether `worker_id` currently holds a non-expired lease for any job
/// on `repo_id`. Used by server-side prior-finding routes so a worker
/// can only search/read finding history for the repo it is actively
/// scanning or verifying.
#[cfg(test)]
pub(crate) fn worker_has_active_lease_for_repo(
	conn: &Connection, worker_id: i64, repo_id: i64, now: i64,
) -> rusqlite::Result<bool> {
	let found: i64 = conn.query_row(
		&format!(
			"SELECT EXISTS(
		     SELECT 1 FROM jobs
		     WHERE repo_id = ?1
		       AND worker_id = ?2
		       AND state = 'leased'
		       AND lease_expires_at IS NOT NULL
		       AND lease_expires_at >= ?3
		       AND kind IN ({})
		 )",
			legacy_kinds_sql()
		),
		params![repo_id, worker_id, now],
		|r| r.get(0),
	)?;
	Ok(found != 0)
}

/// Reap leases that have expired. For each, transitions back to
/// `queued` if `attempts < MAX_ATTEMPTS`, else `failed` with an error
/// message. Returns the number of rows affected.
pub(crate) fn reap_stale_leases(conn: &mut Connection, now: i64) -> crate::Result<usize> {
	// Legacy rows first, in their own transaction: their liveness must never
	// depend on the health of any campaign row.
	let legacy = crate::transaction::immediate(conn, |tx| reap_legacy(tx, now))?;
	let campaign_jobs = conn
		.prepare(
			"SELECT id,repo_id FROM jobs
			 WHERE campaign_id IS NOT NULL AND state = 'leased' AND lease_expires_at < ?1
			   AND kind IN ('survey','drilldown','verify')",
		)?
		.query_map([now], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?
		.collect::<rusqlite::Result<Vec<_>>>()?;
	let mut reaped = legacy;
	let mut first_error = None;
	for (id, repo) in campaign_jobs {
		match reap_campaign_selection(conn, id, repo, now) {
			Ok(count) => reaped += count,
			Err(error) => {
				if first_error.is_none() {
					first_error = Some(error);
				}
			},
		}
	}
	if let Some(error) = first_error {
		return Err(error);
	}
	Ok(reaped)
}

fn reap_campaign_selection(
	conn: &mut Connection, id: i64, repo: i64, now: i64,
) -> crate::Result<usize> {
	// One transaction per job so a single undecidable row (for example a
	// policy snapshot this binary cannot read) cannot stall the others.
	let outcome = crate::transaction::immediate(conn, |tx| {
		let eligible: bool = tx.query_row(
				"SELECT EXISTS(SELECT 1 FROM jobs WHERE id=?1 AND repo_id=?2 AND campaign_id IS NOT NULL AND state='leased' AND lease_expires_at<?3 AND kind IN ('survey','drilldown','verify'))",
				params![id,repo,now], |row| row.get(0))?;
		if !eligible {
			return Ok(false);
		}
		crate::scheduler::retry_or_fail(
			tx,
			id,
			now,
			crate::scheduler::FailureReason::<DbSource>::LeaseExpired,
		)?;
		Ok(true)
	});
	// Compatibility decisions belong to the lifecycle owner. Unexpected SQL
	// failures roll back this job and propagate to the outer continue loop.
	outcome.map(usize::from)
}

fn reap_legacy(conn: &Transaction<'_>, now: i64) -> crate::Result<usize> {
	let requeued_state =
		JobState::Leased.apply(JobTransition::ReapToQueued).map_err(sql_state_transition_error)?;
	let failed_state =
		JobState::Leased.apply(JobTransition::ReapToFailed).map_err(sql_state_transition_error)?;
	let incompatible = conn.execute(
		&format!(
			"UPDATE jobs SET state=?2,worker_id=NULL,lease_expires_at=NULL,
	 job_capability_hash=NULL,finished_at=?1,error=COALESCE(error,?3)
	 WHERE campaign_id IS NULL AND kind='verify' AND state='leased'
	 AND lease_expires_at<?1 AND {PHASE_FINDING_TARGET_SQL}"
		),
		params![now, failed_state.as_str(), "legacy verification cannot target phase findings"],
	)?;
	let failing_scan_jobs = {
		let mut stmt = conn.prepare(
			"SELECT id,repo_id FROM jobs
			 WHERE kind = 'scan'
			   AND campaign_id IS NULL
			   AND state = 'leased'
			   AND lease_expires_at < ?1
			   AND attempts >= ?2",
		)?;
		let rows = stmt.query_map(params![now, MAX_ATTEMPTS], |r| {
			Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
		})?;
		rows.collect::<rusqlite::Result<Vec<_>>>()?
	};
	let requeued = conn.execute(
		&format!(
			"UPDATE jobs
		   SET state = ?2,
		       worker_id = NULL,
		       lease_expires_at = NULL,
		       job_capability_hash = NULL,
		       started_at = NULL
		 WHERE state = 'leased'
		   AND lease_expires_at < ?1
		   AND attempts < ?3
		   AND campaign_id IS NULL
		   AND kind IN ({})",
			legacy_kinds_sql()
		),
		params![now, requeued_state.as_str(), MAX_ATTEMPTS],
	)?;
	let failed = conn.execute(
		&format!(
			"UPDATE jobs
		   SET state = ?3,
		       worker_id = NULL,
		       lease_expires_at = NULL,
		       job_capability_hash = NULL,
		       finished_at = ?1,
		       error = COALESCE(error, ?4)
		 WHERE state = 'leased'
		   AND lease_expires_at < ?1
		   AND attempts >= ?2
		   AND campaign_id IS NULL
		   AND kind IN ({})",
			legacy_kinds_sql()
		),
		params![now, MAX_ATTEMPTS, failed_state.as_str(), LEASE_EXPIRED_AFTER_MAX_ATTEMPTS_ERROR],
	)?;
	for (job_id, repo_id) in failing_scan_jobs {
		crate::findings::delete_pending_for_job(conn, repo_id, job_id)?;
	}
	Ok(incompatible + requeued + failed)
}

fn sql_state_transition_error(error: StateTransitionError) -> rusqlite::Error {
	rusqlite::Error::InvalidParameterName(error.to_string())
}

pub(crate) fn row_to_job(row: &rusqlite::Row) -> rusqlite::Result<JobRow> {
	let kind = crate::ingress::job_kind(row, 2)?;
	let state = crate::review::parsed(row, 3)?;
	Ok(JobRow {
		id: row.get(0)?,
		repo_id: row.get(1)?,
		kind,
		state,
		incremental: row.get::<_, i64>(4)? != 0,
		since_sha: crate::ingress::optional_revision(row, 5)?,
		head_sha: crate::ingress::optional_revision(row, 6)?,
		parent_job_id: row.get(7)?,
		target_finding_id: row.get(8)?,
		worker_id: row.get(9)?,
		lease_expires_at: row.get(10)?,
		attempts: row.get(11)?,
		enqueued_at: row.get(12)?,
		started_at: row.get(13)?,
		finished_at: row.get(14)?,
		error: crate::ingress::optional_diagnostic(row, 15)?,
		campaign_id: row.get(16)?,
		generation_id: row.get(17)?,
		assigned_lead_id: row.get(18)?,
		continuation_of_job_id: row.get(19)?,
		scheduling_band: crate::review::optional(row, 20)?,
		effective_priority: row.get(21)?,
		eligible_at: row.get(22)?,
		soft_deadline_at: row.get(23)?,
		hard_deadline_at: row.get(24)?,
		submit_by: row.get(25)?,
		token_budget: row.get(26)?,
		recipe: crate::ingress::optional_db_payload(row, 27)?,
		workflow_contract_version: row.get(28)?,
	})
}

pub(crate) fn validate_stored_kinds(conn: &Connection) -> crate::Result<()> {
	use crate::migrations::{MigrationFailure, MigrationReason, MigrationStage};
	crate::migrations::admission::scan(conn, "job_kinds", "kind,legacy", |_| {
		Ok::<_, rusqlite::Error>(())
	})?;
	for kind in ["scan", "verify", "survey", "drilldown"] {
		let exists: bool = conn.query_row(
			"SELECT EXISTS(SELECT 1 FROM job_kinds WHERE kind=?1)",
			[kind],
			|row| row.get(0),
		)?;
		if !exists {
			let mut failure = MigrationFailure::new(
				MigrationStage::Admission,
				MigrationReason::MissingRequiredJobKind,
			)
			.at("job_kinds", "kind", None);
			failure.field = Some(kind);
			return Err(failure.into());
		}
	}
	Ok(())
}

pub(crate) fn validate_stored_rows(conn: &Connection) -> crate::Result<()> {
	use crate::migrations::admission::relation;
	use crate::{ownership, Error, Ownership};
	let now = conn.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
	crate::migrations::admission::scan(conn, "jobs", JOB_COLUMNS, |row| -> crate::Result<()> {
		let job = row_to_job(row)?;
		if job.kind == JobKind::Scan && matches!(job.state, JobState::Queued | JobState::Leased) {
			scan_duration_ms(job.started_at, now)?;
		}
		// A queued claim increments attempts before decoding the leased row.
		if job.state == JobState::Queued && job.kind.is_known() && job.attempts == u32::MAX {
			return Err(crate::review::invalid_scalar(11).into());
		}
		// Terminal legacy verification history can outlive its target finding.
		if job.kind == JobKind::Verify && matches!(job.state, JobState::Queued | JobState::Leased) {
			relation(
				match job.target_finding_id {
					Some(id) => ownership::finding(conn, id, job.repo_id, Ownership::JobFinding),
					None => Err(Error::Ownership(Ownership::JobFinding)),
				},
				"jobs",
				"target_finding_id",
			)?;
		}
		if let Some(id) = job.generation_id {
			relation(
				ownership::generation(conn, job.repo_id, id, Ownership::JobGeneration),
				"jobs",
				"generation_id",
			)?;
		}
		if let Some(id) = job.assigned_lead_id {
			relation(
				match job.generation_id {
					Some(generation) => {
						ownership::lead_in_generation(conn, id, generation, Ownership::JobLead)
					},
					None => ownership::lead_in_repo(conn, id, job.repo_id, Ownership::JobLead),
				},
				"jobs",
				"assigned_lead_id",
			)?;
		}
		if let Some(id) = job.continuation_of_job_id {
			relation(
				ownership::require(
					conn,
					"SELECT repo_id FROM jobs WHERE id=?1 AND campaign_id IS ?2 AND kind=?3",
					params![id, job.campaign_id, job.kind.as_str()],
					crate::scope::Scope::repository(job.repo_id),
					Ownership::JobContinuation,
					ownership::repository_row,
				),
				"jobs",
				"continuation_of_job_id",
			)?;
		}
		// Campaign summaries consume kinds as JSON leaves, including registered
		// future kinds. Use the same projection instead of a closed kind list.
		if job.campaign_id.is_some() {
			crate::ingress::count_json_leaf(row, 2)?;
		}
		Ok(())
	})?;
	crate::migrations::admission::scan(conn, "jobs", "job_capability_hash", |_| {
		Ok::<_, rusqlite::Error>(())
	})
}

pub(crate) fn scan_duration_ms(started_at: Option<i64>, now: i64) -> rusqlite::Result<i64> {
	let Some(start) = started_at else { return Ok(0) };
	now.checked_sub(start)
		.and_then(|seconds| seconds.checked_mul(1000))
		.ok_or_else(|| crate::review::invalid_scalar(13))
}

#[cfg(test)]
mod tests {
	#[test]
	fn lease_debug_never_discloses_capability_hash() {
		let hash = [77; 32];
		let lease = super::ActiveLease {
			identity: super::LeaseIdentity { job_id: 12, worker_id: 34, capability_hash: &hash },
			now: 56,
		};
		let debug = format!("{lease:?}");
		assert!(!debug.contains("77, 77"), "lease Debug must redact capability bytes");
		assert!(debug.contains("12") && debug.contains("34"), "safe identifiers remain useful");
	}
	use std::sync::atomic::{AtomicU64, Ordering};

	use loupe_core::{Finding, ReportingDestination, Severity};

	use super::*;
	use crate::repos::{self, NewRepo};
	use crate::secrets::{self, SecretKind};
	use crate::workers::{self, WorkerKind};
	use crate::Db;

	static NEXT_TEST_CAPABILITY: AtomicU64 = AtomicU64::new(1);

	#[test]
	fn scope_safety_reaper_fallback_cannot_revoke_a_renewed_selection() {
		let db = crate::review_tests::fixture();
		db.with_conn(|conn| {
			conn.execute("UPDATE jobs SET state='leased',lease_expires_at=1000 WHERE id=101", [])?;
			assert_eq!(
				reap_campaign_selection(conn, 101, 1, 2)?,
				0,
				"fallback must recheck the selected lease after a renewal"
			);
			assert_eq!(get_raw(conn, 101)?.unwrap().state, JobState::Leased);
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn new_job_clone_needs_only_source_and_preserves_all_fields() {
		fn cloned<S: Source>(value: &NewJob<S>) -> NewJob<S> {
			value.clone()
		}

		let original = NewJob {
			repo_id: 7,
			kind: JobKind::Unknown(crate::test_support::text("future-job").unwrap()),
			incremental: true,
			since_sha: Some(crate::test_support::text("base-revision").unwrap()),
			parent_job_id: Some(11),
			target_finding_id: Some(13),
		};
		let copy = cloned(&original);
		assert_eq!(copy.repo_id, original.repo_id);
		assert_eq!(copy.kind, original.kind);
		assert_eq!(copy.incremental, original.incremental);
		assert_eq!(copy.since_sha, original.since_sha);
		assert_eq!(copy.parent_job_id, original.parent_job_id);
		assert_eq!(copy.target_finding_id, original.target_finding_id);
	}

	#[test]
	fn job_filter_clone_needs_only_source_and_preserves_all_fields() {
		fn cloned<S: Source>(value: &JobFilter<S>) -> JobFilter<S> {
			value.clone()
		}

		let original = JobFilter {
			states: vec![JobState::Failed, JobState::Succeeded],
			kind: Some(JobKind::Unknown(crate::test_support::text("future-filter").unwrap())),
			limit: Some(17),
		};
		let copy = cloned(&original);
		assert_eq!(copy.states, original.states);
		assert_eq!(copy.kind, original.kind);
		assert_eq!(copy.limit, original.limit);
	}

	fn lease(
		conn: &mut Connection, worker_id: i64, accepts_verify: bool, now: i64, lease_seconds: i64,
	) -> crate::Result<Option<JobRow>> {
		let mut hash = [0u8; 32];
		hash[..8]
			.copy_from_slice(&NEXT_TEST_CAPABILITY.fetch_add(1, Ordering::Relaxed).to_le_bytes());
		let kinds = if accepts_verify {
			vec![JobKind::<loupe_provenance::Db>::Scan, JobKind::<loupe_provenance::Db>::Verify]
		} else {
			vec![JobKind::<loupe_provenance::Db>::Scan]
		};
		crate::transaction::immediate(conn, |tx| {
			crate::scheduler::claim_raw(
				tx,
				&crate::scheduler::ClaimRequest {
					worker_id,
					kinds: &kinds,
					now,
					capability_hash: &hash,
					legacy_lease_seconds: lease_seconds,
					policy: &crate::scheduler::ClaimPolicy::default(),
				},
			)
			.map(|claimed| claimed.map(|c| c.job))
		})
	}

	fn active_capability_hash(conn: &Connection, job_id: i64) -> rusqlite::Result<Vec<u8>> {
		conn.query_row("SELECT job_capability_hash FROM jobs WHERE id = ?1", [job_id], |row| {
			row.get(0)
		})
	}

	fn heartbeat(
		conn: &Connection, job_id: i64, worker_id: i64, now: i64, lease_seconds: i64,
	) -> rusqlite::Result<Option<i64>> {
		let hash = active_capability_hash(conn, job_id)?;
		super::heartbeat(conn, job_id, worker_id, now, lease_seconds, &hash)
	}

	fn complete(
		conn: &Connection, job_id: i64, worker_id: i64, new_state: JobState,
		head_sha: Option<&str>, error: Option<&str>, now: i64,
	) -> rusqlite::Result<bool> {
		let hash = active_capability_hash(conn, job_id)?;
		let head_sha = head_sha.map(|raw| crate::test_support::text(raw).unwrap());
		let error = error.map(|raw| crate::test_support::text(raw).unwrap());
		super::complete::<loupe_provenance::Agent, loupe_provenance::Agent>(
			conn,
			LeaseIdentity { job_id, worker_id, capability_hash: &hash },
			new_state,
			head_sha.as_ref(),
			error.as_ref(),
			now,
		)
	}

	fn db_with_repo_and_worker() -> (Db, i64, i64) {
		let db = Db::open_in_memory(&crate::secrets::MasterKey::for_tests()).unwrap();
		let secret_id =
			db.with_conn(|c| Ok(secrets::insert(c, SecretKind::GithubPat, "p", b"x", 0)?)).unwrap();
		let repo_id = db
			.with_conn(|c| {
				Ok(repos::insert(
					c,
					&NewRepo {
						clone_url: crate::test_support::db_text("https://github.com/a/b.git")
							.unwrap(),
						host: crate::test_support::db_text("github.com").unwrap(),
						owner: crate::test_support::db_text("a").unwrap(),
						repo: crate::test_support::db_text("b").unwrap(),
						default_branch: None,
						scan_interval_seconds: None,
						scanner_config: crate::test_support::scanner(serde_json::Value::Null),
						reporting: ReportingDestination::GithubIssue {
							target_owner: crate::test_support::db_text("a").unwrap(),
							target_repo: crate::test_support::db_text("t").unwrap(),
							pat_secret_id: Some(secret_id),
						},
						verification_enabled: false,
						require_approval: None,
						fresh_review_interval_seconds: None,
					},
					0,
				)?)
			})
			.unwrap();
		let worker_id = db
			.with_conn(|c| {
				Ok(workers::insert(
					c,
					&crate::test_support::text("w1").unwrap(),
					WorkerKind::Worker,
					&[1u8; 32],
					0,
				)?)
			})
			.unwrap();
		(db, repo_id, worker_id)
	}

	fn enqueue_job(db: &Db, repo_id: i64, kind: JobKind<loupe_provenance::Db>, at: i64) -> i64 {
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				at,
			)
		})
		.unwrap()
	}

	fn listed(
		db: &Db, filter: &JobFilter<loupe_provenance::Db>,
	) -> Vec<(i64, JobState, JobKind<loupe_provenance::Db>)> {
		db.with_conn(|c| Ok(list(c, filter)?))
			.unwrap()
			.into_iter()
			.map(|r| (r.id, r.state, r.kind))
			.collect()
	}

	#[test]
	fn future_kind_is_readable_without_breaking_other_jobs() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		enqueue_job(&db, repo_id, JobKind::<loupe_provenance::Db>::Scan, 1);
		db.with_conn(|c| {
			c.execute("INSERT INTO job_kinds VALUES ('future', 0)", [])?;
			c.execute("INSERT INTO jobs (repo_id, kind, state, enqueued_at) VALUES (?1, 'future', 'queued', 2)", [repo_id])?;
			let rows = list(c, &JobFilter::<loupe_provenance::Db>::default());
			assert!(rows.is_ok(), "one future kind must not break listing: {rows:?}");
			let rows = rows.unwrap();
			assert_eq!(rows.len(), 2);
			assert_eq!(rows[0].kind.as_str(), "future");
			assert_eq!(get_raw(c, rows[0].id)?.unwrap(), rows[0]);
			assert_eq!(rows[1].kind, JobKind::<loupe_provenance::Db>::Scan);
			assert_eq!(lease(c, worker_id, true, 10, 100)?.unwrap().kind, JobKind::<loupe_provenance::Db>::Scan);
			assert!(lease(c, worker_id, true, 10, 100)?.is_none());
			Ok(())
		}).unwrap();
	}

	#[test]
	fn enqueue_rejects_unknown_even_when_it_wraps_a_known_spelling() {
		let (db, repo_id, _) = db_with_repo_and_worker();
		db.with_conn(|c| {
			for raw in ["future", "scan", "verify", "survey", "drilldown"] {
				let new = NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Unknown(
						crate::test_support::db_text(raw).unwrap(),
					),
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				};
				let result = enqueue_raw(c, &new, 0);
				assert!(
					matches!(result, Err(crate::Error::Validation(_))),
					"unsupported kinds are validation errors"
				);
			}
			assert!(list(c, &JobFilter::<loupe_provenance::Db>::default())?.is_empty());
			Ok(())
		})
		.unwrap();
	}

	fn future_leased_fixture() -> (Db, i64, i64, i64) {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let id = db.with_conn(|c| {
			c.execute("INSERT INTO job_kinds VALUES ('future', 0)", [])?;
			c.execute("INSERT INTO jobs (repo_id, kind, state, worker_id, job_capability_hash, lease_expires_at, attempts, enqueued_at)
			VALUES (?1, 'future', 'leased', ?2, zeroblob(32), 100, 1, 0)", params![repo_id, worker_id])?;
			Ok(c.last_insert_rowid())
		}).unwrap();
		(db, repo_id, worker_id, id)
	}

	#[test]
	fn unsupported_phase_kinds_do_not_authorize_or_cancel() {
		for kind in ["survey", "drilldown"] {
			let (db, repo, worker, id) = future_leased_fixture();
			db.with_conn(|c| {
				c.execute("UPDATE jobs SET kind = ?1 WHERE id = ?2", params![kind, id])?;
				assert!(
					get_active_by_capability_hash(c, worker, &[0; 32], 10)?.is_none(),
					"unsupported phase must not authorize a persisted capability"
				);
				assert!(!worker_has_active_lease_for_repo(c, worker, repo, 10)?);
				assert!(
					!matches!(cancel(c, id, 10)?, CancelOutcome::Cancelled(_)),
					"unsupported phase must not be cancelled with legacy semantics"
				);
				assert_eq!(get_raw(c, id)?.unwrap().state, JobState::Leased);
				c.execute("UPDATE jobs SET state = 'failed' WHERE id = ?1", [id])?;
				assert!(matches!(retry_failed(c, id, 10, 100)?, RetryOutcome::UnsupportedKind));
				assert_eq!(get_raw(c, id)?.unwrap().state, JobState::Failed);
				Ok(())
			})
			.unwrap();
		}
	}

	#[test]
	fn unsupported_phase_kinds_cannot_be_enqueued() {
		let (db, repo_id, _) = db_with_repo_and_worker();
		db.with_conn(|c| {
			for kind in [
				JobKind::<loupe_provenance::Db>::Survey,
				JobKind::<loupe_provenance::Db>::Drilldown,
			] {
				let new = NewJob {
					repo_id,
					kind,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				};
				assert!(
					enqueue_raw(c, &new, 0).is_err(),
					"known but unsupported kinds must not enter the legacy runtime"
				);
			}
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn unsupported_parent_cannot_fan_out_verification_work() {
		let (db, repo, _, id) = future_leased_fixture();
		db.with_conn(|c| {
			c.execute("INSERT INTO findings (repo_id, job_id, scanner_id, severity, title, description, fingerprint, state, created_at)
			VALUES (?1, ?2, 'llm', 'high', 'title', 'description', 'fingerprint', 'validating', 0)", params![repo, id])?;
			assert_eq!(enqueue_verify_jobs_for_scan(c, repo, id, 10)?, 0, "unsupported parent must not spawn verify jobs");
			Ok(())
		}).unwrap();
	}

	#[test]
	fn future_kind_heartbeat_cannot_extend_a_persisted_lease() {
		let (db, _, worker, id) = future_leased_fixture();
		db.with_conn(|c| {
			assert_eq!(
				super::heartbeat(c, id, worker, 10, 200, &[0; 32])?,
				None,
				"future-kind leases must not be heartbeated"
			);
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn future_kind_cannot_authorize_a_capability_or_callback() {
		let (db, repo, worker, id) = future_leased_fixture();
		db.with_conn(|c| {
			let resolved = get_active_by_capability_hash(c, worker, &[0; 32], 10);
			assert!(
				matches!(resolved, Ok(None)),
				"future capability must fail closed without a decode error: {resolved:?}"
			);
			let ran = std::cell::Cell::new(false);
			let outcome = with_active_lease_transaction(
				c,
				ActiveLease {
					identity: LeaseIdentity {
						job_id: id,
						worker_id: worker,
						capability_hash: &[0; 32],
					},
					now: 10,
				},
				|_, _| {
					ran.set(true);
					Ok(())
				},
			)?;
			assert!(outcome.is_none());
			assert!(!ran.get());
			assert!(!worker_has_active_lease_for_repo(c, worker, repo, 10)?);
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn future_kind_admin_operations_are_conflicts_without_mutation() {
		let (db, _, _, id) = future_leased_fixture();
		db.with_conn(|c| {
			for state in ["queued", "leased", "failed", "succeeded", "cancelled"] {
				c.execute("UPDATE jobs SET state = ?1 WHERE id = ?2", params![state, id])?;
				let cancelled = cancel(c, id, 10);
				assert!(
					cancelled.is_ok(),
					"unknown cancellation must be a classified outcome, not a decode error"
				);
				assert!(!matches!(cancelled.unwrap(), CancelOutcome::Cancelled(_)));
				assert!(matches!(retry_failed(c, id, 10, 100)?, RetryOutcome::UnsupportedKind));
				let after: String =
					c.query_row("SELECT state FROM jobs WHERE id = ?1", [id], |r| r.get(0))?;
				assert_eq!(after, state);
			}
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn future_kind_completion_cannot_transition_a_persisted_lease() {
		let (db, _, worker, id) = future_leased_fixture();
		db.with_conn(|c| {
			assert!(
				!super::complete::<loupe_provenance::Agent, loupe_provenance::Agent>(
					c,
					LeaseIdentity { job_id: id, worker_id: worker, capability_hash: &[0; 32] },
					JobState::Succeeded,
					None,
					None,
					10
				)?,
				"future-kind leases must not be completed"
			);
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn future_kind_reaper_leaves_both_expiry_outcomes_untouched() {
		let (db, repo, _, id) = future_leased_fixture();
		db.with_conn(|c| {
			c.execute(
				"INSERT INTO jobs (repo_id, kind, state, lease_expires_at, attempts, enqueued_at)
			VALUES (?1, 'future', 'leased', 100, ?2, 0)",
				params![repo, MAX_ATTEMPTS],
			)?;
			for kind in ["scan", "verify"] {
				for attempts in [1, MAX_ATTEMPTS] {
					c.execute("INSERT INTO jobs (repo_id, kind, state, lease_expires_at, attempts, enqueued_at)
					VALUES (?1, ?2, 'leased', 100, ?3, 0)", params![repo, kind, attempts])?;
				}
			}
			assert_eq!(reap_stale_leases(c, 101)?, 4, "only scan/verify leases may be reaped");
			let state: String =
				c.query_row("SELECT state FROM jobs WHERE id = ?1", [id], |r| r.get(0))?;
			assert_eq!(state, "leased");
			assert_eq!(
				c.query_row(
					"SELECT COUNT(*) FROM jobs WHERE kind = 'future' AND state = 'leased'",
					[],
					|r| r.get::<_, i64>(0)
				)?,
				2
			);
			for state in ["queued", "failed"] {
				assert_eq!(
					c.query_row(
						"SELECT COUNT(*) FROM jobs WHERE kind IN ('scan','verify') AND state = ?1",
						[state],
						|r| r.get::<_, i64>(0)
					)?,
					2
				);
			}
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn future_kind_requeue_cannot_mutate_before_decoding() {
		let (db, repo, _, id) = future_leased_fixture();
		db.with_conn(|c| {
			c.execute("UPDATE jobs SET state = 'failed' WHERE id = ?1", [id])?;
			let outcome = requeue_failed(c, repo, id, 10);
			let state: String =
				c.query_row("SELECT state FROM jobs WHERE id = ?1", [id], |r| r.get(0))?;
			assert_eq!(
				state, "failed",
				"unknown jobs must remain untouched even when a returned row cannot decode"
			);
			assert!(outcome?.is_none());
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn list_filters_by_state_and_kind() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let queued_scan = enqueue_job(&db, repo_id, JobKind::<loupe_provenance::Db>::Scan, 100);
		let queued_verify = enqueue_job(&db, repo_id, JobKind::<loupe_provenance::Db>::Verify, 200);
		let leased_scan = enqueue_job(&db, repo_id, JobKind::<loupe_provenance::Db>::Scan, 300);

		// Verify jobs are leased first, so ask twice to move the scan too.
		for _ in 0..2 {
			db.with_conn(|c| lease(c, worker_id, true, 400, DEFAULT_LEASE_SECONDS)).unwrap();
		}
		// Of the three, the verify job and the *oldest* scan got leased.
		let all = listed(&db, &JobFilter::<loupe_provenance::Db>::default());
		assert_eq!(all.len(), 3, "default filter returns everything: {all:?}");

		let queued =
			listed(&db, &JobFilter { states: vec![JobState::Queued], ..Default::default() });
		assert_eq!(
			queued,
			vec![(leased_scan, JobState::Queued, JobKind::<loupe_provenance::Db>::Scan)]
		);

		let leased =
			listed(&db, &JobFilter { states: vec![JobState::Leased], ..Default::default() });
		assert_eq!(leased.len(), 2, "two jobs were leased: {leased:?}");
		assert!(leased.iter().all(|(_, s, _)| *s == JobState::Leased));

		let verify = listed(
			&db,
			&JobFilter {
				kind: Some(JobKind::<loupe_provenance::Db>::Verify),
				..Default::default()
			},
		);
		assert_eq!(
			verify,
			vec![(queued_verify, JobState::Leased, JobKind::<loupe_provenance::Db>::Verify)]
		);

		// state and kind compose as AND.
		let leased_scans = listed(
			&db,
			&JobFilter {
				states: vec![JobState::Leased],
				kind: Some(JobKind::<loupe_provenance::Db>::Scan),
				limit: None,
			},
		);
		assert_eq!(
			leased_scans,
			vec![(queued_scan, JobState::Leased, JobKind::<loupe_provenance::Db>::Scan)]
		);
	}

	#[test]
	fn list_accepts_a_set_of_states() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let to_succeed = enqueue_job(&db, repo_id, JobKind::<loupe_provenance::Db>::Scan, 100);
		let to_fail = enqueue_job(&db, repo_id, JobKind::<loupe_provenance::Db>::Scan, 200);
		let stays_queued = enqueue_job(&db, repo_id, JobKind::<loupe_provenance::Db>::Scan, 300);

		for (job_id, outcome) in [(to_succeed, JobState::Succeeded), (to_fail, JobState::Failed)] {
			db.with_conn(|c| lease(c, worker_id, false, 400, DEFAULT_LEASE_SECONDS))
				.unwrap()
				.expect("a queued job to lease");
			db.with_conn(|c| Ok(complete(c, job_id, worker_id, outcome, Some("sha"), None, 500)?))
				.unwrap();
		}

		// "Finished" spans three states; one query must cover them all.
		let finished = listed(
			&db,
			&JobFilter {
				states: vec![JobState::Succeeded, JobState::Failed, JobState::Cancelled],
				..Default::default()
			},
		);
		let mut finished_ids: Vec<i64> = finished.iter().map(|(id, _, _)| *id).collect();
		finished_ids.sort_unstable();
		assert_eq!(finished_ids, vec![to_succeed, to_fail]);
		assert!(
			!finished_ids.contains(&stays_queued),
			"a queued job must not appear in the finished set"
		);
	}

	#[test]
	fn list_applies_limit_alongside_filters() {
		let (db, repo_id, _worker_id) = db_with_repo_and_worker();
		for at in [100, 200, 300] {
			enqueue_job(&db, repo_id, JobKind::<loupe_provenance::Db>::Scan, at);
		}
		let limited =
			listed(&db, &JobFilter { states: vec![JobState::Queued], kind: None, limit: Some(2) });
		assert_eq!(limited.len(), 2, "limit must apply on top of the filter");
	}

	#[test]
	fn enqueue_then_lease_transitions_to_leased() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let job_id = db
			.with_conn(|c| {
				enqueue_raw(
					c,
					&NewJob {
						repo_id,
						kind: JobKind::<loupe_provenance::Db>::Scan,
						incremental: false,
						since_sha: None,
						parent_job_id: None,
						target_finding_id: None,
					},
					100,
				)
			})
			.unwrap();

		let leased = db
			.with_conn(|c| lease(c, worker_id, false, 200, DEFAULT_LEASE_SECONDS))
			.unwrap()
			.expect("lease should produce a job");
		assert_eq!(leased.id, job_id);
		assert_eq!(leased.state, JobState::Leased);
		assert_eq!(leased.attempts, 1);
		assert_eq!(leased.worker_id, Some(worker_id));
		assert!(leased.lease_expires_at.unwrap() > 200);
	}

	#[test]
	fn lease_is_atomic_across_concurrent_callers() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				100,
			)
		})
		.unwrap();

		let first =
			db.with_conn(|c| lease(c, worker_id, false, 200, DEFAULT_LEASE_SECONDS)).unwrap();
		let second =
			db.with_conn(|c| lease(c, worker_id, false, 201, DEFAULT_LEASE_SECONDS)).unwrap();
		assert!(first.is_some(), "first lease must succeed");
		assert!(second.is_none(), "second lease must see an empty queue");
	}

	#[test]
	fn verify_jobs_skip_workers_that_do_not_accept_verify() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		// One scan job and one verify job, scan first.
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				100,
			)
		})
		.unwrap();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Verify,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: Some(42),
				},
				101,
			)
		})
		.unwrap();

		// Worker that does NOT accept verify: leases scan, then sees
		// the queue as empty (verify is gated).
		let first = db.with_conn(|c| lease(c, worker_id, false, 200, 60)).unwrap();
		assert!(matches!(
			first.as_ref().map(|r| &r.kind),
			Some(JobKind::<loupe_provenance::Db>::Scan)
		));
		let second = db.with_conn(|c| lease(c, worker_id, false, 201, 60)).unwrap();
		assert!(second.is_none(), "verify job must be invisible to non-verify workers");

		// A verify-capable worker DOES pick it up.
		let third = db.with_conn(|c| lease(c, worker_id, true, 202, 60)).unwrap();
		assert!(matches!(
			third.as_ref().map(|r| &r.kind),
			Some(JobKind::<loupe_provenance::Db>::Verify)
		));
	}

	#[test]
	fn verify_capable_workers_prioritize_verify_jobs() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let scan_id = db
			.with_conn(|c| {
				enqueue_raw(
					c,
					&NewJob {
						repo_id,
						kind: JobKind::<loupe_provenance::Db>::Scan,
						incremental: false,
						since_sha: None,
						parent_job_id: None,
						target_finding_id: None,
					},
					100,
				)
			})
			.unwrap();
		let verify_id = db
			.with_conn(|c| {
				enqueue_raw(
					c,
					&NewJob {
						repo_id,
						kind: JobKind::<loupe_provenance::Db>::Verify,
						incremental: false,
						since_sha: None,
						parent_job_id: Some(scan_id),
						target_finding_id: Some(42),
					},
					200,
				)
			})
			.unwrap();

		let first = db.with_conn(|c| lease(c, worker_id, true, 300, 60)).unwrap();
		assert_eq!(first.as_ref().map(|r| r.id), Some(verify_id));
		assert!(matches!(
			first.as_ref().map(|r| &r.kind),
			Some(JobKind::<loupe_provenance::Db>::Verify)
		));

		let second = db.with_conn(|c| lease(c, worker_id, true, 301, 60)).unwrap();
		assert_eq!(second.as_ref().map(|r| r.id), Some(scan_id));
		assert!(matches!(
			second.as_ref().map(|r| &r.kind),
			Some(JobKind::<loupe_provenance::Db>::Scan)
		));
	}

	#[test]
	fn empty_queue_returns_none() {
		let (db, _, worker_id) = db_with_repo_and_worker();
		let r = db.with_conn(|c| lease(c, worker_id, false, 100, DEFAULT_LEASE_SECONDS)).unwrap();
		assert!(r.is_none());
	}

	#[test]
	fn heartbeat_extends_lease() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)
		})
		.unwrap();
		let leased = db.with_conn(|c| lease(c, worker_id, false, 100, 60)).unwrap().unwrap();
		let new_until = db.with_conn(|c| Ok(heartbeat(c, leased.id, worker_id, 150, 60)?)).unwrap();
		assert_eq!(new_until, Some(210));
	}

	#[test]
	fn heartbeat_cannot_revive_an_expired_lease() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)
		})
		.unwrap();
		let leased = db.with_conn(|c| lease(c, worker_id, false, 100, 60)).unwrap().unwrap();

		let new_until = db.with_conn(|c| Ok(heartbeat(c, leased.id, worker_id, 161, 60)?)).unwrap();

		assert_eq!(new_until, None, "an expired lease must not be renewable");
		let row = db.with_conn(|c| Ok(get_raw(c, leased.id)?)).unwrap().unwrap();
		assert_eq!(
			row.lease_expires_at,
			Some(160),
			"a rejected heartbeat must not extend the lease"
		);
	}

	#[test]
	fn heartbeat_from_wrong_worker_is_rejected() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)
		})
		.unwrap();
		let leased = db.with_conn(|c| lease(c, worker_id, false, 100, 60)).unwrap().unwrap();
		let other_worker_id = db
			.with_conn(|c| {
				Ok(workers::insert(
					c,
					&crate::test_support::text("w2").unwrap(),
					WorkerKind::Worker,
					&[2u8; 32],
					0,
				)?)
			})
			.unwrap();
		let res = db.with_conn(|c| Ok(heartbeat(c, leased.id, other_worker_id, 150, 60)?)).unwrap();
		assert_eq!(res, None, "stranger heartbeat must not extend the lease");
	}

	#[test]
	fn active_capability_and_transaction_include_exact_expiry() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|conn| {
			let job_id = enqueue_raw(
				conn,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)?;
			let leased = lease(conn, worker_id, false, 100, 60)?.unwrap();
			assert_eq!(leased.id, job_id);
			let hash = active_capability_hash(conn, job_id)?;
			let identity = LeaseIdentity { job_id, worker_id, capability_hash: &hash };
			let other_worker = workers::insert(
				conn,
				&crate::test_support::text("other").unwrap(),
				WorkerKind::Worker,
				&[91; 32],
				0,
			)?;
			let mut wrong_hash = hash.clone();
			wrong_hash[0] ^= 1;
			assert!(
				get_active_by_capability_hash(conn, other_worker, &hash, 160)?.is_none(),
				"correct capability cannot authorize another worker"
			);
			assert!(
				get_active_by_capability_hash(conn, worker_id, &wrong_hash, 160)?.is_none(),
				"correct worker cannot authorize another capability"
			);
			assert_eq!(
				get_active_by_capability_hash(conn, worker_id, &hash, 160)?.map(|job| job.id),
				Some(job_id),
				"the exact expiry instant remains authorized"
			);
			assert!(
				get_active_by_capability_hash(conn, worker_id, &hash, 161)?.is_none(),
				"one tick after expiry is unauthorized"
			);
			let calls = std::cell::Cell::new(0);
			let mutate = |_: &Transaction<'_>, row: &JobRow| {
				calls.set(calls.get() + 1);
				Ok(row.id)
			};
			assert_eq!(
				with_active_lease_transaction(conn, ActiveLease { identity, now: 160 }, mutate)?,
				Some(job_id)
			);
			assert_eq!(
				with_active_lease_transaction(conn, ActiveLease { identity, now: 161 }, mutate)?,
				None
			);
			assert_eq!(calls.get(), 1, "expired authorization must never enter the mutation");
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn active_lease_lookup_is_worker_repo_and_expiry_scoped() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let job_id = db
			.with_conn(|c| {
				enqueue_raw(
					c,
					&NewJob {
						repo_id,
						kind: JobKind::<loupe_provenance::Db>::Scan,
						incremental: false,
						since_sha: None,
						parent_job_id: None,
						target_finding_id: None,
					},
					100,
				)
			})
			.unwrap();
		let leased = db.with_conn(|c| lease(c, worker_id, false, 200, 60)).unwrap();
		assert_eq!(leased.as_ref().map(|j| j.id), Some(job_id));

		let other_worker_id = db
			.with_conn(|c| {
				Ok(workers::insert(
					c,
					&crate::test_support::text("w3").unwrap(),
					WorkerKind::Worker,
					&[9u8; 32],
					100,
				)?)
			})
			.unwrap();
		assert!(db
			.with_conn(|c| Ok(worker_has_active_lease_for_repo(c, worker_id, repo_id, 250)?))
			.unwrap());
		assert!(!db
			.with_conn(|c| Ok(worker_has_active_lease_for_repo(c, other_worker_id, repo_id, 250)?))
			.unwrap());
		assert!(!db
			.with_conn(|c| Ok(worker_has_active_lease_for_repo(c, worker_id, repo_id + 1, 250)?))
			.unwrap());
		assert!(!db
			.with_conn(|c| Ok(worker_has_active_lease_for_repo(c, worker_id, repo_id, 261)?))
			.unwrap());
	}

	#[test]
	fn active_lease_transaction_rejects_an_invalidated_capability() {
		use std::cell::Cell;

		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let job_id = db
			.with_conn(|c| {
				enqueue_raw(
					c,
					&NewJob {
						repo_id,
						kind: JobKind::<loupe_provenance::Db>::Scan,
						incremental: false,
						since_sha: None,
						parent_job_id: None,
						target_finding_id: None,
					},
					100,
				)
			})
			.unwrap();
		db.with_conn(|c| lease(c, worker_id, false, 200, 60))
			.unwrap()
			.expect("job should be leased");
		let capability_hash = db.with_conn(|c| Ok(active_capability_hash(c, job_id)?)).unwrap();

		let cancelled = db.with_conn(|c| Ok(cancel(c, job_id, 201)?)).unwrap();
		assert!(matches!(cancelled, CancelOutcome::Cancelled(_)));

		let mutation_ran = Cell::new(false);
		let result = db
			.with_conn(|c| {
				with_active_lease_transaction(
					c,
					ActiveLease {
						identity: LeaseIdentity {
							job_id,
							worker_id,
							capability_hash: &capability_hash,
						},
						now: 201,
					},
					|_, _| {
						mutation_ran.set(true);
						Ok(())
					},
				)
			})
			.unwrap();

		assert!(result.is_none(), "an invalidated capability must not authorize a mutation");
		assert!(!mutation_ran.get(), "the protected mutation must not run");
	}

	#[test]
	fn complete_succeeded_terminates_job() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)
		})
		.unwrap();
		let leased = db.with_conn(|c| lease(c, worker_id, false, 100, 60)).unwrap().unwrap();
		let ok = db
			.with_conn(|c| {
				Ok(complete(c, leased.id, worker_id, JobState::Succeeded, Some("abc"), None, 150)?)
			})
			.unwrap();
		assert!(ok);
		let row = db.with_conn(|c| Ok(get_raw(c, leased.id)?)).unwrap().unwrap();
		assert_eq!(row.state, JobState::Succeeded);
		assert_eq!(row.head_sha.as_ref().map(loupe_core::text::BoundedText::expose), Some("abc"));
		assert_eq!(row.finished_at, Some(150));
	}

	#[test]
	fn complete_rejects_an_expired_lease() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)
		})
		.unwrap();
		let leased = db.with_conn(|c| lease(c, worker_id, false, 100, 60)).unwrap().unwrap();

		let completed = db
			.with_conn(|c| {
				Ok(complete(c, leased.id, worker_id, JobState::Succeeded, Some("abc"), None, 161)?)
			})
			.unwrap();

		assert!(!completed, "an expired lease must not complete a job");
		let row = db.with_conn(|c| Ok(get_raw(c, leased.id)?)).unwrap().unwrap();
		assert_eq!(row.state, JobState::Leased);
		assert!(row.head_sha.is_none(), "a rejected completion must not record a revision");
		assert!(row.finished_at.is_none(), "a rejected completion must not finish the job");
	}

	#[test]
	fn cancel_queued_job_marks_cancelled_and_unleasable() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let job_id = db
			.with_conn(|c| {
				enqueue_raw(
					c,
					&NewJob {
						repo_id,
						kind: JobKind::<loupe_provenance::Db>::Scan,
						incremental: false,
						since_sha: None,
						parent_job_id: None,
						target_finding_id: None,
					},
					100,
				)
			})
			.unwrap();

		let outcome = db.with_conn(|c| Ok(cancel(c, job_id, 200)?)).unwrap();
		let CancelOutcome::Cancelled(row) = outcome else { panic!("expected cancelled outcome") };
		assert_eq!(row.state, JobState::Cancelled);
		assert_eq!(row.finished_at, Some(200));
		assert_eq!(
			row.error.as_ref().map(loupe_core::text::BoundedText::expose),
			Some(JOB_CANCELLED_BY_ADMIN_ERROR)
		);
		assert!(row.worker_id.is_none());
		assert!(row.lease_expires_at.is_none());

		let leased = db.with_conn(|c| lease(c, worker_id, false, 300, 60)).unwrap();
		assert!(leased.is_none(), "cancelled job must not be leased");
		let second = db.with_conn(|c| Ok(cancel(c, job_id, 400)?)).unwrap();
		assert_eq!(second, CancelOutcome::NotCancellable(JobState::Cancelled));
	}

	#[test]
	fn cancel_leased_scan_discards_pending_findings() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				100,
			)
		})
		.unwrap();
		let leased = db.with_conn(|c| lease(c, worker_id, false, 200, 60)).unwrap().unwrap();
		db.with_conn(|c| {
			Ok(crate::findings::insert_or_ignore(
				c,
				repo_id,
				leased.id,
				&Finding {
					scanner_id: crate::test_support::text("regex").unwrap(),
					severity: Severity::High,
					title: crate::test_support::text("Cancelled finding").unwrap(),
					description: crate::test_support::text("submitted before cancellation")
						.unwrap(),
					file_path: Some(crate::test_support::path("src/x.rs").unwrap()),
					line_start: Some(1),
					line_end: Some(1),
					cwe: None,
					patch_unified: None,
					poc_unified: None,
					fingerprint: crate::test_support::text("fp-cancelled").unwrap(),
				},
				true,
				210,
			)?)
		})
		.unwrap();

		let outcome = db.with_conn(|c| Ok(cancel(c, leased.id, 300)?)).unwrap();
		let CancelOutcome::Cancelled(row) = outcome else { panic!("expected cancelled outcome") };
		assert_eq!(row.state, JobState::Cancelled);
		assert!(row.worker_id.is_none());
		assert!(row.lease_expires_at.is_none());
		let pending_findings: i64 = db
			.with_conn(|c| {
				Ok(c.query_row(
					"SELECT COUNT(*) FROM findings WHERE job_id = ?1",
					[leased.id],
					|r| r.get(0),
				)?)
			})
			.unwrap();
		assert_eq!(pending_findings, 0);
	}

	#[test]
	fn reap_requeues_under_max_attempts() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)
		})
		.unwrap();
		// Lease at t=100 with TTL=10. Reap at t=200 ⇒ should requeue.
		db.with_conn(|c| lease(c, worker_id, false, 100, 10)).unwrap();
		let n = db.with_conn(|c| reap_stale_leases(c, 200)).unwrap();
		assert_eq!(n, 1);
		let row = db
			.with_conn(|c| Ok(list(c, &JobFilter::<loupe_provenance::Db>::default())?))
			.unwrap()
			.pop()
			.unwrap();
		assert_eq!(row.state, JobState::Queued);
		assert_eq!(row.attempts, 1, "reap doesn't reset attempts");
	}

	#[test]
	fn reap_requeue_resets_attempt_timing() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		let job_id = db
			.with_conn(|c| {
				enqueue_raw(
					c,
					&NewJob {
						repo_id,
						kind: JobKind::<loupe_provenance::Db>::Scan,
						incremental: false,
						since_sha: None,
						parent_job_id: None,
						target_finding_id: None,
					},
					0,
				)
			})
			.unwrap();

		let first = db
			.with_conn(|c| lease(c, worker_id, false, 100, 10))
			.unwrap()
			.expect("first attempt leases");
		assert_eq!(first.started_at, Some(100));

		db.with_conn(|c| reap_stale_leases(c, 200)).unwrap();
		let queued = db.with_conn(|c| Ok(get_raw(c, job_id)?)).unwrap().unwrap();
		assert_eq!(
			queued.started_at, None,
			"requeue must discard the expired attempt's start time"
		);

		let second = db
			.with_conn(|c| lease(c, worker_id, false, 300, 10))
			.unwrap()
			.expect("second attempt leases");
		assert_eq!(second.started_at, Some(300), "the new attempt gets its own start time");
		db.with_conn(|c| {
			Ok(complete(c, job_id, worker_id, JobState::Succeeded, Some("sha"), None, 305)?)
		})
		.unwrap();

		let finished = db.with_conn(|c| Ok(get_raw(c, job_id)?)).unwrap().unwrap();
		assert_eq!(finished.started_at, Some(300));
		assert_eq!(finished.finished_at, Some(305));
	}

	#[test]
	fn reap_fails_after_max_attempts() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)
		})
		.unwrap();
		// Drive the attempts column to MAX_ATTEMPTS by leasing+reaping
		// in a loop, then one more lease should be the last one and the
		// next reap should send it to `failed`.
		for t in 0..MAX_ATTEMPTS as i64 {
			db.with_conn(|c| lease(c, worker_id, false, t * 100, 10)).unwrap();
			db.with_conn(|c| reap_stale_leases(c, t * 100 + 50)).unwrap();
		}
		// Now attempts == MAX_ATTEMPTS. One more lease and reap drops it
		// to failed.
		db.with_conn(|c| lease(c, worker_id, false, 999, 10)).unwrap();
		db.with_conn(|c| reap_stale_leases(c, 9_999)).unwrap();
		let row = db
			.with_conn(|c| Ok(list(c, &JobFilter::<loupe_provenance::Db>::default())?))
			.unwrap()
			.pop()
			.unwrap();
		assert_eq!(row.state, JobState::Failed);
	}

	#[test]
	fn reap_failed_scan_discards_pending_findings() {
		let (db, repo_id, worker_id) = db_with_repo_and_worker();
		db.with_conn(|c| {
			enqueue_raw(
				c,
				&NewJob {
					repo_id,
					kind: JobKind::<loupe_provenance::Db>::Scan,
					incremental: false,
					since_sha: None,
					parent_job_id: None,
					target_finding_id: None,
				},
				0,
			)
		})
		.unwrap();
		let leased = db.with_conn(|c| lease(c, worker_id, false, 999, 10)).unwrap().unwrap();
		db.with_conn(|c| {
			Ok(crate::findings::insert_or_ignore(
				c,
				repo_id,
				leased.id,
				&Finding {
					scanner_id: crate::test_support::text("regex").unwrap(),
					severity: Severity::High,
					title: crate::test_support::text("Partial scan finding").unwrap(),
					description: crate::test_support::text("submitted before lease expiry")
						.unwrap(),
					file_path: Some(crate::test_support::path("src/x.rs").unwrap()),
					line_start: Some(1),
					line_end: Some(1),
					cwe: None,
					patch_unified: None,
					poc_unified: None,
					fingerprint: crate::test_support::text("fp-reaped").unwrap(),
				},
				true,
				1_000,
			)?)
		})
		.unwrap();
		db.with_conn(|c| {
			Ok(c.execute(
				"UPDATE jobs
				    SET attempts = ?1,
				        lease_expires_at = 1000
				  WHERE id = ?2",
				(MAX_ATTEMPTS as i64, leased.id),
			)?)
		})
		.unwrap();

		db.with_conn(|c| reap_stale_leases(c, 9_999)).unwrap();
		let row = db
			.with_conn(|c| Ok(list(c, &JobFilter::<loupe_provenance::Db>::default())?))
			.unwrap()
			.pop()
			.unwrap();
		assert_eq!(row.state, JobState::Failed);
		let pending_findings: i64 = db
			.with_conn(|c| {
				Ok(c.query_row(
					"SELECT COUNT(*) FROM findings WHERE job_id = ?1",
					[leased.id],
					|r| r.get(0),
				)?)
			})
			.unwrap();
		assert_eq!(pending_findings, 0);
	}
}
