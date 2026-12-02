//! Legacy transactional claims. Production review claims are validated and
//! serialized through storage's delivery-before-commit admission owner.
use loupe_core::JobKind;
use loupe_provenance::Source;
use rusqlite::{named_params, params, Connection, OptionalExtension, Transaction};

use super::{invalid, CampaignPolicy, ClaimPolicy};
use crate::jobs::{self, JobRow, JOB_COLUMNS, LEGACY_RUNTIME_KINDS};
use crate::{campaigns, checkpoints, review_units, Entity, Error, Result};

pub struct ClaimRequest<'a, S: Source> {
	pub worker_id: i64,
	pub kinds: &'a [JobKind<S>],
	pub now: i64,
	pub capability_hash: &'a [u8],
	pub legacy_lease_seconds: i64,
	pub policy: &'a ClaimPolicy,
}

// debug-ok: content members delegate to redacted typed owners; other members are numeric identifiers or closed states.
#[derive(Debug)]
pub struct Claimed {
	pub job: JobRow,
	pub assigned_units: Vec<i64>,
	pub resumed: bool,
}

pub(super) const BAND_RANK: &str = "CASE WHEN j.campaign_id IS NULL THEN 2 ELSE CASE j.scheduling_band WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END END";
pub(super) const SCORE: &str = "CASE WHEN j.campaign_id IS NULL THEN CASE j.kind WHEN 'verify' THEN 1 ELSE 0 END ELSE COALESCE(j.effective_priority,0) + MIN(MAX(:now-j.enqueued_at,0)/:aging_interval,:aging_cap) END";
const PROMOTED: &str =
	"j.campaign_id IS NOT NULL AND j.kind='survey' AND COALESCE(s.burst,0)>=:burst_length";
const ANTI_AFFINITY: &str = "CASE WHEN j.kind='verify' AND j.campaign_id IS NOT NULL AND EXISTS(SELECT 1 FROM finding_review_details d JOIN jobs p ON p.assigned_lead_id=d.origin_lead_id AND p.kind='drilldown' WHERE d.finding_id=j.target_finding_id AND p.worker_id=:worker) THEN 1 ELSE 0 END";

/// This legacy entry point never claims campaign work. Review claims must use
/// the owner that validates and serializes the full envelope in the same
/// transaction as admission; widening runtime support cannot bypass that owner.
pub(crate) fn claim_raw<S: Source>(
	tx: &Transaction<'_>, req: &ClaimRequest<'_, S>,
) -> Result<Option<Claimed>> {
	let kinds: Vec<_> = req
		.kinds
		.iter()
		.filter(|kind| {
			LEGACY_RUNTIME_KINDS
				.iter()
				.any(|allowed| kind.is_known() && allowed.as_str() == kind.as_str())
		})
		.cloned()
		.collect();
	claim_filtered(tx, req, &kinds, &[])
}

/// Private queue-policy fixture entry point. Production phase claims must use
/// validated admission; these tests offer campaign rows for every requested kind.
#[cfg(test)]
pub(super) fn claim_kinds<S: Source>(
	tx: &Transaction<'_>, req: &ClaimRequest<'_, S>, kinds: &[JobKind<S>],
) -> Result<Option<Claimed>> {
	claim_filtered(tx, req, kinds, kinds)
}

fn sql_kind_list<S: Source>(kinds: &[JobKind<S>]) -> Vec<String> {
	kinds
		.iter()
		.filter(|kind| {
			matches!(kind, JobKind::Scan | JobKind::Survey | JobKind::Drilldown | JobKind::Verify)
		})
		.map(|kind| format!("'{}'", kind.as_str()))
		.collect()
}

fn claim_filtered<S: Source>(
	tx: &Transaction<'_>, req: &ClaimRequest<'_, S>, kinds: &[JobKind<S>],
	campaign_kinds: &[JobKind<S>],
) -> Result<Option<Claimed>> {
	let kinds = sql_kind_list(kinds);
	if kinds.is_empty() {
		return Ok(None);
	}
	let campaign_kinds = sql_kind_list(campaign_kinds);
	let campaign_kind_clause = if campaign_kinds.is_empty() {
		"0".to_owned()
	} else {
		format!("j.kind IN ({})", campaign_kinds.join(","))
	};
	if req.policy.priority_aging_interval_seconds < 1
		|| req.policy.priority_aging_cap < 0
		|| req.policy.lease_seconds < 1
		|| req.policy.lease_report_grace_seconds < 1
		|| req.policy.active_jobs_per_repo < 1
		|| req.policy.active_jobs_total.is_some_and(|n| n < 1)
		|| req.policy.active_surveys_per_repo < 1
		|| req.policy.active_drilldowns_per_repo < 1
		|| req.policy.active_verifications_per_repo < 1
		|| req.policy.verify_reserved_slots < 0
		|| req.policy.urgency_burst_length < 1
	{
		return Err(invalid("claim_policy"));
	}
	let lease =
		req.now.checked_add(req.legacy_lease_seconds).ok_or_else(|| invalid("lease_expires_at"))?;
	let sql = format!("WITH active AS (
		SELECT repo_id,COUNT(*) AS total,SUM(kind='survey') AS surveys,
		SUM(kind='drilldown') AS drilldowns,SUM(kind='verify') AS verifies
		FROM jobs WHERE state='leased' AND campaign_id IS NOT NULL GROUP BY repo_id)
		UPDATE jobs SET state='leased',worker_id=:worker,lease_expires_at=:lease,attempts=attempts+1,started_at=COALESCE(started_at,:now),job_capability_hash=:hash
		WHERE id=(SELECT j.id FROM jobs j
		LEFT JOIN active a ON a.repo_id=j.repo_id
		LEFT JOIN scheduler_repo_state s ON s.repo_id=j.repo_id
		WHERE j.state='queued' AND j.kind IN ({kinds}) AND (
		 j.campaign_id IS NULL OR ({campaign_kind_clause} AND (j.eligible_at IS NULL OR j.eligible_at<=:now)
		 AND EXISTS(SELECT 1 FROM review_campaigns c WHERE c.campaign_id=j.campaign_id AND c.state='active' AND (c.deadline_at IS NULL OR c.deadline_at>:now))
		 AND COALESCE(a.total,0)<:repo_cap
		 AND CASE j.kind WHEN 'survey' THEN COALESCE(a.surveys,0)<:survey_cap
		     WHEN 'drilldown' THEN COALESCE(a.drilldowns,0)<:drilldown_cap
		     WHEN 'verify' THEN COALESCE(a.verifies,0)<:verify_cap ELSE 0 END
		 AND (:global_cap IS NULL OR COALESCE((SELECT SUM(total) FROM active),0)<:global_cap)
		 AND (j.kind='verify' OR NOT EXISTS (
		     SELECT 1 FROM jobs q JOIN review_campaigns qc ON qc.campaign_id=q.campaign_id
		     WHERE q.repo_id=j.repo_id AND q.kind='verify' AND q.state='queued'
		       AND (q.eligible_at IS NULL OR q.eligible_at<=:now)
		       AND qc.state='active' AND (qc.deadline_at IS NULL OR qc.deadline_at>:now))
		     OR COALESCE(a.total,0)<:repo_cap-MAX(0,:reserved-COALESCE(a.verifies,0)))))
		ORDER BY CASE WHEN {PROMOTED} THEN 0 ELSE 1 END,
		 CASE WHEN {PROMOTED} THEN j.enqueued_at ELSE 0 END,
		 {BAND_RANK}, {ANTI_AFFINITY},
		 CASE WHEN j.campaign_id IS NULL THEN 0 ELSE COALESCE(a.total,0) END,
		 CASE WHEN j.campaign_id IS NULL THEN 0 ELSE COALESCE(s.last_claim_seq,0) END,
		 {SCORE} DESC, j.enqueued_at, j.id LIMIT 1)
		RETURNING {JOB_COLUMNS}", kinds=kinds.join(","));
	let selected = tx.query_row(&sql, named_params!{
		":worker":req.worker_id, ":lease":lease, ":now":req.now, ":hash":req.capability_hash,
		":aging_interval":req.policy.priority_aging_interval_seconds, ":aging_cap":req.policy.priority_aging_cap,
		":repo_cap":req.policy.active_jobs_per_repo, ":global_cap":req.policy.active_jobs_total,
		":survey_cap":req.policy.active_surveys_per_repo, ":drilldown_cap":req.policy.active_drilldowns_per_repo,
		":verify_cap":req.policy.active_verifications_per_repo, ":reserved":req.policy.verify_reserved_slots,
		":burst_length":req.policy.urgency_burst_length,
	}, jobs::row_to_job).optional()?;
	let Some(mut job) = selected else {
		return Ok(None);
	};
	let mut assigned_units = Vec::new();
	let mut resumed = false;
	if let Some(campaign_id) = job.campaign_id {
		let seq: i64 = tx.query_row(
			"UPDATE scheduler_clock SET seq=seq+1 WHERE singleton=1 RETURNING seq",
			[],
			|r| r.get(0),
		)?;
		tx.execute("INSERT INTO scheduler_repo_state(repo_id,last_claim_seq,burst) VALUES(?1,?2,CASE WHEN ?3='survey' THEN 0 ELSE 1 END)
		 ON CONFLICT(repo_id) DO UPDATE SET last_claim_seq=excluded.last_claim_seq,
		 burst=CASE WHEN ?3='survey' OR scheduler_repo_state.burst>=?4 THEN 0 ELSE scheduler_repo_state.burst+1 END",params![job.repo_id,seq,job.kind.as_str(),req.policy.urgency_burst_length])?;
		let campaign = campaigns::get_raw(tx, campaign_id)?
			.ok_or(Error::NotFound(Entity::Campaign, campaign_id))?;
		let policy = CampaignPolicy::from_snapshot(&campaign.effective_policy)?;
		let phase = policy.phase(&job.kind)?;
		let hard = req
			.now
			.checked_add(phase.deadline_seconds)
			.ok_or_else(|| invalid("hard_deadline_at"))?;
		let submit =
			hard.checked_sub(phase.submit_margin_seconds).ok_or_else(|| invalid("submit_by"))?;
		let bound = hard
			.checked_add(req.policy.lease_report_grace_seconds)
			.ok_or_else(|| invalid("lease_report_grace_seconds"))?;
		let lease = req
			.now
			.checked_add(req.policy.lease_seconds)
			.ok_or_else(|| invalid("lease_expires_at"))?
			.min(bound);
		tx.execute("UPDATE jobs SET hard_deadline_at=?2,submit_by=?3,soft_deadline_at=?3,lease_expires_at=?4 WHERE id=?1",params![job.id,hard,submit,lease])?;
		if job.kind == JobKind::Survey && job.generation_id.is_some() {
			let batch = initialize_ordinary_batch(tx, job.id, req.now)?;
			assigned_units = batch.units;
			resumed = batch.resumed;
		}
		job = jobs::get_raw(tx, job.id)?.ok_or(Error::NotFound(Entity::Job, job.id))?;
	}
	Ok(Some(Claimed { job, assigned_units, resumed }))
}

// debug-ok: batch results contain only numeric unit IDs and a replay flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BatchInitialization {
	pub units: Vec<i64>,
	pub resumed: bool,
}

/// Host-only, once-per-logical-job selection, reusable after an unpinned lease
/// acquires its generation. The caller authorizes recipe and preparation first.
pub(crate) fn initialize_ordinary_batch(
	tx: &Connection, job_id: i64, now: i64,
) -> Result<BatchInitialization> {
	let job = jobs::get_raw(tx, job_id)?.ok_or(Error::NotFound(Entity::Job, job_id))?;
	let generation = job.generation_id.ok_or(Error::Conflict(crate::Conflict::Assignment))?;
	if job.kind != JobKind::Survey {
		return Err(Error::Conflict(crate::Conflict::Assignment));
	}
	let campaign_id = job.campaign_id.ok_or(Error::Conflict(crate::Conflict::Assignment))?;
	let exact: Option<i64> = tx.query_row(
		"SELECT batch_id FROM survey_continuation_batches WHERE admitted_job_id=?1 AND repo_id=?2",
		params![job.id, job.repo_id], |row| row.get(0),
	).optional()?;
	if let Some(batch) = exact {
		let units = crate::unit_holds::admit_exact_batch_raw(tx, job.repo_id, batch, job.id, now)?
			.into_iter()
			.filter(|a| !a.completed)
			.map(|a| a.unit_id)
			.collect();
		return Ok(BatchInitialization { units, resumed: true });
	}
	let campaign = campaigns::get_raw(tx, campaign_id)?
		.ok_or(Error::NotFound(Entity::Campaign, campaign_id))?;
	let version = serde_json::from_str::<serde_json::Value>(campaign.effective_policy.expose())
		.map_err(|_| Error::Conflict(crate::Conflict::CampaignPolicy))?["version"]
		.as_u64();
	let survey_units_per_job = if version == Some(2) {
		crate::admission::load_policy_raw(tx, job.repo_id, campaign_id)?.survey_units_per_job
	} else {
		CampaignPolicy::from_snapshot(&campaign.effective_policy)?.survey_units_per_job
	};
	let batch_exists: bool = tx.query_row(
		"SELECT EXISTS(SELECT 1 FROM job_assigned_review_units WHERE job_id=?1)",
		[job.id],
		|row| row.get(0),
	)?;
	let mut resumed = batch_exists;
	if !batch_exists && !is_bootstrap(&job) {
		// Even an empty batch is recorded. A retry cannot select newly added work.
		// An impact survey classifies touched units, up to 32 per job.
		let (needs_work, limit) = if is_recipe(&job, "impact") {
			(review_units::UNIT_NEEDS_IMPACT, 32)
		} else {
			(review_units::UNIT_NEEDS_WORK.as_str(), survey_units_per_job)
		};
		resumed = checkpoints::initialize_survey_batch(tx, job.repo_id, job.id, now, |tx| {
			let units = tx.prepare(&format!("SELECT u.review_unit_id,u.assignment_epoch FROM review_units u JOIN review_generations g ON g.generation_id=u.generation_id WHERE u.generation_id=?1 AND {needs_work} ORDER BY CASE u.priority_band WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END,u.created_at,u.review_unit_id LIMIT ?2"))?
				.query_map(params![generation,limit],|r|Ok(review_units::Assignment{unit_id:r.get(0)?,expected_epoch:r.get(1)?}))?.collect::<rusqlite::Result<Vec<_>>>()?;
			review_units::assign_selected(tx, job.repo_id, job.id, &units)?;
			Ok(())
		})?;
	}
	let units = tx.prepare("SELECT review_unit_id FROM job_assigned_review_units WHERE job_id=?1 AND completed=0 ORDER BY position")?
		.query_map([job.id], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
	Ok(BatchInitialization { units, resumed })
}

fn is_bootstrap(job: &JobRow) -> bool {
	is_recipe(job, "bootstrap") || is_recipe(job, "prepare_successor")
}

fn is_recipe(job: &JobRow, recipe: &str) -> bool {
	job.recipe
		.as_ref()
		.and_then(|raw| serde_json::from_str::<serde_json::Value>(raw.expose()).ok())
		.is_some_and(|value| value["recipe"] == recipe)
}
