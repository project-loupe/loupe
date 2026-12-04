use loupe_core::review_metadata::ReviewCommit;
use loupe_provenance::Worker;
use rusqlite::params;

use super::{denied, Phase, PhaseScope};
use crate::generations::Ancestry;
use crate::{campaigns, generations, Conflict, Error, Result};

/// The survey recipe of a job that prepares a successor generation.
pub(crate) const PREPARE_SUCCESSOR: &str =
	r#"{"version":1,"phase":"survey","recipe":"prepare_successor","assignment_key":"ordinary"}"#;

/// Marks the job as the preparation of `generation` when it is a successor
/// whose basis is still undecided.
pub(crate) fn prepare_successor_raw(
	conn: &rusqlite::Connection, repo: i64, job: i64, generation: i64,
) -> Result<bool> {
	let successor: bool = conn.query_row(
		"SELECT EXISTS(SELECT 1 FROM review_generations WHERE generation_id=?1 AND repo_id=?2 AND state='building' AND predecessor_generation_id IS NOT NULL AND carry_basis IS NULL)",
		params![generation, repo],
		|row| row.get(0),
	)?;
	if successor {
		conn.execute(
			"UPDATE jobs SET recipe=?3 WHERE id=?1 AND repo_id=?2",
			params![job, repo, PREPARE_SUCCESSOR],
		)?;
	}
	Ok(successor)
}

pub(super) fn pin_and_confirm(
	scope: &PhaseScope<'_, '_>, commit: &ReviewCommit<Worker>, ancestry: Option<Ancestry>,
) -> Result<()> {
	let conn = scope.transaction.conn;
	let now = scope.transaction.now;
	let hash = scope.transaction.capability_hash.ok_or_else(denied)?;
	let campaign = campaigns::get_raw(conn, scope.job.campaign_id)?
		.filter(|c| c.repo_id == scope.job.repo_id)
		.ok_or_else(denied)?;
	let generation = if let Some(generation) = scope.job.generation_id {
		if campaign.target_commit_sha.expose() != commit.expose() {
			return Err(Error::Conflict(Conflict::CampaignPinned));
		}
		generation
	} else {
		if scope.job.phase != Phase::Survey {
			return Err(denied());
		}
		let choice = generations::choose_raw(
			conn,
			scope.job.repo_id,
			commit.expose(),
			campaign.fresh_reason.is_some(),
			now,
		)?;
		conn.execute("UPDATE review_campaigns SET target_commit_sha=?2,generation_id=?3 WHERE campaign_id=?1 AND repo_id=?4",params![scope.job.campaign_id,commit.expose(),choice.generation,scope.job.repo_id])?;
		conn.execute(
			"UPDATE jobs SET generation_id=?2 WHERE id=?1 AND repo_id=?3",
			params![scope.job.id, choice.generation, scope.job.repo_id],
		)?;
		prepare_successor_raw(conn, scope.job.repo_id, scope.job.id, choice.generation)?;
		choice.generation
	};
	// The answer may change until the successor's manifest is sealed: none
	// against a baseline is unknown, and the same commit descends from itself.
	conn.execute(
		"UPDATE review_generations SET predecessor_ancestry=CASE
		  WHEN generation_commit_sha=(SELECT p.generation_commit_sha FROM review_generations p WHERE p.generation_id=review_generations.predecessor_generation_id) THEN 'descendant'
		  ELSE COALESCE(?3,'unknown') END
		 WHERE generation_id=?1 AND repo_id=?2 AND state='building' AND predecessor_generation_id IS NOT NULL
		 AND NOT EXISTS(SELECT 1 FROM generation_manifests m WHERE m.generation_id=?1 AND m.sealed_at IS NOT NULL)",
		params![generation, scope.job.repo_id, ancestry.map(|a| a.as_str())],
	)?;
	let exact:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM jobs j JOIN review_campaigns c ON c.campaign_id=j.campaign_id JOIN review_generations g ON g.generation_id=j.generation_id WHERE j.id=?1 AND j.repo_id=?2 AND c.repo_id=?2 AND g.repo_id=?2 AND j.generation_id=?3 AND c.generation_id=?3 AND c.target_commit_sha=?4 AND g.generation_commit_sha=?4)",params![scope.job.id,scope.job.repo_id,generation,commit.expose()],|row|row.get(0))?;
	if !exact {
		return Err(denied());
	}
	conn.execute("UPDATE jobs SET head_sha=?2,prepared_at=CASE WHEN prepared_attempt=attempts AND prepared_capability_hash=?3 AND head_sha=?2 THEN prepared_at ELSE ?4 END,prepared_attempt=attempts,prepared_capability_hash=?3 WHERE id=?1 AND repo_id=?5",params![scope.job.id,commit.expose(),hash.as_slice(),now,scope.job.repo_id])?;
	Ok(())
}
