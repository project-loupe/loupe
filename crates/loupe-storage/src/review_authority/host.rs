//! Named host operations keep SQL inside the purpose-bound authority owner.
use loupe_core::review_metadata::ReviewCommit;
use loupe_provenance::Worker;
use rusqlite::{params, OptionalExtension};

use super::{Access, Context, Phase, PhaseScope, PhaseTransaction, PolicyDecision};
use crate::host_preparation::{Manifest, PinOutcome, PinReplay, SealOutcome};
use crate::{Conflict, Error, Result};

mod manifest;
mod pin;
mod seal;
pub(crate) use pin::prepare_successor_raw;

/// A building generation whose inventory and profile a host job may write: a
/// first bootstrap, or a successor whose basis is undecided or fresh. Over
/// `g` (generation) and `c` (its campaign).
const BOOTSTRAP_LIKE: &str = "(g.state='building' AND ((g.predecessor_generation_id IS NULL AND c.recipe='bootstrap') OR (g.predecessor_generation_id IS NOT NULL AND c.recipe='incremental' AND g.carry_basis IS NOT 'carried')))";

fn denied() -> Error {
	Error::ScopeDenied
}

fn generation_state() -> Error {
	Error::Conflict(Conflict::GenerationState)
}

impl PhaseTransaction<'_> {
	/// Terminal replay authenticates the original finishing capability before
	/// any live context, preparation or rebuildable generation is consulted.
	pub fn replay_pin_target(
		&mut self, _commit: &ReviewCommit<Worker>, digest: &[u8; 32],
	) -> Result<PinReplay> {
		let Some(hash) = self.capability_hash else {
			return Ok(PinReplay::Reject(crate::terminal_receipt::Reject::Denied));
		};
		match crate::terminal_receipt::replay_terminal(
			self.conn,
			crate::jobs::LeaseIdentity {
				job_id: self.job_id,
				worker_id: self.worker_id,
				capability_hash: &hash,
			},
			Phase::Survey,
			digest,
		)? {
			crate::terminal_receipt::Replayed::Receipt(receipt) => {
				if !matches!(
					receipt.terminal_reason.expose(),
					"unsupported_recipe" | "nothing_to_do"
				) {
					return Ok(PinReplay::Reject(crate::terminal_receipt::Reject::Denied));
				}
				let commit = self.conn.query_row(
					"SELECT pinned_commit_sha FROM job_terminal_receipts WHERE job_id=?1",
					[self.job_id],
					|row| crate::ingress::profile::commit(row, 0),
				)?;
				Ok(PinReplay::Receipt { receipt, commit })
			},
			crate::terminal_receipt::Replayed::Reject(reason) => Ok(PinReplay::Reject(reason)),
		}
	}

	/// A seal that ended the job is replayed from its receipt before any live
	/// authority is consulted; `None` when there is no such receipt.
	pub fn replay_seal(&mut self) -> Result<Option<(Manifest, SealOutcome)>> {
		let Some(hash) = self.capability_hash else { return Ok(None) };
		let replayed = crate::terminal_receipt::replay_terminal(
			self.conn,
			crate::jobs::LeaseIdentity {
				job_id: self.job_id,
				worker_id: self.worker_id,
				capability_hash: &hash,
			},
			Phase::Survey,
			&seal::seal_digest(),
		)?;
		let crate::terminal_receipt::Replayed::Receipt(receipt) = replayed else {
			return Ok(None);
		};
		if receipt.terminal_reason.expose() != "successor_prepared" {
			return Ok(None);
		}
		let generation: i64 = self.conn.query_row(
			"SELECT generation_id FROM jobs WHERE id=?1",
			[self.job_id],
			|row| row.get(0),
		)?;
		let manifest = manifest::get(self.conn, generation)?.ok_or_else(generation_state)?;
		Ok(Some((manifest, seal::receipt_outcome(self.conn, self.job_id)?)))
	}

	pub fn pin_target(
		&mut self, commit: &ReviewCommit<Worker>, ancestry: Option<crate::generations::Ancestry>,
		policy: impl Fn(Phase, Access, &Context) -> Result<Option<PolicyDecision>>,
	) -> Result<PinOutcome<'_, '_>> {
		// Read only the closed phase before the identity-bound issuer performs
		// the full worker/capability/current-attempt check.
		let phase: Option<i64>=self.conn.query_row("SELECT CASE kind WHEN 'survey' THEN 1 WHEN 'drilldown' THEN 2 WHEN 'verify' THEN 3 ELSE 0 END FROM jobs WHERE id=?1",[self.job_id],|row|row.get(0)).optional()?;
		let phase = match phase {
			Some(1) => Phase::Survey,
			Some(2) => Phase::Drilldown,
			Some(3) => Phase::Verify,
			_ => return Err(denied()),
		};
		{
			let scope = self
				.authorize(phase, Access::Checkout, |context| {
					policy(phase, Access::Checkout, context)
				})?
				.ok_or_else(denied)?;
			pin::pin_and_confirm(&scope, commit, ancestry)?;
		}
		// The pin may have made the job a successor's preparation, so the
		// recipe decision is taken again over the pinned generation.
		let bootstrap = self
			.authorize(phase, Access::PreparedHost, |context| {
				policy(phase, Access::PreparedHost, context)
			})?
			.ok_or_else(denied)?
			.bootstrap;
		let access = if bootstrap { Access::PreparedHost } else { Access::Domain };
		let scope = self
			.authorize(phase, access, |context| policy(phase, access, context))?
			.ok_or_else(denied)?;
		if phase == Phase::Survey && !bootstrap {
			crate::scheduler::initialize_ordinary_batch(
				scope.transaction.conn,
				scope.job.id,
				scope.transaction.now,
			)?;
		}
		Ok(PinOutcome::Prepared(scope))
	}
}

impl PhaseScope<'_, '_> {
	pub fn is_bootstrap(&self) -> bool {
		self.bootstrap
	}

	/// Ends a follow-up campaign's first survey at its pin when the campaign
	/// is not fresh, pinned the active generation, and finds nothing to do:
	/// the job succeeds with a `nothing_to_do` receipt bound to the pin
	/// request's `digest`, and the campaign finishes. `None` leaves the job
	/// running.
	pub fn end_without_work(
		&self, digest: &[u8; 32],
	) -> Result<Option<(Box<crate::terminal_receipt::Receipt>, ReviewCommit<loupe_provenance::Db>)>>
	{
		let conn = self.transaction.conn;
		let (repo, job, campaign) = (self.job.repo_id, self.job.id, self.job.campaign_id);
		let Some(generation) = self.job.generation_id else { return Ok(None) };
		if self.access != Access::Domain || self.job.phase != Phase::Survey || self.bootstrap {
			return Ok(None);
		}
		let follow_up: bool = conn.query_row(
			"SELECT c.continuation_of_campaign_id IS NOT NULL AND c.fresh_reason IS NULL AND c.recipe='incremental' AND c.state='active'
			 AND NOT EXISTS(SELECT 1 FROM job_assigned_review_units a WHERE a.job_id=?3)
			 AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.campaign_id=?1 AND j.id<>?3 AND j.state IN('queued','leased'))
			 AND EXISTS(SELECT 1 FROM jobs j WHERE j.id=?3 AND j.state='leased' AND json_valid(j.recipe) AND json_extract(j.recipe,'$.recipe') IN('incremental','coverage'))
			 FROM review_campaigns c WHERE c.campaign_id=?1 AND c.repo_id=?2 AND c.generation_id=?4",
			params![campaign, repo, job, generation],
			|r| r.get(0),
		)?;
		if !follow_up || !crate::campaign_workflow::nothing_to_do_raw(conn, repo, generation)? {
			return Ok(None);
		}
		let hash = self.transaction.capability_hash.ok_or_else(denied)?;
		let now = self.transaction.now;
		conn.execute(
			"INSERT INTO job_terminal_receipts(job_id,phase,terminal_reason,pinned_commit_sha,effective_recipe,result_digest,finishing_capability_hash,created_at)
			 SELECT j.id,'survey','nothing_to_do',j.head_sha,j.recipe,?2,?3,?4 FROM jobs j WHERE j.id=?1",
			params![job, digest.as_slice(), hash.as_slice(), now],
		)?;
		conn.execute(
			"UPDATE jobs SET state='succeeded',finished_at=?2,lease_expires_at=NULL WHERE id=?1 AND repo_id=?3 AND state='leased'",
			params![job, now, repo],
		)?;
		crate::campaigns::finish_nothing_to_do_raw(conn, repo, campaign, now)?;
		let receipt = crate::terminal_receipt::get_raw(conn, job)?.ok_or_else(denied)?;
		let commit = conn.query_row(
			"SELECT pinned_commit_sha FROM job_terminal_receipts WHERE job_id=?1",
			[job],
			|row| crate::ingress::profile::commit(row, 0),
		)?;
		Ok(Some((Box::new(receipt), commit)))
	}

	fn bootstrap_generation(&self) -> Result<i64> {
		if self.access != Access::PreparedHost || self.job.phase != Phase::Survey || !self.bootstrap
		{
			return Err(denied());
		}
		let generation = self.job.generation_id.ok_or_else(denied)?;
		let preparing:bool=self.transaction.conn.query_row(&format!("SELECT {BOOTSTRAP_LIKE} FROM review_generations g JOIN review_campaigns c ON c.generation_id=g.generation_id WHERE g.generation_id=?1 AND g.repo_id=?2 AND c.campaign_id=?3 AND c.repo_id=?2"),params![generation,self.job.repo_id,self.job.campaign_id],|row|row.get(0)).optional()?.ok_or_else(denied)?;
		if !preparing {
			return Err(generation_state());
		}
		Ok(generation)
	}
}
