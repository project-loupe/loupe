//! The carry basis of a successor, decided once when its manifest is sealed.
use loupe_core::impact_paths;
use loupe_core::inventory_diff::{Bounded, InventoryDiff};
use rusqlite::{params, Connection, OptionalExtension};

use super::{denied, generation_state, PhaseScope};
use crate::generations::CarryBasis;
use crate::host_preparation::{Manifest, SealOutcome};
use crate::{inventory, Conflict, Error, Result};

/// The result digest of a receipt that ends a preparation at seal. The seal
/// request has no content, so every replay of it carries this digest.
pub(crate) fn seal_digest() -> [u8; 32] {
	use sha2::Digest;
	sha2::Sha256::digest(b"loupe.host.seal.v1").into()
}

const BOOTSTRAP: &str =
	r#"{"version":1,"phase":"survey","recipe":"bootstrap","assignment_key":"ordinary"}"#;

struct Facts {
	predecessor: i64,
	basis: Option<CarryBasis>,
	fresh_reason: Option<crate::campaigns::FreshReason>,
	ancestry: Option<crate::generations::Ancestry>,
	predecessor_usable: bool,
}

pub(super) fn decide(
	scope: &PhaseScope<'_, '_>, manifest: &Manifest, limit_percent: u8,
) -> Result<SealOutcome> {
	let conn = scope.transaction.conn;
	let repo = scope.job.repo_id;
	let successor = manifest.generation_id;
	let facts = conn
		.query_row(
			"SELECT g.predecessor_generation_id,g.carry_basis,c.fresh_reason,g.predecessor_ancestry,
			 p.generated_profile IS NOT NULL AND p.workflow_contract_version=g.workflow_contract_version
			 AND EXISTS(SELECT 1 FROM generation_manifests m WHERE m.generation_id=p.generation_id AND m.sealed_at IS NOT NULL AND m.received_entry_count=m.expected_entry_count)
			 FROM review_generations g JOIN review_campaigns c ON c.generation_id=g.generation_id AND c.campaign_id=?3
			 JOIN review_generations p ON p.generation_id=g.predecessor_generation_id AND p.repo_id=g.repo_id
			 WHERE g.generation_id=?1 AND g.repo_id=?2",
			params![successor, repo, scope.job.campaign_id],
			|r| {
				Ok(Facts {
					predecessor: r.get(0)?,
					basis: crate::review::optional(r, 1)?,
					fresh_reason: crate::review::optional(r, 2)?,
					ancestry: crate::review::optional(r, 3)?,
					predecessor_usable: r.get(4)?,
				})
			},
		)
		.optional()?;
	let Some(facts) = facts else { return Ok(SealOutcome::Sealed) };
	if let Some(basis) = facts.basis {
		return match basis {
			CarryBasis::Carried => Err(generation_state()),
			_ => Ok(SealOutcome::ContinueBootstrap),
		};
	}
	use crate::campaigns::FreshReason;
	use crate::generations::Ancestry;
	let early = match (facts.fresh_reason, facts.ancestry) {
		(Some(FreshReason::Requested), _) => Some(CarryBasis::FreshRequested),
		(Some(FreshReason::Interval), _) => Some(CarryBasis::FreshInterval),
		(None, Some(Ancestry::NotDescendant | Ancestry::Unknown) | None) => {
			Some(CarryBasis::FreshAncestry)
		},
		(None, Some(Ancestry::Descendant)) if !facts.predecessor_usable => {
			Some(CarryBasis::FreshManifest)
		},
		(None, Some(Ancestry::Descendant)) => None,
	};
	if let Some(basis) = early {
		return fresh(scope, successor, basis);
	}
	let lengths: (u64, u64) = conn.query_row(
		"SELECT p.expected_entry_count,s.expected_entry_count FROM generation_manifests p, generation_manifests s WHERE p.generation_id=?1 AND s.generation_id=?2",
		params![facts.predecessor, successor],
		|r| Ok((r.get(0)?, r.get(1)?)),
	)?;
	let mut old = inventory::ManifestReader::new(conn)?;
	let mut new = inventory::ManifestReader::new(conn)?;
	let diff = InventoryDiff::compute_within(
		old.entries(facts.predecessor)?,
		new.entries(successor)?,
		[lengths.0, lengths.1],
		limit_percent,
	)
	.map_err(|error| match error {
		loupe_core::inventory_diff::DiffError::Read(error) => error,
		_ => Error::Conflict(Conflict::InventoryPath),
	})?;
	let diff = match diff {
		Bounded::OverLimit => return fresh(scope, successor, CarryBasis::FreshLimit),
		Bounded::Within(diff) => diff,
	};
	if diff.differing_paths().any(impact_paths::is_security_model_source) {
		return fresh(scope, successor, CarryBasis::FreshSecurityModel);
	}
	carried(scope, facts.predecessor, successor, &diff)
}

/// Records a fresh basis; the job continues as the successor's bootstrap.
fn fresh(scope: &PhaseScope<'_, '_>, successor: i64, basis: CarryBasis) -> Result<SealOutcome> {
	let conn = scope.transaction.conn;
	conn.execute(
		"UPDATE review_generations SET carry_basis=?3 WHERE generation_id=?1 AND repo_id=?2 AND carry_basis IS NULL",
		params![successor, scope.job.repo_id, basis.as_str()],
	)?;
	conn.execute(
		"UPDATE jobs SET recipe=?3 WHERE id=?1 AND repo_id=?2",
		params![scope.job.id, scope.job.repo_id, BOOTSTRAP],
	)?;
	Ok(SealOutcome::ContinueBootstrap)
}

fn carried(
	scope: &PhaseScope<'_, '_>, predecessor: i64, successor: i64,
	diff: &InventoryDiff<loupe_provenance::Db>,
) -> Result<SealOutcome> {
	let conn = scope.transaction.conn;
	let repo = scope.job.repo_id;
	let now = scope.transaction.now;
	let inputs = crate::carry::PlanInputs::load_raw(conn, repo, predecessor)?;
	let plans = inputs.plan(diff);
	crate::carry::carry_forward_raw(
		conn,
		repo,
		&crate::carry::Request {
			predecessor,
			successor,
			campaign: scope.job.campaign_id,
			job: scope.job.id,
			now,
		},
		&inputs,
		&plans,
		diff,
	)?;
	end_preparation(conn, scope, successor)
}

/// Ends the preparation job with a receipt, as a terminal survey would.
fn end_preparation(
	conn: &Connection, scope: &PhaseScope<'_, '_>, successor: i64,
) -> Result<SealOutcome> {
	let hash = scope.transaction.capability_hash.ok_or_else(denied)?;
	let now = scope.transaction.now;
	conn.execute(
		"INSERT INTO job_terminal_receipts(job_id,phase,terminal_reason,pinned_commit_sha,effective_recipe,result_digest,finishing_capability_hash,created_at)
		 SELECT j.id,'survey','successor_prepared',g.generation_commit_sha,j.recipe,?3,?4,?5 FROM jobs j JOIN review_generations g ON g.generation_id=?2
		 WHERE j.id=?1",
		params![scope.job.id, successor, seal_digest().as_slice(), hash.as_slice(), now],
	)?;
	crate::review::changed(
		conn.execute(
			"UPDATE jobs SET state='succeeded',finished_at=?2,lease_expires_at=NULL WHERE id=?1 AND repo_id=?3 AND state='leased'",
			params![scope.job.id, now, scope.job.repo_id],
		)?,
		Conflict::JobState,
	)?;
	receipt_outcome(conn, scope.job.id)
}

pub(super) fn receipt_outcome(conn: &Connection, job: i64) -> Result<SealOutcome> {
	Ok(conn.query_row(
		"SELECT job_terminal_receipt_id,pinned_commit_sha FROM job_terminal_receipts WHERE job_id=?1 AND terminal_reason='successor_prepared'",
		[job],
		|r| {
			Ok(SealOutcome::SuccessorPrepared {
				receipt_id: r.get(0)?,
				commit: crate::ingress::profile::commit(r, 1)?,
			})
		},
	)?)
}
