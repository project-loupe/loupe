//! Keyed impact checkpoints and bounded listings of an impact survey. The
//! agent may widen what is reviewed again, never narrow it.
use loupe_core::text::policy::{ClientKey, Reason};
use loupe_core::text::{BoundedText, Identifier, SourceRef};
use loupe_provenance::{Agent, Worker};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use super::{Access, Phase, PhaseScope};
use crate::checkpoints::{self, Operation, Replay, Stored, STORED_RECEIPT_VERSION};
use crate::{inventory, Conflict, Error, Result};

// debug-ok: closed decision kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactKind {
	Carry,
	ReReview,
	Retire,
}
impl ImpactKind {
	fn as_str(self) -> &'static str {
		match self {
			Self::Carry => "carry",
			Self::ReReview => "re_review",
			Self::Retire => "retire",
		}
	}
}

/// One decision for an assigned unit. `refs` are its current refs (carry,
/// re-review); `rationale` is required to carry or retire.
pub struct Classification<'a> {
	pub key: &'a Identifier<ClientKey, Worker>,
	pub digest: &'a [u8; 32],
	pub unit: i64,
	pub epoch: u64,
	pub kind: ImpactKind,
	pub rationale: Option<&'a BoundedText<Reason, Agent>>,
	pub refs: &'a [SourceRef<Agent>],
}
// debug-ok: numeric identities, counts and a closed kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassificationReceipt {
	pub review_unit_id: i64,
	pub assignment_epoch: u64,
	pub accepted: ImpactKind,
	pub dependants_re_reviewed: u32,
	pub unclassified_remaining: u32,
}

pub struct Reopening<'a> {
	pub key: &'a Identifier<ClientKey, Worker>,
	pub digest: &'a [u8; 32],
	pub unit: i64,
	pub reason: &'a BoundedText<Reason, Agent>,
}
// debug-ok: numeric identities and counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReopeningReceipt {
	pub review_unit_id: i64,
	pub assignment_epoch: u64,
	pub invalidated_result_id: Option<i64>,
	pub dependants_re_reviewed: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReceipt<T> {
	protocol_version: u16,
	receipt: T,
}

/// A carried unit's page entry: id, epoch, title, refs and its carried result.
pub struct CarriedUnit {
	pub id: i64,
	pub epoch: u64,
	pub title: BoundedText<loupe_core::text::policy::Title, Agent>,
	pub refs: crate::source_refs::UnitRefs<Agent>,
	pub result_id: i64,
	pub disposition: String,
}
pub struct CarriedPage {
	pub units: Vec<CarriedUnit>,
	pub next_cursor: Option<u64>,
	pub remaining: u64,
}
pub struct ChangedPage {
	pub entries: Vec<crate::admission_claim::ImpactPath>,
	pub next_cursor: Option<u64>,
	pub remaining: u64,
}

fn conflict() -> Error {
	Error::Conflict(Conflict::UnitState)
}

/// The valid carried result of a unit: one with an origin, not invalidated.
const CARRIED_RESULT: &str = "SELECT r.review_unit_result_id FROM review_unit_results r WHERE r.review_unit_id=?1 AND r.invalidated=0 AND r.origin_review_unit_id IS NOT NULL ORDER BY r.review_unit_result_id DESC LIMIT 1";

impl PhaseScope<'_, '_> {
	/// Whether this is a survey job whose recipe is an impact survey.
	pub(super) fn is_impact(&self) -> Result<bool> {
		if self.job.phase != Phase::Survey || self.bootstrap {
			return Ok(false);
		}
		Ok(self.transaction.conn.query_row(
			&format!(
				"SELECT json_valid(recipe) AND json_extract(recipe,'$.recipe')='{}' FROM jobs WHERE id=?1 AND repo_id=?2",
				crate::scheduler::SurveyRecipe::Impact.as_str()
			),
			params![self.job.id, self.job.repo_id],
			|r| r.get(0),
		)?)
	}

	fn impact_generation(&self) -> Result<i64> {
		if self.access != Access::Domain || !self.is_impact()? {
			return Err(Error::ScopeDenied);
		}
		self.job.generation_id.ok_or(Error::ScopeDenied)
	}

	fn replay<T: for<'de> Deserialize<'de>>(
		&self, operation: Operation, key: &str, digest: &[u8; 32],
	) -> Result<Option<T>> {
		let conn = self.transaction.conn;
		conn.query_row(
			"SELECT operation,payload_digest,response FROM job_checkpoints WHERE job_id=?1 AND client_key=?2 AND EXISTS(SELECT 1 FROM jobs WHERE id=?1 AND repo_id=?3)",
			params![self.job.id, key, self.job.repo_id],
			|row| {
				let stored = Stored { operation: row.get_ref(0)?.as_str()?, digest: row.get_ref(1)?.as_blob()? };
				if checkpoints::replay_decision(Some(&stored), operation, digest) != Replay::Hit {
					return Ok(Err(Error::Conflict(Conflict::Checkpoint)));
				}
				let raw = row.get_ref(2)?.as_str()?;
				Ok(serde_json::from_str::<StoredReceipt<T>>(raw)
					.ok()
					.filter(|stored| stored.protocol_version == STORED_RECEIPT_VERSION)
					.map(|stored| stored.receipt)
					.ok_or(Error::Conflict(Conflict::Checkpoint)))
			},
		)
		.optional()?
		.transpose()
	}

	fn record<T: Serialize>(
		&self, operation: Operation, key: &str, digest: &[u8; 32], receipt: &T,
	) -> Result<()> {
		let response = serde_json::to_string(&StoredReceipt {
			protocol_version: STORED_RECEIPT_VERSION,
			receipt,
		})
		.map_err(|_| Error::Conflict(Conflict::Checkpoint))?;
		crate::review::changed(self.transaction.conn.execute(
			"INSERT INTO job_checkpoints(job_id,client_key,operation,payload_digest,response,created_at) SELECT ?1,?2,?3,?4,?5,?6 WHERE EXISTS(SELECT 1 FROM jobs WHERE id=?1 AND repo_id=?7)",
			params![self.job.id,key,operation.as_str(),digest.as_slice(),response,self.transaction.now,self.job.repo_id],
		)?, Conflict::Checkpoint)
	}

	pub fn classify_review_unit(
		&self, request: &Classification<'_>,
	) -> Result<ClassificationReceipt> {
		let generation = self.impact_generation()?;
		let operation = Operation::ClassifyReviewUnit;
		let key = format!("{}:{}", operation.as_str(), request.key.expose());
		if let Some(receipt) = self.replay(operation, &key, request.digest)? {
			return Ok(receipt);
		}
		let conn = self.transaction.conn;
		let repo = self.job.repo_id;
		let (removed, surviving): (Option<String>, String) = conn
			.query_row(
				"SELECT u.removed_refs,u.source_refs FROM review_units u JOIN job_assigned_review_units a ON a.review_unit_id=u.review_unit_id AND a.job_id=?3
				 WHERE u.review_unit_id=?1 AND u.generation_id=?2 AND a.assignment_epoch=?4 AND u.assignment_epoch=?4 AND a.completed=0
				 AND u.status='open' AND u.impact_state='pending'",
				params![request.unit, generation, self.job.id, request.epoch],
				|r| Ok((r.get(0)?, r.get(1)?)),
			)
			.optional()?
			.ok_or(Error::ScopeDenied)?;
		if request.kind == ImpactKind::Carry && request.refs.is_empty() {
			return Err(conflict());
		}
		let refs = crate::source_refs::UnitRefs::from_refs(request.refs.to_vec())?;
		inventory::verify_refs_raw(conn, repo, generation, refs.as_slice())?;
		let canonical = crate::review::checkpoint_refs(refs.as_slice())?;
		let mut accepted = request.kind;
		if accepted == ImpactKind::Carry {
			let surviving: Vec<String> = serde_json::from_str::<Vec<serde_json::Value>>(&surviving)
				.ok()
				.map(|values| {
					values
						.into_iter()
						.filter_map(|v| v["path"].as_str().map(str::to_owned))
						.collect()
				})
				.unwrap_or_default();
			// A unit that lost refs is carried only when its current refs name a
			// path its surviving refs did not.
			let replaced =
				refs.as_slice().iter().any(|r| !surviving.iter().any(|p| p == r.path.expose()));
			if removed.is_some() && !replaced {
				accepted = ImpactKind::ReReview;
			}
		}
		if accepted == ImpactKind::Carry && !carry_result(self, request, generation, &canonical)? {
			accepted = ImpactKind::ReReview;
		}
		let rationale = request.rationale.map(BoundedText::expose);
		let mut dependants = 0;
		match accepted {
			ImpactKind::Carry | ImpactKind::ReReview => {
				if !refs.as_slice().is_empty() {
					conn.execute(
						"UPDATE review_units SET source_refs=?2 WHERE review_unit_id=?1",
						params![request.unit, canonical],
					)?;
				}
				if accepted == ImpactKind::ReReview {
					dependants = re_review_dependants(conn, generation, request.unit)?;
				}
			},
			ImpactKind::Retire => {
				crate::carry::retire_unit_raw(conn, repo, request.unit)?;
				dependants = re_review_dependants(conn, generation, request.unit)?;
			},
		}
		conn.execute(
			"UPDATE review_units SET impact_state=?2,impact_rationale=?3 WHERE review_unit_id=?1",
			params![request.unit, accepted.as_str(), rationale],
		)?;
		conn.execute(
			"UPDATE job_assigned_review_units SET completed=1 WHERE job_id=?1 AND review_unit_id=?2",
			params![self.job.id, request.unit],
		)?;
		let receipt = ClassificationReceipt {
			review_unit_id: request.unit,
			assignment_epoch: request.epoch,
			accepted,
			dependants_re_reviewed: dependants,
			unclassified_remaining: unclassified(conn, generation)?,
		};
		self.record(operation, &key, request.digest, &receipt)?;
		Ok(receipt)
	}

	pub fn reopen_carried_review_unit(&self, request: &Reopening<'_>) -> Result<ReopeningReceipt> {
		let generation = self.impact_generation()?;
		let operation = Operation::ReopenCarriedReviewUnit;
		let key = format!("{}:{}", operation.as_str(), request.key.expose());
		if let Some(receipt) = self.replay(operation, &key, request.digest)? {
			return Ok(receipt);
		}
		let conn = self.transaction.conn;
		let epoch: u64 = conn
			.query_row(
				"SELECT assignment_epoch FROM review_units WHERE review_unit_id=?1 AND generation_id=?2 AND status='open' AND impact_state IS NOT 'pending' AND impact_state IS NOT 're_review'",
				params![request.unit, generation],
				|r| r.get(0),
			)
			.optional()?
			.ok_or(Error::ScopeDenied)?;
		let result: Option<i64> =
			conn.query_row(CARRIED_RESULT, [request.unit], |r| r.get(0)).optional()?;
		let Some(result) = result else { return Err(conflict()) };
		invalidate(conn, request.unit)?;
		conn.execute(
			"UPDATE review_units SET impact_state='re_review',impact_rationale=?2 WHERE review_unit_id=?1",
			params![request.unit, request.reason.expose()],
		)?;
		let receipt = ReopeningReceipt {
			review_unit_id: request.unit,
			assignment_epoch: epoch,
			invalidated_result_id: Some(result),
			dependants_re_reviewed: re_review_dependants(conn, generation, request.unit)?,
		};
		self.record(operation, &key, request.digest, &receipt)?;
		Ok(receipt)
	}

	/// Changed paths from position `cursor` on, as listed in an impact lease.
	/// The next cursor follows the last position read.
	pub fn changed_paths(&self, cursor: u64, limit: u8) -> Result<ChangedPage> {
		let generation = self.impact_generation()?;
		let conn = self.transaction.conn;
		let after = i64::try_from(cursor).map_err(|_| conflict())? - 1;
		let (entries, last, omitted) = crate::admission_claim::impact_paths_after(
			conn,
			self.job.repo_id,
			generation,
			after,
			usize::from(limit),
		)?;
		let remaining: u64 = conn.query_row(
			"SELECT COUNT(*) FROM generation_path_changes WHERE generation_id=?1 AND position>?2",
			params![generation, last.unwrap_or(after)],
			|r| r.get(0),
		)?;
		let _ = omitted;
		Ok(ChangedPage {
			entries,
			next_cursor: if remaining > 0 { last.map(|p| p as u64 + 1) } else { None },
			remaining,
		})
	}

	/// Units carried with a result whose refs contain `query`, after `cursor`.
	pub fn carried_units(&self, query: &str, cursor: u64, limit: u8) -> Result<CarriedPage> {
		let generation = self.impact_generation()?;
		let conn = self.transaction.conn;
		let after = i64::try_from(cursor).map_err(|_| conflict())?;
		let filter = "u.generation_id=?1 AND u.status='open' AND u.review_unit_id>?2
			 AND EXISTS(SELECT 1 FROM review_unit_results r WHERE r.review_unit_id=u.review_unit_id AND r.invalidated=0 AND r.origin_review_unit_id IS NOT NULL)
			 AND EXISTS(SELECT 1 FROM json_each(u.source_refs) ref WHERE instr(json_extract(ref.value,'$.path'),?3)>0)";
		let mut statement = conn.prepare(&format!(
			"SELECT u.review_unit_id,u.assignment_epoch,u.title,u.source_refs,u.source,
			 (SELECT r.review_unit_result_id FROM review_unit_results r WHERE r.review_unit_id=u.review_unit_id AND r.invalidated=0 AND r.origin_review_unit_id IS NOT NULL ORDER BY r.review_unit_result_id DESC LIMIT 1),
			 (SELECT r.disposition FROM review_unit_results r WHERE r.review_unit_id=u.review_unit_id AND r.invalidated=0 AND r.origin_review_unit_id IS NOT NULL ORDER BY r.review_unit_result_id DESC LIMIT 1)
			 FROM review_units u WHERE {filter} ORDER BY u.review_unit_id LIMIT ?4"
		))?;
		let units = statement
			.query_map(params![generation, after, query, i64::from(limit)], |r| {
				crate::ingress::require_agent_source(r, 4)?;
				Ok(CarriedUnit {
					id: r.get(0)?,
					epoch: r.get(1)?,
					title: crate::ingress::title(r, 2)?,
					refs: crate::ingress::unit_refs(r, 3)?,
					result_id: r.get(5)?,
					disposition: r.get(6)?,
				})
			})?
			.collect::<rusqlite::Result<Vec<_>>>()?;
		let last = units.last().map(|u| u.id).unwrap_or(after);
		let remaining: u64 = conn.query_row(
			&format!("SELECT COUNT(*) FROM review_units u WHERE {filter}"),
			params![generation, last, query],
			|r| r.get(0),
		)?;
		Ok(CarriedPage { next_cursor: (remaining > 0).then_some(last as u64), units, remaining })
	}
}

/// Carries the predecessor's latest conclusive result of a touched unit,
/// with the agent's current refs and rationale; false when it has none.
fn carry_result(
	scope: &PhaseScope<'_, '_>, request: &Classification<'_>, generation: i64, refs: &str,
) -> Result<bool> {
	let conn = scope.transaction.conn;
	let changed = conn.execute(
		"INSERT INTO review_unit_results(review_unit_id,produced_by_job_id,commit_sha,profile_version,disposition,inspected_refs,counterevidence,proof_gaps,result_payload,result_digest,created_at,source,carried_from_result_id,carry_depth,carry_base_commit_sha,carry_rationale,original_created_at,origin_review_unit_id,origin_assignment_epoch,carried_refs)
		 SELECT ?1,?2,g.generation_commit_sha,g.profile_version,r.disposition,r.inspected_refs,r.counterevidence,r.proof_gaps,r.result_payload,r.result_digest,?3,'agent',r.review_unit_result_id,r.carry_depth+1,p.generation_commit_sha,?4,
		  COALESCE(r.original_created_at,r.created_at),COALESCE(r.origin_review_unit_id,r.review_unit_id),
		  CASE WHEN r.origin_review_unit_id IS NULL THEN pu.assignment_epoch ELSE r.origin_assignment_epoch END,?5
		 FROM review_units u JOIN review_generations g ON g.generation_id=u.generation_id
		 JOIN review_generations p ON p.generation_id=g.predecessor_generation_id
		 JOIN review_units pu ON pu.review_unit_id=u.carried_from_review_unit_id
		 JOIN review_unit_results r ON r.review_unit_result_id=(SELECT x.review_unit_result_id FROM review_unit_results x WHERE x.review_unit_id=pu.review_unit_id AND x.invalidated=0
		  AND x.disposition IN('lead_created','no_lead_found','not_applicable') ORDER BY x.review_unit_result_id DESC LIMIT 1)
		 WHERE u.review_unit_id=?1 AND u.generation_id=?6",
		params![
			request.unit,
			scope.job.id,
			scope.transaction.now,
			request.rationale.map(BoundedText::expose),
			refs,
			generation
		],
	)?;
	Ok(changed == 1)
}

fn invalidate(conn: &Connection, unit: i64) -> Result<()> {
	conn.execute(
		"UPDATE review_unit_results SET invalidated=1,invalidated_reason='impact re-review' WHERE review_unit_id=?1 AND invalidated=0",
		[unit],
	)?;
	Ok(())
}

/// Moves every declared dependant of `unit`, transitively, to re-review:
/// its carried result is invalidated. Returns how many moved.
fn re_review_dependants(conn: &Connection, generation: i64, unit: i64) -> Result<u32> {
	let mut queue = vec![unit];
	let mut moved = 0u32;
	while let Some(current) = queue.pop() {
		let dependants: Vec<i64> = conn
			.prepare("SELECT review_unit_id FROM review_units WHERE generation_id=?1 AND status='open' AND impact_state IS NOT 're_review'
			 AND EXISTS(SELECT 1 FROM json_each(review_units.depends_on) WHERE value=?2)")?
			.query_map(params![generation, current], |r| r.get(0))?
			.collect::<rusqlite::Result<_>>()?;
		for dependant in dependants {
			invalidate(conn, dependant)?;
			conn.execute(
				"UPDATE review_units SET impact_state='re_review' WHERE review_unit_id=?1",
				[dependant],
			)?;
			moved = moved.saturating_add(1);
			queue.push(dependant);
		}
	}
	Ok(moved)
}

fn unclassified(conn: &Connection, generation: i64) -> Result<u32> {
	let count: i64 = conn.query_row(
		"SELECT COUNT(*) FROM review_units WHERE generation_id=?1 AND impact_state='pending'",
		[generation],
		|r| r.get(0),
	)?;
	u32::try_from(count).map_err(|_| conflict())
}
