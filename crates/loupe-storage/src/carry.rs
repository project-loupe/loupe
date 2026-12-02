//! Carry-forward of a predecessor generation's review state into a sealed
//! successor that may carry it. Every function belongs to the caller's
//! immediate transaction and writes nothing when it fails.
#![cfg_attr(not(test), expect(dead_code, reason = "the carry entry point calls these"))]
use std::collections::HashMap;

use loupe_core::carry_plan::{
	plan_carry, CarryClass, PredecessorUnit, RefPath, RefsPlan, UnitPlan,
};
use loupe_core::inventory_diff::InventoryDiff;
use loupe_core::text::SourceRef;
use loupe_provenance::{Agent, Source};
use rusqlite::{params, Connection, OptionalExtension};

use crate::source_refs::{InspectedRefs, SourceRefs, UnitRefs};
use crate::{Conflict, Error, Result};

const CONCLUSIVE: &str = concat!(
	"(SELECT r.review_unit_result_id FROM review_unit_results r WHERE ",
	crate::review_coverage::result_is_current!(
		"r.disposition IN ('lead_created','no_lead_found','not_applicable')"
	),
	" ORDER BY r.review_unit_result_id DESC LIMIT 1)"
);

/// What a plan needs to know about one predecessor unit that is not retired.
struct InputUnit {
	id: i64,
	refs: UnitRefs<Agent>,
	listed: Vec<bool>,
	/// The latest current conclusive result and its current inspected refs.
	result: Option<(i64, InspectedRefs<Agent>, Vec<bool>)>,
	depends_on: Vec<i64>,
	/// Open, not stale and not held: a unit whose result may be carried.
	carryable: bool,
}

/// The predecessor's units as the carry plan reads them.
pub struct PlanInputs {
	units: Vec<InputUnit>,
	retired: Vec<i64>,
}

impl PlanInputs {
	pub fn load(scope: &crate::scope::RepoScope<'_>, predecessor: i64) -> Result<Self> {
		Self::load_raw(scope.conn, scope.repo_id, predecessor)
	}

	pub(crate) fn load_raw(conn: &Connection, repo: i64, predecessor: i64) -> Result<Self> {
		crate::ownership::generation(
			conn,
			repo,
			predecessor,
			crate::Ownership::InventoryGeneration,
		)?;
		let mut listed = conn.prepare("SELECT EXISTS(SELECT 1 FROM generation_inventory WHERE generation_id=?1 AND source_path=?2 AND manifest_position IS NOT NULL)")?;
		let mut is_listed = |path: &str| -> Result<bool> {
			Ok(listed.query_row(params![predecessor, path], |r| r.get(0))?)
		};
		let mut statement = conn.prepare(&format!(
			"SELECT u.review_unit_id,u.status,u.source_refs,u.depends_on,u.source,{CONCLUSIVE},
			 u.status='open' AND u.stale=0 AND NOT EXISTS(SELECT 1 FROM review_unit_holds h WHERE h.review_unit_id=u.review_unit_id)
			 FROM review_units u JOIN review_generations g ON g.generation_id=u.generation_id
			 WHERE u.generation_id=?1 AND g.repo_id=?2 ORDER BY u.review_unit_id"
		))?;
		let rows = statement
			.query_map(params![predecessor, repo], |r| {
				let status: crate::review_units::Status = crate::review::parsed(r, 1)?;
				if status == crate::review_units::Status::Retired {
					return Ok(Err(r.get::<_, i64>(0)?));
				}
				crate::ingress::require_agent_source(r, 4)?;
				Ok(Ok((
					r.get::<_, i64>(0)?,
					crate::ingress::unit_refs(r, 2)?,
					crate::ingress::admission_dependencies(r, 3)?,
					r.get::<_, Option<i64>>(5)?,
					r.get::<_, bool>(6)?,
				)))
			})?
			.collect::<rusqlite::Result<Vec<_>>>()?;
		let mut inputs = Self { units: Vec::new(), retired: Vec::new() };
		for row in rows {
			let (id, refs, depends_on, result, carryable) = match row {
				Ok(unit) => unit,
				Err(retired) => {
					inputs.retired.push(retired);
					continue;
				},
			};
			let listed = refs
				.as_slice()
				.iter()
				.map(|r| is_listed(r.path.expose()))
				.collect::<Result<_>>()?;
			let result = match result {
				Some(result) => {
					let inspected = current_inspected_raw(conn, result)?;
					let listed = inspected
						.as_slice()
						.iter()
						.map(|r| is_listed(r.path.expose()))
						.collect::<Result<_>>()?;
					Some((result, inspected, listed))
				},
				None => None,
			};
			inputs.units.push(InputUnit { id, refs, listed, result, depends_on, carryable });
		}
		Ok(inputs)
	}

	pub fn retired(&self) -> &[i64] {
		&self.retired
	}

	/// The carry plan of every unit that is not retired, in id order.
	pub fn plan<'a, S: Source>(&'a self, diff: &'a InventoryDiff<S>) -> Vec<UnitPlan<'a>> {
		let paths = |refs: &'a [SourceRef<Agent>], listed: &[bool]| -> Vec<RefPath<'a>> {
			refs.iter()
				.zip(listed)
				.map(|(r, listed)| RefPath { path: r.path.expose(), listed: *listed })
				.collect()
		};
		let refs: Vec<(Vec<RefPath<'a>>, Vec<RefPath<'a>>)> = self
			.units
			.iter()
			.map(|unit| {
				(
					paths(unit.refs.as_slice(), &unit.listed),
					unit.result.as_ref().map_or_else(Vec::new, |(_, inspected, listed)| {
						paths(inspected.as_slice(), listed)
					}),
				)
			})
			.collect();
		let units: Vec<PredecessorUnit<'_, 'a>> = self
			.units
			.iter()
			.zip(&refs)
			.map(|(unit, (refs, inspected))| PredecessorUnit {
				id: unit.id,
				refs,
				inspected,
				depends_on: &unit.depends_on,
			})
			.collect();
		plan_carry(&units, &self.retired, diff)
	}
}

/// Inspected refs as they stand in the generation holding the result.
fn current_inspected_raw(conn: &Connection, result: i64) -> Result<InspectedRefs<Agent>> {
	Ok(conn.query_row(
		"SELECT CASE WHEN origin_review_unit_id IS NULL THEN inspected_refs ELSE carried_refs END FROM review_unit_results WHERE review_unit_result_id=?1",
		[result],
		|r| crate::ingress::inspected_refs(r, 0),
	)?)
}

/// Canonical JSON of the refs that remain, at their paths in the successor,
/// and of those that do not, if any. Paths come from the plan, which took
/// them from the refs or from the successor's manifest; the caller re-reads
/// the stored columns through the ref ingress.
fn split_refs<const MAX: usize>(
	refs: &SourceRefs<MAX, Agent>, plan: &RefsPlan<'_>,
) -> Result<(String, Option<String>)> {
	let values = refs
		.as_slice()
		.iter()
		.map(serde_json::to_value)
		.collect::<std::result::Result<Vec<_>, _>>()
		.map_err(|_| Error::Conflict(Conflict::CheckpointEvidence))?;
	let surviving: Vec<serde_json::Value> = plan
		.surviving()
		.map(|(index, path)| {
			let mut value = values[index].clone();
			value["path"] = serde_json::Value::String(path.to_owned());
			value
		})
		.collect();
	let removed: Vec<serde_json::Value> =
		plan.removed().map(|(index, _)| values[index].clone()).collect();
	let text = |values: Vec<serde_json::Value>| {
		String::from_utf8(crate::canonical::canonical_bytes(&serde_json::Value::Array(values)))
			.map_err(|_| Error::Conflict(Conflict::CheckpointEvidence))
	};
	Ok((text(surviving)?, if removed.is_empty() { None } else { Some(text(removed)?) }))
}

/// The generations and work a carry joins.
pub(crate) struct Context<'a> {
	pub predecessor: i64,
	pub predecessor_commit: &'a str,
	pub successor: i64,
	pub successor_commit: &'a str,
	pub job: i64,
	pub now: i64,
}

// debug-ok: counts only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnitCounts {
	pub untouched: u64,
	pub touched: u64,
	pub forced: u64,
	pub results: u64,
}

/// Re-creates every unit of the plan in the successor, carrying the result
/// of each untouched one that has a current conclusive result, and returns
/// the new id of each former one.
pub(crate) fn carry_units_raw(
	tx: &Connection, ctx: &Context<'_>, inputs: &PlanInputs, plans: &[UnitPlan<'_>],
) -> Result<(HashMap<i64, i64>, UnitCounts)> {
	if plans.len() != inputs.units.len()
		|| plans.iter().zip(&inputs.units).any(|(plan, unit)| plan.id != unit.id)
	{
		return Err(Error::Conflict(Conflict::GenerationState));
	}
	let mut counts = UnitCounts::default();
	let mut ids = HashMap::with_capacity(plans.len());
	let mut insert = tx.prepare("INSERT INTO review_units(generation_id,client_review_unit_key,title,objective,status,priority_band,priority_proposal,source_refs,closure_criteria,semantic_context,carry_depth,carried_from_review_unit_id,created_by_job_id,created_at,source,impact_state,removed_refs)
		SELECT ?1,client_review_unit_key,title,objective,'open',priority_band,priority_proposal,?2,closure_criteria,semantic_context,carry_depth+1,review_unit_id,?3,?4,'agent',?5,?6
		FROM review_units WHERE review_unit_id=?7 AND generation_id=?8")?;
	let mut result = tx.prepare("INSERT INTO review_unit_results(review_unit_id,produced_by_job_id,commit_sha,profile_version,disposition,inspected_refs,counterevidence,proof_gaps,result_payload,result_digest,created_at,source,carried_from_result_id,carry_depth,carry_base_commit_sha,original_created_at,origin_review_unit_id,origin_assignment_epoch,carried_refs)
		SELECT ?1,?2,?3,(SELECT profile_version FROM review_generations WHERE generation_id=?4),r.disposition,r.inspected_refs,r.counterevidence,r.proof_gaps,r.result_payload,r.result_digest,?5,'agent',r.review_unit_result_id,r.carry_depth+1,?6,
		 COALESCE(r.original_created_at,r.created_at),COALESCE(r.origin_review_unit_id,r.review_unit_id),
		 CASE WHEN r.origin_review_unit_id IS NULL THEN u.assignment_epoch ELSE r.origin_assignment_epoch END,
		 CASE WHEN r.origin_review_unit_id IS NULL THEN r.inspected_refs ELSE r.carried_refs END
		FROM review_unit_results r JOIN review_units u ON u.review_unit_id=r.review_unit_id WHERE r.review_unit_result_id=?7")?;
	for (plan, unit) in plans.iter().zip(&inputs.units) {
		let (refs, removed) = split_refs(&unit.refs, &plan.refs)?;
		let impact = match plan.class {
			CarryClass::Untouched => {
				counts.untouched += 1;
				None
			},
			CarryClass::Touched => {
				counts.touched += 1;
				Some("pending")
			},
			CarryClass::ForcedReReview => {
				counts.forced += 1;
				Some("re_review")
			},
		};
		if insert.execute(params![
			ctx.successor,
			refs,
			ctx.job,
			ctx.now,
			impact,
			removed,
			unit.id,
			ctx.predecessor
		])? != 1
		{
			return Err(Error::Conflict(Conflict::GenerationState));
		}
		let id = tx.last_insert_rowid();
		ids.insert(unit.id, id);
		if plan.class == CarryClass::Untouched
			&& unit.carryable
			&& let Some((carried, _, _)) = &unit.result
		{
			result.execute(params![
				id,
				ctx.job,
				ctx.successor_commit,
				ctx.successor,
				ctx.now,
				ctx.predecessor_commit,
				carried
			])?;
			counts.results += 1;
		}
	}
	let mut dependencies =
		tx.prepare("UPDATE review_units SET depends_on=?2 WHERE review_unit_id=?1")?;
	for plan in plans {
		if plan.dependencies.is_empty() {
			continue;
		}
		let remapped = plan
			.dependencies
			.iter()
			.map(|former| {
				ids.get(former).copied().ok_or(Error::Conflict(Conflict::GenerationState))
			})
			.collect::<Result<Vec<i64>>>()?;
		let json = serde_json::to_string(&remapped)
			.map_err(|_| Error::Conflict(Conflict::GenerationState))?;
		dependencies.execute(params![ids[&plan.id], json])?;
	}
	Ok((ids, counts))
}

/// Carries dispositions and unit mappings of entries whose path, mode and
/// object id are unchanged, or that moved exactly. A mapping survives only
/// to a unit the successor re-created; an entry left without one stays
/// unresolved, as does every changed or added entry. The successor's path
/// changes must already be recorded.
pub(crate) fn carry_inventory_raw(
	tx: &Connection, ctx: &Context<'_>, ids: &HashMap<i64, i64>,
) -> Result<()> {
	tx.execute_batch(
		"CREATE TEMP TABLE IF NOT EXISTS carry_units(former INTEGER PRIMARY KEY, current INTEGER NOT NULL);
		 DELETE FROM temp.carry_units;",
	)?;
	{
		let mut map = tx.prepare("INSERT INTO temp.carry_units(former,current) VALUES(?1,?2)")?;
		for (former, current) in ids {
			map.execute(params![former, current])?;
		}
	}
	// Pairs of a predecessor entry and the successor entry it became.
	for pairs in [
		"SELECT p.inventory_entry_id AS before,s.inventory_entry_id AS after,p.disposition,p.disposition_reason
		 FROM generation_inventory p JOIN generation_inventory s ON s.generation_id=?2 AND s.raw_path=p.raw_path
		 WHERE p.generation_id=?1 AND p.manifest_position IS NOT NULL AND s.manifest_position IS NOT NULL
		 AND s.git_mode=p.git_mode AND s.blob_sha=p.blob_sha",
		"SELECT p.inventory_entry_id AS before,s.inventory_entry_id AS after,p.disposition,p.disposition_reason
		 FROM generation_path_changes c
		 JOIN generation_inventory p ON p.generation_id=?1 AND p.raw_path=c.old_path
		 JOIN generation_inventory s ON s.generation_id=?2 AND s.raw_path=c.new_path
		 WHERE c.generation_id=?2 AND c.kind='moved' AND p.manifest_position IS NOT NULL AND s.manifest_position IS NOT NULL",
	] {
		tx.execute(
			&format!(
				"WITH pairs AS ({pairs})
				 UPDATE generation_inventory SET disposition=pairs.disposition,disposition_reason=pairs.disposition_reason
				 FROM pairs WHERE generation_inventory.inventory_entry_id=pairs.after
				 AND pairs.disposition IN ('context','excluded')"
			),
			params![ctx.predecessor, ctx.successor],
		)?;
		tx.execute(
			&format!(
				"WITH pairs AS ({pairs})
				 INSERT INTO generation_inventory_units(generation_id,inventory_entry_id,review_unit_id)
				 SELECT ?2,pairs.after,m.current FROM pairs
				 JOIN generation_inventory_units pm ON pm.generation_id=?1 AND pm.inventory_entry_id=pairs.before
				 JOIN temp.carry_units m ON m.former=pm.review_unit_id
				 WHERE pairs.disposition='mapped'"
			),
			params![ctx.predecessor, ctx.successor],
		)?;
	}
	tx.execute(
		"UPDATE generation_inventory SET disposition='mapped',disposition_reason=NULL
		 WHERE generation_id=?1 AND manifest_position IS NOT NULL AND inventory_entry_id IN
		 (SELECT inventory_entry_id FROM generation_inventory_units WHERE generation_id=?1)",
		[ctx.successor],
	)?;
	tx.execute_batch("DROP TABLE temp.carry_units;")?;
	Ok(())
}

pub fn retire_unit(scope: &crate::scope::RepoScope<'_>, unit: i64) -> Result<()> {
	scope.require_operator()?;
	retire_unit_raw(scope.conn, scope.repo_id, unit)
}

/// Retires a unit and drops its inventory mappings; an entry left without a
/// mapping becomes unresolved.
pub(crate) fn retire_unit_raw(tx: &Connection, repo: i64, unit: i64) -> Result<()> {
	let generation: i64 = tx
		.query_row(
			"SELECT u.generation_id FROM review_units u JOIN review_generations g ON g.generation_id=u.generation_id WHERE u.review_unit_id=?1 AND g.repo_id=?2 AND u.status IN('open','deferred')",
			params![unit, repo],
			|r| r.get(0),
		)
		.optional()?
		.ok_or(Error::Conflict(Conflict::UnitState))?;
	tx.execute("UPDATE review_units SET status='retired' WHERE review_unit_id=?1", [unit])?;
	tx.execute(
		"DELETE FROM generation_inventory_units WHERE generation_id=?1 AND review_unit_id=?2",
		params![generation, unit],
	)?;
	tx.execute(
		"UPDATE generation_inventory SET disposition='unresolved' WHERE generation_id=?1 AND disposition='mapped'
		 AND NOT EXISTS(SELECT 1 FROM generation_inventory_units m WHERE m.generation_id=?1 AND m.inventory_entry_id=generation_inventory.inventory_entry_id)",
		[generation],
	)?;
	Ok(())
}

#[cfg(test)]
#[path = "carry_tests.rs"]
mod tests;
