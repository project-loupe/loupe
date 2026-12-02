//! Rebuildable generations; all lifecycle writes are caller-transactional.
use loupe_core::text::policy::{Payload, Reason, RevisionText};
use loupe_core::text::{BoundedJson, BoundedText};
use loupe_provenance::{Agent, Db, Source};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::review::{changed, classify, optional, parsed, string_enum};
use crate::{inventory, ownership, Conflict, Entity, Error, Ownership, Result};

string_enum!(State { Building => "building", Active => "active", Retired => "retired" });
string_enum!(Coverage { Complete => "complete", Partial => "partial", Unknown => "unknown" });
string_enum!(Corroboration { Pending => "pending", Sampled => "sampled", Satisfied => "satisfied", Contradicted => "contradicted" });
string_enum!(CarryBasis { FreshRequested => "fresh_requested", FreshInterval => "fresh_interval", FreshAncestry => "fresh_ancestry", FreshManifest => "fresh_manifest", FreshSecurityModel => "fresh_security_model", FreshLimit => "fresh_limit", Carried => "carried" });
string_enum!(Ancestry { Descendant => "descendant", NotDescendant => "not_descendant", Unknown => "unknown" });
/// A modern frozen profile admitted from durable Agent content, never a
/// reclassification of a legacy operator/database payload.
// debug-ok: profile and digest owners redact; version is a positive scalar.
#[derive(Debug, Clone)]
pub struct FrozenProfile {
	pub version: std::num::NonZeroU32,
	pub digest: loupe_core::review_metadata::ReviewDigest<Db>,
	pub profile: loupe_core::review_payload::GeneratedProfile<Agent>,
}
pub struct NewGeneration<'a, S: Source> {
	pub predecessor_generation_id: Option<i64>,
	pub commit_sha: &'a BoundedText<RevisionText, S>,
	pub workflow_contract_version: i64,
}
// debug-ok: Generation text and JSON owners redact; inventory digest, states and identifiers are metadata.
#[derive(Debug, Clone)]
pub struct Generation {
	pub generation_id: i64,
	pub repo_id: i64,
	pub predecessor_generation_id: Option<i64>,
	pub commit_sha: BoundedText<RevisionText, Db>,
	pub state: State,
	pub workflow_contract_version: i64,
	pub profile_version: i64,
	pub generated_profile: Option<BoundedJson<Payload, Db>>,
	pub inventory_digest: Option<Vec<u8>>,
	pub coverage: Coverage,
	pub corroboration: Corroboration,
	pub pending_follow_up: Option<BoundedJson<Payload, Db>>,
	pub created_at: i64,
	pub activated_at: Option<i64>,
	pub retired_at: Option<i64>,
	pub retired_reason: Option<BoundedText<Reason, Db>>,
	/// Unset before the successor is sealed and for a generation without a
	/// predecessor.
	pub carry_basis: Option<CarryBasis>,
	pub predecessor_ancestry: Option<Ancestry>,
	/// Unset without a profile, and for profiles stored before schema v8.
	pub profile_created_at: Option<i64>,
}
// debug-ok: coverage rollup contains only readiness and counts of outstanding work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageRollup {
	/// Derived readiness, including managed preparation even for empty work.
	pub ready: bool,
	pub missing_results: i64,
	pub needs_follow_up: i64,
	pub unresolved_inventory: i64,
}
impl CoverageRollup {
	pub fn complete(self) -> bool {
		self.ready
			&& self.missing_results == 0
			&& self.needs_follow_up == 0
			&& self.unresolved_inventory == 0
	}
}

const COLUMNS: &str = "generation_id,repo_id,predecessor_generation_id,generation_commit_sha,state,workflow_contract_version,profile_version,generated_profile,inventory_digest,coverage,corroboration_state,pending_follow_up,created_at,activated_at,retired_at,retired_reason,generated_profile_source,carry_basis,predecessor_ancestry,profile_created_at";
fn row(r: &Row<'_>) -> rusqlite::Result<Generation> {
	crate::ingress::require_known_source(r, 16)?;
	Ok(Generation {
		generation_id: r.get(0)?,
		repo_id: r.get(1)?,
		predecessor_generation_id: r.get(2)?,
		commit_sha: crate::ingress::revision(r, 3)?,
		state: parsed(r, 4)?,
		workflow_contract_version: r.get(5)?,
		profile_version: r.get(6)?,
		generated_profile: crate::ingress::optional_db_payload(r, 7)?,
		inventory_digest: r.get(8)?,
		coverage: parsed(r, 9)?,
		corroboration: parsed(r, 10)?,
		pending_follow_up: crate::ingress::optional_db_payload(r, 11)?,
		created_at: r.get(12)?,
		activated_at: r.get(13)?,
		retired_at: r.get(14)?,
		retired_reason: crate::ingress::optional_reason(r, 15)?,
		carry_basis: optional(r, 17)?,
		predecessor_ancestry: optional(r, 18)?,
		profile_created_at: r.get(19)?,
	})
}

pub(crate) fn validate_stored_rows(conn: &Connection) -> Result<()> {
	crate::migrations::admission::scan(conn, "review_generations", COLUMNS, |r| -> Result<()> {
		let generation = row(r)?;
		if let Some(id) = generation.predecessor_generation_id {
			crate::migrations::admission::relation(
				ownership::generation(
					conn,
					generation.repo_id,
					id,
					Ownership::GenerationPredecessor,
				),
				"review_generations",
				"predecessor_generation_id",
			)?;
		}
		Ok(())
	})?;
	crate::migrations::admission::scan(
		conn,
		"review_generations",
		"generated_profile_digest",
		|_| Ok::<_, rusqlite::Error>(()),
	)
}
pub fn create<S: Source>(
	scope: &crate::scope::RepoScope<'_>, new: &NewGeneration<'_, S>, now: i64,
) -> Result<i64> {
	scope.require_operator()?;
	let tx = scope.conn;
	if let Some(parent) = new.predecessor_generation_id {
		ownership::generation(tx, scope.repo_id, parent, Ownership::GenerationPredecessor)?;
	}
	tx.execute("INSERT INTO review_generations (repo_id,predecessor_generation_id,generation_commit_sha,state,workflow_contract_version,created_at) VALUES (?1,?2,?3,'building',?4,?5)",params![scope.repo_id,new.predecessor_generation_id,new.commit_sha.expose(),new.workflow_contract_version,now])?;
	Ok(tx.last_insert_rowid())
}
#[cfg(test)]
pub(crate) fn get_raw(conn: &rusqlite::Connection, id: i64) -> Result<Option<Generation>> {
	Ok(conn
		.query_row(
			&format!("SELECT {COLUMNS} FROM review_generations WHERE generation_id=?1"),
			[id],
			row,
		)
		.optional()?)
}

/// The generation a campaign pins at `commit`, and its predecessor when it is
/// a successor being built.
// debug-ok: identifiers only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
	pub generation: i64,
	pub predecessor: Option<i64>,
}

/// One rule for every pin (D-10): the active generation at its own commit,
/// unless the campaign is fresh; otherwise a building successor of the active generation at `commit` is
/// resumed, unless the campaign is fresh and no fresh campaign built it.
/// Every other building generation of the repository is abandoned, and a new
/// one is created when none is resumed.
pub(crate) fn choose_raw(
	tx: &Connection, repo: i64, commit: &str, fresh: bool, now: i64,
) -> Result<Choice> {
	let active: Option<(i64, String, i64)> = tx
		.query_row(
			"SELECT generation_id,generation_commit_sha,workflow_contract_version FROM review_generations WHERE repo_id=?1 AND state='active'",
			[repo],
			|r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
		)
		.optional()?;
	let contract = loupe_core::WORKFLOW_CONTRACT_VERSION;
	if let Some((id, sha, version)) = &active
		&& sha == commit
		&& *version == contract
		&& !fresh
	{
		return Ok(Choice { generation: *id, predecessor: None });
	}
	let predecessor = active.as_ref().map(|(id, _, _)| *id);
	let resumed: Option<i64> = match predecessor {
		Some(predecessor) => tx
			.query_row(
				"SELECT g.generation_id FROM review_generations g WHERE g.repo_id=?1 AND g.state='building'
				 AND g.generation_commit_sha=?2 AND g.workflow_contract_version=?3 AND g.predecessor_generation_id=?4
				 AND (NOT ?5 OR EXISTS(SELECT 1 FROM review_campaigns c WHERE c.generation_id=g.generation_id AND c.fresh_reason IS NOT NULL))
				 ORDER BY g.created_at DESC,g.generation_id DESC LIMIT 1",
				params![repo, commit, contract, predecessor, fresh],
				|r| r.get(0),
			)
			.optional()?,
		None => None,
	};
	let reason = if active.is_some() { "abandoned successor" } else { "superseded bootstrap" };
	tx.execute(
		"UPDATE review_generations SET state='retired',retired_reason=?3,retired_at=?2 WHERE repo_id=?1 AND state='building' AND generation_id IS NOT ?4",
		params![repo, now, reason, resumed],
	)?;
	let generation = match resumed {
		Some(id) => id,
		None => {
			tx.execute("INSERT INTO review_generations(repo_id,predecessor_generation_id,generation_commit_sha,state,workflow_contract_version,created_at) VALUES(?1,?2,?3,'building',?4,?5)",params![repo,predecessor,commit,contract,now])?;
			tx.last_insert_rowid()
		},
	};
	Ok(Choice { generation, predecessor })
}

pub fn get(scope: &crate::scope::RepoScope<'_>, id: i64) -> Result<Option<Generation>> {
	get_for_repo_raw(scope.conn, scope.repo_id, id)
}
pub(crate) fn get_for_repo_raw(
	conn: &Connection, repo: i64, id: i64,
) -> Result<Option<Generation>> {
	Ok(conn
		.query_row(
			&format!(
				"SELECT {COLUMNS} FROM review_generations WHERE generation_id=?1 AND repo_id=?2"
			),
			params![id, repo],
			row,
		)
		.optional()?)
}
pub fn list_for_repo(scope: &crate::scope::RepoScope<'_>) -> Result<Vec<Generation>> {
	Ok(scope.conn.prepare(&format!("SELECT {COLUMNS} FROM review_generations WHERE repo_id=?1 ORDER BY created_at DESC,generation_id DESC"))?.query_map([scope.repo_id],row)?.collect::<rusqlite::Result<_>>()?)
}
pub fn activate(scope: &crate::scope::RepoScope<'_>, id: i64, now: i64) -> Result<()> {
	scope.require_operator()?;
	activate_raw(scope.conn, scope.repo_id, id, now)
}
pub(crate) fn activate_raw(tx: &Connection, repo: i64, id: i64, now: i64) -> Result<()> {
	let successor =
		get_for_repo_raw(tx, repo, id)?.ok_or(Error::NotFound(Entity::Generation, id))?;
	if successor.state != State::Building
		|| inventory::manifest_sealed_raw(tx, repo, id)? == Some(false)
	{
		return Err(Error::Conflict(Conflict::GenerationState));
	}
	let active: Option<i64> = tx
		.query_row(
			"SELECT generation_id FROM review_generations WHERE repo_id=?1 AND state='active'",
			[successor.repo_id],
			|r| r.get(0),
		)
		.optional()?;
	if let Some(active) = active {
		if successor.predecessor_generation_id != Some(active) {
			return Err(Error::Conflict(Conflict::GenerationPredecessor));
		}
		retire_superseded_raw(tx, repo, active, now)?;
	}
	changed(tx.execute("UPDATE review_generations SET state='active',activated_at=?2 WHERE generation_id=?1 AND repo_id=?3 AND state='building'",params![id,now,repo])
		.map_err(|e|classify(e,"review_generations.repo_id",Conflict::ActiveGeneration))?,Conflict::GenerationState)
}
fn retire_superseded_raw(tx: &Connection, repo: i64, id: i64, now: i64) -> Result<()> {
	changed(tx.execute("UPDATE review_generations SET state='retired',retired_reason='superseded',retired_at=?2 WHERE generation_id=?1 AND repo_id=?3 AND state='active'", params![id,now,repo])?, Conflict::GenerationState)
}
pub fn retire<S: Source>(
	scope: &crate::scope::RepoScope<'_>, id: i64, reason: &BoundedText<Reason, S>, now: i64,
) -> Result<()> {
	scope.require_operator()?;
	let tx = scope.conn;
	changed(tx.execute("UPDATE review_generations SET state='retired',retired_reason=?2,retired_at=?3 WHERE generation_id=?1 AND repo_id=?4 AND state='active'",params![id,reason.expose(),now,scope.repo_id])?,Conflict::GenerationState)
}
/// Discard rebuildable state from a bootstrap that never became a baseline.
pub fn abandon<S: Source>(
	scope: &crate::scope::RepoScope<'_>, id: i64, reason: &BoundedText<Reason, S>, now: i64,
) -> Result<()> {
	scope.require_operator()?;
	let tx = scope.conn;
	changed(tx.execute("UPDATE review_generations SET state='retired',retired_reason=?2,retired_at=?3 WHERE generation_id=?1 AND repo_id=?4 AND state='building'",params![id,reason.expose(),now,scope.repo_id])?,Conflict::GenerationState)
}
/// Legacy setup only; managed generations publish through their bootstrap owner.
pub fn set_profile<S: Source>(
	scope: &crate::scope::RepoScope<'_>, id: i64, version: i64, profile: &BoundedJson<Payload, S>,
) -> Result<()> {
	scope.require_operator()?;
	let tx = scope.conn;
	if inventory::manifest_sealed(scope, id)?.is_some() {
		return Err(Error::Conflict(Conflict::GenerationState));
	}
	changed(tx.execute("UPDATE review_generations SET profile_version=?2,generated_profile=?3,generated_profile_digest=?4,generated_profile_source=?6 WHERE generation_id=?1 AND repo_id=?5 AND state IN ('building','active') AND ?2>0 AND (?2>profile_version OR generated_profile IS NULL)",params![id,version,profile.expose(),profile.digest().as_slice(),scope.repo_id,S::NAME])?,Conflict::GenerationState)
}
pub fn set_corroboration(
	scope: &crate::scope::RepoScope<'_>, id: i64, state: Corroboration,
) -> Result<()> {
	scope.require_operator()?;
	let tx = scope.conn;
	changed(tx.execute("UPDATE review_generations SET corroboration_state=?2,coverage=CASE WHEN ?2<>'satisfied' AND coverage='complete' THEN 'partial' ELSE coverage END WHERE generation_id=?1 AND repo_id=?3 AND state IN ('building','active')",params![id,state.as_str(),scope.repo_id])?,Conflict::GenerationState)
}
pub fn set_coverage(
	scope: &crate::scope::RepoScope<'_>, id: i64, coverage: Coverage,
) -> Result<()> {
	scope.require_operator()?;
	set_coverage_raw(scope.conn, scope.repo_id, id, coverage)
}
pub(crate) fn set_coverage_raw(
	tx: &Connection, repo: i64, id: i64, coverage: Coverage,
) -> Result<()> {
	if coverage == Coverage::Complete
		&& (inventory::manifest_sealed_raw(tx, repo, id)? == Some(false)
			|| !coverage_rollup_raw(tx, repo, id)?.complete())
	{
		return Err(Error::Conflict(Conflict::Coverage));
	}
	changed(tx.execute("UPDATE review_generations SET coverage=?2 WHERE generation_id=?1 AND repo_id=?3 AND state IN ('building','active') AND (?2<>'complete' OR corroboration_state='satisfied')",params![id,coverage.as_str(),repo])?,Conflict::Coverage)
}
pub fn coverage_rollup(scope: &crate::scope::RepoScope<'_>, id: i64) -> Result<CoverageRollup> {
	coverage_rollup_raw(scope.conn, scope.repo_id, id)
}
pub(crate) fn coverage_rollup_raw(tx: &Connection, repo: i64, id: i64) -> Result<CoverageRollup> {
	let ready: bool = tx
		.query_row(
			&format!(
				"SELECT {} FROM review_generations g WHERE g.generation_id=?1 AND g.repo_id=?2",
				crate::review_coverage::GENERATION_READY
			),
			params![id, repo],
			|row| row.get(0),
		)
		.optional()?
		.ok_or(Error::NotFound(Entity::Generation, id))?;
	let held = "EXISTS(SELECT 1 FROM review_unit_holds h WHERE h.review_unit_id=u.review_unit_id)";
	let uncovered = format!("FROM review_units u JOIN review_generations g ON g.generation_id=u.generation_id WHERE u.generation_id=?1 AND g.repo_id=?2 AND (u.status IN ('open','deferred') OR {held}) AND ({held} OR NOT ({}))", crate::review_units::UNIT_COVERED);
	let missing_results =
		tx.query_row(&format!("SELECT COUNT(*) {uncovered}"), params![id, repo], |r| r.get(0))?;
	let needs_follow_up = tx.query_row(
		&format!(
			"SELECT COUNT(*) {uncovered} AND ({held} OR ({}))",
			crate::review_coverage::UNIT_FOLLOW_UP
		),
		params![id, repo],
		|r| r.get(0),
	)?;
	let unresolved_inventory = if inventory::manifest_sealed_raw(tx, repo, id)?.is_some() {
		// Historical nonmembers are retained evidence targets, not entries in
		// this manifest. Every persisted mapping must still name this source.
		tx.query_row(
			"SELECT COUNT(*) FROM generation_inventory i
			 WHERE i.generation_id=?1 AND i.manifest_position IS NOT NULL
			 AND EXISTS(SELECT 1 FROM review_generations g WHERE g.generation_id=i.generation_id AND g.repo_id=?2)
			 AND (i.disposition='unresolved' OR (i.disposition='mapped' AND (
			 NOT EXISTS (SELECT 1 FROM generation_inventory_units m
			   WHERE m.generation_id=i.generation_id AND m.inventory_entry_id=i.inventory_entry_id)
			 OR EXISTS (SELECT 1 FROM generation_inventory_units m
			   JOIN review_units u ON u.review_unit_id=m.review_unit_id AND u.generation_id=m.generation_id
			   WHERE m.generation_id=i.generation_id AND m.inventory_entry_id=i.inventory_entry_id
			   AND NOT loupe_unit_refs_contain(u.source_refs,i.source_path,u.source)))))",
			params![id, repo], |row| row.get(0),
		)?
	} else {
		tx.query_row("SELECT COUNT(*) FROM generation_inventory WHERE generation_id=?1 AND EXISTS(SELECT 1 FROM review_generations g WHERE g.generation_id=generation_inventory.generation_id AND g.repo_id=?2) AND disposition='unresolved'",params![id,repo],|r|r.get(0))?
	};
	Ok(CoverageRollup { ready, missing_results, needs_follow_up, unresolved_inventory })
}
pub fn set_pending_follow_up<S: Source>(
	scope: &crate::scope::RepoScope<'_>, id: i64, follow_up: &BoundedJson<Payload, S>,
) -> Result<()> {
	scope.require_operator()?;
	let tx = scope.conn;
	changed(tx.execute("UPDATE review_generations SET pending_follow_up=?2 WHERE generation_id=?1 AND repo_id=?3 AND state IN ('building','active')",params![id,follow_up.expose(),scope.repo_id])?,Conflict::GenerationState)
}
pub(crate) fn coalesce_follow_up<S: Source>(
	scope: &crate::scope::RepoScope<'_>, id: i64, follow_up: &loupe_core::PendingFollowUp<'_, S>,
) -> Result<()> {
	scope.require_operator()?;
	let tx = scope.conn;
	changed(tx.execute("UPDATE review_generations SET pending_follow_up=?2 WHERE generation_id=?1 AND repo_id=?3 AND state IN ('building','active')", params![id,follow_up.canonical(),scope.repo_id])?, Conflict::GenerationState)
}
