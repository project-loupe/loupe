//! The paths that differ between a successor's inventory and its
//! predecessor's, as raw bytes, recorded once at seal and worked off in order.
use loupe_core::inventory_diff::InventoryDiff;
use loupe_provenance::{Db, Source};
use rusqlite::{params, Connection};

use crate::inventory::{InventoryPath, PathChangeKind};
use crate::review::{changed, parsed};
use crate::{ownership, Conflict, Error, Ownership, Result};

pub const MAX_PAGE: u32 = 256;

type Row<'a> = (PathChangeKind, Option<&'a [u8]>, Option<&'a [u8]>);

/// One differing path. `old` names the predecessor's entry and `new` the
/// successor's; a move names both.
// debug-ok: inventory paths redact; the rest is a position and closed state.
#[derive(Debug, Clone)]
pub struct PathChange {
	pub position: i64,
	pub kind: PathChangeKind,
	pub old: Option<InventoryPath<Db>>,
	pub new: Option<InventoryPath<Db>>,
	pub handled: bool,
}

pub fn record<S: Source>(
	scope: &crate::scope::RepoScope<'_>, generation: i64, diff: &InventoryDiff<S>,
) -> Result<u64> {
	scope.require_operator()?;
	record_raw(scope.conn, scope.repo_id, generation, diff)
}

/// Records every difference of a successor once, ordered by the path that
/// names it in the successor, or in the predecessor when it was deleted.
/// Returns the number of rows.
pub(crate) fn record_raw<S: Source>(
	tx: &Connection, repo: i64, generation: i64, diff: &InventoryDiff<S>,
) -> Result<u64> {
	ownership::generation(tx, repo, generation, Ownership::InventoryGeneration)?;
	let recorded: bool = tx.query_row(
		"SELECT EXISTS(SELECT 1 FROM generation_path_changes WHERE generation_id=?1)",
		[generation],
		|r| r.get(0),
	)?;
	if recorded {
		return Err(Error::Conflict(Conflict::GenerationState));
	}
	let mut rows: Vec<Row<'_>> = Vec::new();
	rows.extend(diff.added().iter().map(|e| (PathChangeKind::Added, None, Some(e.raw_path()))));
	rows.extend(
		diff.changed()
			.iter()
			.map(|e| (PathChangeKind::Changed, Some(e.raw_path()), Some(e.raw_path()))),
	);
	rows.extend(diff.deleted().iter().map(|e| (PathChangeKind::Deleted, Some(e.raw_path()), None)));
	rows.extend(diff.moves().iter().map(|found| {
		(PathChangeKind::Moved, Some(found.from.raw_path()), Some(found.to.raw_path()))
	}));
	rows.sort_by(|a, b| a.2.or(a.1).cmp(&b.2.or(b.1)));
	let mut insert = tx.prepare("INSERT INTO generation_path_changes(generation_id,position,kind,old_path,new_path) VALUES(?1,?2,?3,?4,?5)")?;
	for (position, (kind, old, new)) in rows.iter().enumerate() {
		insert.execute(params![generation, position as i64, kind.as_str(), old, new])?;
	}
	Ok(rows.len() as u64)
}

pub fn unhandled(
	scope: &crate::scope::RepoScope<'_>, generation: i64, after: Option<i64>, limit: u32,
) -> Result<Vec<PathChange>> {
	unhandled_raw(scope.conn, scope.repo_id, generation, after, limit)
}

/// Unhandled changes after position `after`, in position order. The last
/// position returned is the cursor for the next page.
pub(crate) fn unhandled_raw(
	conn: &Connection, repo: i64, generation: i64, after: Option<i64>, limit: u32,
) -> Result<Vec<PathChange>> {
	if !(1..=MAX_PAGE).contains(&limit) {
		return Err(Error::Conflict(Conflict::InventoryLimit));
	}
	ownership::generation(conn, repo, generation, Ownership::InventoryGeneration)?;
	let mut statement = conn.prepare(
		"SELECT c.position,c.kind,c.handled,c.old_path IS NOT NULL,c.new_path IS NOT NULL,
		 o.path,o.raw_path,o.source_path,o.disposition_reason,
		 n.path,n.raw_path,n.source_path,n.disposition_reason
		 FROM generation_path_changes c JOIN review_generations g ON g.generation_id=c.generation_id
		 LEFT JOIN generation_inventory o ON o.generation_id=g.predecessor_generation_id
		  AND o.raw_path=c.old_path AND o.manifest_position IS NOT NULL
		 LEFT JOIN generation_inventory n ON n.generation_id=c.generation_id
		  AND n.raw_path=c.new_path AND n.manifest_position IS NOT NULL
		 WHERE c.generation_id=?1 AND g.repo_id=?2 AND c.handled=0 AND c.position>?3
		 ORDER BY c.position LIMIT ?4",
	)?;
	let rows = statement.query_map(params![generation, repo, after.unwrap_or(-1), limit], |r| {
		let side = |listed: usize, first: usize| -> rusqlite::Result<Option<InventoryPath<Db>>> {
			if !r.get::<_, bool>(listed)? {
				return Ok(None);
			}
			if matches!(r.get_ref(first + 1)?, rusqlite::types::ValueRef::Null) {
				return Err(crate::review::invalid_scalar(first + 1));
			}
			let representable =
				r.get::<_, Option<String>>(first + 3)?.as_deref() != Some("unrepresentable-path");
			crate::ingress::stored_inventory_path(r, first, first + 1, first + 2, representable)
				.map(Some)
		};
		Ok(PathChange {
			position: r.get(0)?,
			kind: parsed(r, 1)?,
			handled: r.get(2)?,
			old: side(3, 5)?,
			new: side(4, 9)?,
		})
	})?;
	Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn mark_handled(
	scope: &crate::scope::RepoScope<'_>, generation: i64, position: i64,
) -> Result<()> {
	scope.require_operator()?;
	mark_handled_raw(scope.conn, scope.repo_id, generation, position)
}

pub(crate) fn mark_handled_raw(
	tx: &Connection, repo: i64, generation: i64, position: i64,
) -> Result<()> {
	changed(
		tx.execute(
			"UPDATE generation_path_changes SET handled=1 WHERE generation_id=?1 AND position=?2 AND handled=0
			 AND EXISTS(SELECT 1 FROM review_generations g WHERE g.generation_id=?1 AND g.repo_id=?3)",
			params![generation, position, repo],
		)?,
		Conflict::InventoryPath,
	)
}

#[cfg(test)]
#[path = "path_changes_tests.rs"]
mod tests;
