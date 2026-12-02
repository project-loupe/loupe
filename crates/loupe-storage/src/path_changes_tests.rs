use super::*;
use crate::carry_fixture::{diff, fixture};
use crate::test_support::scope;

fn paths(change: &PathChange) -> (Option<&str>, Option<&str>) {
	(change.old.as_ref().map(|p| p.expose()), change.new.as_ref().map(|p| p.expose()))
}

#[test]
fn a_recorded_difference_reads_back_in_order_with_a_cursor() {
	let db = fixture(
		&[("a.rs", 1), ("b.rs", 2), ("c.rs", 3), ("old.rs", 4), ("same.rs", 5)],
		&[("a.rs", 1), ("b.rs", 9), ("d.rs", 6), ("new.rs", 4), ("same.rs", 5)],
	);
	db.with_conn(|conn| {
		let diff = diff(conn);
		assert_eq!(record_raw(conn, 1, 12, &diff)?, 4);
		assert!(record_raw(conn, 1, 12, &diff).is_err(), "a difference is recorded once");
		let all = unhandled(&scope(conn, 1), 12, None, 256)?;
		let seen: Vec<_> = all.iter().map(|c| (c.position, c.kind, paths(c))).collect();
		assert_eq!(
			seen,
			[
				(0, PathChangeKind::Changed, (Some("b.rs"), Some("b.rs"))),
				(1, PathChangeKind::Deleted, (Some("c.rs"), None)),
				(2, PathChangeKind::Added, (None, Some("d.rs"))),
				(3, PathChangeKind::Moved, (Some("old.rs"), Some("new.rs"))),
			]
		);
		let page = unhandled(&scope(conn, 1), 12, Some(1), 1)?;
		assert_eq!(page.iter().map(|c| c.position).collect::<Vec<_>>(), [2]);
		mark_handled_raw(conn, 1, 12, 2)?;
		assert!(mark_handled_raw(conn, 1, 12, 2).is_err());
		let rest = unhandled(&scope(conn, 1), 12, None, 256)?;
		assert_eq!(rest.iter().map(|c| c.position).collect::<Vec<_>>(), [0, 1, 3]);
		assert!(unhandled(&scope(conn, 2), 12, None, 256).is_err(), "another repository's");
		assert!(unhandled(&scope(conn, 1), 12, None, 0).is_err());
		crate::inventory::validate_stored_path_changes(conn)?;
		Ok(())
	})
	.unwrap();
}

#[test]
fn raw_paths_that_are_not_text_are_kept_byte_for_byte() {
	let db = fixture(&[("a.rs", 1)], &[("a.rs", 1)]);
	db.with_conn(|conn| {
		conn.execute("INSERT INTO generation_inventory(generation_id,path,raw_path,blob_sha,entry_kind,git_mode,manifest_position,disposition,disposition_reason,created_at) VALUES(12,'bad%FF',x'626164ff',?1,'tracked',33188,1,'excluded','unrepresentable-path',0)",[crate::carry_fixture::blob(7)])?;
		conn.execute("UPDATE generation_manifests SET expected_entry_count=2,received_entry_count=2 WHERE generation_id=12",[])?;
		let diff = diff(conn);
		record_raw(conn, 1, 12, &diff)?;
		let all = unhandled(&scope(conn, 1), 12, None, 256)?;
		assert_eq!(all.len(), 1);
		let new = all[0].new.as_ref().unwrap();
		assert_eq!(new.raw_bytes(), Some(b"bad\xff".as_slice()));
		assert!(!new.representable());
		Ok(())
	})
	.unwrap();
}
