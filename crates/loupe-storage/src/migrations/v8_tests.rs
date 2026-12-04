use std::panic::{catch_unwind, AssertUnwindSafe};

use rusqlite::types::Value;

use super::fixtures::*;
use super::v3::Step;
use super::v7_tests::{populated_v3, Snapshot};
use super::*;
use crate::{Db, Error};

/// Table, column, declared type, NOT NULL and default of every column v8 adds.
const ADDED: &[(&str, &str, &str, bool, Option<&str>)] = &[
	("review_generations", "carry_basis", "TEXT", false, None),
	("review_generations", "predecessor_ancestry", "TEXT", false, None),
	("review_generations", "profile_created_at", "INTEGER", false, None),
	("review_unit_results", "carried_from_result_id", "INTEGER", false, None),
	("review_unit_results", "carry_depth", "INTEGER", true, Some("0")),
	("review_unit_results", "carry_base_commit_sha", "TEXT", false, None),
	("review_unit_results", "carry_rationale", "TEXT", false, None),
	("review_unit_results", "original_created_at", "INTEGER", false, None),
	("review_unit_results", "origin_review_unit_id", "INTEGER", false, None),
	("review_unit_results", "origin_assignment_epoch", "INTEGER", false, None),
	("review_unit_results", "carried_refs", "TEXT", false, None),
	("review_units", "impact_state", "TEXT", false, None),
	("review_units", "impact_rationale", "TEXT", false, None),
	("review_units", "removed_refs", "TEXT", false, None),
	("leads", "carried_from_lead_id", "INTEGER", false, None),
	("leads", "original_created_at", "INTEGER", false, None),
	("leads", "origin_review_unit_id", "INTEGER", false, None),
	("leads", "carry_base_commit_sha", "TEXT", false, None),
	("leads", "carried_source_refs", "TEXT", false, None),
	("review_campaigns", "fresh_reason", "TEXT", false, None),
	("review_campaigns", "pending_follow_up", "TEXT", false, None),
	("registered_repos", "fresh_review_interval_seconds", "INTEGER", false, None),
	("registered_repos", "last_fresh_review_at", "INTEGER", false, None),
];
/// The one added column that v8 fills for existing rows.
const BACKFILLED: (&str, &str) = ("registered_repos", "last_fresh_review_at");

/// Name, declared type, NOT NULL, default and primary-key position of the
/// columns of the new table.
const PATH_CHANGES: &[(&str, &str, bool, Option<&str>, i64)] = &[
	("generation_id", "INTEGER", true, None, 1),
	("position", "INTEGER", true, None, 2),
	("kind", "TEXT", true, None, 0),
	("old_path", "BLOB", false, None, 0),
	("new_path", "BLOB", false, None, 0),
	("handled", "INTEGER", true, Some("0"), 0),
];
const UNHANDLED_INDEX: &str = "CREATE INDEX idx_generation_path_changes_unhandled
    ON generation_path_changes(generation_id, position) WHERE handled = 0";

fn run_with_probe(conn: &mut Connection, probe: &mut Probe<'_>) -> crate::Result<()> {
	apply_with_finalizer(conn, MIGRATIONS, |_, _| Ok(()), probe)
}

/// Populated with the richest fixture each version supports.
fn populated(conn: &mut Connection, version: usize) {
	match version {
		0 => {},
		1 => v1(conn),
		2 => settled(conn),
		_ => {
			populated_v3(conn);
			apply_migrations(conn, &MIGRATIONS[..version]).unwrap();
		},
	}
}

fn populated_v7(conn: &mut Connection) {
	populated(conn, 7);
	conn.execute_batch(
		"UPDATE review_generations SET activated_at=110, generated_profile_source='operator' WHERE generation_id=11;
		 UPDATE review_units SET carry_depth=4;
		 UPDATE leads SET carry_depth=5;
		 INSERT INTO generation_inventory(inventory_entry_id,generation_id,path,entry_kind,blob_sha,raw_path,
		     source_path,manifest_position,git_mode,disposition,disposition_revision,created_at)
		 VALUES(51,11,'managed.rs','tracked','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',x'6d616e616765642e7273',
		     'managed.rs',0,33188,'mapped',3,120);
		 INSERT INTO generation_inventory_units VALUES(11,51,11);",
	)
	.unwrap();
}

fn assert_contract(conn: &Connection) {
	for (table, column, kind, required, default) in ADDED {
		let actual = conn
			.query_row(
				"SELECT type,\"notnull\",dflt_value FROM pragma_table_info(?1) WHERE name=?2",
				[table, column],
				|r| {
					Ok((
						r.get::<_, String>(0)?,
						r.get::<_, bool>(1)?,
						r.get::<_, Option<String>>(2)?,
					))
				},
			)
			.unwrap_or_else(|error| panic!("missing {table}.{column}: {error}"));
		assert_eq!(
			(actual.0.as_str(), actual.1, actual.2.as_deref()),
			(*kind, *required, *default),
			"{table}.{column}"
		);
	}
	let expected: Vec<Vec<Value>> = PATH_CHANGES
		.iter()
		.map(|(name, kind, required, default, key)| {
			vec![
				Value::Text((*name).into()),
				Value::Text((*kind).into()),
				Value::Integer(i64::from(*required)),
				default.map_or(Value::Null, |d| Value::Text(d.into())),
				Value::Integer(*key),
			]
		})
		.collect();
	assert_eq!(
		rows(
			conn,
			"SELECT name,type,\"notnull\",dflt_value,pk FROM pragma_table_info('generation_path_changes') ORDER BY cid"
		),
		expected
	);
	assert_eq!(
		rows(
			conn,
			"SELECT sql FROM sqlite_master WHERE name='idx_generation_path_changes_unhandled'"
		),
		vec![vec![Value::Text(UNHANDLED_INDEX.into())]]
	);
}

/// Existing rows take the neutral value: no invented provenance or history.
fn assert_neutral(conn: &Connection) {
	for (table, column, _, _, default) in ADDED {
		if (*table, *column) == BACKFILLED {
			continue;
		}
		let expected = default.unwrap_or("NULL");
		assert_eq!(
			rows(conn, &format!("SELECT COUNT(*) FROM {table} WHERE {column} IS NOT {expected}")),
			vec![vec![0.into()]],
			"{table}.{column}"
		);
	}
	assert_eq!(rows(conn, "SELECT COUNT(*) FROM generation_path_changes"), vec![vec![0.into()]]);
}

/// The last fresh review of a repository is the activation of its active
/// generation, the only complete review an older schema records.
fn assert_backfilled(conn: &Connection) {
	assert_eq!(
		rows(
			conn,
			"SELECT COUNT(*) FROM registered_repos r WHERE r.last_fresh_review_at IS NOT
			 (SELECT g.activated_at FROM review_generations g WHERE g.repo_id=r.id AND g.state='active')"
		),
		vec![vec![0.into()]]
	);
}

#[test]
fn v8_installs_one_contract_on_fresh_and_every_older_database() {
	let mut fresh = Connection::open_in_memory().unwrap();
	apply_pending(&mut fresh).unwrap();
	let expected = schema(&fresh);
	for initial in 0..=7 {
		let mut conn = Connection::open_in_memory().unwrap();
		conn.pragma_update(None, "foreign_keys", true).unwrap();
		apply_migrations(&mut conn, &MIGRATIONS[..initial]).unwrap();
		apply_pending(&mut conn).unwrap();
		assert_eq!(markers(&conn), (LATEST_SCHEMA_VERSION, LATEST_SCHEMA_VERSION));
		assert_contract(&conn);
		assert_eq!(schema(&conn), expected, "from version {initial}");
		assert!(fk_enabled(&conn));
		conn.pragma_update(None, "user_version", 0).unwrap();
		apply_pending(&mut conn).unwrap();
		assert_eq!(markers(&conn), (LATEST_SCHEMA_VERSION, LATEST_SCHEMA_VERSION));
		assert_eq!(schema(&conn), expected);
	}
}

#[test]
fn v8_preserves_stored_values_from_every_older_version() {
	for initial in 1..=7 {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("older.sqlite");
		let mut conn = open(&path);
		if initial == 7 {
			populated_v7(&mut conn);
		} else {
			populated(&mut conn, initial);
		}
		let version = u32::try_from(initial).unwrap();
		assert_eq!(markers(&conn), (version, version));
		let before = Snapshot::take(&conn);
		apply_pending(&mut conn).unwrap();
		assert_contract(&conn);
		assert_neutral(&conn);
		assert_backfilled(&conn);
		before.assert_unchanged(&conn);
		assert!(rows(&conn, "PRAGMA foreign_key_check").is_empty());
		assert_eq!(rows(&conn, "PRAGMA integrity_check"), vec![vec![Value::Text("ok".into())]]);
		drop(conn);
		let mut conn = open(&path);
		apply_pending(&mut conn).unwrap();
		before.assert_unchanged(&conn);
		assert_neutral(&conn);
		assert_backfilled(&conn);
	}
}

#[test]
fn v8_backfills_the_last_fresh_review_from_the_active_generation() {
	let mut conn = Connection::open_in_memory().unwrap();
	populated_v7(&mut conn);
	conn.execute_batch(
		"UPDATE review_generations SET activated_at=120 WHERE generation_id=12;
		 INSERT INTO review_generations(generation_id,repo_id,generation_commit_sha,state,
		     workflow_contract_version,created_at,activated_at,retired_at)
		 VALUES(13,1,'retired','retired',1,90,95,100),
		       (14,2,'building','building',1,130,NULL,NULL);",
	)
	.unwrap();
	assert_eq!(
		rows(&conn, "SELECT id FROM registered_repos ORDER BY id"),
		vec![vec![1.into()], vec![2.into()], vec![3.into()]]
	);
	apply_pending(&mut conn).unwrap();
	assert_eq!(
		rows(&conn, "SELECT id,last_fresh_review_at FROM registered_repos ORDER BY id"),
		vec![vec![1.into(), 110.into()], vec![2.into(), 120.into()], vec![3.into(), Value::Null]],
		"only the active generation's activation counts"
	);
	conn.execute("UPDATE review_generations SET state='retired' WHERE repo_id=2", []).unwrap();
	assert_eq!(
		rows(&conn, "SELECT last_fresh_review_at FROM registered_repos WHERE id=2"),
		vec![vec![120.into()]],
		"the value is stored, not derived"
	);
}

#[test]
fn v8_rows_written_without_the_new_columns_take_the_defaults() {
	let mut conn = Connection::open_in_memory().unwrap();
	settled(&mut conn);
	apply_pending(&mut conn).unwrap();
	super::ownership_tests::seed_two_projects(&conn);
	assert_contract(&conn);
	for (table, column, _, _, default) in ADDED {
		let expected = default.unwrap_or("NULL");
		assert_eq!(
			rows(&conn, &format!("SELECT COUNT(*) FROM {table} WHERE {column} IS NOT {expected}")),
			vec![vec![0.into()]],
			"{table}.{column}"
		);
	}
}

fn migrated() -> Connection {
	let mut conn = Connection::open_in_memory().unwrap();
	conn.pragma_update(None, "foreign_keys", true).unwrap();
	populated_v7(&mut conn);
	apply_pending(&mut conn).unwrap();
	conn
}

fn set(
	conn: &Connection, table: &str, column: &str, value: impl rusqlite::ToSql,
) -> rusqlite::Result<usize> {
	conn.execute(
		&format!("UPDATE {table} SET {column}=?1 WHERE rowid=(SELECT MAX(rowid) FROM {table})"),
		[value],
	)
}

fn extended_code(error: rusqlite::Error) -> i32 {
	error.sqlite_error().expect("constraint failure").extended_code
}

#[test]
fn v8_closed_values_accept_exactly_their_vocabulary() {
	let conn = migrated();
	conn.execute(
		"INSERT INTO generation_path_changes(generation_id,position,kind,old_path,new_path) VALUES(11,0,'changed',x'61',x'61')",
		[],
	)
	.unwrap();
	for (table, column, values, nullable) in [
		(
			"review_generations",
			"carry_basis",
			&[
				"fresh_requested",
				"fresh_interval",
				"fresh_ancestry",
				"fresh_manifest",
				"fresh_security_model",
				"fresh_limit",
				"carried",
			][..],
			true,
		),
		(
			"review_generations",
			"predecessor_ancestry",
			&["descendant", "not_descendant", "unknown"][..],
			true,
		),
		("review_units", "impact_state", &["pending", "carry", "re_review", "retire"][..], true),
		("review_campaigns", "fresh_reason", &["requested", "interval"][..], true),
		// The row keeps old and new path equal, which only `changed` admits.
		("generation_path_changes", "kind", &["changed"][..], false),
	] {
		for value in values {
			assert_eq!(set(&conn, table, column, value).unwrap(), 1, "{column}={value}");
		}
		let null = set(&conn, table, column, rusqlite::types::Null);
		if nullable {
			assert_eq!(null.unwrap(), 1, "{column}=NULL");
		} else {
			let error = null.expect_err("required value");
			assert_eq!(extended_code(error), rusqlite::ffi::SQLITE_CONSTRAINT_NOTNULL);
		}
		for bad in ["", "none", "fresh", "Carried", "PENDING", "classified", "renamed"] {
			let error = set(&conn, table, column, bad).expect_err("closed vocabulary");
			assert_eq!(
				extended_code(error),
				rusqlite::ffi::SQLITE_CONSTRAINT_CHECK,
				"{column}={bad}"
			);
		}
	}
}

#[test]
fn v8_numeric_bounds_and_required_values_are_enforced() {
	let conn = migrated();
	conn.execute(
		"INSERT INTO generation_path_changes(generation_id,position,kind,new_path) VALUES(11,0,'added',x'61')",
		[],
	)
	.unwrap();
	use rusqlite::ffi::{SQLITE_CONSTRAINT_CHECK, SQLITE_CONSTRAINT_NOTNULL};
	for (table, column, good, bad) in [
		("review_unit_results", "carry_depth", &[0, 1, i64::MAX][..], &[-1, i64::MIN][..]),
		("registered_repos", "fresh_review_interval_seconds", &[1, i64::MAX][..], &[0, -1][..]),
		("generation_path_changes", "position", &[0, 1, i64::MAX][..], &[-1][..]),
		("generation_path_changes", "handled", &[1, 0][..], &[-1, 2][..]),
	] {
		for value in good {
			assert_eq!(set(&conn, table, column, value).unwrap(), 1, "{column}={value}");
		}
		for value in bad {
			let error = set(&conn, table, column, value).expect_err("numeric bound");
			assert_eq!(extended_code(error), SQLITE_CONSTRAINT_CHECK, "{column}={value}");
		}
	}
	for (table, column) in [
		("review_unit_results", "carry_depth"),
		("generation_path_changes", "handled"),
		("generation_path_changes", "position"),
	] {
		let error = set(&conn, table, column, rusqlite::types::Null).expect_err("required value");
		assert_eq!(extended_code(error), SQLITE_CONSTRAINT_NOTNULL, "{column}");
	}
	for column in ["fresh_review_interval_seconds", "last_fresh_review_at"] {
		assert_eq!(set(&conn, "registered_repos", column, rusqlite::types::Null).unwrap(), 1);
	}
}

#[test]
fn v8_path_changes_name_exactly_the_paths_their_kind_needs() {
	let conn = migrated();
	let insert = |position: i64, kind: &str, old: Option<&[u8]>, new: Option<&[u8]>| {
		conn.execute(
			"INSERT INTO generation_path_changes(generation_id,position,kind,old_path,new_path) VALUES(11,?1,?2,?3,?4)",
			rusqlite::params![position, kind, old, new],
		)
	};
	let (a, b): (&[u8], &[u8]) = (b"a.rs", b"b.rs");
	for (position, (kind, old, new)) in [
		("added", None, Some(a)),
		("deleted", Some(a), None),
		("changed", Some(a), Some(a)),
		("moved", Some(a), Some(b)),
	]
	.into_iter()
	.enumerate()
	{
		let position = i64::try_from(position).unwrap();
		assert_eq!(insert(position, kind, old, new).unwrap(), 1, "{kind}");
	}
	let empty: &[u8] = b"";
	let long = vec![b'x'; 65537];
	for (kind, old, new) in [
		("added", Some(a), Some(a)),
		("added", None, None),
		("added", Some(a), None),
		("deleted", None, Some(a)),
		("deleted", Some(a), Some(a)),
		("deleted", None, None),
		("changed", Some(a), Some(b)),
		("changed", None, Some(a)),
		("changed", Some(a), None),
		("moved", Some(a), Some(a)),
		("moved", None, Some(b)),
		("moved", Some(a), None),
		("added", None, Some(empty)),
		("deleted", Some(long.as_slice()), None),
	] {
		let error = insert(100, kind, old, new).expect_err("inconsistent path change");
		assert_eq!(extended_code(error), rusqlite::ffi::SQLITE_CONSTRAINT_CHECK, "{kind}");
	}
	let text = conn
		.execute(
			"INSERT INTO generation_path_changes(generation_id,position,kind,new_path) VALUES(11,100,'added','a.rs')",
			[],
		)
		.expect_err("paths are raw bytes");
	assert_eq!(extended_code(text), rusqlite::ffi::SQLITE_CONSTRAINT_CHECK);
	let duplicate = insert(0, "added", None, Some(b)).expect_err("one change per position");
	assert_eq!(extended_code(duplicate), rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY);
	let orphan = conn
		.execute(
			"INSERT INTO generation_path_changes(generation_id,position,kind,new_path) VALUES(999,0,'added',x'61')",
			[],
		)
		.expect_err("unknown generation");
	assert_eq!(extended_code(orphan), rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY);
}

#[test]
fn v8_unhandled_path_changes_are_listed_in_position_order_from_the_index() {
	let conn = migrated();
	conn.execute_batch(
		"INSERT INTO generation_path_changes(generation_id,position,kind,new_path,handled)
		 VALUES(11,2,'added',x'63',0),(11,0,'added',x'61',1),(11,1,'added',x'62',0),(12,0,'added',x'64',0);",
	)
	.unwrap();
	let query = "SELECT position FROM generation_path_changes WHERE generation_id=11 AND handled=0 ORDER BY position";
	assert_eq!(rows(&conn, query), vec![vec![1.into()], vec![2.into()]]);
	let plan = rows(&conn, &format!("EXPLAIN QUERY PLAN {query}"));
	let detail = plan.iter().map(|row| format!("{:?}", row[3])).collect::<Vec<_>>().join(" ");
	assert!(detail.contains("idx_generation_path_changes_unhandled"), "{detail}");
	assert!(!detail.contains("TEMP B-TREE"), "{detail}");
}

#[test]
fn v8_path_changes_are_deleted_with_their_generation() {
	let conn = migrated();
	conn.execute_batch(
		"INSERT INTO review_generations(generation_id,repo_id,generation_commit_sha,state,
		     workflow_contract_version,created_at)
		 VALUES(15,1,'successor','building',1,130);
		 INSERT INTO generation_path_changes(generation_id,position,kind,new_path)
		 VALUES(15,0,'added',x'61'),(15,1,'added',x'62'),(12,0,'added',x'61');
		 DELETE FROM review_generations WHERE generation_id=15;",
	)
	.unwrap();
	assert_eq!(
		rows(&conn, "SELECT generation_id,position FROM generation_path_changes"),
		vec![vec![12.into(), 0.into()]]
	);
}

#[test]
fn v8_carry_origins_are_foreign_keys_cleared_with_their_predecessor() {
	let conn = migrated();
	for (table, key, column) in [
		("review_unit_results", "review_unit_result_id", "carried_from_result_id"),
		("leads", "lead_id", "carried_from_lead_id"),
	] {
		let error = conn
			.execute(&format!("UPDATE {table} SET {column}=999 WHERE {key}=12"), [])
			.expect_err("missing origin");
		assert_eq!(extended_code(error), rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY);
		let origin =
			format!("UPDATE {table} SET {column}=11,original_created_at=77 WHERE {key}=12");
		assert_eq!(conn.execute(&origin, []).unwrap(), 1);
		assert_eq!(conn.execute(&format!("DELETE FROM {table} WHERE {key}=11"), []).unwrap(), 1);
		assert_eq!(
			rows(
				&conn,
				&format!("SELECT {column},original_created_at FROM {table} WHERE {key}=12")
			),
			vec![vec![Value::Null, 77.into()]],
			"the carried row and its age outlive the origin"
		);
	}
}

#[test]
fn v8_failure_inside_the_sql_rolls_back_every_change() {
	// The last statement collides, after every column, the backfill and the
	// table were applied.
	for initial in [3, 7] {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("older.sqlite");
		let mut conn = open(&path);
		populated(&mut conn, initial);
		conn.execute_batch(
			"CREATE INDEX idx_generation_path_changes_unhandled ON registered_repos(id);",
		)
		.unwrap();
		let before = Snapshot::take(&conn);
		let old_schema = schema(&conn);
		let version = u32::try_from(initial).unwrap();
		let error = apply_pending(&mut conn).expect_err("the last v8 statement must fail");
		let Error::Migration(failure) = error else { panic!("closed migration failure") };
		assert_eq!(failure.stage, MigrationStage::Sql);
		assert_eq!(
			(failure.source_version, failure.target_version),
			(Some(version), LATEST_SCHEMA_VERSION)
		);
		assert!(fk_enabled(&conn));
		drop(conn);
		let mut conn = open(&path);
		assert_eq!(markers(&conn), (version, version));
		assert_eq!(schema(&conn), old_schema);
		before.assert_unchanged(&conn);
		conn.execute_batch("DROP INDEX idx_generation_path_changes_unhandled;").unwrap();
		apply_pending(&mut conn).unwrap();
		assert_contract(&conn);
		assert_backfilled(&conn);
	}
}

#[test]
fn v8_precommit_failures_reopen_as_complete_v7_and_retry() {
	for step in [Step::ForeignKeyCheck, Step::IntegrityCheck, Step::Restore, Step::Commit] {
		for panic in [false, true] {
			let dir = tempfile::tempdir().unwrap();
			let path = dir.path().join("v7.sqlite");
			let mut conn = open(&path);
			populated_v7(&mut conn);
			let before = Snapshot::take(&conn);
			let old_schema = schema(&conn);
			let mut reached = false;
			let result = catch_unwind(AssertUnwindSafe(|| {
				run_with_probe(&mut conn, &mut |at, at_conn| {
					if at == step {
						assert_contract(at_conn);
						reached = true;
						assert!(!panic, "injected panic");
						return Err(rusqlite::Error::InvalidQuery);
					}
					Ok(())
				})
			}));
			assert!(reached, "{step:?} must follow the v8 statements");
			assert!(result.map_or(true, |result| result.is_err()), "{step:?} must refuse");
			assert!(fk_enabled(&conn));
			drop(conn);
			let mut conn = open(&path);
			assert_eq!(markers(&conn), (7, 7), "{step:?}");
			assert_eq!(schema(&conn), old_schema, "{step:?}");
			before.assert_unchanged(&conn);
			apply_pending(&mut conn).unwrap();
			assert_contract(&conn);
			before.assert_unchanged(&conn);
		}
	}
}

#[test]
fn v8_admission_refusal_rolls_back_to_v7_and_retries() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("v7.sqlite");
	let mut conn = open(&path);
	settled(&mut conn);
	apply_migrations(&mut conn, &MIGRATIONS[..4]).unwrap();
	super::ownership_tests::seed_two_projects(&conn);
	apply_migrations(&mut conn, &MIGRATIONS[..7]).unwrap();
	let policy = serde_json::to_string(&crate::scheduler::CampaignPolicy::default()).unwrap();
	conn.execute("UPDATE review_campaigns SET effective_policy=?1", [policy]).unwrap();
	conn.execute("UPDATE leads SET source='operator' WHERE lead_id=11", []).unwrap();
	let before = Snapshot::take(&conn);
	let old_schema = schema(&conn);
	drop(conn);
	let key = crate::secrets::MasterKey::for_tests();
	let Err(Error::Migration(failure)) = Db::open(&path, &key) else {
		panic!("unsupported stored source must refuse the v8 upgrade")
	};
	assert_eq!((failure.table, failure.column), (Some("leads"), Some("source")));
	assert_eq!((failure.source_version, failure.target_version), (Some(7), LATEST_SCHEMA_VERSION));
	let conn = open(&path);
	assert_eq!(markers(&conn), (7, 7));
	assert_eq!(schema(&conn), old_schema);
	before.assert_unchanged(&conn);
	conn.execute("UPDATE leads SET source='agent' WHERE lead_id=11", []).unwrap();
	drop(conn);
	let db = Db::open(&path, &key).unwrap();
	assert_eq!(db.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
}

/// Every added column passes through stored admission.
#[test]
fn v8_columns_are_admitted_from_stored_bytes() {
	let db = crate::review_tests::fixture();
	db.with_conn(|conn| {
		let policy = serde_json::to_string(&crate::scheduler::CampaignPolicy::default()).unwrap();
		conn.execute("UPDATE review_campaigns SET effective_policy=?1", [policy])?;
		conn.execute_batch(
			"INSERT INTO review_units(review_unit_id,generation_id,client_review_unit_key,title,objective,source_refs,created_at)
			 VALUES(601,11,'unit','title','objective','[]',0);
			 INSERT INTO review_unit_results(review_unit_result_id,review_unit_id,commit_sha,profile_version,disposition,inspected_refs,result_payload,result_digest,created_at)
			 VALUES(701,601,'base',1,'not_applicable','[]','{}',zeroblob(32),0);
			 INSERT INTO leads(lead_id,generation_id,identity_family,identity_anchor,identity_fingerprint,anchored_payload,anchored_digest,commit_sha,created_at)
			 VALUES(501,11,'family','anchor',zeroblob(32),'{}',zeroblob(32),'base',0);
			 INSERT INTO generation_path_changes(generation_id,position,kind,old_path,new_path)
			 VALUES(11,0,'moved',x'61',x'ff');",
		)?;
		super::admission::validate(conn)?;
		conn.pragma_update(None, "ignore_check_constraints", true)?;
		conn.pragma_update(None, "foreign_keys", false)?;
		let mut cases: Vec<(&str, &str, Value, Option<MigrationReason>)> = ADDED
			.iter()
			.map(|(table, column, kind, ..)| match *kind {
				"INTEGER" => (
					*table,
					*column,
					Value::Text("private-v8-value".into()),
					Some(MigrationReason::SqlType),
				),
				// Free text is held to its policy, closed text to its vocabulary.
				_ => (*table, *column, Value::Text("private-v8-value\u{1b}".into()), None),
			})
			.collect();
		for (column, bad, reason) in [
			("kind", Value::Text("private-v8-value".into()), None),
			("old_path", Value::Text("private-v8-value".into()), Some(MigrationReason::SqlType)),
			("new_path", Value::Blob(Vec::new()), None),
			("new_path", Value::Blob(vec![b'x'; 65537]), None),
			("handled", Value::Integer(2), None),
		] {
			cases.push(("generation_path_changes", column, bad, reason));
		}
		for (table, column, bad, reason) in cases {
			let tx = conn.transaction()?;
			assert!(
				tx.execute(&format!("UPDATE {table} SET {column}=?1"), [bad])? > 0,
				"{table} must hold a row"
			);
			let error = super::admission::validate(&tx).expect_err(&format!(
				"{table}.{column} must not bypass stored admission"
			));
			let Error::Migration(failure) = &error else { panic!("closed migration error") };
			assert_eq!((failure.table, failure.column), (Some(table), Some(column)));
			if let Some(reason) = reason {
				assert_eq!(failure.reason, reason);
			}
			assert!(!format!("{error} {error:?}").contains("private-v8-value"));
			tx.rollback()?;
		}
		conn.execute_batch(
			"UPDATE review_generations SET carry_basis='carried',predecessor_ancestry='descendant',profile_created_at=1;
			 UPDATE review_unit_results SET carried_from_result_id=NULL,carry_depth=1,
			     carry_base_commit_sha=' base cafe\u{301} ',carry_rationale='unchanged control flow',
			     original_created_at=1,origin_review_unit_id=601,origin_assignment_epoch=0,
			     carried_refs='[{\"path\":\"src/lib.rs\"}]';
			 UPDATE review_units SET impact_state='re_review',impact_rationale='touched by the change',
			     removed_refs='[{\"path\":\"gone.rs\"}]';
			 UPDATE leads SET original_created_at=1,origin_review_unit_id=601,carry_base_commit_sha='base',
			     carried_source_refs='[{\"path\":\"src/lib.rs\"}]';
			 UPDATE review_campaigns SET fresh_reason='interval',pending_follow_up='{\"trigger\":\"manual\"}';
			 UPDATE registered_repos SET fresh_review_interval_seconds=4838400,last_fresh_review_at=1;",
		)?;
		super::admission::validate(conn)
	})
	.unwrap();
}
