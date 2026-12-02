use loupe_core::review_payload::UnitResultPayloadV1;
use rusqlite::params;

use super::*;
use crate::carry_fixture::{diff, fixture, NEW, OLD};
use crate::test_support::scope;
use crate::Db;

pub(crate) fn unit(conn: &Connection, id: i64, refs: &[&str], status: &str, depends: Option<&str>) {
	let refs: Vec<_> = refs.iter().map(|path| serde_json::json!({"path": path})).collect();
	conn.execute("INSERT INTO review_units(review_unit_id,generation_id,client_review_unit_key,title,objective,status,source_refs,depends_on,created_by_job_id,created_at,source) VALUES(?1,11,?2,'Unit','Review source',?3,?4,?5,101,0,'agent')",
		params![id,format!("unit-{id}"),status,serde_json::Value::Array(refs).to_string(),depends]).unwrap();
}
pub(crate) fn result(conn: &Connection, unit: i64, inspected: &[&str]) -> i64 {
	let refs: Vec<_> = inspected.iter().map(|path| serde_json::json!({"path": path})).collect();
	let payload = crate::test_support::agent(
		&serde_json::json!({
			"format":"loupe.unit_result","version":1,"review_unit_id":unit,"assignment_epoch":0,
			"disposition":"no_lead_found","inspected_refs":refs,"created_lead_ids":[],
			"counterevidence":"A guard exists","proof_gaps":"Caller trace"
		})
		.to_string(),
		|raw, mark| UnitResultPayloadV1::from_json(mark, raw),
	)
	.unwrap();
	crate::review_unit_results::insert_evidence(
		&scope(conn, 1),
		&crate::review_unit_results::NewResultEvidence {
			generation_id: 11,
			produced_by_job: 101,
			commit_sha: &crate::test_support::db_text(OLD).unwrap(),
			profile_version: 3,
			payload: &payload,
		},
		0,
	)
	.unwrap()
}
pub(crate) fn covered(conn: &Connection, unit: i64) -> bool {
	conn.query_row(&format!("SELECT {} FROM review_units u JOIN review_generations g USING(generation_id) WHERE u.review_unit_id=?1",crate::review_units::UNIT_COVERED),[unit],|r|r.get(0)).unwrap()
}
pub(crate) fn context() -> Context<'static> {
	Context {
		predecessor: 11,
		predecessor_commit: OLD,
		successor: 12,
		successor_commit: NEW,
		job: 103,
		now: 50,
	}
}

/// The scenario of the module tests: see each unit's comment.
pub(crate) fn scenario() -> Db {
	let db = fixture(
		&[("a.rs", 1), ("b.rs", 2), ("chg.md", 6), ("ctx.md", 5), ("gone.rs", 3), ("old.rs", 4)],
		&[("a.rs", 1), ("b.rs", 9), ("chg.md", 7), ("ctx.md", 5), ("new.rs", 4)],
	);
	db.with_conn(|conn| {
		unit(conn, 31, &["a.rs"], "open", None); // untouched, result carried
		result(conn, 31, &["a.rs"]);
		unit(conn, 32, &["b.rs"], "open", None); // changed ref
		unit(conn, 33, &["a.rs", "old.rs"], "open", None); // moved ref
		unit(conn, 34, &["a.rs", "gone.rs"], "open", None); // deleted ref
		unit(conn, 35, &["a.rs"], "open", Some("[32]")); // touched dependency
		unit(conn, 36, &["a.rs"], "open", Some("[31,37]")); // retired dependency
		unit(conn, 37, &["a.rs"], "retired", None);
		unit(conn, 38, &["a.rs"], "deferred", None); // deferred with a result
		result(conn, 38, &["a.rs"]);
		unit(conn, 39, &["a.rs"], "open", None); // result inspected a changed path
		result(conn, 39, &["b.rs"]);
		conn.execute_batch("UPDATE generation_inventory SET disposition='mapped' WHERE generation_id=11 AND path IN('a.rs','b.rs','old.rs');
			INSERT INTO generation_inventory_units SELECT 11,inventory_entry_id,31 FROM generation_inventory WHERE generation_id=11 AND path='a.rs';
			INSERT INTO generation_inventory_units SELECT 11,inventory_entry_id,37 FROM generation_inventory WHERE generation_id=11 AND path='a.rs';
			INSERT INTO generation_inventory_units SELECT 11,inventory_entry_id,32 FROM generation_inventory WHERE generation_id=11 AND path='b.rs';
			INSERT INTO generation_inventory_units SELECT 11,inventory_entry_id,33 FROM generation_inventory WHERE generation_id=11 AND path='old.rs';
			UPDATE generation_inventory SET disposition='context',disposition_reason='docs' WHERE generation_id=11 AND path='ctx.md';
			UPDATE generation_inventory SET disposition='excluded',disposition_reason='vendored' WHERE generation_id=11 AND path IN('chg.md','gone.rs');
			UPDATE review_generations SET profile_version=3,generated_profile=(SELECT generated_profile FROM review_generations WHERE generation_id=11),generated_profile_digest=(SELECT generated_profile_digest FROM review_generations WHERE generation_id=11),generated_profile_source='agent' WHERE generation_id=12;")?;
		Ok(())
	})
	.unwrap();
	db
}

fn carried_units(conn: &Connection) -> HashMap<i64, i64> {
	let inputs = PlanInputs::load_raw(conn, 1, 11).unwrap();
	assert_eq!(inputs.retired(), [37]);
	let diff = diff(conn);
	let plans = inputs.plan(&diff);
	crate::path_changes::record_raw(conn, 1, 12, &diff).unwrap();
	let (ids, counts) = carry_units_raw(conn, &context(), &inputs, &plans).unwrap();
	assert_eq!(counts, UnitCounts { untouched: 3, touched: 5, forced: 0, results: 1 });
	carry_inventory_raw(conn, &context(), &ids).unwrap();
	ids
}

#[test]
fn units_are_carried_by_class_with_refs_and_dependencies_remapped() {
	scenario()
		.with_conn(|conn| {
			let ids = carried_units(conn);
			assert!(!ids.contains_key(&37), "a retired unit is not re-created");
			let units = crate::review_units::list(&scope(conn, 1), 12)?;
			let by_former = |former: i64| {
				units.iter().find(|u| u.carried_from == Some(former)).unwrap_or_else(|| panic!("{former}"))
			};
			let paths = |refs: &crate::source_refs::UnitRefs<Agent>| -> Vec<String> {
				refs.as_slice().iter().map(|r| r.path.expose().to_owned()).collect()
			};
			use crate::review_units::{ImpactState, Status};
			for unit in &units {
				assert_eq!(unit.status, Status::Open);
				assert_eq!(unit.created_by_job, Some(103));
				assert_eq!(unit.carry_depth, 1);
			}
			assert_eq!(by_former(31).impact_state, None);
			assert_eq!(by_former(36).impact_state, None);
			assert_eq!(by_former(38).impact_state, None);
			for touched in [32, 33, 34, 35, 39] {
				assert_eq!(by_former(touched).impact_state, Some(ImpactState::Pending), "{touched}");
			}
			assert_eq!(paths(&by_former(33).source_refs), ["a.rs", "new.rs"]);
			assert_eq!(by_former(33).removed_refs, None);
			assert_eq!(paths(&by_former(34).source_refs), ["a.rs"]);
			assert_eq!(paths(by_former(34).removed_refs.as_ref().unwrap()), ["gone.rs"]);
			let deps = |former: i64| by_former(former).depends_on.as_ref().map(|d| d.expose().to_owned());
			assert_eq!(deps(36), Some(format!("[{}]", ids[&31])));
			assert_eq!(deps(35), Some(format!("[{}]", ids[&32])));
			assert!(covered(conn, ids[&31]), "the carried result covers");
			for uncovered in [32, 33, 34, 35, 36, 38, 39] {
				assert!(!covered(conn, ids[&uncovered]), "{uncovered}");
			}
			let carried = crate::review_unit_results::list_evidence(&scope(conn, 1), ids[&31])?;
			let original = crate::review_unit_results::list_evidence(&scope(conn, 1), 31)?;
			assert_eq!(carried.len(), 1);
			let verbatim: bool = conn.query_row("SELECT c.result_payload=o.result_payload AND c.result_digest=o.result_digest FROM review_unit_results c, review_unit_results o WHERE c.review_unit_id=?1 AND o.review_unit_id=31",[ids[&31]],|r|r.get(0))?;
			assert!(verbatim, "payload and digest are carried verbatim");
			assert_eq!(carried[0].carry.from_result, Some(original[0].result_id));
			assert_eq!(carried[0].carry.depth, 1);
			assert_eq!(carried[0].carry.origin_unit_id, Some(31));
			assert_eq!(carried[0].carry.origin_assignment_epoch, Some(0));
			assert_eq!(carried[0].carry.original_created_at, Some(0));
			assert_eq!(carried[0].carry.base_commit_sha.as_ref().unwrap().expose(), OLD);
			assert_eq!(carried[0].commit_sha.expose(), NEW);
			Ok(())
		})
		.unwrap();
}

#[test]
fn inventory_dispositions_and_mappings_follow_unchanged_and_moved_entries() {
	scenario()
		.with_conn(|conn| {
			let ids = carried_units(conn);
			let state = |path: &str| -> (String, Option<String>, Vec<i64>) {
				conn.query_row("SELECT disposition,disposition_reason,(SELECT json_group_array(review_unit_id) FROM generation_inventory_units m WHERE m.inventory_entry_id=i.inventory_entry_id) FROM generation_inventory i WHERE generation_id=12 AND path=?1",[path],|r| Ok((r.get(0)?,r.get(1)?,serde_json::from_str(&r.get::<_,String>(2)?).unwrap()))).unwrap()
			};
			assert_eq!(state("a.rs"), ("mapped".into(), None, vec![ids[&31]]));
			assert_eq!(state("new.rs"), ("mapped".into(), None, vec![ids[&33]]));
			assert_eq!(state("ctx.md"), ("context".into(), Some("docs".into()), vec![]));
			assert_eq!(state("chg.md"), ("unresolved".into(), None, vec![]));
			assert_eq!(state("b.rs"), ("unresolved".into(), None, vec![]));
			retire_unit_raw(conn, 1, ids[&33])?;
			assert_eq!(state("new.rs"), ("unresolved".into(), None, vec![]));
			assert_eq!(state("a.rs"), ("mapped".into(), None, vec![ids[&31]]));
			crate::inventory::validate_stored_rows(conn)?;
			Ok(())
		})
		.unwrap();
}
