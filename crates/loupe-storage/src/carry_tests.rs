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
		repo: 1,
		campaign: 3,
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

/// A lead of generation 11 for `unit` naming `refs`, with a drilldown
/// intent in `state` blocked for `block`, if any.
pub(crate) fn lead(
	conn: &Connection, key: &str, unit: Option<i64>, refs: &[&str],
	intent: Option<(&str, Option<&str>)>,
) -> i64 {
	let refs: Vec<_> = refs.iter().map(|path| serde_json::json!({"path": path})).collect();
	let mut value = serde_json::json!({
		"format":"loupe.lead_evidence","version":1,"identity_family":"family",
		"identity_anchor":"anchor","identity_instance_key":key,"hypothesis":"bypass",
		"source_refs":refs,"next_proof_step":"trace","counterevidence":"guard","proof_gaps":"entry"
	});
	if let Some(unit) = unit {
		value["review_unit_id"] = unit.into();
		value["assignment_epoch"] = 0.into();
	}
	let payload = crate::test_support::agent(&value.to_string(), |raw, mark| {
		loupe_core::review_payload::LeadEvidenceV1::from_json(mark, raw)
	})
	.unwrap();
	let crate::leads::Submitted::Created(id) = crate::leads::submit_evidence_raw(
		conn,
		1,
		&crate::leads::NewLeadEvidence {
			generation_id: 11,
			created_by_job: 101,
			commit_sha: &crate::test_support::db_text(OLD).unwrap(),
			priority: crate::review_units::Priority::Normal,
			payload: &payload,
		},
		0,
	)
	.unwrap() else {
		panic!("a new lead")
	};
	if let Some((state, block)) = intent {
		conn.execute("INSERT INTO lead_drilldown_intents(lead_id,repo_id,generation_id,originating_job_id,originating_campaign_id,admission_campaign_id,source_commit_sha,profile_version,profile_digest,intent_revision,intent_kind,logical_sequence,state,block_reason,accepted_band,accepted_score,priority_policy_version,created_at,updated_at) SELECT ?1,1,11,101,1,1,?2,3,generated_profile_digest,2,'initial_handoff',0,?3,?4,'high',7,1,0,0 FROM review_generations WHERE generation_id=11",params![id,OLD,state,block]).unwrap();
		if state == "blocked" {
			conn.execute(
				"UPDATE leads SET status='deferred',defer_reason='waiting' WHERE lead_id=?1",
				[id],
			)
			.unwrap();
		}
	}
	id
}

#[test]
fn leads_and_their_drilldown_intents_are_carried_flagged_or_closed() {
	scenario()
		.with_conn(|conn| {
			let kept = lead(conn, "kept", Some(31), &["a.rs"], Some(("pending", None)));
			let moved = lead(conn, "moved", Some(33), &["old.rs"], None);
			let gone = lead(conn, "gone", None, &["gone.rs"], Some(("pending", None)));
			let waiting = lead(conn, "waiting", Some(32), &["a.rs"], Some(("blocked", Some("awaiting_proof_infrastructure"))));
			let next = lead(conn, "next", None, &["a.rs", "gone.rs"], Some(("blocked", Some("requires_successor"))));
			conn.execute("UPDATE leads SET status='closed',disposition='rejected' WHERE lead_id=?1", [lead(conn, "closed", None, &["a.rs"], None)])?;
			let ids = carried_units(conn);
			let counts = carry_leads_raw(conn, &context(), &crate::carry::PlanInputs::load_raw(conn, 1, 11)?.plan(&diff(conn)), &ids, &diff(conn))?;
			assert_eq!(counts, LeadCounts { carried: 5, revalidate: 3, stale: 1, intents: 3 });
			let successor = |former: i64| -> (i64, Option<i64>, String, Option<String>, bool, Option<i64>) {
				conn.query_row("SELECT lead_id,review_unit_id,status,disposition,needs_revalidation,origin_review_unit_id FROM leads WHERE generation_id=12 AND carried_from_lead_id=?1",[former],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).unwrap()
			};
			let (id, unit, status, _, revalidate, origin) = successor(kept);
			assert_eq!((unit, status.as_str(), revalidate, origin), (Some(ids[&31]), "open", false, Some(31)));
			let intent = crate::review_intents::get_subject_raw(conn, 1, crate::review_intents::Subject::Lead(id))?.unwrap();
			assert_eq!((intent.revision, intent.state, intent.kind, intent.generation_id), (1, crate::review_intents::State::Pending, crate::review_intents::IntentKind::InitialHandoff, Some(12)));
			assert_eq!((intent.originating_job_id, intent.admission_campaign_id, intent.profile_version), (103, 3, 3));
			assert!(matches!(crate::leads::get_evidence_raw(conn, 1, id)?, crate::StoredEvidence::Recorded(value) if value.review_unit_id == Some(31)), "the verbatim payload reads against its origin");
			let (_, _, status, _, revalidate, _) = successor(moved);
			assert_eq!((status.as_str(), revalidate), ("open", true));
			let (id, _, status, disposition, _, _) = successor(gone);
			assert_eq!((status.as_str(), disposition.as_deref()), ("closed", Some("stale")));
			assert!(crate::review_intents::get_subject_raw(conn, 1, crate::review_intents::Subject::Lead(id))?.is_none());
			let (id, _, status, _, revalidate, _) = successor(waiting);
			assert_eq!((status.as_str(), revalidate), ("deferred", true));
			let intent = crate::review_intents::get_subject_raw(conn, 1, crate::review_intents::Subject::Lead(id))?.unwrap();
			assert_eq!((intent.state, intent.block_reason), (crate::review_intents::State::Blocked, Some(crate::review_intents::BlockReason::AwaitingProofInfrastructure)));
			let (id, _, status, _, revalidate, _) = successor(next);
			assert_eq!((status.as_str(), revalidate), ("open", true));
			let intent = crate::review_intents::get_subject_raw(conn, 1, crate::review_intents::Subject::Lead(id))?.unwrap();
			assert_eq!((intent.state, intent.block_reason), (crate::review_intents::State::Pending, None));
			let refs: String = conn.query_row("SELECT carried_source_refs FROM leads WHERE lead_id=?1",[id],|r|r.get(0))?;
			let refs: Vec<serde_json::Value> = serde_json::from_str(&refs).unwrap();
			assert_eq!(refs.iter().map(|r| r["path"].as_str().unwrap()).collect::<Vec<_>>(), ["a.rs"]);
			crate::leads::validate_stored_rows(conn)?;
			Ok(())
		})
		.unwrap();
}

#[test]
fn a_drilldown_intent_with_a_live_job_is_carried_pending() {
	scenario()
		.with_conn(|conn| {
			let live = lead(conn, "live", Some(31), &["a.rs"], Some(("pending", None)));
			conn.execute("INSERT INTO jobs(id,repo_id,kind,state,campaign_id,generation_id,assigned_lead_id,enqueued_at) VALUES(990,1,'drilldown','leased',1,11,?1,0)", [live])?;
			conn.execute("UPDATE lead_drilldown_intents SET state='admitted',admitted_job_id=990 WHERE lead_id=?1", [live])?;
			let ids = carried_units(conn);
			let counts = carry_leads_raw(conn, &context(), &crate::carry::PlanInputs::load_raw(conn, 1, 11)?.plan(&diff(conn)), &ids, &diff(conn))?;
			assert_eq!((counts.carried, counts.intents), (1, 1));
			let id: i64 = conn.query_row("SELECT lead_id FROM leads WHERE carried_from_lead_id=?1", [live], |r| r.get(0))?;
			let state: String = conn.query_row("SELECT state FROM lead_drilldown_intents WHERE lead_id=?1", [id], |r| r.get(0))?;
			assert_eq!(state, "pending", "admission waits for the live drilldown instead");
			Ok(())
		})
		.unwrap();
}

fn request() -> Request {
	Request { predecessor: 11, successor: 12, campaign: 3, job: 103, now: 50 }
}
fn carry(conn: &mut Connection) -> Result<Outcome> {
	let inputs = PlanInputs::load_raw(conn, 1, 11)?;
	let diff = diff(conn);
	let plans = inputs.plan(&diff);
	crate::transaction::immediate(conn, |tx| {
		carry_forward(&scope(tx, 1), &request(), &inputs, &plans, &diff)
	})
}

#[test]
fn the_carried_basis_activates_the_successor_in_one_step() {
	let db = scenario();
	db.with_conn(|conn| {
		conn.execute("UPDATE review_generations SET generated_profile=NULL,generated_profile_digest=NULL,profile_version=1 WHERE generation_id=12", [])?;
		lead(conn, "kept", Some(31), &["a.rs"], Some(("pending", None)));
		let outcome = carry(conn)?;
		assert_eq!(outcome.path_changes, 4);
		assert_eq!(outcome.units, UnitCounts { untouched: 3, touched: 5, forced: 0, results: 1 });
		assert_eq!(outcome.leads, LeadCounts { carried: 1, revalidate: 0, stale: 0, intents: 1 });
		assert!(outcome.impact_work);
		assert_eq!(outcome.coverage, crate::generations::Coverage::Partial);
		let generation = |id| crate::generations::get_for_repo_raw(conn, 1, id).unwrap().unwrap();
		let (old, new) = (generation(11), generation(12));
		assert_eq!(old.state, crate::generations::State::Retired);
		assert_eq!(new.state, crate::generations::State::Active);
		assert_eq!(new.carry_basis, Some(crate::generations::CarryBasis::Carried));
		assert_eq!((new.profile_version, new.profile_created_at), (3, Some(5)));
		assert_eq!(new.generated_profile.unwrap().expose(), old.generated_profile.unwrap().expose());
		assert!(carry(conn).is_err(), "a successor is carried once");
		crate::review_units::validate_stored_rows(conn)?;
		crate::review_unit_results::validate_stored_rows(conn)?;
		crate::leads::validate_stored_rows(conn)?;
		crate::generations::validate_stored_rows(conn)?;
		crate::inventory::validate_stored_rows(conn)?;
		crate::inventory::validate_stored_path_changes(conn)?;
		Ok(())
	})
	.unwrap();
}

#[test]
fn a_carry_refuses_a_foreign_job_campaign_or_difference_and_writes_nothing() {
	for damage in [
		"UPDATE jobs SET state='queued' WHERE id=103",
		"UPDATE jobs SET head_sha=generation_commit_sha FROM review_generations g WHERE g.generation_id=11 AND jobs.id=103",
		"UPDATE review_campaigns SET state='finished' WHERE campaign_id=3",
		"UPDATE generation_manifests SET sealed_at=NULL WHERE generation_id=11",
		"UPDATE generation_manifests SET expected_entry_count=6,received_entry_count=6 WHERE generation_id=12",
	] {
		scenario()
			.with_conn(|conn| {
				conn.execute_batch(damage)?;
				let before = conn.total_changes();
				assert!(carry(conn).is_err(), "{damage}");
				assert_eq!(conn.total_changes(), before, "{damage}");
				Ok(())
			})
			.unwrap();
	}
}

#[test]
fn nothing_touched_leaves_no_impact_work() {
	let entries = [("a.rs", 1), ("ctx.md", 5)];
	let db = fixture(&entries, &entries);
	db.with_conn(|conn| {
		unit(conn, 31, &["a.rs"], "open", None);
		result(conn, 31, &["a.rs"]);
		conn.execute_batch("UPDATE generation_inventory SET disposition='mapped' WHERE generation_id=11 AND path='a.rs';
			INSERT INTO generation_inventory_units SELECT 11,inventory_entry_id,31 FROM generation_inventory WHERE generation_id=11 AND path='a.rs';
			UPDATE generation_inventory SET disposition='context',disposition_reason='docs' WHERE generation_id=11 AND path='ctx.md';")?;
		let outcome = carry(conn)?;
		assert!(!outcome.impact_work);
		let rollup = crate::generations::coverage_rollup_raw(conn, 1, 12)?;
		assert_eq!((rollup.missing_results, rollup.unresolved_inventory), (0, 0));
		assert!(rollup.complete(), "only corroboration keeps the coverage partial");
		Ok(())
	})
	.unwrap();
}

/// Run with `cargo test --release -p loupe-storage --lib carry::tests::timing -- --ignored --nocapture`.
#[test]
#[ignore = "measurement"]
fn timing_of_a_carry_over_a_large_inventory() {
	const ENTRIES: usize = 100_000;
	const UNITS: usize = 2_000;
	let names: Vec<String> =
		(0..ENTRIES).map(|i| format!("src/m{:03}/f{i:06}.rs", i % 997)).collect();
	let old: Vec<(&str, u8)> = names.iter().map(|n| (n.as_str(), 1)).collect();
	// One in a hundred files changes; one in a thousand is deleted.
	let new: Vec<(&str, u8)> = names
		.iter()
		.enumerate()
		.filter(|(i, _)| i % 1000 != 7)
		.map(|(i, n)| (n.as_str(), if i % 100 == 3 { 2 } else { 1 }))
		.collect();
	let start = std::time::Instant::now();
	let db = fixture(&old, &new);
	db.with_conn(|conn| {
		let tx = conn.unchecked_transaction()?;
		let per = ENTRIES / UNITS;
		for u in 0..UNITS {
			let refs: Vec<&str> = (0..3).map(|k| names[u * per + k * 7].as_str()).collect();
			unit(&tx, 10_000 + u as i64, &refs, "open", None);
			result(&tx, 10_000 + u as i64, &refs[..1]);
		}
		tx.execute_batch(&format!("UPDATE generation_inventory SET disposition='mapped' WHERE generation_id=11;
			INSERT INTO generation_inventory_units SELECT 11,inventory_entry_id,10000+(manifest_position/{per}) FROM generation_inventory WHERE generation_id=11;"))?;
		tx.commit()?;
		eprintln!("fixture: {:?}", start.elapsed());
		let start = std::time::Instant::now();
		let inputs = PlanInputs::load_raw(conn, 1, 11)?;
		eprintln!("load: {:?}", start.elapsed());
		let diff = diff(conn);
		eprintln!("load+diff: {:?}", start.elapsed());
		let plans = inputs.plan(&diff);
		let outcome = crate::transaction::immediate(conn, |tx| {
			carry_forward(&scope(tx, 1), &request(), &inputs, &plans, &diff)
		})?;
		eprintln!("total: {:?} {outcome:?}", start.elapsed());
		Ok(())
	})
	.unwrap();
}
