use loupe_proto::review_impact::{ImpactDecision, ImpactDecisionKind};
use serde_json::json;

use super::ingress::fuzz_support::{impact_arguments_fixture, survey_arguments_fixture};
use super::ingress::Arguments;

fn err(name: &str, args: serde_json::Value) -> String {
	match impact_arguments_fixture(name, &args) {
		Ok(_) => panic!("{name} accepted invalid arguments"),
		Err(error) => format!("{error:#}"),
	}
}

fn refs(n: usize) -> serde_json::Value {
	json!(vec![json!({"path":"src/lib.rs","symbol":"parse"}); n])
}

fn classify(decision: &str, members: serde_json::Value) -> serde_json::Value {
	let mut args = json!({"client_classification_key":"classify-5","review_unit_id":5,
		"decision":decision});
	for (name, value) in members.as_object().unwrap() {
		args[name] = value.clone();
	}
	args
}

#[test]
fn each_decision_decodes_with_only_its_own_members() {
	let cases = [
		(
			classify("carry", json!({"rationale":"Comments only","current_refs":refs(1)})),
			ImpactDecisionKind::Carry,
		),
		(classify("re_review", json!({"current_refs":refs(0)})), ImpactDecisionKind::ReReview),
		(
			classify("re_review", json!({"current_refs":refs(2),"reason":"Moved"})),
			ImpactDecisionKind::ReReview,
		),
		(classify("retire", json!({"rationale":"Module removed"})), ImpactDecisionKind::Retire),
	];
	for (args, kind) in cases {
		let Ok(Arguments::Classify(request)) =
			impact_arguments_fixture("classify_review_unit", &args)
		else {
			panic!("{args}")
		};
		assert_eq!(request.classification.decision.kind(), kind);
		assert_eq!(i64::from(request.classification.review_unit_id), 5);
		assert_eq!(request.classification.assignment_epoch, 0);
		if let ImpactDecision::Carry { rationale, current_refs } = &request.classification.decision
		{
			assert_eq!(rationale.expose(), "Comments only");
			assert_eq!(current_refs.as_slice()[0].path.expose(), "src/lib.rs");
		}
	}
	for (args, needle) in [
		(classify("carry", json!({"rationale":"r","current_refs":refs(0)})), "current_refs"),
		(classify("carry", json!({"current_refs":refs(1)})), "rationale"),
		(classify("carry", json!({"rationale":"r","current_refs":refs(33)})), "current_refs"),
		(classify("retire", json!({})), "rationale"),
		(classify("retire", json!({"rationale":"r","current_refs":refs(1)})), "unknown argument"),
		(classify("re_review", json!({"rationale":"r"})), "unknown argument"),
		(classify("keep", json!({})), "decision"),
		(
			json!({"client_classification_key":"k","decision":"retire","rationale":"r"}),
			"review_unit_id",
		),
	] {
		let error = err("classify_review_unit", args);
		assert!(error.contains(needle), "{error}");
	}
}

#[test]
fn listings_and_reopenings_decode_with_bounded_pages() {
	let Ok(Arguments::ChangedPaths(query)) =
		impact_arguments_fixture("list_changed_paths", &json!({}))
	else {
		panic!("changed paths")
	};
	assert_eq!((query.cursor, query.limit), (0, 50));
	let Ok(Arguments::ChangedPaths(query)) =
		impact_arguments_fixture("list_changed_paths", &json!({"cursor":7,"limit":100}))
	else {
		panic!("changed paths")
	};
	assert_eq!((query.cursor, query.limit), (7, 100));
	let Ok(Arguments::CarriedUnits(query)) =
		impact_arguments_fixture("list_carried_review_units", &json!({"query":"parse"}))
	else {
		panic!("carried units")
	};
	assert_eq!((query.query.expose(), query.cursor, query.limit), ("parse", 0, 10));
	let Ok(Arguments::Reopen(request)) = impact_arguments_fixture(
		"reopen_carried_review_unit",
		&json!({"client_reopen_key":"reopen-9","review_unit_id":9,"reason":"Now reachable"}),
	) else {
		panic!("reopen")
	};
	assert_eq!(request.reopen.reason.expose(), "Now reachable");
	for (name, args, needle) in [
		("list_changed_paths", json!({"limit":101}), "limit"),
		("list_changed_paths", json!({"limit":0}), "limit"),
		("list_changed_paths", json!({"cursor":-1}), "cursor"),
		("list_changed_paths", json!({"query":"x"}), "unknown argument"),
		("list_carried_review_units", json!({"query":"x","limit":21}), "limit"),
		("list_carried_review_units", json!({}), "query"),
		(
			"reopen_carried_review_unit",
			json!({"client_reopen_key":"k","review_unit_id":9}),
			"reason",
		),
	] {
		let error = err(name, args);
		assert!(error.contains(needle), "{name}: {error}");
	}
}

#[test]
fn the_catalogs_do_not_share_their_own_tools() {
	for name in ["submit_lead", "submit_review_unit_result", "publish_profile", "submit_finding"] {
		assert_eq!(err(name, json!({})), "unknown tool", "{name}");
	}
	for name in [
		"classify_review_unit",
		"list_carried_review_units",
		"reopen_carried_review_unit",
		"list_changed_paths",
	] {
		let error = match survey_arguments_fixture(name, &json!({})) {
			Ok(_) => panic!("{name} decoded in the survey catalog"),
			Err(error) => format!("{error:#}"),
		};
		assert_eq!(error, "unknown tool", "{name}");
	}
}
