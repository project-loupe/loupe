use loupe_provenance::Agent;
use serde_json::{json, Value};

use super::*;
use crate::test_support::{server_response, worker_request};

fn classify(raw: &Value) -> Result<ClassifyReviewUnitRequest<Worker>, Error> {
	worker_request(raw.to_string().as_bytes()).validate_carrying(ClassifyReviewUnitRequestDecoder)
}
fn reopen(raw: &Value) -> Result<ReopenCarriedReviewUnitRequest<Worker>, Error> {
	worker_request(raw.to_string().as_bytes())
		.validate_carrying(ReopenCarriedReviewUnitRequestDecoder)
}
fn with_decision(decision: Value) -> Value {
	json!({"protocol_version":4,"client_classification_key":"classify-5",
		"classification":{"review_unit_id":5,"assignment_epoch":2,"decision":decision}})
}
fn carry() -> Value {
	with_decision(json!({"kind":"carry","rationale":"Only comments changed",
		"current_refs":[{"path":"src/e\u{301}.rs","symbol":"parse"}]}))
}
fn reopening() -> Value {
	json!({"protocol_version":4,"client_reopen_key":"reopen-5",
		"reopen":{"review_unit_id":5,"reason":"The parser now calls it"}})
}

#[test]
fn every_decision_round_trips_with_agent_content_and_worker_key() {
	for raw in [
		carry(),
		with_decision(json!({"kind":"re_review","current_refs":[],"reason":null})),
		with_decision(
			json!({"kind":"re_review","current_refs":[{"path":"a.rs","symbol":null}],"reason":"Moved"}),
		),
		with_decision(json!({"kind":"retire","rationale":"The module was removed"})),
	] {
		let request = classify(&raw).unwrap();
		assert_eq!(serde_json::to_value(&request).unwrap(), raw);
		let _: &Identifier<ClientKey, Worker> = &request.client_classification_key;
		let _: &ImpactDecision<Agent> = &request.classification.decision;
	}
	let request = classify(&carry()).unwrap();
	assert_eq!(request.classification.decision.kind(), ImpactDecisionKind::Carry);
	assert!(!format!("{request:?}").contains("Only comments changed"));
	let ImpactDecision::Carry { current_refs, .. } = &request.classification.decision else {
		panic!("carry")
	};
	assert_eq!(current_refs.as_slice()[0].path.expose(), "src/e\u{301}.rs");
	let mut omitted = with_decision(json!({"kind":"re_review","current_refs":[]}));
	assert!(classify(&omitted).is_ok(), "an omitted reason is no reason");
	omitted["classification"]["decision"]["reason"] = Value::Null;
	assert_eq!(serde_json::to_value(classify(&omitted).unwrap()).unwrap(), omitted);
	let request = reopen(&reopening()).unwrap();
	assert_eq!(serde_json::to_value(&request).unwrap(), reopening());
	let _: &BoundedText<Reason, Agent> = &request.reopen.reason;
}

#[test]
fn decisions_are_closed_bounded_and_refuse_unknown_fields() {
	let refs = |n: usize| json!(vec![json!({"path":"a.rs"}); n]);
	for decision in [
		json!({"kind":"carry","rationale":"r","current_refs":[]}),
		json!({"kind":"carry","rationale":"r","current_refs":refs(33)}),
		json!({"kind":"carry","current_refs":refs(1)}),
		json!({"kind":"re_review","current_refs":refs(33)}),
		json!({"kind":"re_review"}),
		json!({"kind":"retire"}),
		json!({"kind":"retire","rationale":"r","current_refs":[]}),
		json!({"kind":"carry_forward","rationale":"r"}),
		json!({"kind":"Retire","rationale":"r"}),
		json!({"kind":{"retire":null},"rationale":"r"}),
		json!({"retire":{"rationale":"r"}}),
		json!("retire"),
		json!({"kind":"retire","rationale":""}),
		json!({"kind":"carry","rationale":"r","current_refs":[{"path":"/abs"}]}),
	] {
		assert!(classify(&with_decision(decision.clone())).is_err(), "{decision}");
	}
	for pointer in [
		"",
		"/classification",
		"/classification/decision",
		"/classification/decision/current_refs/0",
	] {
		let mut raw = carry();
		raw.pointer_mut(pointer)
			.unwrap()
			.as_object_mut()
			.unwrap()
			.insert("unexpected".into(), json!(true));
		assert!(classify(&raw).is_err(), "unknown field accepted at {pointer}");
	}
	for (pointer, value) in [
		("/protocol_version", json!(3)),
		("/client_classification_key", json!("")),
		("/classification/review_unit_id", json!(0)),
		("/classification/assignment_epoch", json!(-1)),
		("/classification/assignment_epoch", json!(u64::MAX)),
	] {
		let mut raw = carry();
		*raw.pointer_mut(pointer).unwrap() = value;
		assert!(classify(&raw).is_err(), "invalid {pointer}");
	}
	for pointer in ["", "/reopen"] {
		let mut raw = reopening();
		raw.pointer_mut(pointer)
			.unwrap()
			.as_object_mut()
			.unwrap()
			.insert("unexpected".into(), json!(true));
		assert!(reopen(&raw).is_err(), "unknown field accepted at {pointer}");
	}
	let mut raw = reopening();
	raw["reopen"].as_object_mut().unwrap().remove("reason");
	assert!(reopen(&raw).is_err(), "a reopening needs a reason");
	let mut large = carry().to_string();
	large.push_str(&" ".repeat(MAX_REQUEST_BYTES - large.len()));
	assert!(worker_request(large.as_bytes())
		.validate_carrying(ClassifyReviewUnitRequestDecoder)
		.is_ok());
	large.push(' ');
	assert!(matches!(
		worker_request(large.as_bytes()).validate_carrying(ClassifyReviewUnitRequestDecoder),
		Err(Error::Bytes { .. })
	));
}

#[test]
fn request_digest_binds_key_and_every_decision_field() {
	let digest = |raw: &Value| classify(raw).unwrap().digest().unwrap();
	let original = digest(&carry());
	for (pointer, value) in [
		("/client_classification_key", json!("other")),
		("/classification/assignment_epoch", json!(3)),
		("/classification/decision/rationale", json!("Other rationale")),
		("/classification/decision/current_refs/0/path", json!("src/é.rs")),
	] {
		let mut changed = carry();
		*changed.pointer_mut(pointer).unwrap() = value;
		assert_ne!(digest(&changed), original, "{pointer}");
	}
	let reopened = reopen(&reopening()).unwrap().digest().unwrap();
	let mut changed = reopening();
	changed["reopen"]["reason"] = json!("Another reason");
	assert_ne!(reopen(&changed).unwrap().digest().unwrap(), reopened);
}

#[test]
fn checkpoint_responses_are_exact_and_closed() {
	let classified = json!({"protocol_version":4,"review_unit_id":5,"assignment_epoch":2,
		"accepted":"re_review","dependants_re_reviewed":2,"unclassified_remaining":0});
	let decode = |raw: &Value| {
		server_response(raw.to_string().as_bytes()).validate(ClassifyReviewUnitResponseDecoder)
	};
	assert_eq!(decode(&classified).unwrap().accepted, ImpactDecisionKind::ReReview);
	for (field, value) in [
		("accepted", json!({"retire":null})),
		("accepted", json!("carried")),
		("review_unit_id", json!(0)),
		("unexpected", json!(1)),
	] {
		let mut invalid = classified.clone();
		invalid[field] = value;
		assert!(decode(&invalid).is_err(), "{invalid}");
	}
	let reopened = json!({"protocol_version":4,"review_unit_id":5,"assignment_epoch":3,
		"invalidated_result_id":null,"dependants_re_reviewed":0});
	let decode = |raw: &Value| {
		server_response(raw.to_string().as_bytes()).validate(ReopenCarriedReviewUnitResponseDecoder)
	};
	assert!(decode(&reopened).is_ok());
	let mut missing = reopened.clone();
	missing.as_object_mut().unwrap().remove("invalidated_result_id");
	assert!(decode(&missing).is_err());
}

#[test]
fn listings_carry_paths_and_bound_pages() {
	let paths = json!({"protocol_version":4,"entries":[
		{"kind":"moved","old_path":"a.rs","new_path":"b.rs"},
		{"kind":"deleted","old_path":"c.rs","new_path":null}],
		"next_cursor":2,"remaining":40});
	let decode = |raw: &Value| {
		server_response(raw.to_string().as_bytes()).validate_carrying(ChangedPathsResponseDecoder)
	};
	let response = decode(&paths).unwrap();
	assert_eq!(serde_json::to_value(&response).unwrap(), paths);
	let _: &Option<RepoPath<Agent>> = &response.entries.as_slice()[0].old_path;
	for (pointer, value) in [
		("/entries/0/kind", json!("changed")),
		("/entries", json!(vec![json!({"kind":"deleted","old_path":"c","new_path":null}); 101])),
		("/next_cursor", json!(-1)),
		("/protocol_version", json!(3)),
	] {
		let mut invalid = paths.clone();
		*invalid.pointer_mut(pointer).unwrap() = value;
		assert!(decode(&invalid).is_err(), "invalid {pointer}");
	}
	let mut missing = paths.clone();
	missing.as_object_mut().unwrap().remove("next_cursor");
	assert!(decode(&missing).is_err(), "the cursor is spelled, even when null");

	let units = json!({"protocol_version":4,"units":[{"review_unit_id":5,"assignment_epoch":1,
		"title":"Parser bounds","source_refs":[{"path":"src/lib.rs","symbol":null}],
		"result_id":9,"disposition":"no_lead_found"}],"next_cursor":null,"remaining":0});
	let decode = |raw: &Value| {
		server_response(raw.to_string().as_bytes()).validate_carrying(CarriedUnitsResponseDecoder)
	};
	let response = decode(&units).unwrap();
	assert_eq!(serde_json::to_value(&response).unwrap(), units);
	assert!(!format!("{response:?}").contains("Parser bounds"));
	for pointer in ["", "/units/0", "/units/0/source_refs/0"] {
		let mut invalid = units.clone();
		invalid
			.pointer_mut(pointer)
			.unwrap()
			.as_object_mut()
			.unwrap()
			.insert("unexpected".into(), json!(true));
		assert!(decode(&invalid).is_err(), "unknown field accepted at {pointer}");
	}
	for (pointer, value) in [
		("/units/0/disposition", json!({"no_lead_found":null})),
		("/units/0/source_refs", json!([])),
		("/units/0/result_id", json!(0)),
	] {
		let mut invalid = units.clone();
		*invalid.pointer_mut(pointer).unwrap() = value;
		assert!(decode(&invalid).is_err(), "invalid {pointer}");
	}
}

#[test]
fn queries_bound_their_limits() {
	for limit in [0, 1, 100, 101] {
		let query = ChangedPathsQuery { cursor: 0, limit };
		assert_eq!(query.validate().is_ok(), (1..=100).contains(&limit));
	}
	assert!(ChangedPathsQuery { cursor: u64::MAX, limit: 1 }.validate().is_err());
	let text: QueryText<Server> = crate::test_support::text("src/");
	for limit in [0, 1, 20, 21] {
		let query = CarriedUnitsQuery { query: text.clone(), cursor: 0, limit };
		assert_eq!(query.validate().is_ok(), (1..=20).contains(&limit));
	}
}
