//! In-process impact survey MCP sessions against a route-scripted phase
//! server.

use std::time::{Duration, SystemTime};

use super::survey_tests::{call, error_body, is_error, run, text, FakePhase, SENTINEL};
use super::*;
use crate::review::gate::{RecipeClass, IMPACT_SOFT_STOP, NOT_IMPACT};
use crate::review::session::{SurveySession, SurveySessionParts};

struct Fixture {
	server: FakePhase,
	survey: Arc<SurveySession>,
	context: McpSessionContext,
}

fn session(recipe: RecipeClass, offset: Duration) -> Arc<SurveySession> {
	let now = SystemTime::now();
	Arc::new(SurveySession::with_clock(
		SurveySessionParts {
			job_id: 7,
			capability: JobCapability::from_secret("impact-capability"),
			recipe,
			profile_published: true,
			submit_by: now + Duration::from_secs(600),
			hard_deadline: now + Duration::from_secs(1200),
			assignments: vec![(5, 4)],
			limits: None,
			cancel: tokio_util::sync::CancellationToken::new(),
		},
		Arc::new(move || SystemTime::now() + offset),
	))
}

async fn fixture_for(recipe: RecipeClass, offset: Duration) -> Fixture {
	let server = FakePhase::start().await;
	let survey = session(recipe, offset);
	let context = McpSessionContext {
		security: crate::canary::JobSecurity::new(Default::default(), Vec::new()).unwrap(),
		tool_boundary: crate::llm::prompt::JobToolBoundary::from_test_bytes([0x22; 16]),
		client: server.client(),
		job_capability: JobCapability::from_secret("impact-capability"),
		repo_id: 1,
		scope: crate::mcp::McpScope::Phase(crate::mcp::PhaseTools::Survey(survey.clone())),
		workdir: PathBuf::from("/nonexistent"),
	};
	Fixture { server, survey, context }
}

async fn fixture(offset: Duration) -> Fixture {
	fixture_for(RecipeClass::Impact, offset).await
}

fn classify(unit: i64) -> Value {
	json!({"client_classification_key":"classify-5","review_unit_id":unit,"decision":"carry",
		"rationale":"Only comments changed","current_refs":[{"path":"src/lib.rs"}]})
}

fn classified(accepted: &str) -> String {
	json!({"protocol_version":4,"review_unit_id":5,"assignment_epoch":4,"accepted":accepted,
		"dependants_re_reviewed":2,"unclassified_remaining":3})
	.to_string()
}

fn reopen() -> Value {
	json!({"client_reopen_key":"reopen-9","review_unit_id":9,"reason":"The parser now calls it"})
}

#[tokio::test]
async fn the_impact_catalog_lists_its_own_tools_and_the_survey_tools_it_keeps() {
	let fixture = fixture(Duration::ZERO).await;
	let responses = run(
		fixture.context,
		&[
			json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
			json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
		],
	)
	.await;
	assert_eq!(responses[0]["result"]["_meta"]["loupeProtocolVersion"], json!(2));
	let tools = responses[1]["result"]["tools"].as_array().unwrap();
	let names: Vec<_> = tools.iter().map(|tool| tool["name"].as_str().unwrap()).collect();
	assert_eq!(
		names,
		[
			"get_job_limits",
			"classify_review_unit",
			"list_carried_review_units",
			"reopen_carried_review_unit",
			"list_changed_paths",
			"propose_review_unit",
			"submit_inventory_disposition",
			"query_same_project_lead_candidates",
			"finalize_survey",
		]
	);
	for tool in tools {
		let schema = tool["inputSchema"].as_object().unwrap();
		assert_eq!(schema["type"], json!("object"), "{}", tool["name"]);
		for combinator in ["oneOf", "anyOf", "allOf", "not", "if", "then", "else"] {
			assert!(!schema.contains_key(combinator), "{} has {combinator}", tool["name"]);
		}
		assert_eq!(schema["properties"]["protocol_version"]["const"], json!(2));
	}
}

#[tokio::test]
async fn an_impact_session_does_not_know_leads_results_or_profiles() {
	let fixture = fixture(Duration::ZERO).await;
	let responses = run(
		fixture.context,
		&[
			call(1, "submit_lead", json!({})),
			call(2, "submit_review_unit_result", json!({})),
			call(3, "publish_profile", json!({"profile": {}})),
		],
	)
	.await;
	for (response, name) in
		responses.iter().zip(["submit_lead", "submit_review_unit_result", "publish_profile"])
	{
		assert_eq!(text(response), format!("Error: unknown tool: {name}"));
	}
	assert!(fixture.server.seen().is_empty());
	assert!(NOT_IMPACT.contains("classify_review_unit"));
}

#[tokio::test]
async fn impact_tools_are_unknown_outside_an_impact_survey() {
	for recipe in [RecipeClass::Bootstrap, RecipeClass::Ordinary] {
		let fixture = fixture_for(recipe, Duration::ZERO).await;
		let responses = run(
			fixture.context,
			&[
				call(1, "classify_review_unit", classify(5)),
				call(2, "list_changed_paths", json!({})),
			],
		)
		.await;
		assert_eq!(text(&responses[0]), "Error: unknown tool: classify_review_unit");
		assert_eq!(text(&responses[1]), "Error: unknown tool: list_changed_paths");
		assert!(fixture.server.seen().is_empty());
	}
}

#[tokio::test]
async fn classification_pairs_the_epoch_and_reports_the_server_decision() {
	let fixture = fixture(Duration::ZERO).await;
	fixture.server.reply("/review-unit-classifications", 200, classified("carry"));
	fixture.server.reply("/review-unit-classifications", 200, classified("re_review"));
	let responses = run(
		fixture.context,
		&[
			call(1, "classify_review_unit", classify(5)),
			call(2, "classify_review_unit", classify(5)),
			call(3, "classify_review_unit", classify(6)),
		],
	)
	.await;
	assert!(!is_error(&responses[0]), "{}", text(&responses[0]));
	assert!(text(&responses[0]).starts_with(
		"review unit classified: review_unit_id=5 decision=carry; dependants moved to re-review: 2; touched units still unclassified: 3"
	));
	assert!(text(&responses[1]).contains("decision=re_review (widened by the server)"));
	assert!(is_error(&responses[2]), "an unassigned unit is refused before the server");
	assert!(text(&responses[2]).contains("not a unit assigned to or proposed by this survey"));
	assert!(fixture.survey.status_line().ends_with("unclassified touched units: 3"));
	let seen = fixture.server.seen();
	assert_eq!(seen.len(), 2);
	assert!(seen[0].head.starts_with("POST /v1/jobs/7/review-unit-classifications "));
	assert_eq!(
		seen[0].body,
		json!({"protocol_version":4,"client_classification_key":"classify-5",
			"classification":{"review_unit_id":5,"assignment_epoch":4,"decision":{"kind":"carry",
				"rationale":"Only comments changed","current_refs":[{"path":"src/lib.rs","symbol":null}]}}})
	);
}

#[tokio::test]
async fn a_reopening_widens_the_review_and_reports_what_it_reached() {
	let fixture = fixture(Duration::ZERO).await;
	fixture.server.reply(
		"/carried-review-unit-reopenings",
		200,
		json!({"protocol_version":4,"review_unit_id":9,"assignment_epoch":1,
			"invalidated_result_id":12,"dependants_re_reviewed":1})
		.to_string(),
	);
	let responses = run(fixture.context, &[call(1, "reopen_carried_review_unit", reopen())]).await;
	assert!(!is_error(&responses[0]), "{}", text(&responses[0]));
	assert!(text(&responses[0]).starts_with(
		"carried review unit reopened for re-review: review_unit_id=9; carried result set aside: 12; dependants moved to re-review: 1"
	));
	let seen = fixture.server.seen();
	assert!(seen[0].head.starts_with("POST /v1/jobs/7/carried-review-unit-reopenings "));
	assert_eq!(
		seen[0].body,
		json!({"protocol_version":4,"client_reopen_key":"reopen-9",
			"reopen":{"review_unit_id":9,"reason":"The parser now calls it"}})
	);
}

#[tokio::test]
async fn listings_are_framed_as_agent_data_with_their_next_cursor() {
	let fixture = fixture(Duration::ZERO).await;
	fixture.server.reply(
		"/changed-paths",
		200,
		json!({"protocol_version":4,"entries":[{"kind":"moved","old_path":"a.rs",
			"new_path":SENTINEL}],"next_cursor":51,"remaining":7})
		.to_string(),
	);
	fixture.server.reply(
		"/carried-review-units",
		200,
		json!({"protocol_version":4,"units":[{"review_unit_id":9,"assignment_epoch":1,
			"title":"Parser","source_refs":[{"path":"src/parse.rs"}],"result_id":12,
			"disposition":"no_lead_found"}],"next_cursor":null,"remaining":0})
		.to_string(),
	);
	let responses = run(
		fixture.context,
		&[
			call(1, "list_changed_paths", json!({})),
			call(2, "list_carried_review_units", json!({"query":"parse","cursor":3,"limit":5})),
		],
	)
	.await;
	let paths = text(&responses[0]);
	assert!(!is_error(&responses[0]), "{paths}");
	assert!(paths.contains("<loupe-data field=\"changed_paths\" source=\"agent\""), "{paths}");
	assert!(paths.contains(SENTINEL));
	assert!(paths.contains("next_cursor: 51; paths after this page: 7"), "{paths}");
	let units = text(&responses[1]);
	assert!(units.contains("<loupe-data field=\"carried_units\" source=\"agent\""), "{units}");
	assert!(units.contains("src/parse.rs"));
	assert!(units.contains("this is the last page"), "{units}");
	let seen = fixture.server.seen();
	assert!(seen[0].head.starts_with("GET /v1/jobs/7/changed-paths?cursor=0&limit=50 "));
	assert!(seen[1]
		.head
		.starts_with("GET /v1/jobs/7/carried-review-units?query=parse&cursor=3&limit=5 "));
}

#[tokio::test]
async fn the_soft_stop_closes_reopening_but_not_classification() {
	let fixture = fixture(Duration::from_secs(900)).await;
	fixture.server.reply("/review-unit-classifications", 200, classified("carry"));
	let responses = run(
		fixture.context,
		&[
			call(1, "reopen_carried_review_unit", reopen()),
			call(2, "list_carried_review_units", json!({"query":"parse"})),
			call(3, "classify_review_unit", classify(5)),
		],
	)
	.await;
	for response in &responses[..2] {
		assert!(text(response).starts_with(&format!("Error: {IMPACT_SOFT_STOP}")));
	}
	assert!(!is_error(&responses[2]), "{}", text(&responses[2]));
	assert_eq!(fixture.server.seen().len(), 1);
}

#[tokio::test]
async fn a_refused_classification_is_fixed_text() {
	let fixture = fixture(Duration::ZERO).await;
	fixture.server.reply("/review-unit-classifications", 409, error_body("state_conflict", None));
	let responses = run(fixture.context, &[call(1, "classify_review_unit", classify(5))]).await;
	assert!(is_error(&responses[0]));
	assert!(text(&responses[0]).contains("rejected the request in the survey's current state"));
}
