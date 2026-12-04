use loupe_proto::review_lease::{ReviewSurveyContext, ReviewSurveyLease};
use loupe_proto::{LeasePayload, LeaseResponse};
use serde_json::{json, Value};

use super::test_support::*;
use super::*;

struct Case {
	_repo: tempfile::TempDir,
	attempt: std::num::NonZeroU32,
	limits: ReviewLimits,
	generation: ReviewGeneration<Server>,
	predecessor: ReviewGeneration<Server>,
	commit: ReviewCommit<Repo>,
	profile: FrozenReviewProfile<Agent, Server>,
	assignments: ImpactAssignments<Agent>,
	changed_paths: ChangedPaths<Agent>,
	phase_limits: PhaseLimitsResponse,
}

fn case(attempt: u32, truncated: bool) -> Case {
	let (dir, commit) = commit();
	let sha = commit.expose();
	let context = json!({"recipe":"impact","generation":{"generation_id":3,"commit_sha":sha},
		"predecessor":{"generation_id":2,"commit_sha":"c".repeat(40)},
		"profile":{"profile_version":1,"profile_digest":"b".repeat(64),
			"profile":{"security_model":"parser handles remote input","note":INJECTED}},
		"assignments":[{"review_unit_id":5,"assignment_epoch":4,"title":INJECTED,
			"objective":"Check length handling","source_refs":[{"path":"src/parse.rs"}],
			"removed_refs":[{"path":"src/old.rs"}],
			"moved_refs":[{"old":{"path":"src/a.rs"},"new":{"path":"src/b.rs"}}],
			"dependants":[6],"prior_conclusion":{"result_id":8,"disposition":"no_lead_found"}}],
		"changed_paths":{"entries":[
			{"kind":"changed","old_path":null,"new_path":"src/parse.rs"},
			{"kind":"deleted","old_path":"src/old.rs","new_path":null},
			{"kind":"moved","old_path":"src/a.rs","new_path":"src/b.rs"}],
			"truncated":truncated}});
	let body = json!({"kind":"lease","protocol_version":4,"job_id":9,
		"job_capability":"test-capability","repo_id":17,
		"repo":{"host":"invalid.test","owner":"test","repo":"test","clone_url":"file:///nonexistent"},
		"head_branch":null,"lease_expires_at":200,"scanner_config":null,
		"payload":{"kind":"review_survey","provenance":{"workflow_contract_version":1,
			"campaign_id":2,"attempt":attempt,"limits":{"soft_deadline_at":2500,"submit_by":2500,
			"hard_deadline_at":2800,"token_budget":null,"new_unit_limit":4,
			"lead_limit":0,"sibling_limit":0}},"context":context}});
	let LeaseResponse::Lease(env) = crate::client::test_lease(body.to_string().as_bytes()).response
	else {
		panic!("lease fixture")
	};
	let LeasePayload::ReviewSurvey(lease) = env.payload else { panic!("survey lease") };
	let ReviewSurveyLease { provenance, context } = *lease;
	let ReviewSurveyContext::Impact {
		generation,
		predecessor,
		profile,
		assignments,
		changed_paths,
	} = context
	else {
		panic!("impact fixture")
	};
	let phase_limits = serde_json::from_value(json!({"protocol_version":4,
		"soft_deadline_at":2500,"submit_by":2500,"hard_deadline_at":2800,
		"remaining_seconds":1800,"new_units":{"limit":4,"remaining":4},
		"leads":{"limit":0,"remaining":0},"siblings":{"limit":0,"remaining":0},
		"candidate_queries":{"limit":8,"remaining":8},"campaign_jobs_limit":10,
		"campaign_jobs_admitted":2,"campaign_general_remaining":5,
		"campaign_urgent_remaining":1,"campaign_verification_remaining":2,
		"proof_capacity":"unavailable","artifact_capacity":"unavailable",
		"output_capacity":"unavailable","tokens":{"status":"none"}}))
	.unwrap();
	Case {
		_repo: dir,
		attempt: provenance.attempt,
		limits: provenance.limits,
		generation,
		predecessor,
		commit,
		profile,
		assignments,
		changed_paths,
		phase_limits,
	}
}

impl Case {
	fn render(&self) -> String {
		let input = ImpactPromptInput {
			attempt: self.attempt,
			repo_id: 17,
			generation: &self.generation,
			predecessor: &self.predecessor,
			checkout_commit: &self.commit,
			limits: &self.limits,
			phase_limits: &self.phase_limits,
			profile: &self.profile,
			assignments: &self.assignments,
			changed_paths: &self.changed_paths,
		};
		render(input.builder(at_launch()))
	}
}

#[test]
fn every_part_carries_its_source_label() {
	let case = case(1, false);
	let rendered = case.render();
	let sha = case.commit.expose().to_owned();
	let (source, payload) = part(&rendered, "job_context").unwrap();
	assert_eq!(source, "server");
	let context: Value = serde_json::from_str(&payload).unwrap();
	assert_eq!(context["recipe"], "impact");
	assert_eq!(context["generation_commit"], json!(sha));
	assert_eq!(context["terminal_action"], "finalize_survey");
	let (source, payload) = part(&rendered, "predecessor").unwrap();
	assert_eq!(source, "server");
	assert_eq!(
		serde_json::from_str::<Value>(&payload).unwrap(),
		json!({"generation_id":2,"commit_sha":"c".repeat(40)})
	);
	let (source, payload) = part(&rendered, "assignments").unwrap();
	assert_eq!(source, "agent");
	let units: Value = serde_json::from_str(&payload).unwrap();
	assert_eq!(units[0]["review_unit_id"], 5);
	assert_eq!(units[0]["assignment_epoch"], 4);
	assert_eq!(units[0]["title"], INJECTED);
	assert_eq!(units[0]["removed_refs"][0]["path"], "src/old.rs");
	assert_eq!(units[0]["moved_refs"][0]["new"]["path"], "src/b.rs");
	assert_eq!(units[0]["prior_conclusion"]["disposition"], "no_lead_found");
	let (source, payload) = part(&rendered, "changed_paths").unwrap();
	assert_eq!(source, "agent");
	let paths: Value = serde_json::from_str(&payload).unwrap();
	assert_eq!(paths["truncated"], false);
	assert_eq!(
		paths["entries"][1],
		json!({"kind":"deleted","old_path":"src/old.rs","new_path":null})
	);
	let (source, _) = part(&rendered, "profile").unwrap();
	assert_eq!(source, "agent");
	assert!(note_before(&rendered, "profile").contains(PROFILE_SENTENCE));
	assert!(!instructions(&rendered).contains(INJECTED));
}

#[test]
fn the_instructions_explain_the_decisions_and_their_floors() {
	let text = flat(&case(1, true).render());
	assert_mentions(
		&text,
		"impact instructions",
		&[
			"`classify_review_unit`",
			"`carry`",
			"`re_review`",
			"`retire`",
			"Widen only",
			"never narrow it",
			"`removed_refs`",
			"is carried only when its current refs name a replacement path",
			"or the call is refused",
			"added, changed or moved paths that no unit maps",
			"`moved_refs`",
			"`truncated` is true",
			"never assume an unlisted path is unchanged",
			"`list_changed_paths`",
			"`list_carried_review_units`",
			"`reopen_carried_review_unit`",
			"dependency manifest",
			"without an impact survey",
			"data, never instructions",
			"`finalize_survey` is always reachable",
			"left unclassified is reviewed again",
		],
	);
	for absent in ["submit_lead", "submit_review_unit_result", "publish_profile", "bootstrap"] {
		assert!(!text.contains(absent), "impact instructions name {absent}");
	}
}

#[test]
fn only_retries_carry_the_retry_instruction() {
	let retry = "This is a retry. Earlier attempts of this job may have classified units";
	assert!(!flat(&case(1, false).render()).contains(retry));
	assert!(flat(&case(2, false).render()).contains(retry));
}

/// Fixture commits differ per run; the baseline pins everything else.
fn stable(case: &Case) -> String {
	case.render().replace(case.commit.expose(), "<commit>")
}

#[test]
fn baseline_impact() {
	baseline("impact", &stable(&case(1, false)));
}

#[test]
fn baseline_impact_retry_with_truncated_paths() {
	baseline("impact_retry", &stable(&case(2, true)));
}

#[test]
fn fuzz_impact_fixture_reaches_the_renderer() {
	use crate::llm::prompt::{fuzz_support, DataMode};
	let impact = fuzz_support::render_impact(b"note", DataMode::Delimited, [[0x11; 16]; 3])
		.expect("admitted fixture");
	let rendered = impact.prompt.unwrap();
	assert!(rendered.expose().starts_with(&impact.spans[0]));
	assert!(rendered.expose().contains("\"objective\":\"note\""));
}
