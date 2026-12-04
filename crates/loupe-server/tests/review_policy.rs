mod common;
use loupe_server::review::policy::ReviewPolicy;
use loupe_server::FileConfig;

#[test]
fn startup_always_validates_v2_reserves_even_without_new_toml_keys() {
	let config: FileConfig = common::file_config("[review]\ncampaign_max_jobs=3").unwrap();
	assert!(
		config.review.resolve().is_err(),
		"V2 startup must reject defaults that overcommit a small campaign budget"
	);
}

#[test]
fn app_state_always_validates_v2_reserves() {
	let state = loupe_server::AppState::new(
		std::sync::Arc::new(
			loupe_storage::Db::open_in_memory(&loupe_storage::secrets::MasterKey::for_tests())
				.unwrap(),
		),
		std::sync::Arc::new(loupe_tls::Ca::new("policy-test").unwrap()),
		std::sync::Arc::new(loupe_server::reporters::GithubReporter::new().unwrap()),
	);
	assert!(
		state
			.with_review_policy(ReviewPolicy { campaign_max_jobs: 3, ..ReviewPolicy::default() })
			.is_err(),
		"AppState must enforce the same V2 admission policy as startup"
	);
}

#[test]
fn review_toml_accepts_v2_admission_keys() {
	let parsed = common::file_config(
		"[review]\nmax_units_per_survey=32\nmax_leads_per_survey=16\nmax_sibling_leads_per_drilldown=4\ncampaign_urgent_reserve=4\ncampaign_verification_reserve=4\n",
	);
	assert!(parsed.is_ok(), "v2 admission configuration must be accepted: {parsed:?}");
}

#[test]
fn v2_snapshots_freeze_admission_without_changing_v1_bytes() {
	use loupe_storage::admission_policy::CampaignPolicyV2;
	let policy = ReviewPolicy::default();
	let old = policy.snapshot().unwrap();
	let new = policy.snapshot_v2().unwrap();
	assert_eq!(new, CampaignPolicyV2::default());
	assert!(!String::from_utf8(new.canonical_bytes().unwrap())
		.unwrap()
		.contains("campaign_handoff_reserve"));
	let mut changed = policy.clone();
	changed.max_units_per_survey = 64;
	changed.max_leads_per_survey = 30;
	changed.max_sibling_leads_per_drilldown = 8;
	changed.campaign_urgent_reserve = 8;
	assert_eq!(changed.snapshot().unwrap(), old);
	assert_ne!(changed.snapshot_v2().unwrap(), new);
	let frozen =
		CampaignPolicyV2::from_json(std::str::from_utf8(&new.canonical_bytes().unwrap()).unwrap())
			.unwrap();
	assert_eq!(frozen.general_capacity().unwrap(), 56);
	changed = policy;
	changed.active_jobs_per_repo = 8;
	changed.lease_seconds = 500;
	changed.urgency_burst_length = 2;
	assert_eq!(changed.snapshot_v2().unwrap(), new);
}

#[test]
fn v2_startup_validation_does_not_import_legacy_reserve() {
	let mut small = ReviewPolicy { campaign_max_jobs: 3, ..ReviewPolicy::default() };
	assert!(small.snapshot().is_ok());
	assert!(small.snapshot_v2().is_err());
	let old_config: FileConfig = common::file_config("[review]\ncampaign_max_jobs=3").unwrap();
	assert!(
		old_config.review.resolve().is_err(),
		"V2 creation requires explicitly fitting protected reserves for small caps"
	);
	small.campaign_max_jobs = 1;
	small.campaign_urgent_reserve = 0;
	small.campaign_verification_reserve = 0;
	assert!(small.snapshot().is_err(), "v1 still owns its shared handoff reserve");
	assert!(small.snapshot_v2().is_ok(), "v2 ignores the obsolete shared reserve");
	let explicit: FileConfig = common::file_config(
		"[review]\ncampaign_max_jobs=1\ncampaign_urgent_reserve=0\ncampaign_verification_reserve=0",
	)
	.unwrap();
	assert!(explicit.review.resolve().is_ok());
}

#[test]
fn admission_toml_validation_is_checked_and_wire_sized() {
	for raw in [
		"max_units_per_survey=0",
		"max_leads_per_survey=0",
		"max_sibling_leads_per_drilldown=0",
		"campaign_urgent_reserve=-1",
		"campaign_verification_reserve=-1",
		"campaign_urgent_reserve=60",
		"campaign_urgent_reserve=9223372036854775807",
		"campaign_max_jobs=3\nmax_units_per_survey=32",
	] {
		let config: FileConfig = common::file_config(&format!("[review]\n{raw}")).unwrap();
		assert!(config.review.resolve().is_err(), "{raw}");
	}
	for raw in
		["max_units_per_survey=4294967296", "max_leads_per_survey=-1", "priority_policy_version=2"]
	{
		assert!(common::file_config(&format!("[review]\n{raw}")).is_err(), "{raw}");
	}
	let config: FileConfig = common::file_config("[review]\nmax_units_per_survey=4294967295\nmax_leads_per_survey=40\nmax_sibling_leads_per_drilldown=8").unwrap();
	let policy = config.review.resolve().unwrap();
	assert_eq!(policy.max_units_per_survey, u32::MAX);
	assert_eq!(policy.max_leads_per_survey, 40);
	assert_eq!(policy.max_sibling_leads_per_drilldown, 8);
}

#[test]
fn review_policy_defaults_and_snapshot_are_stable() {
	let policy = ReviewPolicy::default();
	policy.validate().unwrap();
	let snapshot = common::stored_legacy_policy(&policy);
	assert_eq!(
		snapshot.expose(),
		r#"{"campaign_deadline_seconds":21600,"campaign_handoff_reserve":2,"campaign_max_jobs":64,"drilldown_deadline_seconds":2700,"drilldown_submit_margin_seconds":420,"drilldown_token_budget":null,"max_attempts":3,"retry_backoff_base_seconds":60,"retry_backoff_cap_seconds":3600,"survey_deadline_seconds":1800,"survey_submit_margin_seconds":300,"survey_token_budget":null,"survey_units_per_job":4,"verify_deadline_seconds":3600,"verify_submit_margin_seconds":600,"verify_token_budget":null,"version":1}"#
	);
	assert_eq!(*snapshot.digest(), loupe_core::canonical::digest(r#"{"campaign_deadline_seconds":21600,"campaign_handoff_reserve":2,"campaign_max_jobs":64,"drilldown_deadline_seconds":2700,"drilldown_submit_margin_seconds":420,"drilldown_token_budget":null,"max_attempts":3,"retry_backoff_base_seconds":60,"retry_backoff_cap_seconds":3600,"survey_deadline_seconds":1800,"survey_submit_margin_seconds":300,"survey_token_budget":null,"survey_units_per_job":4,"verify_deadline_seconds":3600,"verify_submit_margin_seconds":600,"verify_token_budget":null,"version":1}"#.as_bytes()));
	assert_eq!(policy.claim_policy(), loupe_storage::scheduler::ClaimPolicy::default());
}

#[test]
fn snapshots_freeze_only_campaign_owned_limits() {
	let base = ReviewPolicy::default();
	let mut changed = base.clone();
	changed.active_jobs_per_repo = 9;
	changed.lease_seconds = 500;
	changed.urgency_burst_length = 2;
	assert_eq!(base.snapshot().unwrap(), changed.snapshot().unwrap());
	assert_ne!(base.claim_policy(), changed.claim_policy());
	changed.campaign_max_jobs = 10;
	assert_ne!(base.snapshot().unwrap(), changed.snapshot().unwrap());
}

#[test]
fn server_snapshots_round_trip_through_storage_policy() {
	let policy = ReviewPolicy {
		campaign_max_jobs: 19,
		campaign_handoff_reserve: 3,
		survey_units_per_job: 7,
		max_attempts: 5,
		survey_token_budget: Some(1000),
		..ReviewPolicy::default()
	};
	let snapshot = common::stored_legacy_policy(&policy);
	let decoded = loupe_storage::scheduler::CampaignPolicy::from_snapshot(&snapshot).unwrap();
	assert_eq!(decoded.campaign_max_jobs, 19);
	assert_eq!(decoded.campaign_handoff_reserve, 3);
	assert_eq!(decoded.survey_units_per_job, 7);
	assert_eq!(decoded.max_attempts, 5);
	assert_eq!(decoded.survey_token_budget, Some(1000));
	assert_eq!(
		snapshot.canonical(),
		loupe_core::canonical::canonical_bytes(&serde_json::to_value(&decoded).unwrap())
	);
}

#[test]
fn policy_reports_all_invalid_fields() {
	let policy = ReviewPolicy {
		active_jobs_per_repo: 0,
		survey_units_per_job: 33,
		survey_token_budget: Some(0),
		..ReviewPolicy::default()
	};
	let error = policy.validate().unwrap_err().to_string();
	for field in ["active_jobs_per_repo", "survey_units_per_job", "survey_token_budget"] {
		assert!(error.contains(field), "missing {field}: {error}");
	}
}

#[test]
fn each_policy_rule_is_enforced() {
	macro_rules! invalid {
		($field:ident, $value:expr) => {{
			let mut policy = ReviewPolicy::default();
			policy.$field = $value;
			let error = policy.validate().expect_err(stringify!($field)).to_string();
			assert!(error.contains(stringify!($field)), "{error}");
			assert!(policy.snapshot().is_err(), "invalid policies must not be frozen");
		}};
	}
	invalid!(active_jobs_per_repo, 0);
	invalid!(active_jobs_total, Some(0));
	invalid!(active_surveys_per_repo, 0);
	invalid!(active_surveys_per_repo, 4);
	invalid!(active_drilldowns_per_repo, 0);
	invalid!(active_drilldowns_per_repo, 4);
	invalid!(active_verifications_per_repo, 0);
	invalid!(active_verifications_per_repo, 4);
	invalid!(verify_reserved_slots, -1);
	invalid!(verify_reserved_slots, 3);
	invalid!(survey_units_per_job, 0);
	invalid!(survey_units_per_job, 33);
	invalid!(survey_deadline_seconds, 600);
	invalid!(drilldown_deadline_seconds, 600);
	invalid!(verify_deadline_seconds, 600);
	invalid!(survey_submit_margin_seconds, -1);
	invalid!(survey_submit_margin_seconds, 1800);
	invalid!(drilldown_submit_margin_seconds, 2700);
	invalid!(verify_submit_margin_seconds, 3600);
	invalid!(lease_seconds, 0);
	invalid!(lease_seconds, 1800);
	invalid!(lease_report_grace_seconds, 0);
	invalid!(lease_report_grace_seconds, 601);
	invalid!(max_attempts, 0);
	invalid!(retry_backoff_base_seconds, 0);
	invalid!(retry_backoff_base_seconds, 3601);
	invalid!(retry_backoff_cap_seconds, 0);
	invalid!(urgency_burst_length, 0);
	invalid!(campaign_handoff_reserve, -1);
	invalid!(campaign_handoff_reserve, 64);
	invalid!(campaign_deadline_seconds, 3599);
	invalid!(campaign_max_jobs, 0);
	invalid!(priority_aging_interval_seconds, 0);
	invalid!(priority_aging_cap, -1);
	invalid!(priority_aging_cap, i64::MAX);
	invalid!(survey_token_budget, Some(0));
	invalid!(drilldown_token_budget, Some(0));
	invalid!(verify_token_budget, Some(0));
	invalid!(verify_token_budget, Some(u64::MAX));
}

#[test]
fn review_toml_is_strict_and_uses_defaults() {
	for raw in [
		"",
		"[review]",
		"[review]\nactive_jobs_total = 8",
		"[review]\nsurvey_token_budget = 900\nverify_reserved_slots = 0",
	] {
		let config: FileConfig = common::file_config(raw).unwrap();
		let policy = config.review.resolve().unwrap();
		assert_eq!(policy.survey_units_per_job, 4);
	}
	for raw in [
		"[review]\nunknown_limit = 4",
		"[review]\nmax_attempts = -1",
		"[review]\nsurvey_token_budget = -1",
		"[review]\nlease_seconds = '600'",
	] {
		assert!(common::file_config(raw).is_err(), "{raw}");
	}
	for raw in [
		"[review]\nsurvey_units_per_job = 33",
		"[review]\nsurvey_token_budget = 0",
		"[review]\nlease_seconds = 1800",
		"[review]\nverify_reserved_slots = 3",
	] {
		assert!(common::file_config(raw).unwrap().review.resolve().is_err(), "{raw}");
	}
	assert!(FileConfig::default().review.resolve().unwrap().survey_token_budget.is_none());
}

#[test]
fn review_section_accepts_known_policy_keys() {
	let parsed = common::file_config(
		"[review]\nactive_jobs_per_repo = 4\nsurvey_units_per_job = 6\nlease_seconds = 500\n",
	);
	assert!(parsed.is_ok(), "review configuration must be accepted: {parsed:?}");
}

#[test]
fn startup_rejects_zero_token_budget_with_policy_error() {
	let dir = tempfile::tempdir().unwrap();
	let config = dir.path().join("config.toml");
	std::fs::write(&config, "[review]\nsurvey_token_budget = 0\n").unwrap();
	let output = std::process::Command::new(env!("CARGO_BIN_EXE_loupe-server"))
		.args(["serve", "--config"])
		.arg(config)
		.output()
		.unwrap();
	assert!(!output.status.success());
	let error = String::from_utf8_lossy(&output.stderr);
	assert!(
		error.contains("survey_token_budget") && error.contains("must be"),
		"startup must explain the invalid review policy: {error}"
	);
}

#[test]
fn the_fresh_review_interval_defaults_to_56_days_and_must_be_positive() {
	let config: FileConfig = common::file_config("[review]").unwrap();
	assert_eq!(config.review.resolve().unwrap().fresh_review_interval_seconds, 56 * 86_400);
	let config: FileConfig =
		common::file_config("[review]\nfresh_review_interval_seconds = 86400").unwrap();
	assert_eq!(config.review.resolve().unwrap().fresh_review_interval_seconds, 86_400);
	let config: FileConfig =
		common::file_config("[review]\nfresh_review_interval_seconds = 0").unwrap();
	assert!(config.review.resolve().is_err());
}
