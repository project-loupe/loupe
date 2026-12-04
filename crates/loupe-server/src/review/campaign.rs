//! Resolve deployment policy; storage owns campaign selection and mutation.
use loupe_provenance::Source;
pub use loupe_storage::campaign_workflow::{
	activate_generation, cancel, pin, replenish, Finish, KindHint, Maintenance, OpenCampaign,
	Opened, RequestedRef, TickReport, UnreadableFollowUp,
};
use loupe_storage::scope::RepoScope;
use loupe_storage::{Conflict, Db, Error, Result};

use super::policy::ReviewPolicy;

pub fn open<S: Source>(
	scope: &RepoScope<'_>, new: &OpenCampaign<'_, S>, policy: &ReviewPolicy, now: i64,
) -> Result<Opened> {
	let snapshot = policy.snapshot_v2().map_err(|_| Error::Conflict(Conflict::CampaignPolicy))?;
	loupe_storage::campaign_workflow::open_with(
		scope,
		new,
		&snapshot,
		policy.fresh_review_interval_seconds,
		now,
	)
}

pub fn try_finish(scope: &RepoScope<'_>, campaign_id: i64, now: i64) -> Result<Option<Finish>> {
	loupe_storage::campaign_workflow::try_finish(
		scope,
		campaign_id,
		now,
		super::authority::admission_policy,
	)
}

pub fn tick(db: &Db, now: i64, maintenance: &mut Maintenance) -> Result<TickReport> {
	let report = loupe_storage::campaign_workflow::tick(
		db,
		now,
		maintenance,
		super::authority::admission_policy,
	)?;
	if report.failed != 0 {
		tracing::warn!(failed = report.failed, "campaign transactions rolled back");
	}
	for &(campaign_id, reason) in &report.unreadable_follow_ups {
		if maintenance.first_unreadable(campaign_id, reason) {
			tracing::warn!(
				campaign_id,
				reason = reason.as_str(),
				"follow-up note cannot be honoured"
			);
		}
	}
	if report.budget_exhausted != 0 {
		tracing::info!(
			exhausted = report.budget_exhausted,
			"campaign survey budgets exhausted with uncovered units"
		);
	}
	Ok(report)
}

#[cfg(test)]
mod tests {
	use super::*;
	#[test]
	fn actual_campaign_budget_admission_emits_closed_event() {
		let (_guard, events) = crate::test_support::capture_security_events();
		let db = Db::open_in_memory(&loupe_storage::secrets::MasterKey::for_tests()).unwrap();
		let authority = crate::test_support::operator();
		let loupe_storage::registry::ReportingWrite::Done(repo) =
			loupe_storage::registry::register_repository(
				&db,
				&authority,
				&loupe_storage::repos::NewRepo {
					clone_url: crate::test_support::text("u"),
					host: crate::test_support::text("h"),
					owner: crate::test_support::text("o"),
					repo: crate::test_support::text("r"),
					default_branch: None,
					scan_interval_seconds: None,
					scanner_config: crate::test_support::scanner(serde_json::Value::Null),
					reporting: loupe_core::ReportingDestination::Manual,
					verification_enabled: false,
					require_approval: None,
					fresh_review_interval_seconds: None,
				},
				None,
				0,
			)
			.unwrap()
		else {
			panic!("manual")
		};
		loupe_storage::scope::with_operator_repository(
			&db,
			&authority,
			loupe_storage::scope::OperatorTarget::Repository(repo),
			|scope| {
				let policy = ReviewPolicy {
					campaign_max_jobs: 2,
					campaign_handoff_reserve: 1,
					..Default::default()
				};
				// Historical V1 scheduler accounting retains its closed budget event.
				let frozen = policy.snapshot().unwrap();
				let campaign_id = loupe_storage::campaigns::create(
					scope,
					&loupe_storage::campaigns::NewCampaign {
						recipe: loupe_storage::campaigns::Recipe::Bootstrap,
						trigger: loupe_storage::campaigns::Trigger::Manual,
						requested_base_sha: None,
						target_commit_sha: &crate::test_support::text("main"),
						generation_id: None,
						effective_policy: loupe_storage::campaigns::CampaignPolicyInput::<
							loupe_provenance::Db,
						>::Resolved(&frozen),
						deadline_at: Some(policy.campaign_deadline_seconds),
						root_campaign_id: None,
						continuation_of_campaign_id: None,
					},
					0,
				)?;
				loupe_storage::scheduler::enqueue_phase(
					scope,
					&loupe_storage::scheduler::NewPhaseJob {
						kind: loupe_core::JobKind::<loupe_provenance::Db>::Survey,
						campaign_id,
						generation_id: None,
						assigned_lead_id: None,
						target_finding_id: None,
						continuation_of_job_id: None,
						band: loupe_storage::scheduler::Band::Normal,
						effective_priority: 0,
						eligible_at: 0,
						token_budget: None,
						recipe: loupe_storage::scheduler::PhaseRecipeInput::Survey(
							loupe_storage::scheduler::SurveyRecipe::Bootstrap,
						),
						handoff: false,
					},
					0,
				)?;
				assert!(
					events.lock().unwrap().is_empty(),
					"admitted jobs must not emit budget exhaustion"
				);
				let denied = loupe_storage::scheduler::enqueue_phase(
					scope,
					&loupe_storage::scheduler::NewPhaseJob {
						kind: loupe_core::JobKind::<loupe_provenance::Db>::Survey,
						campaign_id,
						generation_id: None,
						assigned_lead_id: None,
						target_finding_id: None,
						continuation_of_job_id: None,
						band: loupe_storage::scheduler::Band::Normal,
						effective_priority: 0,
						eligible_at: 0,
						token_budget: None,
						recipe: loupe_storage::scheduler::PhaseRecipeInput::Survey(
							loupe_storage::scheduler::SurveyRecipe::Bootstrap,
						),
						handoff: false,
					},
					1,
				);
				assert!(matches!(denied, Err(Error::Conflict(Conflict::CampaignBudget))));
				let rows = events.lock().unwrap();
				assert_eq!(
					rows.len(),
					1,
					"actual campaign budget rejection must emit the closed event"
				);
				assert_eq!(rows[0]["resource"], "campaign_jobs");
				assert_eq!(rows[0]["repo_id"], repo.to_string());
				assert_eq!(rows[0]["campaign_id"], campaign_id.to_string());
				assert!(!rows[0].contains_key("worker_id"));
				Ok(())
			},
		)
		.unwrap();
	}
}
