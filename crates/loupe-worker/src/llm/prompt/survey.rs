//! Closed survey projections: host scalars under the server label, assigned
//! unit text under the agent label.

use std::num::NonZeroU32;

use loupe_core::review_metadata::ReviewCommit;
use loupe_proto::review_api::{Capacity, PhaseLimitsResponse};
use loupe_proto::review_impact::CarriedUnitSummary;
use loupe_proto::review_lease::{
	ChangedPath, ChangedPaths, ImpactAssignments, OrdinarySurveyRecipe, ReviewAssignments,
	ReviewGeneration, ReviewLimits,
};
use loupe_provenance::{Agent, Repo, Server, Source};
use serde::Serialize;

use super::{PromptBuilder, PromptError};
use crate::review::prepare::SurveyRecipe;

/// Host-known facts of one survey attempt at launch.
pub(crate) struct SurveyJobContext<'a> {
	pub recipe: SurveyRecipe,
	pub attempt: NonZeroU32,
	pub repo_id: i64,
	pub generation: &'a ReviewGeneration<Server>,
	pub checkout_commit: &'a ReviewCommit<Repo>,
	pub limits: &'a ReviewLimits,
	pub capacity: &'a PhaseLimitsResponse,
	/// Unix seconds at launch.
	pub now: i64,
}

impl<'a> PromptBuilder<'a> {
	pub(crate) fn survey_context(
		&mut self, context: &SurveyJobContext<'_>,
	) -> Result<(), PromptError> {
		self.projection_from("job_context", Server::NAME, &Context::from(context))
	}

	pub(crate) fn changed_paths<S: Source>(
		&mut self, entries: &[ChangedPath<S>],
	) -> Result<(), PromptError> {
		self.projection_from("changed_paths", S::NAME, &entries)
	}

	pub(crate) fn carried_units<S: Source>(
		&mut self, units: &[CarriedUnitSummary<S>],
	) -> Result<(), PromptError> {
		self.projection_from("carried_units", S::NAME, &units)
	}

	/// The lease's bounded changed paths with their `truncated` flag.
	pub(crate) fn changed_path_list<S: Source>(
		&mut self, paths: &ChangedPaths<S>,
	) -> Result<(), PromptError> {
		self.projection_from("changed_paths", S::NAME, paths)
	}

	pub(crate) fn predecessor<S: Source>(
		&mut self, predecessor: &ReviewGeneration<S>,
	) -> Result<(), PromptError> {
		self.projection_from("predecessor", S::NAME, predecessor)
	}

	pub(crate) fn impact_assignments<S: Source>(
		&mut self, assignments: &ImpactAssignments<S>,
	) -> Result<(), PromptError> {
		self.projection_from("assignments", S::NAME, assignments)
	}

	pub(crate) fn survey_assignments(
		&mut self, assignments: &ReviewAssignments<Agent>,
	) -> Result<(), PromptError> {
		self.projection_from("assignments", Agent::NAME, assignments)
	}
}

#[derive(Serialize)]
struct Context<'a> {
	phase: &'static str,
	workflow_contract_version: i64,
	recipe: &'static str,
	attempt: NonZeroU32,
	repo_id: i64,
	source_root: &'static str,
	generation_id: &'a loupe_proto::review_lease::ReviewId,
	generation_commit: &'a ReviewCommit<Server>,
	checkout_commit: &'a ReviewCommit<Repo>,
	deadlines: Deadlines,
	#[serde(skip_serializing_if = "Option::is_none")]
	token_budget: Option<std::num::NonZeroU64>,
	capacity: Capacities<'a>,
	terminal_action: &'static str,
}

#[derive(Serialize)]
pub(super) struct Deadlines {
	launched_at: i64,
	submit_by_at: i64,
	submit_by_remaining_seconds: u64,
	hard_deadline_at: i64,
	hard_deadline_remaining_seconds: u64,
}

#[derive(Serialize)]
struct Capacities<'a> {
	review_units: &'a Capacity,
	leads: &'a Capacity,
	siblings: &'a Capacity,
	candidate_queries: &'a Capacity,
	campaign: Campaign,
}

#[derive(Serialize)]
pub(super) struct Campaign {
	jobs_limit: u64,
	jobs_admitted: u64,
	general_remaining: u64,
	urgent_remaining: u64,
	verification_remaining: u64,
}

impl Deadlines {
	/// `limits`' deadlines as absolute Unix seconds and as seconds left at
	/// `now`, saturating at zero.
	pub(super) fn at(now: i64, limits: &ReviewLimits) -> Self {
		let left = |at: i64| u64::try_from(at.saturating_sub(now)).unwrap_or(0);
		Self {
			launched_at: now,
			submit_by_at: limits.submit_by,
			submit_by_remaining_seconds: left(limits.submit_by),
			hard_deadline_at: limits.hard_deadline_at,
			hard_deadline_remaining_seconds: left(limits.hard_deadline_at),
		}
	}
}

impl From<&PhaseLimitsResponse> for Campaign {
	fn from(p: &PhaseLimitsResponse) -> Self {
		Self {
			jobs_limit: p.campaign_jobs_limit,
			jobs_admitted: p.campaign_jobs_admitted,
			general_remaining: p.campaign_general_remaining,
			urgent_remaining: p.campaign_urgent_remaining,
			verification_remaining: p.campaign_verification_remaining,
		}
	}
}

impl<'a> From<&SurveyJobContext<'a>> for Context<'a> {
	fn from(c: &SurveyJobContext<'a>) -> Self {
		let p = c.capacity;
		Self {
			phase: "survey",
			workflow_contract_version: loupe_core::WORKFLOW_CONTRACT_VERSION,
			recipe: match c.recipe {
				SurveyRecipe::Bootstrap => "bootstrap",
				SurveyRecipe::ResolveTarget => "resolve_target",
				SurveyRecipe::Ordinary(OrdinarySurveyRecipe::Coverage) => "coverage",
				SurveyRecipe::Ordinary(OrdinarySurveyRecipe::SameCommitIncremental) => {
					"same_commit_incremental"
				},
				SurveyRecipe::Impact => "impact",
			},
			attempt: c.attempt,
			repo_id: c.repo_id,
			source_root: "/workdir",
			generation_id: &c.generation.generation_id,
			generation_commit: &c.generation.commit_sha,
			checkout_commit: c.checkout_commit,
			deadlines: Deadlines::at(c.now, c.limits),
			token_budget: c.limits.token_budget,
			capacity: Capacities {
				review_units: &p.new_units,
				leads: &p.leads,
				siblings: &p.siblings,
				candidate_queries: &p.candidate_queries,
				campaign: Campaign::from(p),
			},
			terminal_action: "finalize_survey",
		}
	}
}
