//! Survey tool dispatch: gate, build the phase request with host-supplied
//! epochs and revisions, call the phase client, update the attempt state and
//! answer with fixed host text. Server response bodies never reach the model.

use loupe_proto::review_api::{
	PhaseLimitsResponse, PublishProfileRequest, ReviewErrorCode, ReviewProtocol,
};
use loupe_proto::review_evidence::{
	LeadCheckpointRequest, LeadOutcome, UnitResultCheckpointRequest,
};
use loupe_proto::review_impact::ImpactDecisionKind;
use loupe_proto::review_inventory::{InventoryDispositionRequest, UnitMapping};
use loupe_proto::review_lease::LeaseList;
use loupe_proto::review_terminal::FinalizeSurveyRequest;

use super::phase::{refuse, settle, PhaseTexts};
use super::*;
use crate::client::PhaseError;
use crate::review::gate::{Admission, SurveyTool};
use crate::review::session::{PhaseSession, SurveySession};

pub(super) fn tool(name: &ingress::ToolName) -> Option<SurveyTool> {
	use ingress::ToolName;
	Some(match name {
		ToolName::JobLimits => SurveyTool::JobLimits,
		ToolName::PublishProfile => SurveyTool::PublishProfile,
		ToolName::ProposeUnit => SurveyTool::ProposeUnit,
		ToolName::Lead => SurveyTool::Lead,
		ToolName::UnitResult => SurveyTool::UnitResult,
		ToolName::Disposition => SurveyTool::Disposition,
		ToolName::Candidates => SurveyTool::Candidates,
		ToolName::Finalize => SurveyTool::Finalize,
		ToolName::Classify => SurveyTool::Classify,
		ToolName::ListCarried => SurveyTool::ListCarried,
		ToolName::Reopen => SurveyTool::Reopen,
		ToolName::ChangedPaths => SurveyTool::ChangedPaths,
		_ => return None,
	})
}

const UNKNOWN_UNIT: &str =
	"review_unit_id is not a unit assigned to or proposed by this survey; use an id from the job context or a propose_review_unit result";

const REFERENCE_REFUSED: &str = "the server refused a referenced unit, lead or path for this job; check the ids you used — units must be ones this job proposed or was assigned";

const TEXTS: PhaseTexts = PhaseTexts {
	authority_lost: "this survey attempt no longer has authority to write (superseded, campaign inactive or hard deadline passed); stop working and end the session",
	exhausted: "capacity for this kind of checkpoint is exhausted; record what remains elsewhere and call finalize_survey",
	state_refused: "the server rejected the request in the survey's current state",
	terminal_conflict: "the survey is already finalized with a different payload; it cannot be finalized again",
	not_found: "the referenced object does not exist for this survey",
};

/// Only the keyed writes can be retried under a client key; the other
/// calls are read-only or are made safe to replay by identical content.
fn unreachable(tool: SurveyTool) -> &'static str {
	match tool {
		SurveyTool::JobLimits
		| SurveyTool::Candidates
		| SurveyTool::ListCarried
		| SurveyTool::ChangedPaths => phase::READ_UNREACHABLE,
		SurveyTool::PublishProfile => {
			"the server could not be reached after retries; retry later with the identical publish_profile call"
		},
		SurveyTool::Finalize => {
			"the server could not be reached after retries; retry later with the identical finalize_survey call"
		},
		SurveyTool::ProposeUnit
		| SurveyTool::Lead
		| SurveyTool::UnitResult
		| SurveyTool::Disposition
		| SurveyTool::Classify
		| SurveyTool::Reopen => phase::UNREACHABLE,
	}
}

impl phase::PhaseCalls for SurveySession {
	type Tool = SurveyTool;

	const TEXTS: PhaseTexts = TEXTS;

	fn phase(&self) -> &PhaseSession {
		SurveySession::phase(self)
	}

	fn reference_refused(tool: SurveyTool) -> Option<&'static str> {
		(tool != SurveyTool::JobLimits).then_some(REFERENCE_REFUSED)
	}

	fn record_exhausted(&self, tool: SurveyTool, code: ReviewErrorCode) {
		if matches!(code, ReviewErrorCode::CheckpointLimit | ReviewErrorCode::InventoryLimit) {
			SurveySession::record_exhausted(self, tool);
		}
	}

	fn record_limits(&self, limits: &PhaseLimitsResponse) {
		SurveySession::record_limits(self, limits);
	}

	fn unreachable(tool: SurveyTool) -> &'static str {
		unreachable(tool)
	}
}

pub(super) async fn dispatch(
	session: &Session, survey: &SurveySession, tool: SurveyTool,
	arguments: Result<ingress::Arguments>,
) -> Result<String> {
	if let Admission::Deny(reason) = survey.admission(tool) {
		return Err(refuse(reason.text()));
	}
	let arguments = arguments?;
	session.security.admit(operation(tool))?;
	let client = &session.client;
	let job = survey.phase().phase_job();
	match arguments {
		ingress::Arguments::JobLimits => {
			let limits = settle(client, survey, tool, client.limits(&job).await).await?;
			survey.record_limits(&limits);
			Ok(serde_json::to_string(&limits).context("encoding limits")?)
		},
		ingress::Arguments::PublishProfile(profile) => {
			let request = PublishProfileRequest { protocol_version: ReviewProtocol, profile };
			let published =
				settle(client, survey, tool, client.publish_profile(&job, &request).await).await?;
			survey.record_profile_published();
			Ok(format!("profile published as version {}", published.profile_version))
		},
		ingress::Arguments::ProposeUnit(request) => {
			let response =
				settle(client, survey, tool, client.review_unit(&job, &request).await).await?;
			let id = i64::from(response.review_unit_id);
			survey.record_unit(id, response.assignment_epoch);
			Ok(format!("review unit accepted: review_unit_id={id}"))
		},
		ingress::Arguments::Lead(args) => {
			let args = *args;
			let mut evidence = args.evidence;
			if let Some(unit) = args.review_unit_id.map(i64::from) {
				let epoch = survey.epoch(unit).ok_or_else(|| refuse(UNKNOWN_UNIT))?;
				evidence.review_unit_id = Some(unit);
				evidence.assignment_epoch = Some(sqlite_epoch(epoch)?);
			}
			let request = LeadCheckpointRequest {
				protocol_version: ReviewProtocol,
				client_lead_key: args.key,
				evidence,
			};
			let response = settle(client, survey, tool, client.lead(&job, &request).await).await?;
			if response.outcome == LeadOutcome::Created {
				survey.record_lead_created(i64::from(response.lead_id));
			}
			let outcome = match response.outcome {
				LeadOutcome::Created => "created",
				LeadOutcome::Attached => "attached to an existing lead",
				LeadOutcome::ClosedExists => "matches a closed lead",
			};
			Ok(format!("lead {outcome}: lead_id={}", i64::from(response.lead_id)))
		},
		ingress::Arguments::UnitResult(args) => {
			let args = *args;
			let mut result = args.result;
			let epoch = survey.epoch(result.review_unit_id).ok_or_else(|| refuse(UNKNOWN_UNIT))?;
			result.assignment_epoch = sqlite_epoch(epoch)?;
			let request = UnitResultCheckpointRequest {
				protocol_version: ReviewProtocol,
				client_result_key: args.key,
				result,
			};
			let response =
				settle(client, survey, tool, client.unit_result(&job, &request).await).await?;
			Ok(format!(
				"review unit result recorded: result_id={} review_unit_id={}",
				i64::from(response.result_id),
				i64::from(response.review_unit_id)
			))
		},
		ingress::Arguments::Disposition(args) => {
			let args = *args;
			let mut mappings = Vec::with_capacity(args.mapped_review_unit_ids.len());
			for review_unit_id in args.mapped_review_unit_ids {
				let assignment_epoch =
					survey.epoch(i64::from(review_unit_id)).ok_or_else(|| refuse(UNKNOWN_UNIT))?;
				mappings.push(UnitMapping { review_unit_id, assignment_epoch });
			}
			let path = args.path.expose().to_owned();
			let expected_revision = sqlite_epoch(survey.revision(&path))?;
			let request = InventoryDispositionRequest {
				protocol_version: ReviewProtocol,
				client_inventory_disposition_key: args.key,
				source_path: args.path,
				expected_revision,
				disposition: args.disposition,
				reason: args.reason,
				mappings: LeaseList::new(mappings).map_err(anyhow::Error::msg)?,
			};
			request.validate().map_err(anyhow::Error::msg)?;
			match client.inventory_disposition(&job, &request).await {
				Ok(response) => {
					survey.record_revision(&path, response.revision);
					Ok(format!("inventory disposition recorded at revision {}", response.revision))
				},
				Err(error) => {
					if let PhaseError::Rejected {
						code: ReviewErrorCode::InventoryRevisionConflict,
						current_revision: Some(revision),
						..
					} = error
						&& let Ok(revision) = u64::try_from(revision)
					{
						survey.record_revision(&path, revision);
					}
					Err(refuse(phase::phase_error(client, survey, tool, error).await))
				},
			}
		},
		ingress::Arguments::Candidates(query) => {
			let response =
				settle(client, survey, tool, client.lead_candidates(&job, &query).await).await?;
			phase::render_candidates(session, &query, &response)
		},
		ingress::Arguments::Finalize(payload) => {
			let request =
				FinalizeSurveyRequest { protocol_version: ReviewProtocol, payload: *payload };
			let response =
				settle(client, survey, tool, client.finalize_survey(&job, &request).await).await?;
			let receipt_id = i64::from(response.receipt.receipt_id);
			survey.seal(response);
			Ok(format!(
				"survey finalized: receipt_id={receipt_id}; the session is complete, end it now"
			))
		},
		ingress::Arguments::Classify(request) => {
			let mut request = *request;
			let unit = i64::from(request.classification.review_unit_id);
			let epoch = survey.epoch(unit).ok_or_else(|| refuse(UNKNOWN_UNIT))?;
			request.classification.assignment_epoch = epoch;
			sqlite_epoch(epoch)?;
			let requested = request.classification.decision.kind();
			let response =
				settle(client, survey, tool, client.classify_review_unit(&job, &request).await)
					.await?;
			survey.record_unclassified(response.unclassified_remaining);
			let widened =
				if response.accepted == requested { "" } else { " (widened by the server)" };
			Ok(format!(
				"review unit classified: review_unit_id={} decision={}{widened}; dependants moved to re-review: {}; touched units still unclassified: {}",
				i64::from(response.review_unit_id),
				decision(response.accepted),
				response.dependants_re_reviewed,
				response.unclassified_remaining,
			))
		},
		ingress::Arguments::Reopen(request) => {
			let response = settle(
				client,
				survey,
				tool,
				client.reopen_carried_review_unit(&job, &request).await,
			)
			.await?;
			let invalidated = response
				.invalidated_result_id
				.map_or_else(|| "none".to_owned(), |id| i64::from(id).to_string());
			Ok(format!(
				"carried review unit reopened for re-review: review_unit_id={}; carried result set aside: {invalidated}; dependants moved to re-review: {}",
				i64::from(response.review_unit_id),
				response.dependants_re_reviewed,
			))
		},
		ingress::Arguments::ChangedPaths(query) => {
			let response =
				settle(client, survey, tool, client.changed_paths(&job, &query).await).await?;
			let framed = frame(session, |builder| {
				if response.entries.as_slice().is_empty() {
					builder.instruction("No changed paths on this page.\n")?;
				}
				builder.changed_paths(response.entries.as_slice())
			})?;
			Ok(format!("{framed}{}", page(response.next_cursor, response.remaining, "paths")))
		},
		ingress::Arguments::CarriedUnits(query) => {
			let response =
				settle(client, survey, tool, client.carried_review_units(&job, &query).await)
					.await?;
			let framed = frame(session, |builder| {
				if response.units.as_slice().is_empty() {
					builder.instruction("No carried review unit matches.\n")?;
				}
				builder.data("query", &query.query)?;
				builder.carried_units(response.units.as_slice())
			})?;
			Ok(format!("{framed}{}", page(response.next_cursor, response.remaining, "units")))
		},
		_ => Err(anyhow::anyhow!("tool is not available in this session")),
	}
}

fn decision(kind: ImpactDecisionKind) -> &'static str {
	match kind {
		ImpactDecisionKind::Carry => "carry",
		ImpactDecisionKind::ReReview => "re_review",
		ImpactDecisionKind::Retire => "retire",
	}
}

/// A listing's paging, in host words after its framed data.
fn page(next_cursor: Option<u64>, remaining: u64, what: &str) -> String {
	match next_cursor {
		Some(cursor) => format!("page: next_cursor: {cursor}; {what} after this page: {remaining}"),
		None => "page: this is the last page".to_owned(),
	}
}

/// Server listing text framed as data under the job's tool boundary.
fn frame<'a>(
	session: &Session,
	build: impl FnOnce(
		&mut crate::llm::prompt::PromptBuilder<'a>,
	) -> Result<(), crate::llm::prompt::PromptError>,
) -> Result<String> {
	let rendered = (|| {
		let mut builder = crate::llm::prompt::PromptBuilder::new("").mode(session.data_mode);
		build(&mut builder)?;
		builder.render_fixed(session.tool_boundary)
	})();
	rendered
		.map(crate::llm::prompt::Prompt::into_tool_text)
		.map_err(|_| anyhow::anyhow!("tool response cannot be safely framed"))
}

fn sqlite_epoch(value: u64) -> Result<i64> {
	i64::try_from(value).map_err(|_| anyhow::anyhow!("host value exceeds the protocol range"))
}

fn operation(tool: SurveyTool) -> Operation {
	match tool {
		SurveyTool::JobLimits => Operation::McpGetJobLimits,
		SurveyTool::PublishProfile => Operation::McpPublishProfile,
		SurveyTool::ProposeUnit => Operation::McpProposeReviewUnit,
		SurveyTool::Lead => Operation::McpSubmitLead,
		SurveyTool::UnitResult => Operation::McpSubmitReviewUnitResult,
		SurveyTool::Disposition => Operation::McpSubmitInventoryDisposition,
		SurveyTool::Candidates => Operation::McpQuerySameProjectLeadCandidates,
		SurveyTool::Finalize => Operation::McpFinalizeSurvey,
		SurveyTool::Classify => Operation::McpClassifyReviewUnit,
		SurveyTool::ListCarried => Operation::McpListCarriedReviewUnits,
		SurveyTool::Reopen => Operation::McpReopenCarriedReviewUnit,
		SurveyTool::ChangedPaths => Operation::McpListChangedPaths,
	}
}
