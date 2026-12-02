//! Impact survey tool arguments. `classify_review_unit` takes a flat
//! decision whose members depend on its kind; each kind admits only its own.

use loupe_core::review_candidates::QueryText;
use loupe_core::text::policy::Reason;
use loupe_core::text::SourceRef;
use loupe_proto::review_api::ReviewProtocol;
use loupe_proto::review_impact::{
	CarriedUnitReopening, CarriedUnitsQuery, ChangedPathsQuery, ClassifyReviewUnitRequest,
	ImpactDecision, ImpactDecisionKind, ReopenCarriedReviewUnitRequest, UnitClassification,
};
use loupe_proto::review_lease::LeaseList;

use super::phase::Args;
use super::*;

/// Default page sizes when the agent names none.
const CHANGED_PATHS_LIMIT: u8 = 50;
const CARRIED_UNITS_LIMIT: u8 = 10;

pub(super) fn arguments(
	u: &Unvalidated<'_, &[u8], Sandbox>, name: &ToolName, fields: &Fields<'_>,
) -> Result<Arguments> {
	let args = Args { u, fields, top_level: true };
	Ok(match name {
		ToolName::Classify => Arguments::Classify(Box::new(classify(&args)?)),
		ToolName::Reopen => {
			args.only(&["client_reopen_key", "review_unit_id", "reason"])?;
			Arguments::Reopen(Box::new(ReopenCarriedReviewUnitRequest {
				protocol_version: ReviewProtocol,
				client_reopen_key: args.required("client_reopen_key")?,
				reopen: CarriedUnitReopening {
					review_unit_id: args
						.id("review_unit_id")?
						.context("`review_unit_id` argument is required")?,
					reason: args.required::<BoundedText<Reason, Agent>>("reason")?,
				},
			}))
		},
		ToolName::ListCarried => {
			args.only(&["query", "cursor", "limit"])?;
			let query = CarriedUnitsQuery {
				query: args.required::<QueryText<Agent>>("query")?,
				cursor: cursor(&args)?,
				limit: limit(&args, CARRIED_UNITS_LIMIT, CarriedUnitsQuery::<Agent>::MAX_LIMIT)?,
			};
			query.validate().map_err(anyhow::Error::msg)?;
			Arguments::CarriedUnits(query)
		},
		ToolName::ChangedPaths => {
			args.only(&["cursor", "limit"])?;
			let query = ChangedPathsQuery {
				cursor: cursor(&args)?,
				limit: limit(&args, CHANGED_PATHS_LIMIT, ChangedPathsQuery::MAX_LIMIT)?,
			};
			query.validate().map_err(anyhow::Error::msg)?;
			Arguments::ChangedPaths(query)
		},
		_ => return Err(UnknownTool.into()),
	})
}

/// `assignment_epoch` is 0 until the host supplies the unit's epoch.
fn classify(args: &Args<'_, '_, '_, '_, '_>) -> Result<ClassifyReviewUnitRequest<Agent>> {
	let kind = args.required_closed::<ImpactDecisionKind>("decision")?;
	let common = ["client_classification_key", "review_unit_id", "decision"];
	let own: &[&'static str] = match kind {
		ImpactDecisionKind::Carry => &["rationale", "current_refs"],
		ImpactDecisionKind::ReReview => &["current_refs", "reason"],
		ImpactDecisionKind::Retire => &["rationale"],
	};
	args.only(&[&common[..], own].concat())?;
	let decision = match kind {
		ImpactDecisionKind::Carry => ImpactDecision::Carry {
			rationale: args.required::<BoundedText<Reason, Agent>>("rationale")?,
			current_refs: refs(args, 1)?,
		},
		ImpactDecisionKind::ReReview => ImpactDecision::ReReview {
			current_refs: refs(args, 0)?,
			reason: args.optional::<BoundedText<Reason, Agent>>("reason")?,
		},
		ImpactDecisionKind::Retire => ImpactDecision::Retire {
			rationale: args.required::<BoundedText<Reason, Agent>>("rationale")?,
		},
	};
	Ok(ClassifyReviewUnitRequest {
		protocol_version: ReviewProtocol,
		client_classification_key: args.required("client_classification_key")?,
		classification: UnitClassification {
			review_unit_id: args
				.id("review_unit_id")?
				.context("`review_unit_id` argument is required")?,
			assignment_epoch: 0,
			decision,
		},
	})
}

fn refs<const MIN: usize>(
	args: &Args<'_, '_, '_, '_, '_>, min: usize,
) -> Result<LeaseList<SourceRef<Agent>, 32, MIN>> {
	LeaseList::new(args.list::<SourceRef<Agent>>("current_refs", min, 32)?)
		.map_err(anyhow::Error::msg)
}

fn cursor(args: &Args<'_, '_, '_, '_, '_>) -> Result<u64> {
	match args.present("cursor") {
		None => Ok(0),
		Some(raw) => serde_json::from_str::<u64>(raw.get())
			.ok()
			.filter(|cursor| *cursor <= i64::MAX as u64)
			.context("`cursor` must be a non-negative integer from an earlier page"),
	}
}

fn limit(args: &Args<'_, '_, '_, '_, '_>, default: u8, max: u8) -> Result<u8> {
	match args.present("limit") {
		None => Ok(default),
		Some(raw) => serde_json::from_str::<u8>(raw.get())
			.ok()
			.filter(|limit| (1..=max).contains(limit))
			.with_context(|| format!("`limit` must be an integer from 1 to {max}")),
	}
}
