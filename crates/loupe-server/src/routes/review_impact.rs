//! Impact survey checkpoints and listings; storage owns every floor.
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use axum::Extension;
use loupe_proto::review_api::ReviewProtocol;
use loupe_proto::review_impact::{
	CarriedUnitSummary, CarriedUnitsResponse, ChangedPathsResponse,
	ClassifyReviewUnitRequestDecoder, ClassifyReviewUnitResponse, ImpactDecision,
	ImpactDecisionKind, ReopenCarriedReviewUnitRequestDecoder, ReopenCarriedReviewUnitResponse,
};
use loupe_proto::review_lease::{ChangedPath, LeaseList, PathChangeKind};
use loupe_storage::review_authority::{Classification, ImpactKind, Reopening};

use crate::auth::AuthedWorker;
use crate::ingress::WorkerBody;
use crate::review::authority::{self, Access, Phase};
use crate::review::http::{self, ApiError};
use crate::AppState;

pub const REQUEST_CAP: usize = loupe_proto::review_impact::MAX_REQUEST_BYTES;
pub const RESPONSE_CAP: usize = 8192;
pub const LISTING_RESPONSE_CAP: usize = 256 * 1024;

fn kind(kind: ImpactKind) -> ImpactDecisionKind {
	match kind {
		ImpactKind::Carry => ImpactDecisionKind::Carry,
		ImpactKind::ReReview => ImpactDecisionKind::ReReview,
		ImpactKind::Retire => ImpactDecisionKind::Retire,
	}
}

pub async fn classify(
	State(state): State<AppState>, Path(job): Path<i64>,
	Extension(worker): Extension<AuthedWorker>, headers: HeaderMap, body: WorkerBody,
) -> http::Result<Response> {
	let body = http::body(&headers, body, REQUEST_CAP)?;
	let request = body
		.0
		.as_bytes()
		.validate_carrying(ClassifyReviewUnitRequestDecoder)
		.map_err(ApiError::invalid)?;
	let digest = request.digest().map_err(ApiError::invalid)?;
	let classification = &request.classification;
	let (decision, rationale, refs) = match &classification.decision {
		ImpactDecision::Carry { rationale, current_refs } => {
			(ImpactKind::Carry, Some(rationale), current_refs.as_slice())
		},
		ImpactDecision::ReReview { current_refs, reason } => {
			(ImpactKind::ReReview, reason.as_ref(), current_refs.as_slice())
		},
		ImpactDecision::Retire { rationale } => (ImpactKind::Retire, Some(rationale), &[][..]),
	};
	http::transaction(&state.db, &worker, &headers, job, RESPONSE_CAP, |tx| {
		let scope = authority::authorize(tx, Phase::Survey, Access::Domain)?
			.ok_or_else(ApiError::denied)?;
		let receipt = scope.classify_review_unit(&Classification {
			key: &request.client_classification_key,
			digest: &digest,
			unit: classification.review_unit_id.into(),
			epoch: classification.assignment_epoch,
			kind: decision,
			rationale,
			refs,
		})?;
		Ok(ClassifyReviewUnitResponse {
			protocol_version: ReviewProtocol,
			review_unit_id: receipt.review_unit_id.try_into().map_err(ApiError::invalid)?,
			assignment_epoch: receipt.assignment_epoch,
			accepted: kind(receipt.accepted),
			dependants_re_reviewed: receipt.dependants_re_reviewed,
			unclassified_remaining: receipt.unclassified_remaining,
		})
	})
}

pub async fn reopen(
	State(state): State<AppState>, Path(job): Path<i64>,
	Extension(worker): Extension<AuthedWorker>, headers: HeaderMap, body: WorkerBody,
) -> http::Result<Response> {
	let body = http::body(&headers, body, REQUEST_CAP)?;
	let request = body
		.0
		.as_bytes()
		.validate_carrying(ReopenCarriedReviewUnitRequestDecoder)
		.map_err(ApiError::invalid)?;
	let digest = request.digest().map_err(ApiError::invalid)?;
	http::transaction(&state.db, &worker, &headers, job, RESPONSE_CAP, |tx| {
		let scope = authority::authorize(tx, Phase::Survey, Access::Domain)?
			.ok_or_else(ApiError::denied)?;
		let receipt = scope.reopen_carried_review_unit(&Reopening {
			key: &request.client_reopen_key,
			digest: &digest,
			unit: request.reopen.review_unit_id.into(),
			reason: &request.reopen.reason,
		})?;
		Ok(ReopenCarriedReviewUnitResponse {
			protocol_version: ReviewProtocol,
			review_unit_id: receipt.review_unit_id.try_into().map_err(ApiError::invalid)?,
			assignment_epoch: receipt.assignment_epoch,
			invalidated_result_id: receipt
				.invalidated_result_id
				.map(|id| id.try_into().map_err(ApiError::invalid))
				.transpose()?,
			dependants_re_reviewed: receipt.dependants_re_reviewed,
		})
	})
}

pub async fn changed_paths(
	State(state): State<AppState>, Path(job): Path<i64>,
	Extension(worker): Extension<AuthedWorker>, headers: HeaderMap, uri: Uri, body: WorkerBody,
) -> http::Result<Response> {
	http::no_body(&headers, body)?;
	let query = crate::ingress::review_context::changed_paths(&uri)?;
	http::transaction(&state.db, &worker, &headers, job, LISTING_RESPONSE_CAP, |tx| {
		let scope = authority::authorize(tx, Phase::Survey, Access::Domain)?
			.ok_or_else(ApiError::denied)?;
		let page = scope.changed_paths(query.cursor, query.limit)?;
		let entries = page
			.entries
			.into_iter()
			.map(|path| {
				use loupe_storage::inventory::PathChangeKind as K;
				ChangedPath {
					kind: match path.kind {
						K::Added => PathChangeKind::Added,
						K::Changed => PathChangeKind::Changed,
						K::Deleted => PathChangeKind::Deleted,
						K::Moved => PathChangeKind::Moved,
					},
					old_path: path.old,
					new_path: path.new,
				}
			})
			.collect();
		Ok(ChangedPathsResponse {
			protocol_version: ReviewProtocol,
			entries: LeaseList::new(entries).map_err(ApiError::invalid)?,
			next_cursor: page.next_cursor,
			remaining: page.remaining,
		})
	})
}

pub async fn carried_units(
	State(state): State<AppState>, Path(job): Path<i64>,
	Extension(worker): Extension<AuthedWorker>, headers: HeaderMap, uri: Uri, body: WorkerBody,
) -> http::Result<Response> {
	http::no_body(&headers, body)?;
	let query = crate::ingress::review_context::carried_units(&worker, &uri)?;
	http::transaction(&state.db, &worker, &headers, job, LISTING_RESPONSE_CAP, |tx| {
		let scope = authority::authorize(tx, Phase::Survey, Access::Domain)?
			.ok_or_else(ApiError::denied)?;
		let page = scope.carried_units(query.query.expose(), query.cursor, query.limit)?;
		let units = page
			.units
			.into_iter()
			.map(|unit| {
				Ok(CarriedUnitSummary {
					review_unit_id: unit.id.try_into().map_err(ApiError::invalid)?,
					assignment_epoch: unit.epoch,
					title: unit.title,
					source_refs: LeaseList::new(unit.refs.as_slice().to_vec())
						.map_err(ApiError::invalid)?,
					result_id: unit.result_id.try_into().map_err(ApiError::invalid)?,
					disposition: serde_json::from_value(serde_json::Value::String(
						unit.disposition,
					))
					.map_err(ApiError::invalid)?,
				})
			})
			.collect::<http::Result<Vec<_>>>()?;
		Ok(CarriedUnitsResponse {
			protocol_version: ReviewProtocol,
			units: LeaseList::new(units).map_err(ApiError::invalid)?,
			next_cursor: page.next_cursor,
			remaining: page.remaining,
		})
	})
}
