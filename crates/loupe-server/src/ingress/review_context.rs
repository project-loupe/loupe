//! Decode the authenticated worker's URI without relabelling query content.
use axum::extract::Query;
use axum::http::Uri;
use loupe_core::review_candidates::{CandidateQuery, QueryText};
use loupe_provenance::{Mark, Untrusted, Unvalidated, Validate, Worker};
use serde::Deserialize;

use crate::auth::AuthedWorker;
use crate::review::http::{ApiError, Result};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQuery {
	query: String,
	#[serde(default = "default_limit")]
	limit: u8,
}
fn default_limit() -> u8 {
	10
}

struct CandidateQueryDecoder;
impl Validate<&Uri, Worker> for CandidateQueryDecoder {
	type Output = CandidateQuery<Worker>;
	type Error = ApiError;
	fn validate<'view>(
		self, input: Unvalidated<'view, &Uri>, mark: Mark<'view, Worker>,
	) -> Result<Self::Output> {
		if input.get().query().is_some_and(|query| query.len() > 8192) {
			return Err(ApiError::invalid("query string exceeds 8 KiB"));
		}
		let Query(raw) = Query::<RawQuery>::try_from_uri(input.get()).map_err(ApiError::invalid)?;
		let query = CandidateQuery {
			query: QueryText::new(&mark, &raw.query).map_err(ApiError::invalid)?,
			limit: raw.limit,
		};
		query.validate().map_err(ApiError::invalid)?;
		Ok(query)
	}
}

pub(crate) fn candidates(worker: &AuthedWorker, uri: &Uri) -> Result<CandidateQuery<Worker>> {
	let token = worker.worker_ingress().ok_or_else(ApiError::denied)?;
	Untrusted::new(uri, token).validate(CandidateQueryDecoder)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChangedPaths {
	#[serde(default)]
	cursor: u64,
	#[serde(default = "default_changed_limit")]
	limit: u8,
}
fn default_changed_limit() -> u8 {
	50
}

/// `changed-paths?cursor=&limit=`: numbers only.
pub(crate) fn changed_paths(uri: &Uri) -> Result<loupe_proto::review_impact::ChangedPathsQuery> {
	if uri.query().is_some_and(|query| query.len() > 8192) {
		return Err(ApiError::invalid("query string exceeds 8 KiB"));
	}
	let Query(raw) = Query::<RawChangedPaths>::try_from_uri(uri).map_err(ApiError::invalid)?;
	let query =
		loupe_proto::review_impact::ChangedPathsQuery { cursor: raw.cursor, limit: raw.limit };
	query.validate().map_err(ApiError::invalid)?;
	Ok(query)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCarriedUnits {
	query: String,
	#[serde(default)]
	cursor: u64,
	#[serde(default = "default_limit")]
	limit: u8,
}

struct CarriedUnitsDecoder;
impl Validate<&Uri, Worker> for CarriedUnitsDecoder {
	type Output = loupe_proto::review_impact::CarriedUnitsQuery<Worker>;
	type Error = ApiError;
	fn validate<'view>(
		self, input: Unvalidated<'view, &Uri>, mark: Mark<'view, Worker>,
	) -> Result<Self::Output> {
		if input.get().query().is_some_and(|query| query.len() > 8192) {
			return Err(ApiError::invalid("query string exceeds 8 KiB"));
		}
		let Query(raw) =
			Query::<RawCarriedUnits>::try_from_uri(input.get()).map_err(ApiError::invalid)?;
		let query = loupe_proto::review_impact::CarriedUnitsQuery {
			query: QueryText::new(&mark, &raw.query).map_err(ApiError::invalid)?,
			cursor: raw.cursor,
			limit: raw.limit,
		};
		query.validate().map_err(ApiError::invalid)?;
		Ok(query)
	}
}

/// `carried-review-units?query=&cursor=&limit=`: the query text stays Worker.
pub(crate) fn carried_units(
	worker: &AuthedWorker, uri: &Uri,
) -> Result<loupe_proto::review_impact::CarriedUnitsQuery<Worker>> {
	let token = worker.worker_ingress().ok_or_else(ApiError::denied)?;
	Untrusted::new(uri, token).validate(CarriedUnitsDecoder)
}

/// The three phase query decoders over an original Worker URI, for the
/// ingress fuzz fixture.
#[cfg(fuzzing)]
pub(crate) mod fuzz {
	use super::*;

	pub(crate) fn candidates(input: Untrusted<&Uri, Worker>) -> Result<CandidateQuery<Worker>> {
		input.validate(CandidateQueryDecoder)
	}
	pub(crate) fn carried_units(
		input: Untrusted<&Uri, Worker>,
	) -> Result<loupe_proto::review_impact::CarriedUnitsQuery<Worker>> {
		input.validate(CarriedUnitsDecoder)
	}
}
