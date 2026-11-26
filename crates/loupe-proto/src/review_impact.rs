//! Keyed checkpoints and bounded queries of an impact survey. Decisions and
//! refs carry Agent from original Worker bytes; the idempotency key stays
//! Worker metadata. Listings carry repository paths and unit text to Agent
//! from original Server bytes.
//! ```compile_fail,E0277
//! let _:loupe_proto::review_impact::ClassifyReviewUnitRequest<loupe_provenance::Worker>=serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail,E0277
//! let _:loupe_proto::review_impact::ReopenCarriedReviewUnitRequest<loupe_provenance::Worker>=serde_json::from_str("{}").unwrap();
//! ```
use std::marker::PhantomData;

use loupe_core::review_candidates::QueryText;
use loupe_core::review_payload::{Error, UnitResultDisposition};
use loupe_core::text::policy::{self, ClientKey, Reason, Title};
use loupe_core::text::{
	decode_json_string_bounded, BoundedText, IdentPolicy, Identifier, Normalization, RepoPath,
	SourceRef, TextPolicy,
};
use loupe_provenance::{
	Agent, Mark, Server, Source, Unvalidated, Validate, ValidateCarrying, Worker,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::review_api::ReviewProtocol;
use crate::review_lease::decode::{self as lease, View as ServerView};
use crate::review_lease::{ChangedPath, LeaseList, ReviewId};
use crate::review_response::{closed, ReviewResponseDecodeError};

/// Requests are bounded before any parse, as the other checkpoint routes.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// The agent's decision for one assigned unit of an impact survey.
#[derive(Serialize)]
#[serde(bound(serialize = ""))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImpactDecision<C: Source> {
	/// Keep the carried conclusion; `current_refs` must exist in the successor.
	Carry { rationale: BoundedText<Reason, C>, current_refs: LeaseList<SourceRef<C>, 32, 1> },
	/// Review the unit again, with its refs as they stand now.
	ReReview { current_refs: LeaseList<SourceRef<C>, 32>, reason: Option<BoundedText<Reason, C>> },
	/// The unit's scope no longer exists.
	Retire { rationale: BoundedText<Reason, C> },
}

/// The closed kind of an [`ImpactDecision`], as the server accepted it.
// debug-ok: closed decision kind with no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactDecisionKind {
	Carry,
	ReReview,
	Retire,
}
loupe_core::closed_string_enum!(ImpactDecisionKind { Carry, ReReview, Retire });

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub struct UnitClassification<C: Source> {
	pub review_unit_id: ReviewId,
	pub assignment_epoch: u64,
	pub decision: ImpactDecision<C>,
}

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub struct CarriedUnitReopening<C: Source> {
	pub review_unit_id: ReviewId,
	pub reason: BoundedText<Reason, C>,
}

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub struct ClassifyReviewUnitRequest<K: Source> {
	pub protocol_version: ReviewProtocol,
	pub client_classification_key: Identifier<ClientKey, K>,
	pub classification: UnitClassification<Agent>,
}

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub struct ReopenCarriedReviewUnitRequest<K: Source> {
	pub protocol_version: ReviewProtocol,
	pub client_reopen_key: Identifier<ClientKey, K>,
	pub reopen: CarriedUnitReopening<Agent>,
}

record_impls!(UnitClassification<C> { review_unit_id, assignment_epoch, decision });
record_impls!(CarriedUnitReopening<C> { review_unit_id, reason });
keyed_request_impls!(ClassifyReviewUnitRequest { client_classification_key, classification });
keyed_request_impls!(ReopenCarriedReviewUnitRequest { client_reopen_key, reopen });

impl<C: Source> Clone for ImpactDecision<C> {
	fn clone(&self) -> Self {
		match self {
			Self::Carry { rationale, current_refs } => {
				Self::Carry { rationale: rationale.clone(), current_refs: current_refs.clone() }
			},
			Self::ReReview { current_refs, reason } => {
				Self::ReReview { current_refs: current_refs.clone(), reason: reason.clone() }
			},
			Self::Retire { rationale } => Self::Retire { rationale: rationale.clone() },
		}
	}
}
impl<C: Source> PartialEq for ImpactDecision<C> {
	fn eq(&self, other: &Self) -> bool {
		match (self, other) {
			(
				Self::Carry { rationale: lr, current_refs: lc },
				Self::Carry { rationale: rr, current_refs: rc },
			) => (lr, lc) == (rr, rc),
			(
				Self::ReReview { current_refs: lc, reason: lr },
				Self::ReReview { current_refs: rc, reason: rr },
			) => (lc, lr) == (rc, rr),
			(Self::Retire { rationale: left }, Self::Retire { rationale: right }) => left == right,
			_ => false,
		}
	}
}
impl<C: Source> Eq for ImpactDecision<C> {}
impl<C: Source> std::fmt::Debug for ImpactDecision<C> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("ImpactDecision([redacted])")
	}
}
impl<C: Source> ImpactDecision<C> {
	pub fn kind(&self) -> ImpactDecisionKind {
		match self {
			Self::Carry { .. } => ImpactDecisionKind::Carry,
			Self::ReReview { .. } => ImpactDecisionKind::ReReview,
			Self::Retire { .. } => ImpactDecisionKind::Retire,
		}
	}
}

// debug-ok: numeric receipt fields and closed response vocabulary only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifyReviewUnitResponse {
	pub protocol_version: ReviewProtocol,
	pub review_unit_id: ReviewId,
	pub assignment_epoch: u64,
	/// The decision recorded, which a server floor may have widened to
	/// `re_review`.
	pub accepted: ImpactDecisionKind,
	/// Dependants this decision moved to re-review.
	pub dependants_re_reviewed: u32,
	/// Touched units of the successor still without a classification.
	pub unclassified_remaining: u32,
}

// debug-ok: numeric receipt fields only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReopenCarriedReviewUnitResponse {
	pub protocol_version: ReviewProtocol,
	pub review_unit_id: ReviewId,
	pub assignment_epoch: u64,
	/// The carried result the reopening invalidated, if it had one.
	pub invalidated_result_id: Option<ReviewId>,
	pub dependants_re_reviewed: u32,
}

exact_response_decoder!(
	/// Decode a `review-unit-classifications` response from Server bytes.
	ClassifyReviewUnitResponseDecoder => ClassifyReviewUnitResponse
);
exact_response_decoder!(
	/// Decode a `carried-review-unit-reopenings` response from Server bytes.
	ReopenCarriedReviewUnitResponseDecoder => ReopenCarriedReviewUnitResponse
);

/// `GET …/changed-paths?cursor=…&limit=…`: the successor's changed paths
/// after `cursor` (a position, 0 for the start).
// debug-ok: numeric cursor and limit only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ChangedPathsQuery {
	pub cursor: u64,
	pub limit: u8,
}
impl ChangedPathsQuery {
	pub const MAX_LIMIT: u8 = 100;
	pub fn validate(&self) -> Result<(), &'static str> {
		if (1..=Self::MAX_LIMIT).contains(&self.limit) && self.cursor <= i64::MAX as u64 {
			Ok(())
		} else {
			Err("changed path limit must be between 1 and 100")
		}
	}
}

/// `GET …/carried-review-units?query=…&cursor=…&limit=…`: carried units
/// whose source ref paths contain `query`.
#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub struct CarriedUnitsQuery<S: Source> {
	pub query: QueryText<S>,
	pub cursor: u64,
	pub limit: u8,
}
record_impls!(CarriedUnitsQuery<S> { query, cursor, limit });
impl<S: Source> CarriedUnitsQuery<S> {
	pub const MAX_LIMIT: u8 = 20;
	pub fn validate(&self) -> Result<(), &'static str> {
		if (1..=Self::MAX_LIMIT).contains(&self.limit) && self.cursor <= i64::MAX as u64 {
			Ok(())
		} else {
			Err("carried unit limit must be between 1 and 20")
		}
	}
}

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub struct ChangedPathsResponse<C: Source> {
	pub protocol_version: ReviewProtocol,
	pub entries: LeaseList<ChangedPath<C>, 100>,
	/// The cursor of the next page; null after the last one.
	pub next_cursor: Option<u64>,
	pub remaining: u64,
}

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub struct CarriedUnitSummary<C: Source> {
	pub review_unit_id: ReviewId,
	pub assignment_epoch: u64,
	pub title: BoundedText<Title, C>,
	pub source_refs: LeaseList<SourceRef<C>, 32, 1>,
	pub result_id: ReviewId,
	pub disposition: UnitResultDisposition,
}

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub struct CarriedUnitsResponse<C: Source> {
	pub protocol_version: ReviewProtocol,
	pub units: LeaseList<CarriedUnitSummary<C>, 20>,
	pub next_cursor: Option<u64>,
	pub remaining: u64,
}
record_impls!(ChangedPathsResponse<C> { protocol_version, entries, next_cursor, remaining });
record_impls!(CarriedUnitSummary<C> { review_unit_id, assignment_epoch, title, source_refs, result_id, disposition });
record_impls!(CarriedUnitsResponse<C> { protocol_version, units, next_cursor, remaining });

trait Content: Sized {
	fn admit(mark: &Mark<'_, Agent>, raw: &str) -> Result<Self, Error>;
}
impl<P: TextPolicy> Content for BoundedText<P, Agent> {
	fn admit(mark: &Mark<'_, Agent>, raw: &str) -> Result<Self, Error> {
		let factor = if P::NORMALIZATION == Normalization::Semantic { 4 } else { 1 };
		let ceiling = P::MAX_BYTES.saturating_mul(factor);
		let value = decode_json_string_bounded(raw, P::FIELD, ceiling, ceiling)?;
		Ok(Self::new(mark, &value)?)
	}
}
impl Content for SourceRef<Agent> {
	fn admit(mark: &Mark<'_, Agent>, raw: &str) -> Result<Self, Error> {
		#[derive(Deserialize)]
		#[serde(deny_unknown_fields)]
		struct Wire<'a> {
			#[serde(borrow)]
			path: &'a RawValue,
			#[serde(borrow, default)]
			symbol: Option<&'a RawValue>,
		}
		let wire: Wire<'_> = serde_json::from_str(raw)?;
		let path = decode_json_string_bounded(wire.path.get(), "path", 512, 512)?;
		Ok(Self {
			path: RepoPath::new(mark, &path)?,
			symbol: wire
				.symbol
				.filter(|raw| raw.get() != "null")
				.map(|raw| BoundedText::<policy::Symbol, Agent>::admit(mark, raw.get()))
				.transpose()?,
		})
	}
}
struct AgentField<T>(PhantomData<T>);
impl<T: Content> Validate<&[u8], Agent> for AgentField<T> {
	type Output = T;
	type Error = Error;
	fn validate<'v>(self, u: Unvalidated<'v, &[u8]>, mark: Mark<'v, Agent>) -> Result<T, Error> {
		T::admit(&mark, std::str::from_utf8(u.get()).map_err(|_| Error::Json)?)
	}
}
type View<'v, 'a> = Unvalidated<'v, &'a [u8], Worker>;
fn invalid(rule: &'static str) -> Error {
	Error::Invalid { field: "impact_checkpoint", rule }
}
fn content<T: Content>(u: &View<'_, '_>, raw: &RawValue) -> Result<T, Error> {
	let start = (raw.get().as_ptr() as usize)
		.checked_sub(u.get().as_ptr() as usize)
		.ok_or_else(|| invalid("content span outside request"))?;
	let end = start.checked_add(raw.get().len()).ok_or_else(|| invalid("content span overflow"))?;
	u.carry::<Agent>(start..end)
		.ok_or_else(|| invalid("content span outside request"))?
		.validate(AgentField::<T>(PhantomData))
}
fn refs<const MAX: usize, const MIN: usize>(
	u: &View<'_, '_>, raw: &RawValue,
) -> Result<LeaseList<SourceRef<Agent>, MAX, MIN>, Error> {
	let tokens: LeaseList<&RawValue, MAX, MIN> = serde_json::from_str(raw.get())?;
	LeaseList::new(tokens.as_slice().iter().map(|raw| content(u, raw)).collect::<Result<_, _>>()?)
		.map_err(invalid)
}
fn key(u: &View<'_, '_>, raw: &RawValue) -> Result<Identifier<ClientKey, Worker>, Error> {
	let key = decode_json_string_bounded(
		raw.get(),
		ClientKey::FIELD,
		ClientKey::MAX_LEN,
		ClientKey::MAX_LEN,
	)?;
	Ok(Identifier::new(&u.mark(), &key)?)
}
fn bounded(u: &View<'_, '_>) -> Result<(), Error> {
	if u.get().len() > MAX_REQUEST_BYTES {
		return Err(Error::Bytes { field: "impact_checkpoint", max_bytes: MAX_REQUEST_BYTES });
	}
	Ok(())
}

fn decision(u: &View<'_, '_>, raw: &RawValue) -> Result<ImpactDecision<Agent>, Error> {
	#[derive(Deserialize)]
	struct Tag<'a> {
		#[serde(borrow)]
		kind: &'a RawValue,
	}
	let tag: Tag<'_> = serde_json::from_str(raw.get())?;
	if !tag.kind.get().starts_with('"') {
		return Err(invalid("decision kind is not a string"));
	}
	match serde_json::from_str::<ImpactDecisionKind>(tag.kind.get())? {
		ImpactDecisionKind::Carry => {
			#[derive(Deserialize)]
			#[serde(deny_unknown_fields)]
			struct Wire<'a> {
				#[serde(rename = "kind")]
				_kind: ImpactDecisionKind,
				#[serde(borrow)]
				rationale: &'a RawValue,
				#[serde(borrow)]
				current_refs: &'a RawValue,
			}
			let wire: Wire<'_> = serde_json::from_str(raw.get())?;
			Ok(ImpactDecision::Carry {
				rationale: content(u, wire.rationale)?,
				current_refs: refs(u, wire.current_refs)?,
			})
		},
		ImpactDecisionKind::ReReview => {
			#[derive(Deserialize)]
			#[serde(deny_unknown_fields)]
			struct Wire<'a> {
				#[serde(rename = "kind")]
				_kind: ImpactDecisionKind,
				#[serde(borrow)]
				current_refs: &'a RawValue,
				#[serde(borrow, default)]
				reason: Option<&'a RawValue>,
			}
			let wire: Wire<'_> = serde_json::from_str(raw.get())?;
			Ok(ImpactDecision::ReReview {
				current_refs: refs(u, wire.current_refs)?,
				reason: wire.reason.map(|raw| content(u, raw)).transpose()?,
			})
		},
		ImpactDecisionKind::Retire => {
			#[derive(Deserialize)]
			#[serde(deny_unknown_fields)]
			struct Wire<'a> {
				#[serde(rename = "kind")]
				_kind: ImpactDecisionKind,
				#[serde(borrow)]
				rationale: &'a RawValue,
			}
			let wire: Wire<'_> = serde_json::from_str(raw.get())?;
			Ok(ImpactDecision::Retire { rationale: content(u, wire.rationale)? })
		},
	}
}

/// Decode a `review-unit-classifications` request from original Worker bytes.
pub struct ClassifyReviewUnitRequestDecoder;
impl ValidateCarrying<&[u8], Worker> for ClassifyReviewUnitRequestDecoder {
	type Output = ClassifyReviewUnitRequest<Worker>;
	type Error = Error;
	fn validate(self, u: View<'_, '_>) -> Result<Self::Output, Error> {
		bounded(&u)?;
		#[derive(Deserialize)]
		#[serde(deny_unknown_fields)]
		struct Wire<'a> {
			protocol_version: ReviewProtocol,
			#[serde(borrow)]
			client_classification_key: &'a RawValue,
			#[serde(borrow)]
			classification: &'a RawValue,
		}
		#[derive(Deserialize)]
		#[serde(deny_unknown_fields)]
		struct Classification<'a> {
			review_unit_id: ReviewId,
			assignment_epoch: u64,
			#[serde(borrow)]
			decision: &'a RawValue,
		}
		let wire: Wire<'_> = serde_json::from_slice(u.get())?;
		let classification: Classification<'_> = serde_json::from_str(wire.classification.get())?;
		if classification.assignment_epoch > i64::MAX as u64 {
			return Err(invalid("assignment epoch outside the SQLite range"));
		}
		let value = ClassifyReviewUnitRequest {
			protocol_version: wire.protocol_version,
			client_classification_key: key(&u, wire.client_classification_key)?,
			classification: UnitClassification {
				review_unit_id: classification.review_unit_id,
				assignment_epoch: classification.assignment_epoch,
				decision: decision(&u, classification.decision)?,
			},
		};
		crate::objects_only(u.get(), value, invalid("request object in sequence form"))
	}
}

/// Decode a `carried-review-unit-reopenings` request from original Worker bytes.
pub struct ReopenCarriedReviewUnitRequestDecoder;
impl ValidateCarrying<&[u8], Worker> for ReopenCarriedReviewUnitRequestDecoder {
	type Output = ReopenCarriedReviewUnitRequest<Worker>;
	type Error = Error;
	fn validate(self, u: View<'_, '_>) -> Result<Self::Output, Error> {
		bounded(&u)?;
		#[derive(Deserialize)]
		#[serde(deny_unknown_fields)]
		struct Wire<'a> {
			protocol_version: ReviewProtocol,
			#[serde(borrow)]
			client_reopen_key: &'a RawValue,
			#[serde(borrow)]
			reopen: &'a RawValue,
		}
		#[derive(Deserialize)]
		#[serde(deny_unknown_fields)]
		struct Reopen<'a> {
			review_unit_id: ReviewId,
			#[serde(borrow)]
			reason: &'a RawValue,
		}
		let wire: Wire<'_> = serde_json::from_slice(u.get())?;
		let reopen: Reopen<'_> = serde_json::from_str(wire.reopen.get())?;
		let value = ReopenCarriedReviewUnitRequest {
			protocol_version: wire.protocol_version,
			client_reopen_key: key(&u, wire.client_reopen_key)?,
			reopen: CarriedUnitReopening {
				review_unit_id: reopen.review_unit_id,
				reason: content(&u, reopen.reason)?,
			},
		};
		crate::objects_only(u.get(), value, invalid("request object in sequence form"))
	}
}

/// Decode a `changed-paths` response; paths are carried to Agent.
pub struct ChangedPathsResponseDecoder;
impl ValidateCarrying<&[u8], Server> for ChangedPathsResponseDecoder {
	type Output = ChangedPathsResponse<Agent>;
	type Error = ReviewResponseDecodeError;
	fn validate(self, u: ServerView<'_, '_>) -> Result<Self::Output, Self::Error> {
		#[derive(Deserialize)]
		#[serde(deny_unknown_fields)]
		struct Wire<'a> {
			protocol_version: ReviewProtocol,
			#[serde(borrow)]
			entries: LeaseList<&'a RawValue, 100>,
			#[serde(deserialize_with = "present_u64")]
			next_cursor: Option<u64>,
			remaining: u64,
		}
		let wire: Wire<'_> = serde_json::from_slice(u.get())?;
		let entries = wire
			.entries
			.as_slice()
			.iter()
			.map(|raw| lease::changed_path(&u, raw))
			.collect::<Result<_, _>>()?;
		let value = ChangedPathsResponse {
			protocol_version: wire.protocol_version,
			entries: LeaseList::new(entries).map_err(ReviewResponseDecodeError::Invalid)?,
			next_cursor: wire.next_cursor,
			remaining: wire.remaining,
		};
		crate::objects_only(
			u.get(),
			value,
			ReviewResponseDecodeError::Invalid("response object in sequence form"),
		)
	}
}

/// Decode a `carried-review-units` response; unit text is carried to Agent.
pub struct CarriedUnitsResponseDecoder;
impl ValidateCarrying<&[u8], Server> for CarriedUnitsResponseDecoder {
	type Output = CarriedUnitsResponse<Agent>;
	type Error = ReviewResponseDecodeError;
	fn validate(self, u: ServerView<'_, '_>) -> Result<Self::Output, Self::Error> {
		#[derive(Deserialize)]
		#[serde(deny_unknown_fields)]
		struct Wire<'a> {
			protocol_version: ReviewProtocol,
			#[serde(borrow)]
			units: LeaseList<&'a RawValue, 20>,
			#[serde(deserialize_with = "present_u64")]
			next_cursor: Option<u64>,
			remaining: u64,
		}
		#[derive(Deserialize)]
		#[serde(deny_unknown_fields)]
		struct Unit<'a> {
			review_unit_id: ReviewId,
			assignment_epoch: u64,
			#[serde(borrow)]
			title: &'a RawValue,
			#[serde(borrow)]
			source_refs: &'a RawValue,
			result_id: ReviewId,
			#[serde(borrow)]
			disposition: &'a RawValue,
		}
		let wire: Wire<'_> = serde_json::from_slice(u.get())?;
		let units = wire
			.units
			.as_slice()
			.iter()
			.map(|raw| {
				let unit: Unit<'_> = serde_json::from_str(raw.get())?;
				Ok(CarriedUnitSummary {
					review_unit_id: unit.review_unit_id,
					assignment_epoch: unit.assignment_epoch,
					title: lease::content(&u, unit.title)?,
					source_refs: lease::content_list(&u, unit.source_refs)?,
					result_id: unit.result_id,
					disposition: closed::<UnitResultDisposition>(unit.disposition)?,
				})
			})
			.collect::<Result<_, ReviewResponseDecodeError>>()?;
		let value = CarriedUnitsResponse {
			protocol_version: wire.protocol_version,
			units: LeaseList::new(units).map_err(ReviewResponseDecodeError::Invalid)?,
			next_cursor: wire.next_cursor,
			remaining: wire.remaining,
		};
		crate::objects_only(
			u.get(),
			value,
			ReviewResponseDecodeError::Invalid("response object in sequence form"),
		)
	}
}

/// A cursor the server always spells, as a number or `null`.
fn present_u64<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
	Option::<u64>::deserialize(deserializer)
}

#[cfg(test)]
mod tests;
