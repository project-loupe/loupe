//! Impact-survey checkpoints and listings.
//!
//! Byte zero selects the classification (0) or reopening (1) request,
//! decoded from the rest as original Worker bytes by its route decoder and
//! run through the shared `proto_review_common` oracles; the changed-paths
//! (2), carried-units (3), classification (4) or reopening (5) response,
//! decoded by the worker from the rest as original Server bytes through the
//! shared `proto_review_response_oracle` checks; or a structured response
//! (6) built from the rest that must be admitted.

use loupe_proto::review_impact::{
	CarriedUnitsResponseDecoder, ChangedPathsResponseDecoder, ClassifyReviewUnitRequest,
	ClassifyReviewUnitRequestDecoder, ClassifyReviewUnitResponseDecoder,
	ReopenCarriedReviewUnitRequest, ReopenCarriedReviewUnitRequestDecoder,
	ReopenCarriedReviewUnitResponseDecoder, MAX_REQUEST_BYTES,
};
use loupe_provenance::Worker;
use loupe_server::fuzz_support::review_request;
use loupe_worker::client::fuzz_support::{review_response, review_response_carrying};
use serde::Serialize;
use serde_json::{json, Value};

use crate::proto_review_common::{closed, review_id, Request};
use crate::proto_review_response_oracle::{accept, check as check_response, SENTINEL};
use crate::utils::input::ByteSource;
use crate::utils::test_logger;

const PROTOCOL: u64 = loupe_proto::PROTOCOL_VERSION as u64;
const CLASSIFY_SEED: &[u8] = br#"{"protocol_version":4,"client_classification_key":"classify-1","classification":{"review_unit_id":1,"assignment_epoch":2,"decision":{"kind":"carry","rationale":"Only comments changed","current_refs":[{"path":"src/lib.rs","symbol":"parse"}]}}}"#;
const REOPEN_SEED: &[u8] = br#"{"protocol_version":4,"client_reopen_key":"reopen-1","reopen":{"review_unit_id":1,"reason":"Its caller changed"}}"#;

fn classify(raw: &[u8]) -> Option<ClassifyReviewUnitRequest<Worker>> {
	review_request(ClassifyReviewUnitRequestDecoder, raw).ok()
}
fn reopen(raw: &[u8]) -> Option<ReopenCarriedReviewUnitRequest<Worker>> {
	review_request(ReopenCarriedReviewUnitRequestDecoder, raw).ok()
}

fn request<T: Serialize + PartialEq + std::fmt::Debug>(
	decode: &dyn Fn(&[u8]) -> Option<T>, seed: &[u8], raw: &[u8],
) {
	let baseline = format!("{:?}", decode(seed).unwrap_or_else(|| panic!("impact seed")));
	let accepted = Request {
		decode,
		versions: &[("protocol_version", PROTOCOL)],
		baseline: &baseline,
		exact_debug: true,
		open: &closed,
	}
	.check(raw)
	.is_some();
	assert!(!accepted || raw.len() <= MAX_REQUEST_BYTES, "impact request above its byte cap");
}

fn path(input: &mut ByteSource<'_>) -> Option<Value> {
	Some(Value::from(format!("src/{}.rs", input.u8()? % 8)))
}

fn structured(input: &mut ByteSource<'_>) -> Option<()> {
	let choice = input.u8()?;
	let (_, id) = review_id(input)?;
	let counts = [input.u32()?, input.u32()?];
	match choice % 4 {
		0 => {
			let entries = (0..usize::from(choice >> 2) % 4)
				.map(|index| {
					Some(match index % 4 {
						0 => json!({"kind": "added", "old_path": null, "new_path": path(input)?}),
						1 => json!({"kind": "changed", "old_path": null, "new_path": path(input)?}),
						2 => json!({"kind": "deleted", "old_path": path(input)?, "new_path": null}),
						_ => json!({"kind": "moved", "old_path": "src/old.rs",
							"new_path": path(input)?}),
					})
				})
				.collect::<Option<Vec<_>>>()?;
			let response = json!({"protocol_version": PROTOCOL, "entries": entries,
				"next_cursor": if choice & 0x40 == 0 { Value::Null } else { counts[0].into() },
				"remaining": counts[1]});
			accept(
				&|raw| review_response_carrying(ChangedPathsResponseDecoder, raw),
				response,
				false,
			);
		},
		1 => {
			let units = (0..usize::from(choice >> 2) % 3)
				.map(|index| {
					json!({"review_unit_id": index + 1, "assignment_epoch": counts[0],
						"title": format!("{SENTINEL} title"),
						"source_refs": [{"path": "src/lib.rs", "symbol": null}],
						"result_id": id, "disposition": "no_lead_found"})
				})
				.collect::<Vec<_>>();
			let response = json!({"protocol_version": PROTOCOL, "units": units,
				"next_cursor": null, "remaining": counts[1]});
			accept(
				&|raw| review_response_carrying(CarriedUnitsResponseDecoder, raw),
				response,
				false,
			);
		},
		2 => {
			let accepted = ["carry", "re_review", "retire"][usize::from(choice >> 2) % 3];
			let response = json!({"protocol_version": PROTOCOL, "review_unit_id": id,
				"assignment_epoch": counts[0], "accepted": accepted,
				"dependants_re_reviewed": counts[1], "unclassified_remaining": counts[0]});
			accept(&|raw| review_response(ClassifyReviewUnitResponseDecoder, raw), response, true);
		},
		_ => {
			let response = json!({"protocol_version": PROTOCOL, "review_unit_id": id,
				"assignment_epoch": counts[0],
				"invalidated_result_id": if choice & 4 == 0 { Value::Null } else { id.into() },
				"dependants_re_reviewed": counts[1]});
			accept(
				&|raw| review_response(ReopenCarriedReviewUnitResponseDecoder, raw),
				response,
				true,
			);
		},
	}
	Some(())
}

pub fn do_test(data: &[u8]) {
	let Some((&selector, rest)) = data.split_first() else { return };
	match selector {
		0 => request(&classify, CLASSIFY_SEED, rest),
		1 => request(&reopen, REOPEN_SEED, rest),
		2 => drop(check_response(
			&|raw| review_response_carrying(ChangedPathsResponseDecoder, raw),
			rest,
			false,
		)),
		3 => drop(check_response(
			&|raw| review_response_carrying(CarriedUnitsResponseDecoder, raw),
			rest,
			false,
		)),
		4 => drop(check_response(
			&|raw| review_response(ClassifyReviewUnitResponseDecoder, raw),
			rest,
			true,
		)),
		5 => drop(check_response(
			&|raw| review_response(ReopenCarriedReviewUnitResponseDecoder, raw),
			rest,
			true,
		)),
		6 => drop(structured(&mut ByteSource::new(rest))),
		_ => {},
	}
}

pub fn proto_review_impact_test<Out: test_logger::Output>(data: &[u8], _out: Out) {
	do_test(data);
}

/// # Safety
/// `data` must point to `datalen` readable bytes for the duration of this call.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proto_review_impact_run(data: *const u8, datalen: usize) {
	// SAFETY: the caller provides readable bytes for the duration of this call.
	do_test(unsafe { std::slice::from_raw_parts(data, datalen) });
}

#[cfg(test)]
mod tests {
	use super::*;

	pub(super) const PATHS: &str = r#"{"protocol_version":4,"entries":[{"kind":"moved","old_path":"a.rs","new_path":"b.rs"}],"next_cursor":1,"remaining":3}"#;

	#[test]
	fn seeds_pass_and_malformed_inputs_are_refused() {
		do_test(&[&[0][..], CLASSIFY_SEED].concat());
		do_test(&[&[1][..], REOPEN_SEED].concat());
		assert!(classify(CLASSIFY_SEED).is_some());
		assert!(reopen(REOPEN_SEED).is_some());
		let seed = std::str::from_utf8(CLASSIFY_SEED).unwrap_or_else(|_| panic!("UTF-8 seed"));
		assert!(classify(seed.replace("\"carry\"", "{\"carry\":null}").as_bytes()).is_none());
		assert!(classify(
			seed.replace("\"current_refs\":[", "\"x\":1,\"current_refs\":[").as_bytes()
		)
		.is_none());
		assert!(check_response(
			&|raw| review_response_carrying(ChangedPathsResponseDecoder, raw),
			PATHS.as_bytes(),
			false
		)
		.is_some());
		assert!(check_response(
			&|raw| review_response_carrying(ChangedPathsResponseDecoder, raw),
			PATHS.replace("\"moved\"", "\"changed\"").as_bytes(),
			false
		)
		.is_none());
		for choice in 0..=255u8 {
			let mut data = vec![6, choice, 0, 0, 0, 1];
			data.extend([3; 32]);
			do_test(&data);
		}
	}
}
