//! The input is one UTF-8 document decoded as a stored follow-up note. The
//! oracle: a note decodes exactly when it is JSON, and a decoded request
//! composed into a fresh note decodes back to the same fresh intent and
//! held full review; composing that request again yields the same note,
//! which decodes to the same request.

use loupe_core::{FollowUpNote, FollowUpRequest, PendingFollowUp, ReviewIntent};
use loupe_provenance::Agent;

use crate::utils::test_logger;

pub fn do_test(data: &[u8]) {
	let Ok(raw) = std::str::from_utf8(data) else { return };
	let decoded = crate::fixtures::agent(raw, FollowUpNote::<Agent>::decode);
	assert_eq!(
		decoded.is_some(),
		serde_json::from_str::<serde_json::Value>(raw).is_ok(),
		"a note decodes exactly when it is JSON"
	);
	let Some(FollowUpNote { full_review, fresh, request: Some(request) }) = decoded else {
		return;
	};
	let first = compose(full_review, fresh, &request);
	let Some(first) = first else { return };
	let again = reread(&first);
	assert_eq!((again.full_review, again.fresh), (full_review, fresh));
	let request = again.request.unwrap_or_else(|| panic!("a composed note names its request"));
	let second = compose(full_review, fresh, &request)
		.unwrap_or_else(|| panic!("a composed request composes again"));
	assert_eq!(first, second, "a composed note is stable once composed");
	let last =
		reread(&second).request.unwrap_or_else(|| panic!("a composed note names its request"));
	assert_eq!(
		(last.ref_kind, last.trigger),
		(request.ref_kind, request.trigger),
		"closed words must round-trip"
	);
	assert!(last.reference == request.reference, "the reference must round-trip");
}

fn compose(full_review: bool, fresh: bool, request: &FollowUpRequest<Agent>) -> Option<String> {
	let intent = if full_review { ReviewIntent::FullReview } else { ReviewIntent::Incremental };
	PendingFollowUp::new(
		None,
		&request.reference,
		request.ref_kind,
		request.trigger,
		intent,
		fresh,
		0,
	)
	.ok()
	.map(|note| note.canonical().to_owned())
}

fn reread(note: &str) -> FollowUpNote<Agent> {
	crate::fixtures::agent(note, FollowUpNote::<Agent>::decode)
		.unwrap_or_else(|| panic!("a composed note is JSON"))
}

pub fn core_follow_up_note_test<Out: test_logger::Output>(data: &[u8], _out: Out) {
	do_test(data);
}

/// # Safety
/// `data` must point to `datalen` readable bytes for the duration of this call.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn core_follow_up_note_run(data: *const u8, datalen: usize) {
	// SAFETY: the caller provides readable bytes for the duration of this call.
	do_test(unsafe { std::slice::from_raw_parts(data, datalen) });
}
