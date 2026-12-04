//! The specific mixed-source coalescing document stored on a campaign.
use std::str::FromStr;

use loupe_provenance::{Db, Mark, Source};

use crate::text::json::CheckedJson;
use crate::text::policy::{Payload, RevisionText};
use crate::text::{BoundedJson, BoundedText, Error, Rule};

macro_rules! closed_words {
	($name:ident, $field:literal, $($variant:ident),+) => {
		impl FromStr for $name {
			type Err = Error;
			fn from_str(word: &str) -> Result<Self, Error> {
				[$(Self::$variant),+]
					.into_iter()
					.find(|value| value.as_str() == word)
					.ok_or_else(|| Error::new($field, Rule::Identifier))
			}
		}
	};
}
closed_words!(
	FollowUpTrigger,
	"newest_trigger",
	Manual,
	Scheduled,
	CompatScanApi,
	Reconciliation,
	Operator
);
closed_words!(ReviewIntent, "kind_hint", FullReview, Incremental);
closed_words!(FollowUpRef, "newest_ref_kind", Pinned, Branch);

// debug-ok: closed trigger categories contain no request content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowUpTrigger {
	Manual,
	Scheduled,
	CompatScanApi,
	Reconciliation,
	Operator,
}
impl FollowUpTrigger {
	fn as_str(self) -> &'static str {
		match self {
			Self::Manual => "manual",
			Self::Scheduled => "scheduled",
			Self::CompatScanApi => "compat_scan_api",
			Self::Reconciliation => "reconciliation",
			Self::Operator => "operator",
		}
	}
}
// debug-ok: closed review intent unit variants contain no input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewIntent {
	FullReview,
	Incremental,
}
impl ReviewIntent {
	fn as_str(self) -> &'static str {
		match self {
			Self::FullReview => "full_review",
			Self::Incremental => "incremental",
		}
	}
}

/// Whether a noted request names a commit or a branch to resolve at pin.
// debug-ok: closed reference kinds contain no request content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowUpRef {
	Pinned,
	Branch,
}
impl FollowUpRef {
	fn as_str(self) -> &'static str {
		match self {
			Self::Pinned => "pinned",
			Self::Branch => "branch",
		}
	}
}

/// Prior database content and the current request remain distinct owners.
/// Canonicalization applies the Payload policy, including its
/// semantic string normalization, limits, and unknown trigger entries.
pub struct PendingFollowUp<'a, S: Source> {
	_previous: Option<&'a BoundedJson<Payload, Db>>,
	_requested_ref: &'a BoundedText<RevisionText, S>,
	canonical: CheckedJson,
}
impl<'a, S: Source> PendingFollowUp<'a, S> {
	/// The newest request names the reference the follow-up reviews; a full
	/// review or a fresh request, once noted, stays noted.
	pub fn new(
		previous: Option<&'a BoundedJson<Payload, Db>>,
		requested_ref: &'a BoundedText<RevisionText, S>, ref_kind: FollowUpRef,
		trigger: FollowUpTrigger, intent: ReviewIntent, fresh: bool, at: i64,
	) -> Result<Self, Error> {
		let prior = previous.and_then(|p| Retained::decode(p.expose()));
		let retained_intent =
			if prior.as_ref().is_some_and(|p| p.held) { ReviewIntent::FullReview } else { intent };
		let retained_fresh = fresh || prior.as_ref().is_some_and(|p| p.fresh);
		let mut triggers = prior.map(|p| p.triggers).unwrap_or_default();
		triggers.push(serde_json::json!({
			"trigger": trigger.as_str(), "ref": requested_ref, "ref_kind": ref_kind.as_str(),
			"at": at, "kind_hint": intent.as_str(), "fresh": fresh
		}));
		if triggers.len() > 16 {
			triggers.drain(..triggers.len() - 16);
		}
		let value = serde_json::json!({
			"version": 2, "triggers": triggers, "newest_ref": requested_ref,
			"newest_ref_kind": ref_kind.as_str(), "newest_trigger": trigger.as_str(),
			"kind_hint": retained_intent.as_str(), "fresh": retained_fresh
		});
		let canonical = CheckedJson::parse::<Payload>(&value.to_string())?;
		Ok(Self { _previous: previous, _requested_ref: requested_ref, canonical })
	}

	/// Fixed pending-follow-up persistence view; no source cast.
	pub fn canonical(&self) -> &str {
		self.canonical.expose()
	}
}
impl<S: Source> std::fmt::Debug for PendingFollowUp<'_, S> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "PendingFollowUp<Db, {}>([redacted])", S::NAME)
	}
}

/// What a note keeps across requests: a held full review, a fresh intent,
/// and the request history. Absent or malformed members read as not held,
/// not fresh and no history.
struct Retained {
	value: serde_json::Value,
	held: bool,
	fresh: bool,
	triggers: Vec<serde_json::Value>,
}
impl Retained {
	fn decode(raw: &str) -> Option<Self> {
		let mut value = serde_json::from_str::<serde_json::Value>(raw).ok()?;
		let held = value["kind_hint"] == ReviewIntent::FullReview.as_str();
		let fresh = value["fresh"] == true;
		let triggers = match value.get_mut("triggers") {
			Some(serde_json::Value::Array(triggers)) => std::mem::take(triggers),
			_ => Vec::new(),
		};
		Some(Self { value, held, fresh, triggers })
	}
}

/// A stored note as it is honoured: whether a full review is held, the fresh
/// intent, and the newest request when its reference, reference kind and
/// trigger all decode.
pub struct FollowUpNote<S: Source> {
	pub full_review: bool,
	pub fresh: bool,
	pub request: Option<FollowUpRequest<S>>,
}
/// The newest request a note names.
pub struct FollowUpRequest<S: Source> {
	pub reference: BoundedText<RevisionText, S>,
	pub ref_kind: FollowUpRef,
	pub trigger: FollowUpTrigger,
}
impl<S: Source> FollowUpNote<S> {
	/// `None` when `raw` is not JSON.
	pub fn decode(mark: &Mark<'_, S>, raw: &str) -> Option<Self> {
		let Retained { value, held, fresh, .. } = Retained::decode(raw)?;
		let word = |key: &str| value[key].as_str();
		let request = (|| {
			Some(FollowUpRequest {
				reference: BoundedText::new(mark, word("newest_ref")?).ok()?,
				ref_kind: word("newest_ref_kind")?.parse().ok()?,
				trigger: word("newest_trigger")?.parse().ok()?,
			})
		})();
		Some(Self { full_review: held, fresh, request })
	}
}
impl<S: Source> std::fmt::Debug for FollowUpNote<S> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "FollowUpNote<{}>([redacted])", S::NAME)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::test_support::{follow_up_note, text};

	#[test]
	fn a_composed_note_decodes_to_its_newest_request() {
		let reference = text::<RevisionText>("refs/heads/main").unwrap();
		for (ref_kind, trigger, intent, fresh) in [
			(FollowUpRef::Branch, FollowUpTrigger::Operator, ReviewIntent::Incremental, false),
			(FollowUpRef::Pinned, FollowUpTrigger::Manual, ReviewIntent::FullReview, true),
			(FollowUpRef::Branch, FollowUpTrigger::CompatScanApi, ReviewIntent::Incremental, true),
			(
				FollowUpRef::Pinned,
				FollowUpTrigger::Reconciliation,
				ReviewIntent::Incremental,
				false,
			),
			(FollowUpRef::Branch, FollowUpTrigger::Scheduled, ReviewIntent::FullReview, false),
		] {
			let note = PendingFollowUp::new(None, &reference, ref_kind, trigger, intent, fresh, 7)
				.unwrap();
			let decoded = follow_up_note(note.canonical()).expect("a composed note is JSON");
			assert_eq!(decoded.full_review, intent == ReviewIntent::FullReview);
			assert_eq!(decoded.fresh, fresh);
			let request = decoded.request.expect("a composed note names its request");
			assert_eq!(request.reference, reference);
			assert_eq!((request.ref_kind, request.trigger), (ref_kind, trigger));
		}
	}

	#[test]
	fn a_note_without_a_readable_request_still_decodes_what_it_holds() {
		assert!(follow_up_note("{").is_none());
		let held =
			follow_up_note(r#"{"kind_hint":"full_review","newest_trigger":"unknown"}"#).unwrap();
		assert!(held.full_review && !held.fresh && held.request.is_none());
		for broken in [
			r#"{"newest_ref":"main","newest_ref_kind":"branch"}"#,
			r#"{"newest_ref":"main","newest_ref_kind":"tag","newest_trigger":"manual"}"#,
			r#"{"newest_ref":7,"newest_ref_kind":"branch","newest_trigger":"manual"}"#,
			r#"[]"#,
		] {
			let note = follow_up_note(broken).unwrap();
			assert!(!note.full_review && !note.fresh && note.request.is_none(), "{broken}");
		}
	}

	#[test]
	fn closed_words_parse_their_own_spelling_only() {
		for trigger in [
			FollowUpTrigger::Manual,
			FollowUpTrigger::Scheduled,
			FollowUpTrigger::CompatScanApi,
			FollowUpTrigger::Reconciliation,
			FollowUpTrigger::Operator,
		] {
			assert_eq!(trigger.as_str().parse(), Ok(trigger));
		}
		for intent in [ReviewIntent::FullReview, ReviewIntent::Incremental] {
			assert_eq!(intent.as_str().parse(), Ok(intent));
		}
		for kind in [FollowUpRef::Pinned, FollowUpRef::Branch] {
			assert_eq!(kind.as_str().parse(), Ok(kind));
		}
		assert!("Manual".parse::<FollowUpTrigger>().is_err());
		assert!("".parse::<FollowUpRef>().is_err());
	}
}
