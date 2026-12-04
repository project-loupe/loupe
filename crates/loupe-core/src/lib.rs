// Keep production safety lints separate from test-only assertions.
#![cfg_attr(
	not(test),
	deny(
		clippy::unwrap_used,
		clippy::expect_used,
		clippy::string_slice,
		clippy::mem_forget,
		clippy::dbg_macro,
		clippy::todo,
		clippy::unimplemented,
		clippy::disallowed_methods
	)
)]
#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]
//! Shared domain types for loupe.
//!
//! These types are the lingua franca between `loupe-server`, `loupe-worker`,
//! and `loupe-cli`. They deliberately know nothing about storage layout or
//! wire framing — those concerns live in `loupe-storage` and `loupe-proto`.

#[macro_use]
mod record;
mod pending_follow_up;
mod scanner;
pub use pending_follow_up::{
	FollowUpNote, FollowUpRef, FollowUpRequest, FollowUpTrigger, PendingFollowUp, ReviewIntent,
};
pub use scanner::ScannerDocument;
pub mod canonical;
pub mod carry_plan;
pub mod closed_string;
pub mod impact_paths;
pub mod inventory_diff;
pub mod inventory_manifest;
pub mod json_objects;
pub mod review_candidates;
pub mod review_metadata;
pub mod review_payload;
pub mod review_priority;
pub mod unsupported_preparation;
/// Immutable recipe/behavior contract recorded on review generations and jobs.
pub const WORKFLOW_CONTRACT_VERSION: i64 = 2;
mod error;
mod finding;
mod finding_state;
mod job;
#[cfg(test)]
#[path = "../tests/support/marked.rs"]
mod marked;
mod repo;
pub mod report_limits;
pub mod security_event;
mod severity;
mod state_machine;
#[cfg(test)]
mod test_support;
pub mod text;
mod verdict;

pub use error::{Error, Result};
pub use finding::{format_finding_id, Finding};
pub use finding_state::FindingState;
pub use job::{JobKind, JobState};
pub use repo::{validate_repo_components, RepoSpec, ReportingDestination};
pub use severity::Severity;
pub use state_machine::{
	initial_finding_state, initial_job_state, roll_up_verdicts, FindingTransition, JobTransition,
	StateTransitionError, VerdictRollup,
};
pub use verdict::{Verdict, VerdictPatch};

#[cfg(kani)]
#[path = "../kani/mod.rs"]
mod kani;
