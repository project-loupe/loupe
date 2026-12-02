//! Transactional campaign orchestration. Worker checkout pins the commit.
use std::collections::BTreeMap;

use loupe_core::text::policy::{Reason, RevisionText};
use loupe_core::text::BoundedText;
pub use loupe_core::ReviewIntent as KindHint;
use loupe_core::{FollowUpRef, FollowUpTrigger, JobKind, JobState, PendingFollowUp};
use loupe_provenance::Source;
use rusqlite::{params, OptionalExtension};

use crate::admission::{self, CapacityRefusal, Selection, Spending, WorkClass};
use crate::admission_claim::{CallbackError, RecipeDecision, RecipeInput};
use crate::admission_policy::CampaignPolicyV2;
use crate::admission_quarantine::Cursor;
use crate::review_authority::{Context, Phase};
use crate::review_intents::BlockReason;
use crate::scope::RepoScope;
use crate::{
	campaign_work, campaigns, generations, jobs, scheduler, transaction, Conflict, Db, Entity,
	Error, Ownership, Result,
};

// debug-ok: content members delegate to redacted typed owners; other members are numeric identifiers or closed states.
#[derive(Debug)]
pub enum RequestedRef<'a, S: Source> {
	Pinned(&'a BoundedText<RevisionText, S>),
	Branch(&'a BoundedText<RevisionText, S>),
}
impl<S: Source> Clone for RequestedRef<'_, S> {
	fn clone(&self) -> Self {
		*self
	}
}
impl<S: Source> Copy for RequestedRef<'_, S> {}

impl<'a, S: Source> RequestedRef<'a, S> {
	fn value(&self) -> &'a BoundedText<RevisionText, S> {
		match self {
			Self::Pinned(value) | Self::Branch(value) => value,
		}
	}
}

pub struct OpenCampaign<'a, S: Source> {
	pub trigger: campaigns::Trigger,
	pub requested_ref: RequestedRef<'a, S>,
	pub base_sha: Option<&'a BoundedText<RevisionText, S>>,
	pub kind_hint: KindHint,
	/// Review the repository afresh instead of carrying prior work forward.
	pub fresh: bool,
}

// debug-ok: opening outcomes contain only closed states and integer campaign/job IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
	Created {
		campaign_id: i64,
		job_id: i64,
	},
	/// Noted on the active campaign, which opens it once when it finishes.
	Coalesced {
		campaign_id: i64,
	},
	/// A scheduled request met an active campaign and was dropped.
	Skipped {
		campaign_id: i64,
	},
	Deferred {
		campaign_id: i64,
	},
}

fn get(scope: &RepoScope<'_>, id: i64) -> Result<campaigns::Campaign> {
	campaigns::get(scope, id)?.ok_or(Error::NotFound(Entity::Campaign, id))
}

/// The fresh-review interval when neither the repository nor the server
/// sets one: 56 days.
pub const DEFAULT_FRESH_REVIEW_INTERVAL_SECONDS: i64 = 56 * 86_400;

pub fn open<S: Source>(
	scope: &RepoScope<'_>, new: &OpenCampaign<'_, S>, policy: &CampaignPolicyV2, now: i64,
) -> Result<Opened> {
	open_with(scope, new, policy, DEFAULT_FRESH_REVIEW_INTERVAL_SECONDS, now)
}

/// Opens a campaign; `fresh_review_interval_seconds` applies to repositories
/// without an interval of their own.
pub fn open_with<S: Source>(
	scope: &RepoScope<'_>, new: &OpenCampaign<'_, S>, policy: &CampaignPolicyV2,
	fresh_review_interval_seconds: i64, now: i64,
) -> Result<Opened> {
	open_resolved(
		scope,
		new,
		policy,
		|| fresh_review_due(scope, fresh_review_interval_seconds, now),
		now,
	)
}

/// Opens a campaign; `fresh_review_due` is asked only when an incremental
/// campaign without a fresh request opens.
fn open_resolved<S: Source>(
	scope: &RepoScope<'_>, new: &OpenCampaign<'_, S>, policy: &CampaignPolicyV2,
	fresh_review_due: impl FnOnce() -> Result<bool>, now: i64,
) -> Result<Opened> {
	scope.require_operator()?;
	policy.validate()?;
	let tx = scope.conn;
	let active: Option<i64> = tx
		.query_row(
			"SELECT campaign_id FROM review_campaigns WHERE repo_id=?1 AND state='active'",
			[scope.repo_id],
			|r| r.get(0),
		)
		.optional()?;
	if let Some(campaign_id) = active {
		let trigger = match new.trigger {
			campaigns::Trigger::Scheduled => return Ok(Opened::Skipped { campaign_id }),
			campaigns::Trigger::Manual => FollowUpTrigger::Manual,
			campaigns::Trigger::CompatScanApi => FollowUpTrigger::CompatScanApi,
			campaigns::Trigger::Reconciliation => FollowUpTrigger::Reconciliation,
			campaigns::Trigger::Operator => FollowUpTrigger::Operator,
		};
		let campaign = get(scope, campaign_id)?;
		let pending = PendingFollowUp::new(
			campaign.pending_follow_up.as_ref(),
			new.requested_ref.value(),
			match new.requested_ref {
				RequestedRef::Pinned(_) => FollowUpRef::Pinned,
				RequestedRef::Branch(_) => FollowUpRef::Branch,
			},
			trigger,
			new.kind_hint,
			new.fresh,
			now,
		)?;
		crate::review::changed(
			tx.execute(
				"UPDATE review_campaigns SET pending_follow_up=?2 WHERE campaign_id=?1 AND repo_id=?3 AND state='active'",
				params![campaign_id, pending.canonical(), scope.repo_id],
			)?,
			Conflict::CampaignState,
		)?;
		return Ok(Opened::Coalesced { campaign_id });
	}
	let baseline: Option<loupe_core::text::BoundedText<RevisionText,loupe_provenance::Db>> = tx.query_row(
		"SELECT generation_commit_sha FROM review_generations WHERE repo_id=?1 AND state='active'",
		[scope.repo_id], |r| crate::ingress::revision(r,0),
	).optional()?;
	if let RequestedRef::Pinned(sha) = new.requested_ref
		&& !is_commit_sha(sha.expose())
	{
		return Err(
			loupe_core::text::Error::new("commit_sha", loupe_core::text::Rule::Identifier).into()
		);
	}
	let initial = if baseline.is_none() {
		campaigns::Recipe::Bootstrap
	} else if new.kind_hint == KindHint::FullReview {
		campaigns::Recipe::Reconciliation
	} else {
		campaigns::Recipe::Incremental
	};
	let snapshot = policy;
	let deadline = now
		.checked_add(policy.campaign_deadline_seconds)
		.ok_or(Error::Conflict(Conflict::CampaignPolicy))?;
	let campaign_id = campaigns::create(
		scope,
		&campaigns::NewCampaign {
			recipe: initial,
			trigger: new.trigger,
			requested_base_sha: new.base_sha,
			target_commit_sha: new.requested_ref.value(),
			generation_id: None,
			effective_policy: campaigns::CampaignPolicyInput::<S>::ResolvedV2(snapshot),
			deadline_at: Some(deadline),
			root_campaign_id: None,
			continuation_of_campaign_id: None,
		},
		now,
	)?;
	if initial == campaigns::Recipe::Incremental {
		let reason = if new.fresh {
			Some(campaigns::FreshReason::Requested)
		} else {
			fresh_review_due()?.then_some(campaigns::FreshReason::Interval)
		};
		tx.execute(
			"UPDATE review_campaigns SET fresh_reason=?2 WHERE campaign_id=?1",
			params![campaign_id, reason.map(|reason| reason.as_str())],
		)?;
	}
	if initial == campaigns::Recipe::Reconciliation {
		let summary = campaigns::summarize(scope, campaign_id)?;
		campaigns::finish_scheduled(
			scope,
			campaign_id,
			&summary,
			campaigns::FinishedReason::Unsupported,
			now,
		)?;
		return Ok(Opened::Deferred { campaign_id });
	}
	let job_id = crate::admission_preparation::create_preparation(scope, campaign_id, now)?;
	if let RequestedRef::Pinned(sha) = new.requested_ref {
		pin(scope, campaign_id, job_id, sha, now)?;
	}
	Ok(Opened::Created { campaign_id, job_id })
}

/// Whether the repository's last fresh review is at least its interval old,
/// or the server's when it has none. A repository that has an active
/// generation but no recorded fresh review is due.
fn fresh_review_due(scope: &RepoScope<'_>, default_interval: i64, now: i64) -> Result<bool> {
	let (last, interval): (Option<i64>, Option<i64>) = scope.conn.query_row(
		"SELECT last_fresh_review_at,fresh_review_interval_seconds FROM registered_repos WHERE id=?1",
		[scope.repo_id],
		|r| Ok((r.get(0)?, r.get(1)?)),
	)?;
	let interval = interval.unwrap_or(default_interval);
	Ok(last.is_none_or(|last| now.saturating_sub(last) >= interval))
}

/// Whether a campaign at the active generation `generation` would find no
/// work: no unit needs a survey or awaits classification, and no drilldown,
/// verification or continuation batch is pending. Blocked work is not
/// pending, and an unresolved inventory entry is no work for a survey that
/// has no unit naming it; a campaign at the same commit takes up neither.
pub(crate) fn nothing_to_do_raw(
	tx: &rusqlite::Connection, repo: i64, generation: i64,
) -> Result<bool> {
	Ok(tx.query_row(
		&format!(
			"SELECT EXISTS(SELECT 1 FROM review_generations WHERE generation_id=?1 AND repo_id=?2 AND state='active')
			 AND NOT EXISTS(SELECT 1 FROM review_units u JOIN review_generations g ON g.generation_id=u.generation_id WHERE u.generation_id=?1 AND (({}) OR (u.status='open' AND u.impact_state='pending')))
			 AND NOT EXISTS(SELECT 1 FROM lead_drilldown_intents WHERE generation_id=?1 AND repo_id=?2 AND state='pending')
			 AND NOT EXISTS(SELECT 1 FROM finding_verification_intents WHERE repo_id=?2 AND state='pending')
			 AND NOT EXISTS(SELECT 1 FROM survey_continuation_batches WHERE generation_id=?1 AND repo_id=?2 AND state='pending')",
			*crate::review_units::UNIT_NEEDS_WORK
		),
		params![generation, repo],
		|r| r.get(0),
	)?)
}

/// Opens, once, the follow-up noted on the finished campaign `finished`: the
/// newest request's reference, trigger and fresh intent, under the finished
/// campaign's frozen policy. The note is cleared; a full-review note is held
/// instead. A pinned request for the active commit with nothing to do opens
/// nothing. A note that cannot be decoded, or whose policy cannot be
/// loaded, is kept and its reason returned.
fn honour_follow_up(
	scope: &RepoScope<'_>, finished: i64, fresh_review_interval_seconds: i64, now: i64,
) -> Result<std::result::Result<Option<Opened>, UnreadableFollowUp>> {
	let tx = scope.conn;
	let note = tx
		.query_row(
			"SELECT pending_follow_up FROM review_campaigns
			 WHERE campaign_id=?1 AND repo_id=?2 AND state='finished' AND pending_follow_up IS NOT NULL",
			params![finished, scope.repo_id],
			|r| crate::ingress::follow_up_note(r, 0),
		)
		.optional()?
		.flatten();
	let Some(note) = note else {
		return Ok(Err(UnreadableFollowUp::Note));
	};
	if note.full_review {
		return Ok(Ok(None));
	}
	// A note that cannot be read stays in place; it is cleared only when it is
	// honoured or there is definitely nothing to do.
	let clear = || {
		tx.execute(
			"UPDATE review_campaigns SET pending_follow_up=NULL WHERE campaign_id=?1 AND repo_id=?2",
			params![finished, scope.repo_id],
		)
	};
	let Some(request) = note.request else {
		return Ok(Err(UnreadableFollowUp::Note));
	};
	let (reference, fresh) = (request.reference, note.fresh);
	let trigger = match request.trigger {
		FollowUpTrigger::Manual => campaigns::Trigger::Manual,
		FollowUpTrigger::Scheduled => campaigns::Trigger::Scheduled,
		FollowUpTrigger::CompatScanApi => campaigns::Trigger::CompatScanApi,
		FollowUpTrigger::Reconciliation => campaigns::Trigger::Reconciliation,
		FollowUpTrigger::Operator => campaigns::Trigger::Operator,
	};
	let pinned = request.ref_kind == FollowUpRef::Pinned;
	let due = !fresh && fresh_review_due(scope, fresh_review_interval_seconds, now)?;
	if pinned && !fresh && !due {
		let active: Option<i64> = tx
			.query_row(
				"SELECT generation_id FROM review_generations WHERE repo_id=?1 AND state='active' AND generation_commit_sha=?2 AND workflow_contract_version=?3",
				params![scope.repo_id, reference.expose(), loupe_core::WORKFLOW_CONTRACT_VERSION],
				|r| r.get(0),
			)
			.optional()?;
		if let Some(generation) = active
			&& nothing_to_do_raw(tx, scope.repo_id, generation)?
		{
			clear()?;
			return Ok(Ok(None));
		}
	}
	if pinned && !is_commit_sha(reference.expose()) {
		return Ok(Err(UnreadableFollowUp::Note));
	}
	let Ok(policy) = admission::load_policy(scope, finished) else {
		return Ok(Err(UnreadableFollowUp::Policy));
	};
	clear()?;
	let opened = open_resolved(
		scope,
		&OpenCampaign {
			trigger,
			requested_ref: if pinned {
				RequestedRef::Pinned(&reference)
			} else {
				RequestedRef::Branch(&reference)
			},
			base_sha: None,
			kind_hint: KindHint::Incremental,
			fresh,
		},
		&policy,
		|| Ok(due),
		now,
	)?;
	if let Opened::Created { campaign_id, .. } = opened {
		tx.execute(
			"UPDATE review_campaigns SET continuation_of_campaign_id=?2 WHERE campaign_id=?1 AND repo_id=?3",
			params![campaign_id, finished, scope.repo_id],
		)?;
	}
	Ok(Ok(Some(opened)))
}

/// A complete, lowercase Git object id (SHA-1 or SHA-256). The pinned commit
/// comes from the worker's checkout checkpoint, so it is boundary input and
/// nothing else may reach `target_commit_sha` or generation selection.
fn is_commit_sha(sha: &str) -> bool {
	matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn pin<S: Source>(
	scope: &RepoScope<'_>, campaign_id: i64, job_id: i64, sha: &BoundedText<RevisionText, S>,
	now: i64,
) -> Result<i64> {
	scope.require_operator()?;
	let tx = scope.conn;
	if !is_commit_sha(sha.expose()) {
		return Err(
			loupe_core::text::Error::new("commit_sha", loupe_core::text::Rule::Identifier).into()
		);
	}
	let campaign = get(scope, campaign_id)?;
	if campaign.state != campaigns::State::Active {
		return Err(Error::Conflict(Conflict::CampaignState));
	}
	let job = jobs::get(scope, job_id)?.ok_or(Error::NotFound(Entity::Job, job_id))?;
	if job.campaign_id != Some(campaign_id)
		|| job.repo_id != campaign.repo_id
		|| job.kind != JobKind::Survey
		|| !matches!(job.state, JobState::Queued | JobState::Leased)
	{
		return Err(Error::Ownership(Ownership::CampaignJob));
	}
	if let Some(generation) = campaign.generation_id {
		return if campaign.target_commit_sha.expose() == sha.expose() {
			Ok(generation)
		} else {
			Err(Error::Conflict(Conflict::CampaignPinned))
		};
	}
	let choice = generations::choose_raw(
		tx,
		scope.repo_id,
		sha.expose(),
		campaign.fresh_reason.is_some(),
		now,
	)?;
	let generation_id = choice.generation;
	tx.execute(
		"UPDATE review_campaigns SET target_commit_sha=?2,generation_id=?3 WHERE campaign_id=?1 AND repo_id=?4",
		params![campaign_id, sha.expose(), generation_id, scope.repo_id],
	)?;
	tx.execute(
		"UPDATE jobs SET generation_id=?2 WHERE id=?1 AND repo_id=?3",
		params![job_id, generation_id, scope.repo_id],
	)?;
	let active: bool = tx.query_row(
		"SELECT state='active' FROM review_generations WHERE generation_id=?1",
		[generation_id],
		|r| r.get(0),
	)?;
	if !crate::review_authority::prepare_successor_raw(tx, scope.repo_id, job_id, generation_id)?
		&& job.state == JobState::Queued
		&& active
	{
		crate::review_intents::job_context(tx, scope.repo_id, job_id)?;
	}
	Ok(generation_id)
}

/// Bootstrap finalization must call this inside its checkpoint transaction.
pub fn activate_generation(scope: &RepoScope<'_>, campaign_id: i64, now: i64) -> Result<()> {
	scope.require_operator()?;
	let campaign = get(scope, campaign_id)?;
	if campaign.state != campaigns::State::Active {
		return Err(Error::Conflict(Conflict::CampaignState));
	}
	let id = campaign.generation_id.ok_or(Error::Conflict(Conflict::GenerationState))?;
	let generation = generations::get(scope, id)?.ok_or(Error::NotFound(Entity::Generation, id))?;
	if generation.predecessor_generation_id.is_some() {
		return Err(Error::Conflict(Conflict::GenerationPredecessor));
	}
	if generation.state != generations::State::Building
		|| generation.generated_profile.is_none()
		|| generation.inventory_digest.is_none()
	{
		return Err(Error::Conflict(Conflict::GenerationState));
	}
	generations::activate(scope, id, now)?;
	scope.conn.execute(
		"UPDATE registered_repos SET last_fresh_review_at=?2 WHERE id=?1",
		params![scope.repo_id, now],
	)?;
	Ok(())
}

/// Compatibility hook. Ordinary work is materialized only by its winning claim.
pub fn replenish(scope: &RepoScope<'_>, campaign_id: i64, _now: i64) -> Result<Option<i64>> {
	scope.require_operator()?;
	let exists: bool = scope.conn.query_row(
		"SELECT EXISTS(SELECT 1 FROM review_campaigns WHERE campaign_id=?1 AND repo_id=?2)",
		params![campaign_id, scope.repo_id],
		|r| r.get(0),
	)?;
	if !exists {
		return Err(Error::NotFound(Entity::Campaign, campaign_id));
	}
	Ok(None)
}

pub fn cancel<S: Source>(
	scope: &RepoScope<'_>, campaign_id: i64, reason: &BoundedText<Reason, S>, now: i64,
) -> Result<()> {
	scope.require_operator()?;
	// Metadata existence only: cancellation must preserve even malformed evidence.
	let exists: bool = scope.conn.query_row(
		"SELECT EXISTS(SELECT 1 FROM review_campaigns WHERE campaign_id=?1 AND repo_id=?2)",
		params![campaign_id, scope.repo_id],
		|r| r.get(0),
	)?;
	if !exists {
		return Err(Error::NotFound(Entity::Campaign, campaign_id));
	}
	scheduler::cancel_queued_children(scope, campaign_id, now, reason)?;
	campaign_work::block_all(
		scope.conn,
		scope.repo_id,
		campaign_id,
		BlockReason::CampaignCancelled,
		now,
	)?;
	campaigns::cancel(scope, campaign_id, reason, now)
}

// debug-ok: finish reasons are closed host scheduling outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
	Completed,
	DeadlineReached,
}

/// Why a finished campaign's follow-up note was left unhonoured.
// debug-ok: closed reason only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnreadableFollowUp {
	/// The note cannot be decoded.
	Note,
	/// The finished campaign's frozen policy cannot be loaded.
	Policy,
}
impl UnreadableFollowUp {
	pub fn as_str(self) -> &'static str {
		match self {
			Self::Note => "note",
			Self::Policy => "policy",
		}
	}
}

// debug-ok: outcome counters, campaign ids and closed reasons only.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TickReport {
	pub enqueued: usize,
	pub completed: usize,
	pub deadline_reached: usize,
	pub budget_exhausted: usize,
	/// A failed campaign transaction is rolled back; other campaigns proceed.
	pub failed: usize,
	/// Follow-up campaigns opened from notes of finished campaigns.
	pub follow_ups: usize,
	/// Finished campaigns whose follow-up note is kept but cannot be honoured.
	pub unreadable_follow_ups: Vec<(i64, UnreadableFollowUp)>,
}

#[derive(Default)]
struct Progress {
	finish: Option<Finish>,
	budget_exhausted: bool,
}

/// A bounded one-shot attempt. Large campaigns require retained maintenance;
/// an incomplete scan cannot permit normal completion.
pub fn try_finish(
	scope: &RepoScope<'_>, campaign_id: i64, now: i64,
	mut policy: impl FnMut(
		Phase,
		&Context,
		RecipeInput<'_>,
	) -> std::result::Result<RecipeDecision, CallbackError<Error>>,
) -> Result<Option<Finish>> {
	scope.require_operator()?;
	Ok(advance_checked(scope, campaign_id, now, None, &mut policy)?.0.finish)
}

/// Process-local scan progress, not persisted coverage or admission authority.
/// The background owner retains this across ticks; restart safely rescans.
pub struct Maintenance {
	identity: Option<std::sync::Arc<crate::db::DbIdentity>>,
	cursors: BTreeMap<(i64, i64), Cursor>,
	fresh_review_interval_seconds: i64,
	reported_follow_ups: std::collections::BTreeSet<(i64, UnreadableFollowUp)>,
}
impl Default for Maintenance {
	fn default() -> Self {
		Self::new(DEFAULT_FRESH_REVIEW_INTERVAL_SECONDS)
	}
}
impl Maintenance {
	/// `fresh_review_interval_seconds` applies to the follow-up campaigns
	/// the ticks open, for repositories without an interval of their own.
	pub fn new(fresh_review_interval_seconds: i64) -> Self {
		Self {
			identity: None,
			cursors: BTreeMap::new(),
			fresh_review_interval_seconds,
			reported_follow_ups: std::collections::BTreeSet::new(),
		}
	}

	/// Whether this is the first time the finished campaign `campaign_id`'s
	/// note is reported unreadable for `reason`; later calls for the same
	/// pair return false.
	pub fn first_unreadable(&mut self, campaign_id: i64, reason: UnreadableFollowUp) -> bool {
		self.reported_follow_ups.insert((campaign_id, reason))
	}

	fn bind(&mut self, db: &Db) {
		if self
			.identity
			.as_ref()
			.is_none_or(|identity| !std::sync::Arc::ptr_eq(identity, &db.identity))
		{
			self.cursors.clear();
			self.reported_follow_ups.clear();
			self.identity = Some(db.identity.clone());
		}
	}
}

fn advance_checked(
	scope: &RepoScope<'_>, campaign_id: i64, now: i64, cursor: Option<Cursor>,
	policy: &mut impl FnMut(
		Phase,
		&Context,
		RecipeInput<'_>,
	) -> std::result::Result<RecipeDecision, CallbackError<Error>>,
) -> Result<(Progress, Option<Cursor>)> {
	let (active, deadline): (bool, Option<i64>) = scope.conn.query_row(
		"SELECT state='active',deadline_at FROM review_campaigns WHERE campaign_id=?1 AND repo_id=?2",
		params![campaign_id, scope.repo_id], |row| Ok((row.get(0)?, row.get(1)?)),
	).optional()?.ok_or(Error::NotFound(Entity::Campaign, campaign_id))?;
	// Identity-only control must not depend on a domain-integrity walk.
	if !active || deadline.is_some_and(|at| at <= now) {
		return Ok((advance(scope, campaign_id, now, false)?, None));
	}
	let scan = crate::admission_claim::validation::maintain_campaign(
		scope.conn,
		(scope.repo_id, campaign_id),
		now,
		cursor,
		256,
		32,
		policy,
	)?;
	Ok((advance(scope, campaign_id, now, scan.scan_complete)?, scan.next))
}

fn frozen_budget(scope: &RepoScope<'_>, campaign: i64) -> Result<(CampaignPolicyV2, Spending)> {
	let policy = admission::load_policy(scope, campaign)?;
	let spent = admission::get_spending(scope, campaign)?
		.ok_or(Error::Conflict(Conflict::CampaignPolicy))?;
	admission::choose_pool(&policy, spent, WorkClass::Survey)?;
	Ok((policy, spent))
}
fn advance(
	scope: &RepoScope<'_>, campaign_id: i64, now: i64, scan_complete: bool,
) -> Result<Progress> {
	let tx = scope.conn;
	let repo = scope.repo_id;
	let (state,recipe,deadline): (campaigns::State,campaigns::Recipe,Option<i64>) = tx.query_row(
		"SELECT state,recipe,deadline_at FROM review_campaigns WHERE campaign_id=?1 AND repo_id=?2",
		params![campaign_id,repo], |r| Ok((crate::review::parsed(r,0)?,crate::review::parsed(r,1)?,r.get(2)?)),
	).optional()?.ok_or(Error::NotFound(Entity::Campaign,campaign_id))?;
	let mut progress = Progress::default();
	if state != campaigns::State::Active {
		return Ok(progress);
	}
	let expired = deadline.is_some_and(|at| at <= now);
	let mut reason = if expired {
		Some(BlockReason::CampaignDeadline)
	} else if !matches!(recipe, campaigns::Recipe::Bootstrap | campaigns::Recipe::Incremental) {
		Some(BlockReason::UnsupportedRecipe)
	} else {
		None
	};
	let mut budget = None;
	if reason.is_none() {
		match frozen_budget(scope, campaign_id) {
			Ok(value) => budget = Some(value),
			Err(
				Error::Conflict(Conflict::CampaignPolicy)
				| Error::Sqlite(
					rusqlite::Error::InvalidColumnType(..)
					| rusqlite::Error::FromSqlConversionFailure(..),
				),
			) => reason = Some(BlockReason::CompatibilityPolicy),
			Err(error) => return Err(error),
		}
	}
	if let Some(reason) = reason {
		scheduler::cancel_queued_for_reason(scope, campaign_id, now, reason)?;
		campaign_work::block_all(tx, repo, campaign_id, reason, now)?;
	}
	if reason.is_none() && !scan_complete {
		return Ok(progress);
	}
	let busy: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE campaign_id=?1 AND repo_id=?2 AND state IN('queued','leased'))",params![campaign_id,repo],|r|r.get(0))?;
	if busy {
		return Ok(progress);
	}
	let mut terminal_reason = reason;
	if let Some((policy, spent)) = budget {
		let mut fundable = false;
		for group in campaign_work::pending(tx, repo, campaign_id, deadline)? {
			let reason = if !group.before_deadline {
				Some(BlockReason::CampaignDeadline)
			} else {
				match admission::choose_pool(&policy, spent, group.work_class())? {
					Selection::Pool(_) => {
						fundable = true;
						None
					},
					Selection::Refused(CapacityRefusal::CampaignBudget) => {
						progress.budget_exhausted = true;
						Some(BlockReason::CampaignBudget)
					},
					Selection::Refused(CapacityRefusal::ProtectedCapacity) => {
						Some(BlockReason::ProtectedCapacity)
					},
				}
			};
			if let Some(reason) = reason {
				campaign_work::block_pending(tx, repo, campaign_id, group, deadline, reason, now)?;
				terminal_reason.get_or_insert(reason);
			}
		}
		if fundable {
			return Ok(progress);
		}
	}
	campaign_work::block_unexplained(tx, repo, campaign_id, now)?;
	let summary = campaigns::summarize(scope, campaign_id)?;
	let (finish, reason) = if expired {
		(Finish::DeadlineReached, campaigns::FinishedReason::Deadline)
	} else {
		let reason = match terminal_reason {
			Some(reason) => campaigns::FinishedReason::Blocked(reason),
			None if summary.coverage == generations::Coverage::Complete
				&& !campaign_work::has_unfinished(tx, repo, campaign_id)? =>
			{
				campaigns::FinishedReason::Completed
			},
			None => campaigns::FinishedReason::Partial,
		};
		(Finish::Completed, reason)
	};
	campaigns::finish_scheduled(scope, campaign_id, &summary, reason, now)?;
	progress.finish = Some(finish);
	Ok(progress)
}

/// No active campaigns means no write transaction. Each campaign otherwise
/// advances independently, so a malformed row cannot stall another repository.
pub fn tick(
	db: &Db, now: i64, maintenance: &mut Maintenance,
	mut policy: impl FnMut(
		Phase,
		&Context,
		RecipeInput<'_>,
	) -> std::result::Result<RecipeDecision, CallbackError<Error>>,
) -> Result<TickReport> {
	maintenance.bind(db);
	let active: Vec<(i64, i64)> = db.with_conn(|c| {
		Ok(c.prepare(
			"SELECT campaign_id,repo_id FROM review_campaigns WHERE state='active' ORDER BY campaign_id",
		)?
		.query_map([], |r| Ok((r.get(0)?,r.get(1)?)))?
		.collect::<rusqlite::Result<_>>()?)
	})?;
	maintenance
		.cursors
		.retain(|(repo, campaign), _| active.binary_search(&(*campaign, *repo)).is_ok());
	let mut report = TickReport::default();
	for (campaign_id, repo_id) in active {
		let key = (repo_id, campaign_id);
		let cursor = maintenance.cursors.get(&key).copied();
		let progress = db.with_conn(|c| {
			transaction::immediate(c, |tx| {
				let committed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
				let scope = RepoScope {
					conn: tx,
					repo_id,
					identity: &db.identity,
					operator: true,
					committed: &committed,
				};
				advance_checked(&scope, campaign_id, now, cursor, &mut policy)
			})
		});
		let (progress, next) = match progress {
			Ok(progress) => progress,
			Err(_) => {
				report.failed += 1;
				continue;
			},
		};
		// Only successful SQL commit publishes process-local scan progress.
		if let Some(next) = next.filter(|_| progress.finish.is_none()) {
			maintenance.cursors.insert(key, next);
		} else {
			maintenance.cursors.remove(&key);
		}
		match progress.finish {
			Some(Finish::Completed) => report.completed += 1,
			Some(Finish::DeadlineReached) => report.deadline_reached += 1,
			None => {},
		}
		if progress.budget_exhausted {
			report.budget_exhausted += 1;
			// The finish committed above; subsequent ticks cannot log this again.
		}
	}
	// A prefilter only: `honour_follow_up` decodes the note and decides; the
	// `kind_hint` test skips notes it would hold anyway.
	let noted: Vec<(i64, i64)> = db.with_conn(|c| {
		Ok(c.prepare(
			"SELECT c.campaign_id,c.repo_id FROM review_campaigns c WHERE c.state='finished' AND c.pending_follow_up IS NOT NULL
			 AND c.campaign_id=(SELECT MAX(x.campaign_id) FROM review_campaigns x WHERE x.repo_id=c.repo_id)
			 AND (NOT json_valid(c.pending_follow_up) OR json_extract(c.pending_follow_up,'$.kind_hint') IS NOT 'full_review')
			 ORDER BY c.campaign_id",
		)?
		.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
		.collect::<rusqlite::Result<_>>()?)
	})?;
	for (campaign_id, repo_id) in noted {
		let opened = db.with_conn(|c| {
			transaction::immediate(c, |tx| {
				let committed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
				let scope = RepoScope {
					conn: tx,
					repo_id,
					identity: &db.identity,
					operator: true,
					committed: &committed,
				};
				honour_follow_up(
					&scope,
					campaign_id,
					maintenance.fresh_review_interval_seconds,
					now,
				)
			})
		});
		match opened {
			Ok(Ok(Some(Opened::Created { .. }))) => report.follow_ups += 1,
			Ok(Ok(_)) => {},
			Ok(Err(reason)) => report.unreadable_follow_ups.push((campaign_id, reason)),
			Err(_) => report.failed += 1,
		}
	}
	Ok(report)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn scope_safety_invalid_policy_cannot_hide_behind_an_active_campaign() {
		let db = crate::review_tests::fixture();
		let reference = crate::test_support::text("main").unwrap();
		let invalid = CampaignPolicyV2 { survey_units_per_job: 33, ..CampaignPolicyV2::default() };
		let result = crate::scope::with_operator_repository(
			&db,
			&crate::test_support::operator_ingress(),
			crate::scope::OperatorTarget::Repository(1),
			|scope| {
				open(
					scope,
					&OpenCampaign {
						trigger: campaigns::Trigger::Manual,
						requested_ref: RequestedRef::Branch(&reference),
						base_sha: None,
						kind_hint: KindHint::Incremental,
						fresh: false,
					},
					&invalid,
					1,
				)
			},
		);
		assert!(
			matches!(result, Err(Error::Conflict(Conflict::CampaignPolicy))),
			"public campaign open must validate policy even on the coalescing path"
		);
		db.with_conn(|conn| {
			let noted: i64 = conn.query_row(
				"SELECT COUNT(*) FROM review_campaigns WHERE pending_follow_up IS NOT NULL",
				[],
				|row| row.get(0),
			)?;
			assert_eq!(noted, 0, "invalid policy must not note a follow-up");
			Ok(())
		})
		.unwrap();
	}

	#[test]
	fn stored_policy_sql_bytes_and_digest_match_the_actual_typed_readback() {
		for policy in [
			CampaignPolicyV2::default(),
			CampaignPolicyV2 {
				campaign_max_jobs: 19,
				campaign_urgent_reserve: 3,
				survey_units_per_job: 7,
				max_attempts: 5,
				survey_token_budget: Some(1000),
				..CampaignPolicyV2::default()
			},
		] {
			let db = crate::review_tests::fixture();
			db.with_conn(|conn| {
				conn.execute_batch("DELETE FROM jobs; DELETE FROM review_campaigns;")?;
				Ok(())
			})
			.unwrap();
			let reference = crate::test_support::text("main").unwrap();
			crate::scope::with_operator_repository(
				&db,
				&crate::test_support::operator_ingress(),
				crate::scope::OperatorTarget::Repository(1),
				|scope| {
					let opened = open(
						scope,
						&OpenCampaign {
							trigger: campaigns::Trigger::Manual,
							requested_ref: RequestedRef::Branch(&reference),
							base_sha: None,
							kind_hint: KindHint::Incremental,
							fresh: false,
						},
						&policy,
						0,
					)?;
					let Opened::Created { campaign_id, .. } = opened else {
						panic!("new campaign")
					};
					let stored = campaigns::get(scope, campaign_id)?.unwrap().effective_policy;
					let (raw, digest): (String, Vec<u8>) = scope.conn.query_row(
						"SELECT effective_policy,effective_policy_digest FROM review_campaigns WHERE campaign_id=?1",
						[campaign_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
					assert_eq!(raw.as_bytes(), stored.canonical());
					assert_eq!(digest.as_slice(), stored.digest());
					Ok(())
				},
			)
			.unwrap();
		}
	}

	const ACTIVE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	const DAY: i64 = 86_400;

	/// Repository 1 with one active generation at `ACTIVE` and no campaign;
	/// `last` and `interval` are its fresh-review columns.
	fn reviewed(last: Option<i64>, interval: Option<i64>) -> Db {
		let db = crate::review_tests::fixture();
		db.with_conn(|conn| {
			conn.execute_batch(
				"DELETE FROM jobs; DELETE FROM review_campaigns; DELETE FROM review_generations WHERE generation_id=12;",
			)?;
			conn.execute(
				"UPDATE review_generations SET generation_commit_sha=?1,workflow_contract_version=?2 WHERE generation_id=11",
				params![ACTIVE, loupe_core::WORKFLOW_CONTRACT_VERSION],
			)?;
			conn.execute(
				"UPDATE registered_repos SET last_fresh_review_at=?1,fresh_review_interval_seconds=?2 WHERE id=1",
				params![last, interval],
			)?;
			Ok(())
		})
		.unwrap();
		db
	}

	fn open_reviewed(
		db: &Db, fresh: bool, pinned: Option<&str>, now: i64,
	) -> (Option<campaigns::FreshReason>, Opened) {
		let reference = crate::test_support::text(pinned.unwrap_or("main")).unwrap();
		crate::scope::with_operator_repository(
			db,
			&crate::test_support::operator_ingress(),
			crate::scope::OperatorTarget::Repository(1),
			|scope| {
				let opened = open_with(
					scope,
					&OpenCampaign {
						trigger: campaigns::Trigger::Manual,
						requested_ref: match pinned {
							Some(_) => RequestedRef::Pinned(&reference),
							None => RequestedRef::Branch(&reference),
						},
						base_sha: None,
						kind_hint: KindHint::Incremental,
						fresh,
					},
					&CampaignPolicyV2::default(),
					56 * DAY,
					now,
				)?;
				let (Opened::Created { campaign_id, .. } | Opened::Coalesced { campaign_id }) =
					opened
				else {
					panic!("opened")
				};
				Ok((campaigns::get(scope, campaign_id)?.unwrap().fresh_reason, opened))
			},
		)
		.unwrap()
	}

	#[test]
	fn a_campaign_is_fresh_on_request_or_when_the_interval_has_passed() {
		let now = 100 * DAY;
		for (last, interval, fresh, expected) in [
			(Some(now - DAY), None, false, None),
			(Some(now - DAY), None, true, Some(campaigns::FreshReason::Requested)),
			(Some(now - 56 * DAY + 1), None, false, None),
			(Some(now - 56 * DAY), None, false, Some(campaigns::FreshReason::Interval)),
			(Some(now - 2 * DAY), Some(DAY), false, Some(campaigns::FreshReason::Interval)),
			(Some(now - 57 * DAY), Some(60 * DAY), false, None),
			(None, None, false, Some(campaigns::FreshReason::Interval)),
		] {
			let db = reviewed(last, interval);
			assert_eq!(
				open_reviewed(&db, fresh, None, now).0,
				expected,
				"last {last:?}, interval {interval:?}, requested {fresh}"
			);
		}
	}

	#[test]
	fn a_first_review_is_never_marked_fresh() {
		let db = reviewed(None, None);
		db.with_conn(|conn| {
			conn.execute_batch("DELETE FROM review_generations WHERE repo_id=1")?;
			Ok(())
		})
		.unwrap();
		assert_eq!(open_reviewed(&db, true, None, 100 * DAY).0, None);
	}

	#[test]
	fn a_fresh_campaign_at_the_active_commit_builds_a_fresh_successor() {
		let db = reviewed(Some(100 * DAY), None);
		db.with_conn(|conn| {
			assert_eq!(
				generations::choose_raw(conn, 1, ACTIVE, false, 0)?,
				generations::Choice { generation: 11, predecessor: None },
				"an ordinary campaign at the active commit pins the active generation"
			);
			Ok(())
		})
		.unwrap();
		open_reviewed(&db, true, Some(ACTIVE), 100 * DAY);
		let (generation, predecessor, commit, state): (i64, Option<i64>, String, String) = db
			.with_conn(|conn| {
				Ok(conn.query_row(
					"SELECT g.generation_id,g.predecessor_generation_id,g.generation_commit_sha,g.state FROM review_campaigns c JOIN review_generations g ON g.generation_id=c.generation_id",
					[],
					|r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
				)?)
			})
			.unwrap();
		assert_ne!(generation, 11, "a fresh review does not reuse the active generation");
		assert_eq!((predecessor, commit.as_str(), state.as_str()), (Some(11), ACTIVE, "building"));
	}

	#[test]
	fn requested_ref_traits_need_only_source_and_preserve_variant_and_borrow() {
		#[allow(clippy::clone_on_copy)] // Exercise Clone independently to check its generic bounds.
		fn cloned<'a, S: Source>(value: &RequestedRef<'a, S>) -> RequestedRef<'a, S> {
			Clone::clone(value)
		}
		fn copied<'a, S: Source>(value: &RequestedRef<'a, S>) -> RequestedRef<'a, S> {
			*value
		}

		let pinned = crate::test_support::text("pinned-revision").unwrap();
		let branch = crate::test_support::text("main").unwrap();
		for original in [RequestedRef::Pinned(&pinned), RequestedRef::Branch(&branch)] {
			for copy in [cloned(&original), copied(&original)] {
				match (&original, &copy) {
					(RequestedRef::Pinned(left), RequestedRef::Pinned(right))
					| (RequestedRef::Branch(left), RequestedRef::Branch(right)) => {
						assert!(std::ptr::eq(*left, *right));
					},
					_ => panic!("requested reference clone or copy changed variant"),
				}
			}
		}
	}
}
