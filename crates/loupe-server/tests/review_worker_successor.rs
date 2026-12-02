//! Successor generations end to end: the actual router, a git fixture
//! repository whose branch advances between campaigns, and `Runner` with
//! the scripted MCP agent. Every case bootstraps the first generation with
//! a scripted survey, finishes its campaign, advances the branch and lets
//! the real worker prepare the successor and run its impact, coverage,
//! drilldown and verify work.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use git2::{Oid, Signature};
use loupe_server::review::campaign;
use loupe_server::review::policy::ReviewPolicy;
use loupe_worker::llm::testing::{ScriptedAgent, ToolResult};
use serde_json::{json, Value};

mod common;

use common::phase_promotion::{promote, sealed};
use common::phase_worker::*;

const LIB: &[u8] = b"pub fn parse(input: &[u8]) -> usize { input.len() }\n";
const MAIN: &[u8] = b"fn main() {}\n";
const README: &[u8] = b"fixture\n";

/// The fixture's files at the first commit.
fn base() -> Vec<(&'static str, &'static [u8])> {
	vec![("README.md", README), ("src/lib.rs", LIB), ("src/main.rs", MAIN)]
}

/// `files` with `path` replaced by (or extended with) `contents`.
fn with(
	mut files: Vec<(&'static str, &'static [u8])>, path: &'static str, contents: &'static [u8],
) -> Vec<(&'static str, &'static [u8])> {
	files.retain(|(name, _)| *name != path);
	files.push((path, contents));
	files
}

fn without(
	mut files: Vec<(&'static str, &'static [u8])>, path: &str,
) -> Vec<(&'static str, &'static [u8])> {
	files.retain(|(name, _)| *name != path);
	files
}

/// The tree of `files`, paths at most one directory deep.
fn tree_of(origin: &Origin, files: &[(&str, &[u8])]) -> Oid {
	let mut root: Vec<(String, Oid, &str)> = Vec::new();
	let mut dirs: std::collections::BTreeMap<&str, Vec<(String, Oid)>> = Default::default();
	for (path, contents) in files {
		let blob = origin.blob(contents);
		match path.split_once('/') {
			Some((dir, name)) => dirs.entry(dir).or_default().push((name.to_owned(), blob)),
			None => root.push(((*path).to_owned(), blob, "100644")),
		}
	}
	for (dir, mut entries) in dirs {
		entries.sort();
		let entries: Vec<_> =
			entries.iter().map(|(name, oid)| ("100644", name.as_bytes(), *oid)).collect();
		root.push((dir.to_owned(), origin.tree(&entries), "40000"));
	}
	// Git orders a directory as if its name ended in '/'.
	root.sort_by_key(|(name, _, mode)| {
		let mut key = name.clone().into_bytes();
		if *mode == "40000" {
			key.push(b'/');
		}
		key
	});
	let entries: Vec<_> =
		root.iter().map(|(name, oid, mode)| (*mode, name.as_bytes(), *oid)).collect();
	origin.tree(&entries)
}

/// Advance `main` by one commit holding `files`.
fn advance(f: &Fixture, files: &[(&str, &[u8])]) -> String {
	let tree = tree_of(&f.origin, files);
	f.origin.commit(tree)
}

/// Force `main` to a parentless commit holding `files`.
fn force_push(f: &Fixture, files: &[(&str, &[u8])]) -> String {
	let repo = &f.origin.repo;
	let tree = repo.find_tree(tree_of(&f.origin, files)).unwrap();
	let sig = Signature::now("loupe-test", "loupe-test@example.com").unwrap();
	let commit = repo.commit(None, &sig, &sig, "rewritten", &tree, &[]).unwrap();
	repo.reference("refs/heads/main", commit, true, "force push").unwrap();
	commit.to_string()
}

fn carrying() -> ReviewPolicy {
	ReviewPolicy { carry_change_limit_percent: 100, ..policy() }
}

/// A fixture whose server decides carries under `review`.
async fn fixture_under(review: ReviewPolicy) -> Fixture {
	fixture_with(async move |state, _| {
		*state = state.clone().with_review_policy(review).unwrap();
	})
	.await
	.0
}

fn open(f: &Fixture, trigger: loupe_storage::campaigns::Trigger, fresh: bool) -> campaign::Opened {
	common::with_repo(&f.state.db, 1, |scope| {
		campaign::open(
			scope,
			&campaign::OpenCampaign {
				trigger,
				requested_ref: campaign::RequestedRef::Branch(&common::marked::operator::text(
					"main",
				)),
				base_sha: None,
				kind_hint: campaign::KindHint::Incremental,
				fresh,
			},
			&f.state.review_policy,
			now(),
		)
	})
	.unwrap()
}

fn open_next(f: &Fixture, fresh: bool) {
	let opened = open(f, loupe_storage::campaigns::Trigger::Manual, fresh);
	assert!(matches!(opened, campaign::Opened::Created { .. }), "a campaign opens");
}

fn tick(f: &Fixture) {
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
}

fn text(f: &Fixture, sql: &str) -> Option<String> {
	f.offline.external_corruption(|conn| Ok(conn.query_row(sql, [], |row| row.get(0))?)).unwrap()
}

fn unit_on(key: &str, path: &str, deps: &[i64]) -> Value {
	json!({"client_review_unit_key": key, "title": format!("Boundary in {path}"),
		"objective": "Trace untrusted input.", "priority_band": "normal",
		"source_refs": [{"path": path}], "depends_on_review_unit_ids": deps,
		"closure_criteria": "Account for callers."})
}

fn result_on(key: &str, unit: i64, path: &str, leads: &[i64]) -> Value {
	let disposition = if leads.is_empty() { "no_lead_found" } else { "lead_created" };
	let mut value = json!({"client_result_key": key, "review_unit_id": unit,
		"disposition": disposition, "inspected_refs": [{"path": path}],
		"counterevidence": "Checked callers.", "proof_gaps": "None."});
	if !leads.is_empty() {
		value["created_lead_ids"] = json!(leads);
	}
	value
}

fn disposition(key: &str, path: &str, unit: Option<i64>) -> Value {
	match unit {
		Some(unit) => json!({"client_inventory_disposition_key": key, "path": path,
			"disposition": "mapped", "mapped_review_unit_ids": [unit]}),
		None => json!({"client_inventory_disposition_key": key, "path": path,
			"disposition": "excluded", "reason": "Documentation only."}),
	}
}

type Played = std::pin::Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;

/// A bootstrap that reviews `parser` on `src/lib.rs` and `entry` on
/// `src/main.rs` (depending on `parser`), optionally with one lead on the
/// parser, and resolves every path.
fn reviewed_bootstrap(with_lead: bool) -> impl Fn(ScriptedAgent) -> Played + Send + Sync + 'static {
	move |mut agent: ScriptedAgent| {
		Box::pin(async move {
			ok(&agent.call("publish_profile", profile()).await?);
			let parser = reported_id(
				&agent.call("propose_review_unit", unit_on("parser", "src/lib.rs", &[])).await?,
				"id=",
			);
			let entry = reported_id(
				&agent
					.call("propose_review_unit", unit_on("entry", "src/main.rs", &[parser]))
					.await?,
				"id=",
			);
			let mut leads = Vec::new();
			if with_lead {
				leads.push(reported_id(
					&agent.call("submit_lead", lead("length", parser)).await?,
					"id=",
				));
			}
			ok(&agent
				.call(
					"submit_review_unit_result",
					result_on("r-parser", parser, "src/lib.rs", &leads),
				)
				.await?);
			ok(&agent
				.call("submit_review_unit_result", result_on("r-entry", entry, "src/main.rs", &[]))
				.await?);
			for (key, path, unit) in [
				("d-lib", "src/lib.rs", Some(parser)),
				("d-main", "src/main.rs", Some(entry)),
				("d-readme", "README.md", None),
			] {
				ok(&agent
					.call("submit_inventory_disposition", disposition(key, path, unit))
					.await?);
			}
			ok(&agent.call("finalize_survey", finalize("completed")).await?);
			Ok(())
		})
	}
}

/// Bootstraps the first generation on [`base`] and finishes its campaign;
/// with a lead, its drilldown is left unfinished when the campaign ends.
async fn bootstrapped(review: ReviewPolicy, with_lead: bool) -> Fixture {
	let f = fixture_under(review).await;
	advance(&f, &base());
	assert!(f.step(reviewed_bootstrap(with_lead)).await);
	assert_eq!(f.jobs(), [("succeeded".to_owned(), None)]);
	if with_lead {
		cancel_campaign(&f.state.db);
	} else {
		tick(&f);
	}
	assert_eq!(f.scalar("SELECT COUNT(*) FROM review_campaigns WHERE state='active'"), 0);
	f.log.take();
	f
}

fn generation(f: &Fixture, state: &str) -> i64 {
	f.scalar(&format!("SELECT generation_id FROM review_generations WHERE state='{state}'"))
}

fn basis(f: &Fixture) -> String {
	text(f, "SELECT carry_basis FROM review_generations WHERE predecessor_generation_id IS NOT NULL ORDER BY generation_id DESC LIMIT 1").unwrap()
}

/// The successor unit carried from the predecessor unit on `path`.
fn successor_unit(f: &Fixture, path: &str) -> i64 {
	f.scalar(&format!(
		"SELECT s.review_unit_id FROM review_units s JOIN review_units p \
		 ON s.carried_from_review_unit_id=p.review_unit_id \
		 WHERE p.source_refs LIKE '%{path}%'"
	))
}

fn impact_state(f: &Fixture, unit: i64) -> Option<String> {
	text(f, &format!("SELECT impact_state FROM review_units WHERE review_unit_id={unit}"))
}

/// Run one step whose agent must not launch; returns the routes it used.
async fn step_without_agent(f: &Fixture) -> Vec<String> {
	let launched = Arc::new(AtomicBool::new(false));
	let flag = launched.clone();
	assert!(
		f.step(move |_agent| {
			flag.store(true, Ordering::SeqCst);
			async { Ok(()) }
		})
		.await
	);
	assert!(!launched.load(Ordering::SeqCst), "no agent session");
	f.log
		.take()
		.into_iter()
		.map(|(route, status)| {
			assert_eq!(status, 200, "{route}");
			route
		})
		.collect()
}

/// Run one step with `script`, returning what it observed and the routes.
async fn step_with<T, F, Fut>(f: &Fixture, script: F) -> (T, Vec<(String, u16)>)
where
	T: Send + 'static,
	F: Fn(ScriptedAgent) -> Fut + Send + Sync + 'static,
	Fut: Future<Output = anyhow::Result<T>> + Send + 'static,
{
	let observed = Arc::new(Mutex::new(None));
	let seen = observed.clone();
	assert!(
		f.step(move |agent| {
			let (seen, played) = (seen.clone(), script(agent));
			async move {
				*seen.lock().unwrap() = Some(played.await?);
				Ok(())
			}
		})
		.await
	);
	let observed = observed.lock().unwrap().take().expect("script ran");
	(observed, f.log.take())
}

fn classify(key: &str, unit: i64, decision: Value) -> Value {
	let mut arguments = json!({"client_classification_key": key, "review_unit_id": unit});
	for (name, value) in decision.as_object().unwrap() {
		arguments[name] = value.clone();
	}
	arguments
}

fn carry(path: &str) -> Value {
	json!({"decision": "carry", "rationale": "Only a comment changed.",
		"current_refs": [{"path": path}]})
}

fn re_review(path: &str) -> Value {
	json!({"decision": "re_review", "current_refs": [{"path": path}], "reason": "The guard changed."})
}

/// The unit ids an impact lease assigns, from the prompt's job context.
fn assigned(prompt: &str) -> Vec<i64> {
	let mut ids = Vec::new();
	let mut rest = prompt;
	while let Some(start) = rest.find(r#""review_unit_id":"#) {
		rest = &rest[start + r#""review_unit_id":"#.len()..];
		let id: String = rest.chars().take_while(char::is_ascii_digit).collect();
		ids.push(id.parse().unwrap());
	}
	ids.sort();
	ids.dedup();
	ids
}

/// The preparation of a carried successor: pin, upload, seal, no agent.
const CARRIED_PREPARATION: [&str; 3] = ["pin-target", "inventory-batches", "seal-inventory"];

const MAIN_EDITED: &[u8] = b"fn main() { /* edited */ }\n";
const LIB_EDITED: &[u8] = b"pub fn parse(input: &[u8]) -> usize { input.len() } // edited\n";

/// One impact survey whose agent runs `calls` (tool, arguments) and then
/// finalizes; returns the prompt, the impact unit ids it was assigned, each
/// call's result and the routes.
async fn impact(
	f: &Fixture, calls: Vec<(&'static str, Value)>,
) -> (String, Vec<ToolResult>, Vec<(String, u16)>) {
	let ((prompt, results), routes) = step_with(f, move |mut agent| {
		let calls = calls.clone();
		async move {
			let mut results = Vec::new();
			for (tool, arguments) in calls {
				results.push(agent.call(tool, arguments).await?);
			}
			let finalized = agent.call("finalize_survey", finalize("completed")).await?;
			results.push(finalized);
			Ok((agent.prompt.clone(), results))
		}
	})
	.await;
	assert!(prompt.contains(r#""recipe":"impact""#), "an impact survey");
	let mut results = results;
	let finalized = results.pop().unwrap();
	assert!(!finalized.is_error, "finalize: {finalized:?} after {results:?} via {routes:?}");
	(prompt, results, routes)
}

/// A coverage survey that reviews every unit it is assigned; returns the
/// ids it reviewed.
async fn coverage(f: &Fixture, path: &'static str) -> Vec<i64> {
	let (reviewed, routes) = step_with(f, move |mut agent| async move {
		assert!(
			agent.prompt.contains(r#""recipe":"coverage""#),
			"a coverage survey: {}",
			agent.prompt
		);
		let units = assigned(&agent.prompt);
		for unit in &units {
			ok(&agent
				.call(
					"submit_review_unit_result",
					result_on(&format!("c-{unit}"), *unit, path, &[]),
				)
				.await?);
		}
		ok(&agent.call("finalize_survey", finalize("completed")).await?);
		Ok(units)
	})
	.await;
	assert_eq!(
		names(&routes),
		["pin-target", "limits", "review-unit-results", "finalize-survey"],
		"{routes:?}"
	);
	reviewed
}

fn names(calls: &[(String, u16)]) -> Vec<&str> {
	calls
		.iter()
		.map(|(route, status)| {
			assert_eq!(*status, 200, "{calls:?}");
			route.as_str()
		})
		.collect()
}

fn uncovered(f: &Fixture) -> i64 {
	f.scalar(&format!(
		"SELECT COUNT(*) FROM review_units u WHERE u.generation_id={} AND u.status='open' \
		 AND NOT EXISTS (SELECT 1 FROM review_unit_results r WHERE r.review_unit_id=u.review_unit_id AND r.invalidated=0)",
		generation(f, "active")
	))
}

#[tokio::test]
async fn a_small_change_carries_untouched_units_and_classifies_the_touched_one() {
	let f = bootstrapped(carrying(), false).await;
	let predecessor = generation(&f, "active");
	advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	assert_eq!(basis(&f), "carried");
	assert_eq!(
		text(&f, "SELECT predecessor_ancestry FROM review_generations WHERE predecessor_generation_id IS NOT NULL").as_deref(),
		Some("descendant")
	);
	let successor = generation(&f, "active");
	assert_ne!(successor, predecessor, "the successor activates at seal");
	assert_eq!(generation(&f, "retired"), predecessor);
	let (parser, entry) = (successor_unit(&f, "src/lib.rs"), successor_unit(&f, "src/main.rs"));
	assert_eq!(impact_state(&f, parser), None, "the untouched unit is carried");
	assert_eq!(impact_state(&f, entry).as_deref(), Some("pending"));
	assert_eq!(
		f.scalar(&format!("SELECT COUNT(*) FROM review_unit_results WHERE review_unit_id={parser} AND origin_review_unit_id IS NOT NULL AND invalidated=0")),
		1,
		"with its result"
	);
	let (prompt, results, routes) =
		impact(&f, vec![("classify_review_unit", classify("entry", entry, carry("src/main.rs")))])
			.await;
	assert_eq!(assigned(&prompt), [entry]);
	ok(&results[0]);
	assert_eq!(
		names(&routes),
		["pin-target", "limits", "review-unit-classifications", "finalize-survey"]
	);
	assert_eq!(impact_state(&f, entry).as_deref(), Some("carry"));
	assert_eq!(uncovered(&f), 0, "both units are covered");
	assert_eq!(generation(&f, "active"), successor);
}

#[tokio::test]
async fn nothing_touched_activates_at_seal_without_impact_work() {
	let f = bootstrapped(carrying(), false).await;
	let predecessor = generation(&f, "active");
	advance(&f, &with(without(base(), "README.md"), "NOTES.md", README));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	assert_eq!(basis(&f), "carried");
	assert_ne!(generation(&f, "active"), predecessor);
	assert_eq!(
		f.scalar("SELECT COUNT(*) FROM review_units WHERE impact_state IS NOT NULL"),
		0,
		"no unit is touched"
	);
	assert_eq!(
		text(&f, &format!("SELECT disposition FROM generation_inventory WHERE generation_id={} AND source_path='NOTES.md'", generation(&f, "active"))).as_deref(),
		Some("excluded"),
		"the moved entry keeps its disposition"
	);
	assert_eq!(f.scalar("SELECT COUNT(*) FROM jobs WHERE state IN ('queued','leased')"), 0);
	assert_eq!(uncovered(&f), 0);
	tick(&f);
	assert_eq!(f.scalar("SELECT COUNT(*) FROM review_campaigns WHERE state='active'"), 0);
}

#[tokio::test]
async fn a_re_reviewed_unit_is_covered_by_a_coverage_survey() {
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	let entry = successor_unit(&f, "src/main.rs");
	let (_, results, _) = impact(
		&f,
		vec![("classify_review_unit", classify("entry", entry, re_review("src/main.rs")))],
	)
	.await;
	ok(&results[0]);
	assert_eq!(impact_state(&f, entry).as_deref(), Some("re_review"));
	assert_eq!(uncovered(&f), 1);
	assert_eq!(coverage(&f, "src/main.rs").await, [entry]);
	assert_eq!(uncovered(&f), 0);
}

#[tokio::test]
async fn a_retired_unit_leaves_the_successor() {
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	let entry = successor_unit(&f, "src/main.rs");
	let retire = json!({"decision": "retire", "rationale": "The entry point is gone."});
	let (_, results, _) =
		impact(&f, vec![("classify_review_unit", classify("entry", entry, retire))]).await;
	ok(&results[0]);
	assert_eq!(impact_state(&f, entry).as_deref(), Some("retire"));
	assert_eq!(
		text(&f, &format!("SELECT status FROM review_units WHERE review_unit_id={entry}"))
			.as_deref(),
		Some("retired")
	);
	assert_eq!(uncovered(&f), 0);
	assert_eq!(f.scalar("SELECT COUNT(*) FROM jobs WHERE state IN ('queued','leased')"), 0);
}

#[tokio::test]
async fn a_unit_whose_file_was_deleted_cannot_be_carried() {
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &without(base(), "src/main.rs"));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	let entry = successor_unit(&f, "src/main.rs");
	let (prompt, results, routes) = impact(
		&f,
		vec![
			("classify_review_unit", classify("carry", entry, carry("src/main.rs"))),
			("classify_review_unit", classify("again", entry, re_review("src/lib.rs"))),
		],
	)
	.await;
	assert!(prompt.contains(r#""kind":"deleted""#), "the deletion is listed");
	assert!(results[0].is_error, "{:?}", results[0]);
	ok(&results[1]);
	assert!(routes.contains(&("review-unit-classifications".to_owned(), 400)), "{routes:?}");
	assert_eq!(impact_state(&f, entry).as_deref(), Some("re_review"));
}

#[tokio::test]
async fn re_reviewing_a_unit_reviews_its_dependant_again() {
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &with(base(), "src/lib.rs", LIB_EDITED));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	let (parser, entry) = (successor_unit(&f, "src/lib.rs"), successor_unit(&f, "src/main.rs"));
	assert_eq!(impact_state(&f, entry).as_deref(), Some("pending"), "a dependant is touched");
	let (prompt, results, _) = impact(
		&f,
		vec![
			("classify_review_unit", classify("parser", parser, re_review("src/lib.rs"))),
			("classify_review_unit", classify("entry", entry, carry("src/main.rs"))),
		],
	)
	.await;
	assert_eq!(assigned(&prompt), [parser.min(entry), parser.max(entry)]);
	assert!(ok(&results[0]).contains("dependants"), "{}", results[0].text);
	let narrowed = &results[1];
	assert!(narrowed.is_error || narrowed.text.contains("re_review"), "{narrowed:?}");
	assert_eq!(impact_state(&f, entry).as_deref(), Some("re_review"), "the floor holds");
	assert_eq!(uncovered(&f), 2);
}

#[tokio::test]
async fn a_build_file_change_reviews_every_unit_again_without_an_agent() {
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &with(base(), "Cargo.toml", b"[package]\nname = \"fixture\"\n"));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	assert_eq!(basis(&f), "carried");
	let successor = generation(&f, "active");
	assert_eq!(
		f.scalar(&format!("SELECT COUNT(*) FROM review_units WHERE generation_id={successor} AND impact_state='re_review'")),
		2
	);
	assert_eq!(uncovered(&f), 2);
}

#[tokio::test]
async fn a_carried_unit_pulled_back_is_reviewed_again_with_its_dependant() {
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	let (parser, entry) = (successor_unit(&f, "src/lib.rs"), successor_unit(&f, "src/main.rs"));
	let (_, results, routes) = impact(
		&f,
		vec![
			("classify_review_unit", classify("entry", entry, carry("src/main.rs"))),
			("list_carried_review_units", json!({"query": "lib.rs"})),
			(
				"reopen_carried_review_unit",
				json!({"client_reopen_key": "pull", "review_unit_id": parser,
					"reason": "The entry point now calls it differently."}),
			),
		],
	)
	.await;
	ok(&results[0]);
	assert!(ok(&results[1]).contains(&format!("{parser}")), "{}", results[1].text);
	ok(&results[2]);
	assert_eq!(
		names(&routes),
		[
			"pin-target",
			"limits",
			"review-unit-classifications",
			"carried-review-units",
			"carried-review-unit-reopenings",
			"finalize-survey"
		]
	);
	assert_eq!(impact_state(&f, parser).as_deref(), Some("re_review"));
	assert_eq!(
		impact_state(&f, entry).as_deref(),
		Some("re_review"),
		"its declared dependant loses the carry it was classified with"
	);
	assert_eq!(uncovered(&f), 2);
	let mut covered = coverage(&f, "src/lib.rs").await;
	covered.extend(coverage(&f, "src/main.rs").await);
	covered.sort();
	assert_eq!(covered, [parser.min(entry), parser.max(entry)]);
	assert_eq!(uncovered(&f), 0);
}

#[tokio::test]
async fn an_exact_move_rewrites_refs_and_the_unit_is_classified() {
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &with(without(base(), "src/lib.rs"), "src/parse.rs", LIB));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	assert_eq!(basis(&f), "carried");
	let (parser, entry) = (successor_unit(&f, "src/lib.rs"), successor_unit(&f, "src/main.rs"));
	assert!(
		text(&f, &format!("SELECT source_refs FROM review_units WHERE review_unit_id={parser}"))
			.unwrap()
			.contains("src/parse.rs"),
		"the ref names the new path"
	);
	let (prompt, results, _) = impact(
		&f,
		vec![
			("classify_review_unit", classify("parser", parser, carry("src/parse.rs"))),
			("classify_review_unit", classify("entry", entry, carry("src/main.rs"))),
		],
	)
	.await;
	assert!(prompt.contains(r#""kind":"moved""#), "the move is listed");
	ok(&results[0]);
	ok(&results[1]);
	assert_eq!(impact_state(&f, parser).as_deref(), Some("carry"));
	assert_eq!(uncovered(&f), 0);
}

#[tokio::test]
async fn exhausted_impact_work_is_reviewed_again_and_covered() {
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	let entry = successor_unit(&f, "src/main.rs");
	let mut attempts = 0;
	while f.jobs().last().unwrap().0 != "failed" {
		f.make_eligible();
		assert!(
			f.step(|mut agent| async move {
				assert!(agent.prompt.contains(r#""recipe":"impact""#));
				agent.list_tools().await?;
				anyhow::bail!("agent-private-error-sentinel")
			})
			.await
		);
		attempts += 1;
		assert!(attempts < 10, "the impact job exhausts its attempts");
	}
	f.log.take();
	assert_eq!(
		f.scalar("SELECT COUNT(*) FROM jobs WHERE json_extract(recipe,'$.recipe')='impact'"),
		1,
		"no further impact survey past the attempt limit"
	);
	assert_eq!(impact_state(&f, entry).as_deref(), Some("re_review"));
	assert_eq!(
		text(&f, &format!("SELECT status FROM review_units WHERE review_unit_id={entry}"))
			.as_deref(),
		Some("open"),
		"not deferred"
	);
	assert_eq!(coverage(&f, "src/main.rs").await, [entry]);
	assert_eq!(uncovered(&f), 0);
}

/// Run the preparation of a fresh successor, which continues as its
/// bootstrap survey: the agent publishes a profile, proposes one unit and
/// finalizes. Returns the routes.
async fn fresh_successor(f: &Fixture) -> Vec<(String, u16)> {
	let (tools, routes) = step_with(f, |mut agent| async move {
		let tools = agent.list_tools().await?;
		ok(&agent.call("publish_profile", profile()).await?);
		ok(&agent.call("propose_review_unit", unit_on("fresh", "src/lib.rs", &[])).await?);
		ok(&agent.call("finalize_survey", finalize("completed")).await?);
		Ok(tools)
	})
	.await;
	assert!(tools.contains(&"publish_profile".to_owned()), "a bootstrap catalog: {tools:?}");
	assert_eq!(
		names(&routes),
		[
			"pin-target",
			"inventory-batches",
			"seal-inventory",
			"limits",
			"publish-profile",
			"review-units",
			"finalize-survey"
		]
	);
	routes
}

/// The successor was built afresh: active, its predecessor retired, a new
/// profile version and no unit carried.
fn assert_fresh(f: &Fixture, predecessor: i64, expected: &str) {
	assert_eq!(basis(f), expected);
	let successor = generation(f, "active");
	assert_ne!(successor, predecessor);
	assert_eq!(generation(f, "retired"), predecessor);
	assert_eq!(
		f.scalar(&format!("SELECT COUNT(*) FROM review_units WHERE generation_id={successor} AND carried_from_review_unit_id IS NULL")),
		1,
		"only the fresh unit"
	);
	assert_eq!(
		f.scalar(&format!("SELECT COUNT(*) FROM review_units WHERE generation_id={successor}")),
		1,
		"no unit carried"
	);
	assert_eq!(
		f.scalar(&format!(
			"SELECT profile_version FROM review_generations WHERE generation_id={successor}"
		)),
		f.scalar(&format!(
			"SELECT profile_version FROM review_generations WHERE generation_id={predecessor}"
		)) + 1,
		"a new profile"
	);
}

/// Every open lead of the predecessor is re-created in the successor,
/// flagged for revalidation.
fn assert_leads_flagged(f: &Fixture) {
	let successor = generation(f, "active");
	assert_eq!(
		f.scalar(&format!("SELECT COUNT(*) FROM leads WHERE generation_id={successor} AND carried_from_lead_id IS NOT NULL AND needs_revalidation=1 AND status!='closed'")),
		1,
		"the open lead is carried, flagged"
	);
}

#[tokio::test]
async fn a_history_that_does_not_descend_or_is_unknown_is_reviewed_afresh() {
	for cloned_anew in [false, true] {
		let f = bootstrapped(carrying(), true).await;
		let predecessor = generation(&f, "active");
		force_push(&f, &with(base(), "src/main.rs", MAIN_EDITED));
		if cloned_anew {
			// A new clone of the rewritten branch lacks the predecessor commit.
			for entry in std::fs::read_dir(f.cache.path()).unwrap() {
				let path = entry.unwrap().path();
				if path.is_dir() {
					std::fs::remove_dir_all(path).unwrap();
				} else {
					std::fs::remove_file(path).unwrap();
				}
			}
		}
		open_next(&f, false);
		fresh_successor(&f).await;
		assert_eq!(
			text(&f, "SELECT predecessor_ancestry FROM review_generations WHERE predecessor_generation_id IS NOT NULL").as_deref(),
			Some(if cloned_anew { "unknown" } else { "not_descendant" })
		);
		assert_fresh(&f, predecessor, "fresh_ancestry");
		assert_leads_flagged(&f);
	}
}

#[tokio::test]
async fn a_changed_security_model_is_reviewed_afresh() {
	let f = bootstrapped(carrying(), true).await;
	let predecessor = generation(&f, "active");
	advance(&f, &with(base(), "SECURITY.md", b"Report issues privately.\n"));
	open_next(&f, false);
	fresh_successor(&f).await;
	assert_fresh(&f, predecessor, "fresh_security_model");
	assert_leads_flagged(&f);
}

#[tokio::test]
async fn a_change_over_the_limit_is_reviewed_afresh() {
	let f = bootstrapped(policy(), true).await;
	let predecessor = generation(&f, "active");
	advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
	open_next(&f, false);
	fresh_successor(&f).await;
	assert_fresh(&f, predecessor, "fresh_limit");
	assert_leads_flagged(&f);
}

/// A first generation with one finding promoted and one lead left open; the
/// campaign was cancelled with the finding's verification pending.
async fn with_finding(review: ReviewPolicy) -> Fixture {
	let f = fixture_under(review).await;
	assert!(f.step(common::phase_promotion::bootstrap(&["parse length", "second anchor"])).await);
	let (_, result) = common::phase_promotion::finalize_once(&f, promote("parse length")).await;
	sealed(&result);
	assert_eq!(f.scalar("SELECT COUNT(*) FROM findings"), 1);
	cancel_campaign(&f.state.db);
	assert_eq!(f.scalar("SELECT COUNT(*) FROM leads WHERE status!='closed'"), 1);
	f.log.take();
	f
}

#[tokio::test]
async fn a_fresh_review_on_request_or_when_due_carries_no_leads_and_keeps_findings() {
	for requested in [true, false] {
		let f = with_finding(carrying()).await;
		let predecessor = generation(&f, "active");
		f.offline
			.external_corruption(|conn| {
				conn.execute("UPDATE registered_repos SET last_fresh_review_at=1", [])?;
				Ok(())
			})
			.unwrap();
		if requested {
			f.offline
				.external_corruption(|conn| {
					conn.execute(
						"UPDATE registered_repos SET fresh_review_interval_seconds=?1",
						[i64::MAX / 2],
					)?;
					Ok(())
				})
				.unwrap();
		}
		open_next(&f, requested);
		fresh_successor(&f).await;
		assert_eq!(
			basis(&f),
			if requested { "fresh_requested" } else { "fresh_interval" },
			"requested {requested}"
		);
		let successor = generation(&f, "active");
		assert_ne!(successor, predecessor);
		assert_eq!(
			f.scalar(&format!("SELECT COUNT(*) FROM leads WHERE generation_id={successor}")),
			0,
			"no lead is carried"
		);
		assert_eq!(f.scalar("SELECT COUNT(*) FROM findings"), 1, "the finding stays");
		assert!(
			f.scalar("SELECT last_fresh_review_at FROM registered_repos") > 1,
			"the fresh review is recorded"
		);
	}
}

fn reject_at(path: &str) -> Value {
	json!({"disposition": "reject", "counterargument": {"argument": "The length is only read.",
		"source_refs": [{"path": path}]}})
}

fn revalidated(mut arguments: Value, path: &str) -> Value {
	arguments["revalidation"] = json!({"current_source_refs": [{"path": path}],
		"rationale": "Re-read the parser on this checkout."});
	arguments
}

#[tokio::test]
async fn a_carried_lead_whose_file_moved_is_revalidated_then_sealed() {
	let f = bootstrapped(carrying(), true).await;
	advance(&f, &with(without(base(), "src/lib.rs"), "src/parse.rs", LIB));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	assert_eq!(basis(&f), "carried");
	let successor = generation(&f, "active");
	let lead = f.scalar(&format!(
		"SELECT lead_id FROM leads WHERE generation_id={successor} AND carried_from_lead_id IS NOT NULL AND needs_revalidation=1 AND status='open'"
	));
	let (parser, entry) = (successor_unit(&f, "src/lib.rs"), successor_unit(&f, "src/main.rs"));
	let drilled = Arc::new(Mutex::new(None));
	let mut kinds = Vec::new();
	for _ in 0..2 {
		let seen = drilled.clone();
		let (kind, routes) = step_with(&f, move |mut agent| {
			let seen = seen.clone();
			async move {
				if agent.prompt.contains(r#""recipe":"impact""#) {
					for (key, unit, path) in
						[("parser", parser, "src/parse.rs"), ("entry", entry, "src/main.rs")]
					{
						ok(&agent
							.call("classify_review_unit", classify(key, unit, carry(path)))
							.await?);
					}
					ok(&agent.call("finalize_survey", finalize("completed")).await?);
					return Ok("impact");
				}
				let refused = agent.call("finalize_drilldown", reject_at("src/parse.rs")).await?;
				let accepted = agent
					.call(
						"finalize_drilldown",
						revalidated(reject_at("src/parse.rs"), "src/parse.rs"),
					)
					.await?;
				*seen.lock().unwrap() = Some((agent.prompt.clone(), refused, accepted));
				Ok("drilldown")
			}
		})
		.await;
		kinds.push((kind, routes));
	}
	let (prompt, refused, accepted) = drilled.lock().unwrap().take().expect("a drilldown ran");
	assert!(prompt.contains(&format!(r#""lead_id":{lead}"#)), "the carried lead is drilled down");
	assert!(refused.is_error && refused.text.contains("revalidation required"), "{}", refused.text);
	sealed(&accepted);
	let (_, routes) = kinds.iter().find(|(kind, _)| *kind == "drilldown").unwrap();
	assert_eq!(
		routes.iter().map(|(route, status)| (route.as_str(), *status)).collect::<Vec<_>>(),
		[
			("pin-target", 200),
			("limits", 200),
			("finalize-drilldown", 409),
			("finalize-drilldown", 200)
		]
	);
	assert_eq!(
		text(&f, &format!("SELECT disposition FROM leads WHERE lead_id={lead}")).as_deref(),
		Some("rejected")
	);
	assert_eq!(
		text(&f, &format!("SELECT status FROM leads WHERE lead_id={lead}")).as_deref(),
		Some("closed")
	);
}

fn verified_at(path: &str) -> Value {
	json!({"verdict": "verified", "e2e_rationale": "A library contract violation.",
		"evidence": {"l2_argument": {"attacker_source": "The request body length.",
			"control": "None before the sink.", "sink": "The allocation in parse.",
			"reachable_path": "main calls parse with the raw body.",
			"trust_boundary": "Network to process memory."},
		"material_locations": [{"role": "sink", "file": path, "line_start": 1}],
		"counterevidence": "No length check on the path.",
		"assumptions_gaps": "Default configuration.", "confidence": "high"}})
}

/// The successor's campaign leases the rebound verification once its
/// survey work is done: with a single worker the verify lease ranks behind
/// survey work by the anti-affinity to the drilldown that promoted the
/// finding, so the order against other workers is pinned by the route suite.
#[tokio::test]
async fn a_verification_blocked_on_a_successor_resumes_in_its_campaign() {
	let f = fixture_under(carrying()).await;
	advance(&f, &base());
	assert!(f.step(reviewed_bootstrap(true)).await);
	let (_, result) = common::phase_promotion::finalize_once(&f, promote("parse length")).await;
	sealed(&result);
	cancel_campaign(&f.state.db);
	f.log.take();
	f.offline
		.external_corruption(|conn| {
			conn.execute(
				"UPDATE finding_verification_intents SET state='blocked',block_reason='requires_successor'",
				[],
			)?;
			Ok(())
		})
		.unwrap();
	advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	let successor = generation(&f, "active");
	assert_eq!(
		f.scalar(&format!("SELECT COUNT(*) FROM finding_verification_intents WHERE state='pending' AND block_reason IS NULL AND generation_id={successor} AND admission_campaign_id=2")),
		1,
		"rebound to the successor and its campaign"
	);
	let entry = successor_unit(&f, "src/main.rs");
	impact(&f, vec![("classify_review_unit", classify("entry", entry, re_review("src/main.rs")))])
		.await;
	assert_eq!(coverage(&f, "src/main.rs").await, [entry]);
	let observed = Arc::new(Mutex::new(None));
	let seen = observed.clone();
	assert!(
		f.verify_step(move |mut agent| {
			let seen = seen.clone();
			async move {
				let refused =
					agent.call("finalize_verification", verified_at("src/lib.rs")).await?;
				let mut again = verified_at("src/lib.rs");
				again["revalidation"] = json!({"current_source_refs": [{"path": "src/lib.rs"}],
					"rationale": "Re-read the parser on this checkout."});
				let accepted = agent.call("finalize_verification", again).await?;
				*seen.lock().unwrap() = Some((refused, accepted));
				Ok(())
			}
		})
		.await
	);
	let (refused, accepted) = observed.lock().unwrap().take().expect("a verification ran");
	assert!(refused.is_error && refused.text.contains("revalidation"), "{}", refused.text);
	assert!(ok(&accepted).starts_with("verification finalized as verified"), "{}", accepted.text);
	let calls = f.log.take();
	assert_eq!(
		calls.iter().map(|(route, status)| (route.as_str(), *status)).collect::<Vec<_>>(),
		[
			("pin-target", 200),
			("limits", 200),
			("finalize-verification", 409),
			("finalize-verification", 200)
		]
	);
	assert_eq!(
		f.scalar(
			"SELECT COUNT(*) FROM jobs WHERE kind='verify' AND campaign_id=2 AND state='succeeded'"
		),
		1
	);
	assert_eq!(
		f.scalar("SELECT COUNT(*) FROM finding_verification_intents WHERE state='complete'"),
		1
	);
}

#[tokio::test]
async fn an_explicit_request_during_a_successor_campaign_follows_once_with_nothing_to_do() {
	use loupe_storage::campaigns::Trigger;
	let f = bootstrapped(carrying(), false).await;
	advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
	open_next(&f, false);
	assert_eq!(step_without_agent(&f).await, CARRIED_PREPARATION);
	assert!(matches!(
		open(&f, Trigger::Manual, false),
		campaign::Opened::Coalesced { campaign_id: 2 }
	));
	assert!(!matches!(open(&f, Trigger::Scheduled, false), campaign::Opened::Coalesced { .. }));
	let entry = successor_unit(&f, "src/main.rs");
	let (_, results, _) =
		impact(&f, vec![("classify_review_unit", classify("entry", entry, carry("src/main.rs")))])
			.await;
	ok(&results[0]);
	tick(&f);
	tick(&f);
	assert_eq!(f.scalar("SELECT COUNT(*) FROM review_campaigns"), 3, "one follow-up");
	assert_eq!(
		f.scalar("SELECT COUNT(*) FROM review_campaigns WHERE campaign_id=3 AND continuation_of_campaign_id=2"),
		1
	);
	assert_eq!(step_without_agent(&f).await, ["pin-target"]);
	assert_eq!(
		text(&f, "SELECT terminal_reason FROM review_campaigns WHERE campaign_id=3").as_deref(),
		Some("nothing_to_do")
	);
	tick(&f);
	assert_eq!(f.scalar("SELECT COUNT(*) FROM review_campaigns"), 3, "nothing else opens");
}

fn cancel(f: &Fixture, campaign: i64) {
	common::with_repo(&f.state.db, 1, |scope| {
		campaign::cancel(scope, campaign, &common::marked::operator::text("operator stop"), now())
	})
	.unwrap();
}

#[tokio::test]
async fn a_successor_cut_off_mid_build_is_resumed_on_its_commit_or_abandoned() {
	for same_commit in [true, false] {
		let f = bootstrapped(carrying(), false).await;
		advance(&f, &with(base(), "src/main.rs", MAIN_EDITED));
		open_next(&f, false);
		*f.log.drop_responses.lock().unwrap() = Some("inventory-batches");
		assert!(f.step(|_agent| async { anyhow::bail!("no agent expected") }).await);
		*f.log.drop_responses.lock().unwrap() = None;
		f.log.take();
		let building = generation(&f, "building");
		cancel(&f, 2);
		if !same_commit {
			advance(&f, &with(base(), "src/main.rs", b"fn main() { /* again */ }\n"));
		}
		open_next(&f, false);
		let routes = step_without_agent(&f).await;
		assert_eq!(routes, CARRIED_PREPARATION, "same commit {same_commit}");
		let active = generation(&f, "active");
		if same_commit {
			assert_eq!(active, building, "the half-built successor is resumed");
		} else {
			assert_ne!(active, building);
			assert_eq!(
				text(&f, &format!("SELECT retired_reason FROM review_generations WHERE generation_id={building}")).as_deref(),
				Some("abandoned successor")
			);
		}
		assert_eq!(basis(&f), "carried");
	}
}
