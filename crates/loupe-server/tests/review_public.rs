//! B4 acceptance starts only campaigns directly. Every phase lease, child,
//! assignment and piece of accepted evidence uses the authenticated router.
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use loupe_core::inventory_manifest::{ManifestEntry, ManifestHasher};
use loupe_proto::{JobCapability, JOB_CAPABILITY_HEADER, PROTOCOL_VERSION_HEADER};
use loupe_server::review::campaign;
use loupe_server::review::policy::ReviewPolicy;
use loupe_server::{router, AppState, PeerCert};
use loupe_storage::registry;
use loupe_tls::Ca;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use tower::Service;

mod common;

// Independent wire observations: no source-labelled production value is constructed.
#[derive(serde::Deserialize)]
struct LeaseEnvelope {
	job_id: i64,
	job_capability: JobCapability,
	payload: Value,
	github_pat: Option<Value>,
}

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Fixture {
	state: AppState,
	offline: common::offline::OfflineDatabase,
	peers: Vec<PeerCert>,
	campaign: i64,
}

fn now() -> i64 {
	SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn fixture(mut offline: common::offline::OfflineDatabase, policy: ReviewPolicy) -> Fixture {
	let db = offline.open();
	let ca = Arc::new(Ca::new("public-review").unwrap());
	let peers: Vec<_> = (0..3)
		.map(|i| {
			let bundle = ca.mint_client(&format!("worker-{i}")).unwrap();
			PeerCert(
				CertificateDer::pem_slice_iter(bundle.cert_pem.as_bytes()).next().unwrap().unwrap(),
			)
		})
		.collect();
	assert_eq!(common::register_repo(&db, &common::new_repo(), None), 1);
	for (i, peer) in peers.iter().enumerate() {
		registry::register_worker(
			&db,
			&common::marked::operator_ingress(),
			&common::marked::operator::text(&format!("worker-{i}")),
			&loupe_tls::cert_fingerprint(peer.0.as_ref()),
			now(),
		)
		.unwrap();
	}
	let campaign = common::with_repo(&db, 1, |scope| {
		let reference = common::marked::operator::text("main");
		let campaign::Opened::Created { campaign_id, .. } = campaign::open(
			scope,
			&campaign::OpenCampaign {
				trigger: loupe_storage::campaigns::Trigger::Manual,
				requested_ref: campaign::RequestedRef::Branch(&reference),
				base_sha: None,
				kind_hint: campaign::KindHint::Incremental,
				fresh: false,
			},
			&policy,
			now(),
		)?
		else {
			panic!("new campaign")
		};
		Ok(campaign_id)
	})
	.unwrap();
	let state =
		AppState::new(db, ca, Arc::new(loupe_server::reporters::GithubReporter::new().unwrap()))
			.with_review_policy(policy)
			.unwrap();
	Fixture { state, offline, peers, campaign }
}

fn memory(policy: ReviewPolicy) -> Fixture {
	fixture(common::offline::OfflineDatabase::new(), policy)
}

async fn call(
	f: &Fixture, worker: usize, route: &str, token: Option<&str>, body: Value,
) -> (StatusCode, Value) {
	let mut req = Request::post(route)
		.header(PROTOCOL_VERSION_HEADER, "4")
		.header("content-type", "application/json");
	if let Some(token) = token {
		req = req.header(JOB_CAPABILITY_HEADER, token);
	}
	let mut req = req.body(Body::from(body.to_string())).unwrap();
	req.extensions_mut().insert(f.peers[worker].clone());
	let response = router(f.state.clone()).call(req).await.unwrap();
	let status = response.status();
	let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
	common::admit_phase_response(route, status, &bytes);
	let body = serde_json::from_slice(&bytes)
		.unwrap_or_else(|_| json!({"raw":String::from_utf8_lossy(&bytes)}));
	(status, body)
}

async fn claim(
	f: &Fixture, worker: usize, capabilities: &[&str], review: &[&str],
) -> Option<LeaseEnvelope> {
	let (status, body) = call(f, worker, "/v1/jobs/lease", None,
		json!({"protocol_version":4,"capabilities":capabilities,"review_capabilities":review,"wait_seconds":0})).await;
	assert_eq!(status, StatusCode::OK, "claim: {body}");
	match body["kind"].as_str().unwrap() {
		"empty" => None,
		"lease" => {
			let envelope: LeaseEnvelope = serde_json::from_value(body).unwrap();
			assert!(
				envelope.github_pat.is_none(),
				"reporting credentials never travel with leases"
			);
			Some(envelope)
		},
		other => panic!("unexpected lease response {other}"),
	}
}

async fn phase(f: &Fixture, worker: usize, capability: &str) -> LeaseEnvelope {
	let lease = claim(f, worker, &[], &[capability])
		.await
		.expect("advertised supported phase must be publicly claimable");
	let expected = match capability {
		"review:survey:v1" => "review_survey",
		"review:drilldown:v1" => "review_drilldown",
		"review:verify:v1" => "review_verify",
		_ => panic!("test must request a known phase"),
	};
	assert_eq!(lease.payload["kind"], expected);
	lease
}

async fn post(
	f: &Fixture, worker: usize, lease: &LeaseEnvelope, route: &str, payload: Value,
) -> Value {
	let (status, body) = call(
		f,
		worker,
		&format!("/v1/jobs/{}/{route}", lease.job_id),
		Some(lease.job_capability.expose_secret()),
		payload,
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{route}: {body}");
	body
}

async fn pin(f: &Fixture, worker: usize, lease: &LeaseEnvelope) -> Value {
	post(
		f,
		worker,
		lease,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":SHA,"baseline_ancestry":"none"}),
	)
	.await
}

async fn bootstrap(f: &Fixture) -> LeaseEnvelope {
	assert!(
		claim(f, 2, &["verify:llm-review", "review:survey:v1"], &[]).await.is_none(),
		"legacy tags must not advertise review phases"
	);
	bootstrap_files(f, &[("7a2e7273", SHA)]).await
}

/// Uploads `(raw path hex, object id)` entries, in manifest order, at `commit`.
async fn upload(
	f: &Fixture, worker: usize, lease: &LeaseEnvelope, commit: &str, files: &[(&str, &str)],
) {
	let mut hash = ManifestHasher::new(commit, files.len() as u64).unwrap();
	for (path, object) in files {
		let entry = ManifestEntry::from_encoded(
			&common::marked::repo::identifier::<loupe_proto::review_api::RawPathHexPolicy>(path),
			0o100644,
			&common::marked::repo::identifier::<loupe_core::review_metadata::CommitPolicy>(object),
		)
		.unwrap();
		hash.push(&entry).unwrap();
	}
	let digest: String = hash.finish().unwrap().iter().map(|byte| format!("{byte:02x}")).collect();
	let entries: Vec<Value> = files
		.iter()
		.map(|(path, object)| json!({"raw_path_hex":path,"git_mode":0o100644,"object_id":object}))
		.collect();
	post(
		f,
		worker,
		lease,
		"inventory-batches",
		json!({"protocol_version":4,"format_version":1,
		"expected_entry_count":files.len(),"expected_digest":digest,"start_position":0,
		"entries":entries}),
	)
	.await;
}

async fn bootstrap_files(f: &Fixture, files: &[(&str, &str)]) -> LeaseEnvelope {
	let lease = phase(f, 0, "review:survey:v1").await;
	pin(f, 0, &lease).await;
	upload(f, 0, &lease, SHA, files).await;
	post(f, 0, &lease, "seal-inventory", json!({"protocol_version":4})).await;
	post(
		f,
		0,
		&lease,
		"publish-profile",
		json!({"protocol_version":4,"profile":{"scope":"public acceptance"}}),
	)
	.await;
	lease
}

async fn unit(f: &Fixture, lease: &LeaseEnvelope, key: &str) -> i64 {
	post(
		f,
		0,
		lease,
		"review-units",
		json!({"protocol_version":4,"client_review_unit_key":key,
		"title":"Request boundary","objective":"Trace the boundary","priority_band":"normal",
		"source_refs":[{"path":"z.rs"}],"depends_on_review_unit_ids":[],
		"closure_criteria":"Account for callers"}),
	)
	.await["review_unit_id"]
		.as_i64()
		.unwrap()
}

fn result(key: &str, unit: i64, epoch: i64, leads: &[i64]) -> Value {
	json!({"protocol_version":4,"client_result_key":key,"result":{"format":"loupe.unit_result",
		"version":1,"review_unit_id":unit,"assignment_epoch":epoch,
		"disposition":if leads.is_empty(){"no_lead_found"}else{"lead_created"},
		"inspected_refs":[{"path":"z.rs"}],"created_lead_ids":leads,
		"counterevidence":"Reviewed guard","proof_gaps":"No remaining source gap"}})
}

async fn lead(
	f: &Fixture, lease: &LeaseEnvelope, key: &str, urgent: bool, unit: Option<i64>,
) -> i64 {
	let mut evidence = json!({"format":"loupe.lead_evidence","version":1,
		"identity_family":"allocation","identity_anchor":key,"hypothesis":"Length reaches allocation",
		"source_refs":[{"path":"z.rs"}],"next_proof_step":"Inspect callers",
		"counterevidence":"No dominating check","proof_gaps":"Independent verification needed"});
	if urgent {
		evidence["invariant_or_boundary"] = json!("network to process memory");
		evidence["priority_proposal"] = json!({"impact":"critical","access":"remote","reachability":"traced",
			"boundary_refs":[{"path":"z.rs"}],"rationale":"Reachable unbounded allocation"});
	}
	if let Some(unit) = unit {
		evidence["review_unit_id"] = json!(unit);
		evidence["assignment_epoch"] = json!(0);
	}
	post(
		f,
		0,
		lease,
		"leads",
		json!({"protocol_version":4,"client_lead_key":key,"evidence":evidence}),
	)
	.await["lead_id"]
		.as_i64()
		.unwrap()
}

fn terminal_survey() -> Value {
	json!({"protocol_version":4,"payload":{"version":1,"terminal_reason":"completed",
		"security_model_notes":"Public source boundary"}})
}

fn evidence() -> Value {
	json!({"version":1,"l2_argument":{"attacker_source":"remote request","control":"request length",
		"sink":"allocator","reachable_path":"handler to allocator","trust_boundary":"network to memory"},
		"material_locations":[{"role":"entry_point","file":"z.rs","line_start":3},
			{"role":"sink","file":"z.rs","line_start":12}],
		"counterevidence":"caller check absent","assumptions_gaps":"source inspection only","confidence":"high"})
}

fn promotion() -> Value {
	json!({"protocol_version":4,"payload":{"version":1,"disposition":"promote","promotion":{
		"version":1,"severity":"high","title":"Untrusted allocation control",
		"description":"The remote request controls allocation","identity_family":"allocation",
		"identity_anchor":"allocator","evidence":evidence()}}})
}

fn scalar(f: &Fixture, sql: &str) -> i64 {
	f.offline.external_corruption(|conn| Ok(conn.query_row(sql, [], |row| row.get(0))?)).unwrap()
}

fn open_next(f: &Fixture) {
	common::with_repo(&f.state.db, 1, |scope| {
		let reference = common::marked::operator::text("main");
		let base = common::marked::operator::text(SHA);
		assert!(matches!(
			campaign::open(
				scope,
				&campaign::OpenCampaign {
					trigger: loupe_storage::campaigns::Trigger::Manual,
					requested_ref: campaign::RequestedRef::Branch(&reference),
					base_sha: Some(&base),
					kind_hint: campaign::KindHint::Incremental,
					fresh: false,
				},
				&f.state.review_policy,
				now(),
			)?,
			campaign::Opened::Created { .. }
		));
		Ok(())
	})
	.unwrap();
}

#[tokio::test]
async fn public_incremental_pin_initializes_empty_batch_and_prepares_a_successor() {
	let f = memory(ReviewPolicy::default());
	let mut maintenance = campaign::Maintenance::default();
	let survey = bootstrap(&f).await;
	post(&f, 0, &survey, "finalize-survey", terminal_survey()).await;
	campaign::tick(&f.state.db, now(), &mut maintenance).unwrap();
	open_next(&f);
	let incremental = phase(&f, 1, "review:survey:v1").await;
	assert_eq!(
		serde_json::to_value(&incremental.payload).unwrap()["context"]["recipe"],
		"resolve_target"
	);
	let scope = pin(&f, 1, &incremental).await;
	assert_eq!(scope["assignments"], json!([]));
	assert_eq!(scope["profile"]["profile"]["scope"], "public acceptance");
	assert_eq!(
		pin(&f, 1, &incremental).await,
		scope,
		"pin retry cannot refill an empty initialized batch"
	);
	post(&f, 1, &incremental, "finalize-survey", terminal_survey()).await;
	campaign::tick(&f.state.db, now(), &mut maintenance).unwrap();
	open_next(&f);
	let preparation = phase(&f, 2, "review:survey:v1").await;
	let input = json!({"protocol_version":4,"commit_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","baseline_ancestry":"none"});
	let lease = serde_json::to_value(&preparation.payload).unwrap();
	assert_eq!(lease["context"]["recipe"], "resolve_target");
	assert_eq!(lease["context"]["baseline"]["commit_sha"], scope["generation"]["commit_sha"]);
	let held = post(&f, 2, &preparation, "pin-target", input.clone()).await;
	assert_eq!(held["outcome"], "prepared");
	assert_eq!(held["successor"]["mode"], "upload");
	assert_eq!(held["successor"]["predecessor"], scope["generation"]);
	assert_eq!(post(&f, 2, &preparation, "pin-target", input).await, held);
	assert_eq!(
		call(
			&f,
			2,
			&format!("/v1/jobs/{}/publish-profile", preparation.job_id),
			Some(preparation.job_capability.expose_secret()),
			json!({"protocol_version":4,"profile":{}})
		)
		.await
		.0,
		StatusCode::CONFLICT,
		"a successor publishes no profile before its inventory is sealed"
	);
	assert!(claim(&f, 0, &[], &["review:survey:v1", "review:drilldown:v1", "review:verify:v1"])
		.await
		.is_none());
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM jobs"), 3);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_generations WHERE state='active'"), 1);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_generations WHERE state='building' AND predecessor_generation_id IS NOT NULL"), 1);
	f.offline
		.external_corruption(|conn| {
			conn.execute("UPDATE jobs SET state='queued',worker_id=NULL,lease_expires_at=NULL,job_capability_hash=NULL WHERE id=?1", [preparation.job_id])?;
			Ok(())
		})
		.unwrap();
	let retry = phase(&f, 2, "review:survey:v1").await;
	assert_eq!(retry.job_id, preparation.job_id, "the preparation is retried");
	let lease = serde_json::to_value(&retry.payload).unwrap();
	assert_eq!(lease["context"]["recipe"], "resolve_target");
	assert_eq!(lease["context"]["target"]["kind"], "pinned", "{lease}");
	assert_eq!(lease["context"]["target"]["generation"], held["generation"]);
	assert_eq!(lease["context"]["baseline"], scope["generation"]);
}

#[tokio::test]
async fn public_flow_creates_children_only_on_claim_and_retains_canonical_replay_after_restart() {
	let f = memory(ReviewPolicy::default());
	let survey = bootstrap(&f).await;
	let pending_unit = unit(&f, &survey, "remaining-boundary").await;
	let unit = unit(&f, &survey, "boundary").await;
	let lead = lead(&f, &survey, "allocator", true, Some(unit)).await;
	post(&f, 0, &survey, "review-unit-results", result("source", unit, 0, &[lead])).await;
	post(
		&f,
		0,
		&survey,
		"inventory-dispositions",
		json!({"protocol_version":4,
		"client_inventory_disposition_key":"map","source_path":"z.rs","expected_revision":0,
		"disposition":"mapped","mappings":[{"review_unit_id":unit,"assignment_epoch":0}]}),
	)
	.await;
	assert_eq!(
		scalar(&f, "SELECT COUNT(*) FROM jobs"),
		1,
		"checkpoint creates intent, not a child job"
	);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM job_admission_charges"), 1);
	let drilldown = phase(&f, 1, "review:drilldown:v1").await;
	assert_eq!(serde_json::to_value(&drilldown.payload).unwrap()["lead"]["lead_id"], lead);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM jobs"), 2);
	pin(&f, 1, &drilldown).await;
	let survey_reply = post(&f, 0, &survey, "finalize-survey", terminal_survey()).await;
	assert_eq!(survey_reply["receipt"]["summary"]["missing_results"], 1);
	assert_eq!(
		survey_reply["receipt"]["summary"]["coverage"], "partial",
		"B8 corroboration remains pending"
	);
	let coverage = phase(&f, 0, "review:survey:v1").await;
	let scope = pin(&f, 0, &coverage).await;
	let assignments = scope["assignments"].as_array().unwrap();
	assert_eq!(assignments.len(), 1);
	assert_eq!(assignments[0]["review_unit_id"], pending_unit);
	post(
		&f,
		0,
		&coverage,
		"review-unit-results",
		result(
			"remaining",
			pending_unit,
			assignments[0]["assignment_epoch"].as_i64().unwrap(),
			&[],
		),
	)
	.await;
	let covered = post(&f, 0, &coverage, "finalize-survey", terminal_survey()).await;
	assert_eq!(covered["receipt"]["summary"]["missing_results"], 0);
	let promoted = post(&f, 1, &drilldown, "finalize-drilldown", promotion()).await;
	let finding = promoted["receipt"]["summary"]["promoted_finding_id"].as_i64().unwrap();
	assert_eq!(
		scalar(&f, "SELECT COUNT(*) FROM jobs"),
		3,
		"promotion creates a mandatory pending intent"
	);
	assert_eq!(
		scalar(&f, "SELECT verification_required FROM findings"),
		1,
		"legacy opt-out cannot drop canonical verification"
	);
	assert!(claim(&f, 2, &["verify:llm-review"], &[]).await.is_none());
	let verify = phase(&f, 2, "review:verify:v1").await;
	pin(&f, 2, &verify).await;
	let mut independent = evidence();
	independent["l2_argument"]["reachable_path"] =
		json!("Independent tracing confirms the remote caller reaches allocation");
	let input = json!({"protocol_version":4,"payload":{"version":1,"verdict":"verified",
		"established_rung":"L2","e2e_applicability":"not_applicable","e2e_rationale":"Source-only review",
		"evidence":independent,"notes":"Independent verifier"}});
	let verified = post(&f, 2, &verify, "finalize-verification", input.clone()).await;
	assert_eq!(verified["receipt"]["summary"]["finding_id"], finding);
	assert_eq!(verified["receipt"]["summary"]["finding_state"], "confirmed");
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM job_admission_charges"), 4);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM job_terminal_receipts"), 4);
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_campaigns WHERE state='active'"), 0);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_generations WHERE coverage='complete'"), 0);
	let Fixture { state, mut offline, peers, campaign } = f;
	let original_handle = Arc::downgrade(&state.db);
	drop(state);
	offline.edit(|_| Ok(()));
	assert!(
		original_handle.upgrade().is_none(),
		"restart must release the original database owner"
	);
	let state = AppState::new(
		offline.open(),
		Arc::new(Ca::new("restarted").unwrap()),
		Arc::new(loupe_server::reporters::GithubReporter::new().unwrap()),
	);
	let f = Fixture { state, offline, peers, campaign };
	assert_eq!(post(&f, 2, &verify, "finalize-verification", input).await, verified);
	assert_eq!(post(&f, 1, &drilldown, "finalize-drilldown", promotion()).await, promoted);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM finding_verifications"), 1);
	assert!(claim(&f, 2, &[], &["review:verify:v1"]).await.is_none());
}

#[tokio::test]
async fn public_concurrent_survey_claims_have_disjoint_batches_and_enforce_ownership() {
	let f = memory(ReviewPolicy {
		survey_units_per_job: 2,
		active_surveys_per_repo: 2,
		..ReviewPolicy::default()
	});
	let survey = bootstrap(&f).await;
	for i in 0..6 {
		unit(&f, &survey, &format!("unit-{i}")).await;
	}
	post(&f, 0, &survey, "finalize-survey", terminal_survey()).await;
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM jobs"), 1);
	let (left, right) =
		tokio::join!(phase(&f, 0, "review:survey:v1"), phase(&f, 1, "review:survey:v1"));
	let a = pin(&f, 0, &left).await;
	let b = pin(&f, 1, &right).await;
	let a = a["assignments"].as_array().unwrap();
	let b = b["assignments"].as_array().unwrap();
	assert_eq!((a.len(), b.len()), (2, 2));
	assert!(a.iter().all(|a| b.iter().all(|b| a["review_unit_id"] != b["review_unit_id"])));
	let foreign = result(
		"foreign",
		b[0]["review_unit_id"].as_i64().unwrap(),
		b[0]["assignment_epoch"].as_i64().unwrap(),
		&[],
	);
	assert_eq!(
		call(
			&f,
			0,
			&format!("/v1/jobs/{}/review-unit-results", left.job_id),
			Some(left.job_capability.expose_secret()),
			foreign
		)
		.await
		.0,
		StatusCode::FORBIDDEN
	);
	assert!(claim(&f, 2, &[], &["review:survey:v1"]).await.is_none(), "live phase concurrency cap");
	for (worker, lease, assignments) in [(0, &left, a), (1, &right, b)] {
		for item in assignments {
			let unit = item["review_unit_id"].as_i64().unwrap();
			post(
				&f,
				worker,
				lease,
				"review-unit-results",
				result(
					&format!("result-{unit}"),
					unit,
					item["assignment_epoch"].as_i64().unwrap(),
					&[],
				),
			)
			.await;
		}
		post(&f, worker, lease, "finalize-survey", terminal_survey()).await;
	}
	let third = phase(&f, 2, "review:survey:v1").await;
	let rest = pin(&f, 2, &third).await;
	assert_eq!(rest["assignments"].as_array().unwrap().len(), 2);
	assert!(rest["assignments"]
		.as_array()
		.unwrap()
		.iter()
		.all(|r| a.iter().chain(b).all(|old| r["review_unit_id"] != old["review_unit_id"])));
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM job_admission_charges"), 4);
}

#[tokio::test]
async fn public_ranking_promotes_late_urgent_lead_without_spending_protected_budget_on_tail() {
	let f = memory(ReviewPolicy {
		campaign_max_jobs: 4,
		campaign_urgent_reserve: 1,
		campaign_verification_reserve: 1,
		..ReviewPolicy::default()
	});
	let survey = bootstrap(&f).await;
	lead(&f, &survey, "normal-first", false, None).await;
	let urgent = lead(&f, &survey, "urgent-late", true, None).await;
	post(&f, 0, &survey, "finalize-survey", terminal_survey()).await;
	let drilldown = phase(&f, 1, "review:drilldown:v1").await;
	assert_eq!(
		serde_json::to_value(&drilldown.payload).unwrap()["lead"]["lead_id"],
		urgent,
		"global priority, not first arrival, consumes the remaining general slot"
	);
	pin(&f, 1, &drilldown).await;
	post(&f, 1, &drilldown, "finalize-drilldown", json!({"protocol_version":4,"payload":{
		"version":1,"disposition":"reject","counterargument":{"argument":"Dominating check rules out exploit",
		"source_refs":[{"path":"z.rs"}]}}})).await;
	assert!(
		claim(&f, 2, &[], &["review:drilldown:v1"]).await.is_none(),
		"normal tail cannot spend protected reserve"
	);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM jobs"), 2);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM job_admission_charges"), 2);
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_campaigns WHERE state='active'"), 0);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM lead_drilldown_intents WHERE state='blocked'"), 1);
}

async fn profile_version_domain_case(version: rusqlite::types::Value, permitted: bool) {
	let f = memory(ReviewPolicy::default());
	let survey = bootstrap(&f).await;
	let accepted = unit(&f, &survey, "accepted-before-profile-change").await;
	post(&f, 0, &survey, "review-unit-results", result("accepted", accepted, 0, &[])).await;
	post(
		&f,
		0,
		&survey,
		"inventory-dispositions",
		json!({"protocol_version":4,
		"client_inventory_disposition_key":"accepted-map","source_path":"z.rs","expected_revision":0,
		"disposition":"mapped","mappings":[{"review_unit_id":accepted,"assignment_epoch":0}]}),
	)
	.await;
	let evidence = || {
		f.offline
			.external_corruption(|conn| {
				Ok(conn.query_row(
					"SELECT result_payload,result_digest FROM review_unit_results",
					[],
					|row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
				)?)
			})
			.unwrap()
	};
	let original_evidence = evidence();
	let before_units = scalar(&f, "SELECT COUNT(*) FROM review_units");
	let before_checkpoints = scalar(&f, "SELECT COUNT(*) FROM job_checkpoints");
	// All preparation and prior evidence went through the public API. Only
	// the profile version is injected to exercise its persisted numeric boundary.
	f.offline.external_corruption(|conn| {
		assert_eq!(conn.execute(
			"UPDATE review_generations SET profile_version=?1 WHERE generation_id=(SELECT generation_id FROM jobs WHERE id=?2)",
			rusqlite::params![version,survey.job_id],
		)?,1);
		Ok(())
	}).unwrap();
	let mut replies = Vec::new();
	for (route, payload) in [
		(
			"review-units",
			json!({"protocol_version":4,"client_review_unit_key":"fresh-after-profile-change",
			"title":"Fresh boundary","objective":"Inspect another caller","priority_band":"normal",
			"source_refs":[{"path":"z.rs"}],"depends_on_review_unit_ids":[],"closure_criteria":"Account for callers"}),
		),
		(
			"inventory-dispositions",
			json!({"protocol_version":4,
			"client_inventory_disposition_key":"fresh-disposition","source_path":"z.rs","expected_revision":1,
			"disposition":"context","reason":"Reviewed context","mappings":[]}),
		),
	] {
		replies.push(
			call(
				&f,
				0,
				&format!("/v1/jobs/{}/{route}", survey.job_id),
				Some(survey.job_capability.expose_secret()),
				payload,
			)
			.await,
		);
	}
	let after_domain = (
		scalar(&f, "SELECT COUNT(*) FROM review_units"),
		scalar(&f, "SELECT COUNT(*) FROM job_checkpoints"),
		scalar(&f, "SELECT disposition_revision FROM generation_inventory"),
		scalar(&f, "SELECT COUNT(*) FROM generation_inventory_units"),
	);
	// Broken domain readiness must not take away live execution control.
	post(&f, 0, &survey, "heartbeat", json!({"protocol_version":4})).await;
	let failure = post(
		&f,
		0,
		&survey,
		"complete",
		json!({"protocol_version":4,"outcome":"failed","error":"Execution interrupted"}),
	)
	.await;
	common::marked::server_response(failure.to_string().as_bytes())
		.validate(loupe_proto::review_lifecycle::PhaseControlResponseDecoder)
		.expect("phase control response");
	assert_eq!(failure["job_id"], survey.job_id);
	assert_eq!(failure["state"], "queued");
	assert_eq!(
		evidence(),
		original_evidence,
		"prior accepted evidence must survive profile corruption and execution failure"
	);
	let expected = if permitted { StatusCode::OK } else { StatusCode::FORBIDDEN };
	assert_eq!(
		replies.iter().map(|reply|reply.0).collect::<Vec<_>>(),vec![expected;2],
		"profile version {version:?}: fresh unit and inventory writes must enforce the same readiness boundary; replies={replies:?}"
	);
	assert_eq!(after_domain, if permitted {
		(before_units+1,before_checkpoints+2,2,0)
	} else {
		(before_units,before_checkpoints,1,1)
	},"denied domain writes must not consume checkpoints, create units, or replace accepted mappings");
}

#[tokio::test]
async fn public_profile_version_integer_boundaries_allow_fresh_domain_writes() {
	for version in [1, i64::from(u32::MAX)] {
		profile_version_domain_case(rusqlite::types::Value::Integer(version), true).await;
	}
}

#[tokio::test]
async fn public_profile_version_above_u32_denies_fresh_domain_writes_but_keeps_control() {
	profile_version_domain_case(rusqlite::types::Value::Integer(i64::from(u32::MAX) + 1), false)
		.await;
}

#[tokio::test]
async fn public_profile_version_real_denies_fresh_domain_writes_but_keeps_control() {
	profile_version_domain_case(rusqlite::types::Value::Real(1.5), false).await;
}

const NEXT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Bootstraps one reviewed unit on `z.rs`, then prepares a successor whose
/// `z.rs` changed and was carried; returns the touched unit's predecessor.
async fn carried_successor(f: &Fixture) -> i64 {
	let unit = reviewed_bootstrap(f).await;
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	prepare_changed_successor(f).await;
	unit
}

/// Bootstraps one unit on `z.rs` with a result and a mapping, so the active
/// generation has nothing left to do; the campaign has not been ticked.
async fn reviewed_bootstrap(f: &Fixture) -> i64 {
	let survey = bootstrap(f).await;
	let unit = unit(f, &survey, "boundary").await;
	post(f, 0, &survey, "review-unit-results", result("source", unit, 0, &[])).await;
	post(
		f,
		0,
		&survey,
		"inventory-dispositions",
		json!({"protocol_version":4,
		"client_inventory_disposition_key":"map","source_path":"z.rs","expected_revision":0,
		"disposition":"mapped","mappings":[{"review_unit_id":unit,"assignment_epoch":0}]}),
	)
	.await;
	post(f, 0, &survey, "finalize-survey", terminal_survey()).await;
	unit
}

/// Opens the next campaign and prepares its successor, in which `z.rs`
/// changed; the successor is carried and active afterwards.
async fn prepare_changed_successor(f: &Fixture) {
	open_next(f);
	let preparation = phase(f, 1, "review:survey:v1").await;
	let pinned = post(
		f,
		1,
		&preparation,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"descendant"}),
	)
	.await;
	assert_eq!(pinned["successor"]["mode"], "upload");
	let object = "cccccccccccccccccccccccccccccccccccccccc";
	let entry = ManifestEntry::from_encoded(
		&common::marked::repo::identifier::<loupe_proto::review_api::RawPathHexPolicy>("7a2e7273"),
		0o100644,
		&common::marked::repo::identifier::<loupe_core::review_metadata::CommitPolicy>(object),
	)
	.unwrap();
	let mut hash = ManifestHasher::new(NEXT, 1).unwrap();
	hash.push(&entry).unwrap();
	let digest: String = hash.finish().unwrap().iter().map(|byte| format!("{byte:02x}")).collect();
	post(
		f,
		1,
		&preparation,
		"inventory-batches",
		json!({"protocol_version":4,"format_version":1,
		"expected_entry_count":1,"expected_digest":digest,"start_position":0,
		"entries":[{"raw_path_hex":"7a2e7273","git_mode":0o100644,"object_id":object}]}),
	)
	.await;
	let sealed = post(f, 1, &preparation, "seal-inventory", json!({"protocol_version":4})).await;
	assert_eq!(sealed["outcome"]["kind"], "successor_prepared", "{sealed}");
}

#[tokio::test]
async fn a_touched_unit_of_a_carried_successor_is_leased_to_an_impact_survey() {
	let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
	let former = carried_successor(&f).await;
	let impact = phase(&f, 1, "review:survey:v1").await;
	let lease = serde_json::to_value(&impact.payload).unwrap();
	let context = &lease["context"];
	assert_eq!(context["recipe"], "impact", "{lease}");
	assert_eq!(context["generation"]["commit_sha"], NEXT);
	assert_eq!(context["predecessor"]["commit_sha"], SHA);
	let assignments = context["assignments"].as_array().unwrap();
	assert_eq!(assignments.len(), 1);
	assert_eq!(assignments[0]["source_refs"][0]["path"], "z.rs");
	assert_eq!(assignments[0]["prior_conclusion"]["disposition"], "no_lead_found");
	assert_eq!(
		context["changed_paths"],
		json!({"entries":[{"kind":"changed","old_path":null,"new_path":"z.rs"}],"truncated":false})
	);
	let pinned = post(
		&f,
		1,
		&impact,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"none"}),
	)
	.await;
	assert!(pinned["successor"].is_null());
	assert_eq!(pinned["assignments"].as_array().unwrap().len(), 1);
	assert!(
		claim(&f, 0, &[], &["review:survey:v1"]).await.is_none(),
		"a pending unit is not ordinary coverage work while its impact survey runs"
	);
	assert_eq!(
		scalar(&f, &format!("SELECT COUNT(*) FROM review_units WHERE carried_from_review_unit_id={former} AND impact_state='pending'")),
		1
	);
}

async fn get(
	f: &Fixture, worker: usize, lease: &LeaseEnvelope, route: &str,
) -> (StatusCode, Value) {
	let uri = format!("/v1/jobs/{}/{route}", lease.job_id);
	let mut req = Request::get(&uri)
		.header(PROTOCOL_VERSION_HEADER, "4")
		.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
		.body(Body::empty())
		.unwrap();
	req.extensions_mut().insert(f.peers[worker].clone());
	let response = router(f.state.clone()).call(req).await.unwrap();
	let status = response.status();
	let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
	common::admit_phase_response(&uri, status, &bytes);
	(status, serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({})))
}

/// Claims and pins the impact survey of a carried successor.
async fn impact_survey(f: &Fixture) -> (LeaseEnvelope, i64, u64) {
	carried_successor(f).await;
	let impact = phase(f, 1, "review:survey:v1").await;
	let lease = serde_json::to_value(&impact.payload).unwrap();
	let unit = &lease["context"]["assignments"][0];
	let (id, epoch) =
		(unit["review_unit_id"].as_i64().unwrap(), unit["assignment_epoch"].as_u64().unwrap());
	post(
		f,
		1,
		&impact,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"none"}),
	)
	.await;
	(impact, id, epoch)
}

fn classification(key: &str, unit: i64, epoch: u64, decision: Value) -> Value {
	json!({"protocol_version":4,"client_classification_key":key,
		"classification":{"review_unit_id":unit,"assignment_epoch":epoch,"decision":decision}})
}

#[tokio::test]
async fn an_impact_survey_carries_a_unit_with_its_current_refs() {
	let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
	let (impact, unit, epoch) = impact_survey(&f).await;
	let (status, page) = get(&f, 1, &impact, "changed-paths?limit=10").await;
	assert_eq!(status, StatusCode::OK, "{page}");
	assert_eq!(page["entries"], json!([{"kind":"changed","old_path":null,"new_path":"z.rs"}]));
	assert_eq!((page["next_cursor"].clone(), page["remaining"].clone()), (Value::Null, json!(0)));
	let missing = classification(
		"missing",
		unit,
		epoch,
		json!({"kind":"carry","rationale":"Unchanged guard","current_refs":[{"path":"gone.rs"}]}),
	);
	assert_ne!(
		post_status(&f, &impact, "review-unit-classifications", missing).await,
		StatusCode::OK,
		"a carry needs refs that exist"
	);
	let carry = classification(
		"carry",
		unit,
		epoch,
		json!({"kind":"carry","rationale":"Only a comment changed","current_refs":[{"path":"z.rs"}]}),
	);
	let receipt = post(&f, 1, &impact, "review-unit-classifications", carry.clone()).await;
	assert_eq!(receipt["accepted"], "carry", "{receipt}");
	assert_eq!(receipt["unclassified_remaining"], 0);
	assert_eq!(
		post(&f, 1, &impact, "review-unit-classifications", carry).await,
		receipt,
		"replayed by key"
	);
	let finished = post(&f, 1, &impact, "finalize-survey", terminal_survey()).await;
	assert_eq!(finished["receipt"]["summary"]["missing_results"], 0, "{finished}");
	assert_eq!(scalar(&f, &format!("SELECT COUNT(*) FROM review_unit_results WHERE review_unit_id={unit} AND origin_review_unit_id IS NOT NULL AND carry_rationale='Only a comment changed'")), 1);
	assert!(
		claim(&f, 0, &[], &["review:survey:v1"]).await.is_none(),
		"a carried unit needs no coverage survey"
	);
}

async fn post_status(
	f: &Fixture, lease: &LeaseEnvelope, route: &str, payload: Value,
) -> StatusCode {
	call(
		f,
		1,
		&format!("/v1/jobs/{}/{route}", lease.job_id),
		Some(lease.job_capability.expose_secret()),
		payload,
	)
	.await
	.0
}

#[tokio::test]
async fn an_unclassified_or_re_reviewed_unit_returns_to_coverage() {
	for classify in [true, false] {
		let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
		let (impact, unit, epoch) = impact_survey(&f).await;
		if classify {
			let receipt = post(
				&f,
				1,
				&impact,
				"review-unit-classifications",
				classification(
					"again",
					unit,
					epoch,
					json!({"kind":"re_review","current_refs":[{"path":"z.rs"}],"reason":"Guard changed"}),
				),
			)
			.await;
			assert_eq!(receipt["accepted"], "re_review");
		}
		post(&f, 1, &impact, "finalize-survey", terminal_survey()).await;
		assert_eq!(scalar(&f, &format!("SELECT COUNT(*) FROM review_units WHERE review_unit_id={unit} AND impact_state='re_review'")), 1);
		let coverage = phase(&f, 1, "review:survey:v1").await;
		let lease = serde_json::to_value(&coverage.payload).unwrap();
		assert_eq!(
			lease["context"]["recipe"],
			"resolve_target".replace("resolve_target", "ordinary"),
			"{lease}"
		);
		let pinned = post(
			&f,
			1,
			&coverage,
			"pin-target",
			json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"none"}),
		)
		.await;
		assert_eq!(pinned["assignments"][0]["review_unit_id"], unit);
	}
}

#[tokio::test]
async fn a_campaign_that_ends_before_classification_reviews_the_unit_again() {
	let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
	let (_impact, unit, _) = impact_survey(&f).await;
	common::with_repo(&f.state.db, 1, |scope| {
		campaign::cancel(scope, 2, &common::marked::operator::text("operator stop"), now())
	})
	.unwrap();
	assert_eq!(
		scalar(&f, &format!("SELECT COUNT(*) FROM review_units WHERE review_unit_id={unit} AND impact_state='re_review'")),
		1,
		"pending impact work is never blocked as such"
	);
	assert_eq!(
		scalar(&f, &format!("SELECT COUNT(*) FROM review_units WHERE review_unit_id={unit} AND defer_reason='requires_successor'")),
		0
	);
}

/// A finding promoted in the bootstrap campaign whose verification is then
/// blocked for `reason`; the bootstrap campaign has finished.
async fn blocked_verification(f: &Fixture, reason: &str) -> i64 {
	let survey = bootstrap(f).await;
	let unit = unit(f, &survey, "boundary").await;
	let lead = lead(f, &survey, "allocator", true, Some(unit)).await;
	post(f, 0, &survey, "review-unit-results", result("source", unit, 0, &[lead])).await;
	post(
		f,
		0,
		&survey,
		"inventory-dispositions",
		json!({"protocol_version":4,
		"client_inventory_disposition_key":"map","source_path":"z.rs","expected_revision":0,
		"disposition":"mapped","mappings":[{"review_unit_id":unit,"assignment_epoch":0}]}),
	)
	.await;
	let drilldown = phase(f, 1, "review:drilldown:v1").await;
	pin(f, 1, &drilldown).await;
	post(f, 0, &survey, "finalize-survey", terminal_survey()).await;
	let promoted = post(f, 1, &drilldown, "finalize-drilldown", promotion()).await;
	let finding = promoted["receipt"]["summary"]["promoted_finding_id"].as_i64().unwrap();
	f.offline
		.external_corruption(|conn| {
			conn.execute(
				"UPDATE finding_verification_intents SET state='blocked',block_reason=?1 WHERE finding_id=?2",
				rusqlite::params![reason, finding],
			)?;
			Ok(())
		})
		.unwrap();
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	assert_eq!(scalar(f, "SELECT COUNT(*) FROM review_campaigns WHERE state='active'"), 0);
	finding
}

#[tokio::test]
async fn a_carried_lead_waits_for_its_predecessor_drilldown_and_then_runs() {
	let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
	let survey = bootstrap(&f).await;
	let unit = unit(&f, &survey, "boundary").await;
	let former = lead(&f, &survey, "allocator", true, Some(unit)).await;
	post(&f, 0, &survey, "review-unit-results", result("source", unit, 0, &[former])).await;
	post(
		&f,
		0,
		&survey,
		"inventory-dispositions",
		json!({"protocol_version":4,
		"client_inventory_disposition_key":"map","source_path":"z.rs","expected_revision":0,
		"disposition":"mapped","mappings":[{"review_unit_id":unit,"assignment_epoch":0}]}),
	)
	.await;
	let drilldown = phase(&f, 2, "review:drilldown:v1").await;
	pin(&f, 2, &drilldown).await;
	post(&f, 0, &survey, "finalize-survey", terminal_survey()).await;
	common::with_repo(&f.state.db, 1, |scope| {
		campaign::cancel(scope, 1, &common::marked::operator::text("operator stop"), now())
	})
	.unwrap();
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	prepare_changed_successor(&f).await;
	let carried =
		scalar(&f, &format!("SELECT lead_id FROM leads WHERE carried_from_lead_id={former}"));
	assert_eq!(
		scalar(&f, &format!("SELECT COUNT(*) FROM lead_drilldown_intents WHERE lead_id={carried} AND state='pending'")),
		1,
		"the carried lead keeps its drilldown"
	);
	assert!(
		claim(&f, 0, &[], &["review:drilldown:v1"]).await.is_none(),
		"a lead is not drilled down while its predecessor's drilldown runs"
	);
	let (status, _) = call(
		&f,
		2,
		&format!("/v1/jobs/{}/finalize-drilldown", drilldown.job_id),
		Some(drilldown.job_capability.expose_secret()),
		promotion(),
	)
	.await;
	assert_eq!(
		status,
		StatusCode::FORBIDDEN,
		"a drilldown whose campaign has ended cannot seal an outcome for the carried lead"
	);
	f.offline
		.external_corruption(|conn| {
			conn.execute(
				"UPDATE jobs SET state='failed',finished_at=1,lease_expires_at=NULL WHERE id=?1",
				[drilldown.job_id],
			)?;
			Ok(())
		})
		.unwrap();
	let next = claim(&f, 0, &[], &["review:drilldown:v1"]).await.expect("drilldown resumes");
	assert_eq!(next.payload["lead"]["lead_id"], carried, "{}", next.payload);
}

#[tokio::test]
async fn blocked_verification_is_admitted_first_in_the_successor_campaign_and_seals() {
	for reason in ["requires_successor", "campaign_budget"] {
		let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
		let finding = blocked_verification(&f, reason).await;
		prepare_changed_successor(&f).await;
		let next = scalar(&f, "SELECT generation_id FROM review_generations WHERE state='active'");
		assert_eq!(
			scalar(&f, &format!("SELECT COUNT(*) FROM finding_verification_intents WHERE finding_id={finding} AND state='pending' AND generation_id={next} AND admission_campaign_id=2")),
			1,
			"{reason}: rebound to the successor and its campaign"
		);
		let verify = claim(&f, 2, &[], &["review:survey:v1", "review:verify:v1"])
			.await
			.expect("work is admitted");
		assert_eq!(
			verify.payload["kind"], "review_verify",
			"{reason}: verification comes before the successor's survey work"
		);
		post(
			&f,
			2,
			&verify,
			"pin-target",
			json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"none"}),
		)
		.await;
		let mut independent = evidence();
		independent["l2_argument"]["reachable_path"] =
			json!("Independent tracing confirms the remote caller reaches allocation");
		let mut input = json!({"protocol_version":4,"payload":{"version":1,"verdict":"verified",
			"established_rung":"L2","e2e_applicability":"not_applicable","e2e_rationale":"Source-only review",
			"evidence":independent,"notes":"Independent verifier"}});
		let (status, refused) = call(
			&f,
			2,
			&format!("/v1/jobs/{}/finalize-verification", verify.job_id),
			Some(verify.job_capability.expose_secret()),
			input.clone(),
		)
		.await;
		assert_eq!(
			(status, refused["error"]["code"].clone()),
			(StatusCode::CONFLICT, json!("revalidation_required")),
			"{reason}: the finding was reviewed at the predecessor's commit"
		);
		input["payload"]["revalidation"] = json!({"current_source_refs":[{"path":"z.rs"}],
			"rationale":"Re-read the allocation on the successor commit"});
		let verified = post(&f, 2, &verify, "finalize-verification", input).await;
		assert_eq!(verified["receipt"]["summary"]["finding_id"], finding, "{reason}");
		assert_eq!(verified["receipt"]["summary"]["finding_state"], "confirmed", "{reason}");
		assert_eq!(
			scalar(&f, &format!("SELECT COUNT(*) FROM finding_verification_intents WHERE finding_id={finding} AND state='complete'")),
			1
		);
	}
}

fn request(
	f: &Fixture, trigger: loupe_storage::campaigns::Trigger, reference: Option<&str>,
	kind_hint: campaign::KindHint, fresh: bool,
) -> campaign::Opened {
	common::with_repo(&f.state.db, 1, |scope| {
		let branch = common::marked::operator::text("main");
		let pinned = reference.map(common::marked::operator::text);
		campaign::open(
			scope,
			&campaign::OpenCampaign {
				trigger,
				requested_ref: match &pinned {
					Some(sha) => campaign::RequestedRef::Pinned(sha),
					None => campaign::RequestedRef::Branch(&branch),
				},
				base_sha: None,
				kind_hint,
				fresh,
			},
			&f.state.review_policy,
			now(),
		)
	})
	.unwrap()
}

fn text(f: &Fixture, sql: &str) -> Option<String> {
	f.offline.external_corruption(|conn| Ok(conn.query_row(sql, [], |row| row.get(0))?)).unwrap()
}

#[tokio::test]
async fn an_explicit_request_during_a_campaign_opens_one_follow_up_and_a_scheduled_one_none() {
	use loupe_storage::campaigns::Trigger;
	let f = memory(ReviewPolicy::default());
	assert!(
		matches!(
			request(&f, Trigger::Manual, None, campaign::KindHint::Incremental, false),
			campaign::Opened::Coalesced { campaign_id: 1 }
		),
		"a request before the first pin is noted"
	);
	assert!(!matches!(
		request(&f, Trigger::Scheduled, None, campaign::KindHint::Incremental, false),
		campaign::Opened::Coalesced { .. }
	));
	let note: Value = serde_json::from_str(
		&text(&f, "SELECT pending_follow_up FROM review_campaigns WHERE campaign_id=1").unwrap(),
	)
	.unwrap();
	assert_eq!(note["triggers"].as_array().unwrap().len(), 1, "a scheduled trigger writes no note");
	assert_eq!(
		(note["newest_ref"].clone(), note["newest_ref_kind"].clone()),
		(json!("main"), json!("branch"))
	);
	assert!(note.get("unsupported_review").is_none());
	reviewed_bootstrap(&f).await;
	let mut maintenance = campaign::Maintenance::default();
	campaign::tick(&f.state.db, now(), &mut maintenance).unwrap();
	campaign::tick(&f.state.db, now(), &mut maintenance).unwrap();
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_campaigns"), 2, "opened once");
	assert_eq!(
		scalar(&f, "SELECT COUNT(*) FROM review_campaigns WHERE campaign_id=2 AND state='active' AND continuation_of_campaign_id=1 AND fresh_reason IS NULL"),
		1
	);
	assert_eq!(
		text(&f, "SELECT pending_follow_up FROM review_campaigns WHERE campaign_id=1"),
		None
	);
	let preparation = phase(&f, 1, "review:survey:v1").await;
	let pinned = pin(&f, 1, &preparation).await;
	assert_eq!(pinned["outcome"], "deferred", "{pinned}");
	assert_eq!(pinned["receipt"]["reason"], "nothing_to_do");
	assert_eq!(pin(&f, 1, &preparation).await, pinned, "a repeated pin replays");
	assert_eq!(
		text(&f, "SELECT terminal_reason FROM review_campaigns WHERE campaign_id=2").as_deref(),
		Some("nothing_to_do")
	);
	assert_eq!(
		scalar(
			&f,
			&format!(
				"SELECT COUNT(*) FROM jobs WHERE id={} AND state='succeeded'",
				preparation.job_id
			)
		),
		1
	);
	campaign::tick(&f.state.db, now(), &mut maintenance).unwrap();
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_campaigns"), 2);
	assert!(claim(&f, 0, &[], &["review:survey:v1"]).await.is_none());
}

#[tokio::test]
async fn a_follow_up_with_nothing_to_do_or_a_full_review_opens_nothing() {
	use loupe_storage::campaigns::Trigger;
	for full_review in [false, true] {
		let f = memory(ReviewPolicy::default());
		let opened = if full_review {
			request(&f, Trigger::Operator, None, campaign::KindHint::FullReview, false)
		} else {
			request(&f, Trigger::Operator, Some(SHA), campaign::KindHint::Incremental, false)
		};
		assert!(matches!(opened, campaign::Opened::Coalesced { campaign_id: 1 }));
		reviewed_bootstrap(&f).await;
		campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
		assert_eq!(
			scalar(&f, "SELECT COUNT(*) FROM review_campaigns"),
			1,
			"full review {full_review}"
		);
		assert_eq!(
			text(&f, "SELECT pending_follow_up FROM review_campaigns WHERE campaign_id=1")
				.is_some(),
			full_review,
			"a full-review note is held until it can be honoured"
		);
	}
}

#[tokio::test]
async fn a_follow_up_note_that_cannot_be_honoured_is_kept() {
	let f = memory(ReviewPolicy::default());
	assert!(matches!(
		request(
			&f,
			loupe_storage::campaigns::Trigger::Operator,
			None,
			campaign::KindHint::Incremental,
			false
		),
		campaign::Opened::Coalesced { campaign_id: 1 }
	));
	f.offline
		.external_corruption(|conn| {
			conn.execute(
				"UPDATE review_campaigns SET pending_follow_up=json_set(pending_follow_up,'$.newest_trigger','unknown') WHERE campaign_id=1",
				[],
			)?;
			Ok(())
		})
		.unwrap();
	reviewed_bootstrap(&f).await;
	let tick = || {
		campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default())
			.unwrap()
			.unreadable_follow_ups
	};
	assert_eq!(tick(), [(1, campaign::UnreadableFollowUp::Note)], "the note is reported");
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_campaigns"), 1);
	assert!(
		text(&f, "SELECT pending_follow_up FROM review_campaigns WHERE campaign_id=1").is_some(),
		"a note that cannot be read is not dropped"
	);
	let corrupt = |sql: &'static str| {
		f.offline
			.external_corruption(|conn| {
				conn.execute(sql, [])?;
				Ok(())
			})
			.unwrap()
	};
	corrupt("UPDATE review_campaigns SET pending_follow_up=json_set(pending_follow_up,'$.newest_trigger','operator'),effective_policy='{}' WHERE campaign_id=1");
	assert_eq!(tick(), [(1, campaign::UnreadableFollowUp::Policy)]);
	assert_eq!(scalar(&f, "SELECT COUNT(*) FROM review_campaigns"), 1);
	corrupt("UPDATE review_campaigns SET pending_follow_up='{' WHERE campaign_id=1");
	assert_eq!(
		tick(),
		[(1, campaign::UnreadableFollowUp::Note)],
		"a note that is not JSON is reported on every tick"
	);
}

#[tokio::test]
async fn a_kept_follow_up_note_is_warned_of_once_per_reason() {
	let f = memory(ReviewPolicy::default());
	assert!(matches!(
		request(
			&f,
			loupe_storage::campaigns::Trigger::Operator,
			None,
			campaign::KindHint::Incremental,
			false
		),
		campaign::Opened::Coalesced { campaign_id: 1 }
	));
	f.offline
		.external_corruption(|conn| {
			conn.execute(
				"UPDATE review_campaigns SET pending_follow_up=json_set(pending_follow_up,'$.newest_trigger','unknown') WHERE campaign_id=1",
				[],
			)?;
			Ok(())
		})
		.unwrap();
	reviewed_bootstrap(&f).await;
	let mut maintenance = campaign::Maintenance::default();
	for _ in 0..3 {
		assert_eq!(
			campaign::tick(&f.state.db, now(), &mut maintenance).unwrap().unreadable_follow_ups,
			[(1, campaign::UnreadableFollowUp::Note)],
			"the note is reported on every tick"
		);
	}
	// The server warns of an unreadable note only when this is the first
	// report of its campaign and reason.
	assert!(!maintenance.first_unreadable(1, campaign::UnreadableFollowUp::Note), "warned once");
	f.offline
		.external_corruption(|conn| {
			conn.execute(
				"UPDATE review_campaigns SET pending_follow_up=json_set(pending_follow_up,'$.newest_trigger','operator'),effective_policy='{}' WHERE campaign_id=1",
				[],
			)?;
			Ok(())
		})
		.unwrap();
	for _ in 0..2 {
		assert_eq!(
			campaign::tick(&f.state.db, now(), &mut maintenance).unwrap().unreadable_follow_ups,
			[(1, campaign::UnreadableFollowUp::Policy)]
		);
	}
	assert!(
		!maintenance.first_unreadable(1, campaign::UnreadableFollowUp::Policy),
		"a new reason is warned of once"
	);
}

#[tokio::test]
async fn a_fresh_request_during_a_campaign_opens_a_fresh_follow_up() {
	let f = memory(ReviewPolicy::default());
	assert!(matches!(
		request(
			&f,
			loupe_storage::campaigns::Trigger::Manual,
			Some(SHA),
			campaign::KindHint::Incremental,
			true
		),
		campaign::Opened::Coalesced { campaign_id: 1 }
	));
	reviewed_bootstrap(&f).await;
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	assert_eq!(
		text(&f, "SELECT fresh_reason FROM review_campaigns WHERE campaign_id=2").as_deref(),
		Some("requested")
	);
	assert_eq!(
		scalar(&f, "SELECT COUNT(*) FROM review_generations g JOIN review_campaigns c ON c.generation_id=g.generation_id WHERE c.campaign_id=2 AND g.state='building' AND g.predecessor_generation_id IS NOT NULL"),
		1,
		"a pinned fresh follow-up builds a fresh successor of the same commit"
	);
}

#[tokio::test]
async fn a_follow_up_due_for_a_fresh_review_is_prepared_as_a_successor() {
	let f = memory(ReviewPolicy::default());
	assert!(matches!(
		request(
			&f,
			loupe_storage::campaigns::Trigger::Manual,
			None,
			campaign::KindHint::Incremental,
			false
		),
		campaign::Opened::Coalesced { campaign_id: 1 }
	));
	reviewed_bootstrap(&f).await;
	f.offline
		.external_corruption(|conn| {
			conn.execute("UPDATE registered_repos SET last_fresh_review_at=0 WHERE id=1", [])?;
			Ok(())
		})
		.unwrap();
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	assert_eq!(
		text(&f, "SELECT fresh_reason FROM review_campaigns WHERE campaign_id=2").as_deref(),
		Some("interval")
	);
	let follow_up = phase(&f, 1, "review:survey:v1").await;
	let pinned = pin(&f, 1, &follow_up).await;
	assert_eq!(pinned["outcome"], "prepared", "{pinned}");
	assert_eq!(pinned["successor"]["mode"], "upload", "a fresh review of the same commit");
}

const W_RS: &str = "772e7273";
const X_RS: &str = "782e7273";
const Z_RS: &str = "7a2e7273";

async fn unit_on(f: &Fixture, lease: &LeaseEnvelope, key: &str, path: &str, deps: &[i64]) -> i64 {
	post(
		f,
		0,
		lease,
		"review-units",
		json!({"protocol_version":4,"client_review_unit_key":key,
		"title":format!("Boundary in {path}"),"objective":"Trace the boundary","priority_band":"normal",
		"source_refs":[{"path":path}],"depends_on_review_unit_ids":deps,
		"closure_criteria":"Account for callers"}),
	)
	.await["review_unit_id"]
		.as_i64()
		.unwrap()
}

async fn reviewed_on(f: &Fixture, lease: &LeaseEnvelope, unit: i64, path: &str) {
	post(
		f,
		0,
		lease,
		"review-unit-results",
		json!({"protocol_version":4,
		"client_result_key":format!("result-{unit}"),"result":{"format":"loupe.unit_result",
		"version":1,"review_unit_id":unit,"assignment_epoch":0,"disposition":"no_lead_found",
		"inspected_refs":[{"path":path}],"created_lead_ids":[],
		"counterevidence":"Reviewed guard","proof_gaps":"No remaining source gap"}}),
	)
	.await;
	post(
		f,
		0,
		lease,
		"inventory-dispositions",
		json!({"protocol_version":4,
		"client_inventory_disposition_key":format!("map-{unit}"),"source_path":path,
		"expected_revision":0,"disposition":"mapped",
		"mappings":[{"review_unit_id":unit,"assignment_epoch":0}]}),
	)
	.await;
}

/// Units on `z.rs`, `x.rs` and on `w.rs` depending on the `x.rs` unit; the
/// successor changes only `z.rs`, so the other two are carried. Returns the
/// claimed and pinned impact survey and the successor's carried `x.rs` and
/// `w.rs` units.
async fn carried_units_successor(f: &Fixture) -> (LeaseEnvelope, i64, i64) {
	let survey = bootstrap_files(f, &[(W_RS, SHA), (X_RS, SHA), (Z_RS, SHA)]).await;
	let touched = unit_on(f, &survey, "touched", "z.rs", &[]).await;
	let guard = unit_on(f, &survey, "guard", "x.rs", &[]).await;
	let caller = unit_on(f, &survey, "caller", "w.rs", &[guard]).await;
	for (unit, path) in [(touched, "z.rs"), (guard, "x.rs"), (caller, "w.rs")] {
		reviewed_on(f, &survey, unit, path).await;
	}
	let impact = impact_after(f, &survey, &[(W_RS, SHA), (X_RS, SHA), (Z_RS, CHANGED)]).await;
	let carried = |former: i64| {
		scalar(f, &format!("SELECT review_unit_id FROM review_units WHERE carried_from_review_unit_id={former}"))
	};
	(impact, carried(guard), carried(caller))
}

const CHANGED: &str = "cccccccccccccccccccccccccccccccccccccccc";

/// Finalizes the bootstrap `survey`, prepares a carried successor at `NEXT`
/// with `files`, and returns its claimed and pinned impact survey.
async fn impact_after(
	f: &Fixture, survey: &LeaseEnvelope, files: &[(&str, &str)],
) -> LeaseEnvelope {
	post(f, 0, survey, "finalize-survey", terminal_survey()).await;
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	open_next(f);
	let preparation = phase(f, 1, "review:survey:v1").await;
	post(
		f,
		1,
		&preparation,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"descendant"}),
	)
	.await;
	upload(f, 1, &preparation, NEXT, files).await;
	let sealed = post(f, 1, &preparation, "seal-inventory", json!({"protocol_version":4})).await;
	assert_eq!(sealed["outcome"]["kind"], "successor_prepared", "{sealed}");
	let impact = phase(f, 1, "review:survey:v1").await;
	post(
		f,
		1,
		&impact,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"none"}),
	)
	.await;
	impact
}

#[tokio::test]
async fn a_unit_that_lost_a_ref_is_not_carried_on_its_surviving_path_alone() {
	let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
	let survey = bootstrap_files(&f, &[(X_RS, SHA), (Z_RS, SHA)]).await;
	let former = post(
		&f,
		0,
		&survey,
		"review-units",
		json!({"protocol_version":4,"client_review_unit_key":"pair",
		"title":"Boundary across files","objective":"Trace the boundary","priority_band":"normal",
		"source_refs":[{"path":"z.rs"},{"path":"x.rs"}],"depends_on_review_unit_ids":[],
		"closure_criteria":"Account for callers"}),
	)
	.await["review_unit_id"]
		.as_i64()
		.unwrap();
	reviewed_on(&f, &survey, former, "z.rs").await;
	post(
		&f,
		0,
		&survey,
		"inventory-dispositions",
		json!({"protocol_version":4,
		"client_inventory_disposition_key":"map-x","source_path":"x.rs","expected_revision":0,
		"disposition":"mapped","mappings":[{"review_unit_id":former,"assignment_epoch":0}]}),
	)
	.await;
	let impact = impact_after(&f, &survey, &[(Z_RS, CHANGED)]).await;
	let unit = scalar(
		&f,
		&format!(
			"SELECT review_unit_id FROM review_units WHERE carried_from_review_unit_id={former}"
		),
	);
	let epoch = scalar(
		&f,
		&format!("SELECT assignment_epoch FROM review_units WHERE review_unit_id={unit}"),
	);
	let receipt = post(
		&f,
		1,
		&impact,
		"review-unit-classifications",
		classification(
			"two-symbols",
			unit,
			u64::try_from(epoch).unwrap(),
			json!({"kind":"carry","rationale":"Still guarded","current_refs":[
				{"path":"z.rs","symbol":"check"},{"path":"z.rs","symbol":"guard"}]}),
		),
	)
	.await;
	assert_eq!(
		receipt["accepted"], "re_review",
		"refs on the surviving path name no replacement for the removed one: {receipt}"
	);
}

#[tokio::test]
async fn verification_reviewed_at_the_same_commit_is_leased_after_a_fresh_successor() {
	let f = memory(ReviewPolicy::default());
	let finding = blocked_verification(&f, "requires_successor").await;
	assert!(matches!(
		request(
			&f,
			loupe_storage::campaigns::Trigger::Manual,
			Some(SHA),
			campaign::KindHint::Incremental,
			true
		),
		campaign::Opened::Created { .. }
	));
	let survey = phase(&f, 0, "review:survey:v1").await;
	assert_eq!(pin(&f, 0, &survey).await["successor"]["mode"], "upload");
	upload(&f, 0, &survey, SHA, &[(Z_RS, SHA)]).await;
	post(&f, 0, &survey, "seal-inventory", json!({"protocol_version":4})).await;
	post(
		&f,
		0,
		&survey,
		"publish-profile",
		json!({"protocol_version":4,"profile":{"scope":"fresh acceptance"}}),
	)
	.await;
	let unit = unit(&f, &survey, "fresh").await;
	reviewed_on(&f, &survey, unit, "z.rs").await;
	post(&f, 0, &survey, "finalize-survey", terminal_survey()).await;
	let active = scalar(&f, "SELECT generation_id FROM review_generations WHERE state='active'");
	assert_eq!(
		scalar(
			&f,
			&format!("SELECT profile_version FROM review_generations WHERE generation_id={active}")
		),
		2,
		"the fresh successor publishes the next profile"
	);
	assert_eq!(
		scalar(&f, &format!("SELECT COUNT(*) FROM finding_verification_intents WHERE finding_id={finding} AND state='pending' AND generation_id={active}")),
		1
	);
	let verify = claim(&f, 2, &[], &["review:verify:v1"]).await.expect("verification is leased");
	assert_eq!(verify.payload["kind"], "review_verify");
	assert_eq!(verify.payload["finding"]["finding_id"], finding, "{}", verify.payload);
	post(
		&f,
		2,
		&verify,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":SHA,"baseline_ancestry":"none"}),
	)
	.await;
	let mut independent = evidence();
	independent["l2_argument"]["reachable_path"] =
		json!("Independent tracing confirms the remote caller reaches allocation");
	let verified = post(
		&f,
		2,
		&verify,
		"finalize-verification",
		json!({"protocol_version":4,"payload":{"version":1,"verdict":"verified",
			"established_rung":"L2","e2e_applicability":"not_applicable","e2e_rationale":"Source-only review",
			"evidence":independent,"notes":"Independent verifier"}}),
	)
	.await;
	assert_eq!(verified["receipt"]["summary"]["finding_state"], "confirmed", "{verified}");
}

#[tokio::test]
async fn retiring_a_unit_reviews_its_declared_dependants_again() {
	let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
	let survey = bootstrap_files(&f, &[(W_RS, SHA), (Z_RS, SHA)]).await;
	let touched = unit_on(&f, &survey, "touched", "z.rs", &[]).await;
	let caller = unit_on(&f, &survey, "caller", "w.rs", &[touched]).await;
	for (unit, path) in [(touched, "z.rs"), (caller, "w.rs")] {
		reviewed_on(&f, &survey, unit, path).await;
	}
	let impact = impact_after(&f, &survey, &[(W_RS, SHA), (Z_RS, CHANGED)]).await;
	let successor = |former: i64| {
		scalar(&f, &format!("SELECT review_unit_id FROM review_units WHERE carried_from_review_unit_id={former}"))
	};
	let (retired, dependant) = (successor(touched), successor(caller));
	let epoch = scalar(
		&f,
		&format!("SELECT assignment_epoch FROM review_units WHERE review_unit_id={retired}"),
	);
	let receipt = post(
		&f,
		1,
		&impact,
		"review-unit-classifications",
		classification(
			"retire",
			retired,
			u64::try_from(epoch).unwrap(),
			json!({"kind":"retire","rationale":"The guard was removed"}),
		),
	)
	.await;
	assert_eq!(receipt["accepted"], "retire", "{receipt}");
	assert_eq!(receipt["dependants_re_reviewed"], 1, "{receipt}");
	assert_eq!(
		scalar(&f, &format!("SELECT COUNT(*) FROM review_units WHERE review_unit_id={dependant} AND impact_state='re_review'")),
		1,
		"a unit depending on a retired one is reviewed again"
	);
}

#[tokio::test]
async fn an_impact_survey_lists_and_reopens_carried_units_with_their_dependants() {
	let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
	let (impact, guard, caller) = carried_units_successor(&f).await;
	let (status, page) = get(&f, 1, &impact, "carried-review-units?query=.rs&limit=10").await;
	assert_eq!(status, StatusCode::OK, "{page}");
	let mut listed: Vec<i64> = page["units"]
		.as_array()
		.unwrap()
		.iter()
		.map(|u| u["review_unit_id"].as_i64().unwrap())
		.collect();
	listed.sort();
	assert_eq!(listed, [guard.min(caller), guard.max(caller)], "only carried units are listed");
	let (_, page) = get(&f, 1, &impact, "carried-review-units?query=x.rs").await;
	assert_eq!(page["units"].as_array().unwrap().len(), 1);
	assert_eq!(page["units"][0]["review_unit_id"], guard);
	let (status, _) = get(&f, 1, &impact, "carried-review-units?query=x.rs&limit=21").await;
	assert_eq!(status, StatusCode::BAD_REQUEST);
	let reopen = json!({"protocol_version":4,"client_reopen_key":"pull-back",
		"reopen":{"review_unit_id":guard,"reason":"The guard's caller changed"}});
	let receipt = post(&f, 1, &impact, "carried-review-unit-reopenings", reopen.clone()).await;
	assert_eq!(receipt["review_unit_id"], guard, "{receipt}");
	assert_eq!(
		receipt["dependants_re_reviewed"], 1,
		"the declared dependant is reviewed again too"
	);
	assert!(receipt["invalidated_result_id"].is_i64());
	assert_eq!(
		post(&f, 1, &impact, "carried-review-unit-reopenings", reopen).await,
		receipt,
		"replayed by key"
	);
	for unit in [guard, caller] {
		assert_eq!(
			scalar(&f, &format!("SELECT COUNT(*) FROM review_units WHERE review_unit_id={unit} AND impact_state='re_review'")),
			1
		);
		assert_eq!(
			scalar(&f, &format!("SELECT COUNT(*) FROM review_unit_results WHERE review_unit_id={unit} AND invalidated=0")),
			0,
			"no carried result covers a unit reviewed again"
		);
	}
	let (_, page) = get(&f, 1, &impact, "carried-review-units?query=.rs").await;
	assert_eq!(page["units"], json!([]), "reopened units are no longer carried");
	let touched = scalar(&f, "SELECT review_unit_id FROM review_units WHERE generation_id=(SELECT generation_id FROM review_generations WHERE state='active') AND impact_state='pending'");
	assert_ne!(
		post_status(
			&f,
			&impact,
			"carried-review-unit-reopenings",
			json!({"protocol_version":4,
			"client_reopen_key":"touched","reopen":{"review_unit_id":touched,"reason":"Not carried"}})
		)
		.await,
		StatusCode::OK,
		"only a carried unit can be reopened"
	);
}

#[tokio::test]
async fn an_impact_survey_resolves_a_new_path_with_a_unit_it_proposes() {
	let f = memory(ReviewPolicy { carry_change_limit_percent: 100, ..ReviewPolicy::default() });
	reviewed_bootstrap(&f).await;
	campaign::tick(&f.state.db, now(), &mut campaign::Maintenance::default()).unwrap();
	open_next(&f);
	let preparation = phase(&f, 1, "review:survey:v1").await;
	post(
		&f,
		1,
		&preparation,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"descendant"}),
	)
	.await;
	let changed = "cccccccccccccccccccccccccccccccccccccccc";
	upload(&f, 1, &preparation, NEXT, &[("792e7273", changed), (Z_RS, changed)]).await;
	let sealed = post(&f, 1, &preparation, "seal-inventory", json!({"protocol_version":4})).await;
	assert_eq!(sealed["outcome"]["kind"], "successor_prepared", "{sealed}");
	let impact = phase(&f, 1, "review:survey:v1").await;
	post(
		&f,
		1,
		&impact,
		"pin-target",
		json!({"protocol_version":4,"commit_sha":NEXT,"baseline_ancestry":"none"}),
	)
	.await;
	let proposed = post(
		&f,
		1,
		&impact,
		"review-units",
		json!({"protocol_version":4,"client_review_unit_key":"new-parser",
		"title":"New parser","objective":"Trace the new parser","priority_band":"normal",
		"source_refs":[{"path":"y.rs"}],"depends_on_review_unit_ids":[],
		"closure_criteria":"Account for callers"}),
	)
	.await["review_unit_id"]
		.as_i64()
		.unwrap();
	let mapped = post(
		&f,
		1,
		&impact,
		"inventory-dispositions",
		json!({"protocol_version":4,"client_inventory_disposition_key":"new-path",
		"source_path":"y.rs","expected_revision":0,"disposition":"mapped",
		"mappings":[{"review_unit_id":proposed,"assignment_epoch":0}]}),
	)
	.await;
	assert_eq!(mapped["revision"], 1, "{mapped}");
	assert_eq!(
		text(&f, "SELECT i.disposition FROM generation_inventory i JOIN review_generations g ON g.generation_id=i.generation_id WHERE g.state='active' AND i.source_path='y.rs'").as_deref(),
		Some("mapped")
	);
}

#[tokio::test]
async fn an_impact_survey_that_exhausts_its_attempts_leaves_its_units_for_review() {
	let f = memory(ReviewPolicy {
		carry_change_limit_percent: 100,
		max_attempts: 1,
		..ReviewPolicy::default()
	});
	let (impact, unit, _) = impact_survey(&f).await;
	let failure = post(
		&f,
		1,
		&impact,
		"complete",
		json!({"protocol_version":4,"outcome":"failed","error":"Execution interrupted"}),
	)
	.await;
	assert_eq!(failure["state"], "failed", "{failure}");
	assert_eq!(
		scalar(&f, &format!("SELECT COUNT(*) FROM review_units WHERE review_unit_id={unit} AND impact_state='re_review' AND status='open'")),
		1,
		"an unclassified unit is reviewed again, not deferred"
	);
	assert_eq!(
		scalar(&f, "SELECT COUNT(*) FROM generation_path_changes WHERE handled=0"),
		0,
		"its changed paths ask for no further impact survey"
	);
	let coverage = phase(&f, 1, "review:survey:v1").await;
	let lease = serde_json::to_value(&coverage.payload).unwrap();
	assert_eq!(lease["context"]["recipe"], "ordinary", "{lease}");
}
