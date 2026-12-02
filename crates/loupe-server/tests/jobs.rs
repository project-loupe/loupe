//! End-to-end test for the worker-side job state machine: enqueue,
//! lease, heartbeat, submit a finding, complete. Covers the role
//! gating (admin can't lease; worker can't enqueue) and the dedup
//! semantics (same fingerprint twice ⇒ one row).

use std::net::SocketAddr;
use std::sync::Arc;

use common::wire::{
	CompleteOutcome, CompleteRequest, Finding, FindingDetail, FindingsBatch, HeartbeatRequest,
	JobInfo, LeaseEnvelope, LeasePayload, LeaseRequest, LeaseResponse, ListFindingsResponse,
	RegisterRepoRequest, RegisterWorkerRequest, RegisterWorkerResponse, ReportingSetup,
	RetryVerifyRequest, RetryVerifyResponse, ScanRequest, ScanResponse, Verdict, VerdictSubmission,
	JOB_CAPABILITY_HEADER, PROTOCOL_VERSION,
};
use loupe_core::{JobState, Severity};
use loupe_server::init::run_init;
use loupe_server::{serve, AppState, Config};
use loupe_storage::Db;
use loupe_tls::Ca;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

mod common;
use common::{pem_to_certificate, pem_to_identity};

#[tokio::test]
async fn review_scheduler_preserves_legacy_verify_first_through_http() {
	let f = bring_up_with_repo_and_worker().await;
	let first = enqueue_scan(&f, f.repo_id).await;
	let second = enqueue_scan(&f, f.repo_id).await;
	let finding = f.database.external_corruption(|c| {
		c.execute("UPDATE jobs SET enqueued_at=1 WHERE id=?1",[first.job_id])?;
		c.execute("UPDATE jobs SET enqueued_at=2 WHERE id=?1",[second.job_id])?;
		c.execute("INSERT INTO findings(repo_id,job_id,scanner_id,severity,title,description,fingerprint,state,created_at,report_identity) VALUES(?1,?2,'test','high','t','d','scheduler-parity','validating',0,randomblob(16))",(f.repo_id,first.job_id))?;
		Ok(c.last_insert_rowid())
	}).unwrap();
	let verify = common::with_repo(&f.db, f.repo_id, |scope| {
		loupe_storage::jobs::enqueue(
			scope,
			&loupe_storage::jobs::QueuedJob::<loupe_provenance::Operator> {
				kind: loupe_core::JobKind::Verify,
				incremental: false,
				since_sha: None,
				parent_job_id: Some(first.job_id),
				target_finding_id: Some(finding),
			},
			3,
		)
	})
	.unwrap();
	assert_eq!(lease_verify_job(&f.worker).await.job_id, verify);
	assert_eq!(lease_job(&f.worker).await.job_id, first.job_id);
	assert_eq!(lease_job(&f.worker).await.job_id, second.job_id);
	// Storage's legacy_verify_first_claims_leave_campaign_fairness_untouched
	// checks both fairness TEMP tables on their actual owning connection.
	f.handle.shutdown().await;
}

#[tokio::test]
async fn phase_advertisements_enable_only_validated_review_work() {
	use loupe_proto::review_lease::{LeaseList, ReviewCapability};
	use loupe_server::review::campaign;
	use loupe_server::review::policy::ReviewPolicy;
	let f = bring_up_with_repo_and_worker().await;
	let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
		as i64;
	let (campaign_id, job_id, generation_id) = common::with_repo(&f.db, f.repo_id, |scope| {
		let branch = common::marked::operator::text("main");
		let campaign::Opened::Created { campaign_id, job_id } = campaign::open(
			scope,
			&campaign::OpenCampaign {
				trigger: loupe_storage::campaigns::Trigger::Manual,
				requested_ref: campaign::RequestedRef::Branch(&branch),
				base_sha: None,
				kind_hint: campaign::KindHint::Incremental,
				fresh: false,
			},
			&ReviewPolicy::default(),
			now,
		)?
		else {
			panic!("created campaign")
		};
		let sha = common::marked::operator::text(&"a".repeat(40));
		let generation_id = campaign::pin(scope, campaign_id, job_id, &sha, now)?;
		Ok((campaign_id, job_id, generation_id))
	})
	.unwrap();
	let (lead_id, finding_id) = f.database.external_corruption(|conn| {
		let sha = "a".repeat(40);
		conn.execute("INSERT INTO leads(generation_id,identity_family,identity_anchor,identity_fingerprint,anchored_payload,anchored_digest,commit_sha,created_at) VALUES(?1,'memory-safety','allocation',?2,'{}',?2,?3,?4)",(generation_id,&[7_u8;32][..],&sha,now))?;
		let lead_id = conn.last_insert_rowid();
		conn.execute("INSERT INTO findings(repo_id,job_id,scanner_id,severity,title,description,fingerprint,state,created_at,report_identity) VALUES(?1,?2,'review','high','t','d','phase-gate','validating',?3,randomblob(16))",(f.repo_id,job_id,now))?;
		Ok((lead_id, conn.last_insert_rowid()))
	}).unwrap();
	let ids = f.database.external_corruption(|conn| {
		let mut ids = vec![job_id];
		for kind in ["drilldown", "verify"] {
			// Unsupported children have no admission authority; advertising
			// their phase cannot make them leaseable. Deliberately persist
			// these invalid V2 rows without using the V1 enqueue-policy API.
			let recipe = serde_json::json!({"version":1,"phase":kind}).to_string();
			conn.execute("INSERT INTO jobs(repo_id,kind,state,enqueued_at,campaign_id,generation_id,assigned_lead_id,target_finding_id,scheduling_band,effective_priority,eligible_at,recipe,workflow_contract_version) VALUES(?1,?2,'queued',?3,?4,?5,?6,?7,'urgent',100,?3,?8,?9)", rusqlite::params![f.repo_id,kind,now,campaign_id,generation_id,(kind=="drilldown").then_some(lead_id),(kind=="verify").then_some(finding_id),recipe,loupe_core::WORKFLOW_CONTRACT_VERSION])?;
			ids.push(conn.last_insert_rowid());
		}
		Ok(ids)
	})
	.unwrap();
	for (index, review_capabilities) in [
		LeaseList::default(),
		LeaseList::new(vec![
			ReviewCapability::Survey,
			ReviewCapability::Drilldown,
			ReviewCapability::Verify,
		])
		.unwrap(),
	]
	.into_iter()
	.enumerate()
	{
		let response = f
			.worker
			.post("https://loupe-server/v1/jobs/lease")
			.json(&LeaseRequest {
				protocol_version: PROTOCOL_VERSION,
				capabilities: vec!["verify:llm".into()],
				review_capabilities,
				wait_seconds: 0,
			})
			.send()
			.await
			.unwrap();
		assert!(response.status().is_success());
		// Observe the wire without reintroducing Deserialize on marked DTOs.
		let response = response.json::<serde_json::Value>().await.unwrap();
		if index == 0 {
			assert_eq!(response["kind"], "empty");
		} else {
			assert_eq!(response["kind"], "lease", "valid bootstrap must lease");
			assert_eq!(response["job_id"], ids[0]);
			assert_eq!(response["repo"]["branch"], "main");
			assert_eq!(response["head_branch"], "main");
			assert!(response.get("github_pat").is_none());
			assert_eq!(response["payload"]["kind"], "review_survey");
		}
		common::with_repo(&f.db, f.repo_id, |scope| {
			for (position, id) in ids.iter().enumerate() {
				let row = loupe_storage::jobs::get(scope, *id)?.unwrap();
				let expected =
					if index == 1 && position == 0 { JobState::Leased } else { JobState::Queued };
				assert_eq!(row.state, expected);
				assert_eq!(row.attempts, u32::from(index == 1 && position == 0));
			}
			Ok(())
		})
		.unwrap();
	}
	// Fairness TEMP-table assertions live with the storage-owned claim tests
	// so they observe the same connection that owns scheduler history.
	let scan = enqueue_scan(&f, f.repo_id).await;
	assert_eq!(
		lease_job(&f.worker).await.job_id,
		scan.job_id,
		"phase admission must preserve legacy progress"
	);
	f.handle.shutdown().await;
}

// Deliberately persisted lease fixture isolates control and legacy-access
// boundaries independently of phase evidence admission.
async fn campaign_verify_fixture() -> (Fixture, LeaseEnvelope, i64) {
	use loupe_server::review::campaign;
	use loupe_server::review::policy::ReviewPolicy;
	let f = bring_up_with_repo_and_worker().await;
	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_lease = lease_job(&f.worker).await;
	submit_finding(&f.worker, &scan_lease, finding("Phase boundary", "phase-boundary")).await;
	let finding_id = f
		.database
		.external_corruption(|conn| {
			let id =
				conn.query_row("SELECT id FROM findings WHERE job_id=?1", [scan.job_id], |row| {
					row.get::<_, i64>(0)
				})?;
			conn.execute("UPDATE findings SET state='validating' WHERE id=?1", [id])?;
			Ok(id)
		})
		.unwrap();
	common::with_repo(&f.db, f.repo_id, |scope| {
		loupe_storage::jobs::enqueue(
			scope,
			&loupe_storage::jobs::QueuedJob::<loupe_provenance::Operator> {
				kind: loupe_core::JobKind::Verify,
				incremental: false,
				since_sha: None,
				parent_job_id: Some(scan.job_id),
				target_finding_id: Some(finding_id),
			},
			0,
		)
	})
	.unwrap();
	let env = lease_verify_job(&f.worker).await;
	assert_eq!(
		f.worker
			.get(format!("https://loupe-server/v1/findings/{finding_id}"))
			.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
			.send()
			.await
			.unwrap()
			.status(),
		200,
		"ordinary verifier retains read access"
	);
	let job = common::job(&f.db, f.repo_id, env.job_id);
	let hash = blake3::hash(env.job_capability.expose_secret().as_bytes());
	assert_eq!(
		loupe_storage::scope::with_active_lease(
			&f.db,
			loupe_storage::jobs::ActiveLease {
				identity: loupe_storage::jobs::LeaseIdentity {
					job_id: job.id,
					worker_id: job.worker_id.unwrap(),
					capability_hash: hash.as_bytes()
				},
				now: job.lease_expires_at.unwrap() - 1,
			},
			|_| Ok(7)
		)
		.unwrap(),
		Some(7),
		"ordinary verifier retains transaction authority"
	);
	let campaign_id = common::with_repo(&f.db, f.repo_id, |scope| {
		let branch = common::marked::operator::text("main");
		let campaign::Opened::Created { campaign_id, .. } = campaign::open(
			scope,
			&campaign::OpenCampaign {
				trigger: loupe_storage::campaigns::Trigger::Manual,
				requested_ref: campaign::RequestedRef::Branch(&branch),
				base_sha: None,
				kind_hint: campaign::KindHint::Incremental,
				fresh: false,
			},
			&ReviewPolicy::default(),
			0,
		)?
		else {
			panic!("new campaign")
		};
		Ok(campaign_id)
	})
	.unwrap();
	f.database
		.external_corruption(|conn| {
			conn.execute("UPDATE jobs SET campaign_id=?2 WHERE id=?1", (env.job_id, campaign_id))?;
			Ok(())
		})
		.unwrap();
	(f, env, finding_id)
}

#[tokio::test]
async fn campaign_capability_cannot_read_legacy_finding_routes() {
	let (f, env, finding_id) = campaign_verify_fixture().await;
	let mut responses = Vec::new();
	for path in [
		format!("/v1/repos/{}/findings/search?q=Phase", f.repo_id),
		format!("/v1/findings/{finding_id}"),
		"/v1/findings/9223372036854775807".into(),
	] {
		let response = f
			.worker
			.get(format!("https://loupe-server{path}"))
			.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
			.send()
			.await
			.unwrap();
		responses.push((response.status().as_u16(), response.text().await.unwrap()));
	}
	assert_eq!(
		responses,
		vec![(403, "invalid or expired job capability".into()); 3],
		"campaign capability must not inherit repository-wide reads or an existence oracle"
	);
	assert_eq!(
		f.admin
			.get(format!("https://loupe-server/v1/findings/{finding_id}"))
			.send()
			.await
			.unwrap()
			.status(),
		200
	);
	f.handle.shutdown().await;
}

#[tokio::test]
async fn campaign_capability_cannot_submit_legacy_verdict() {
	let (f, env, finding_id) = campaign_verify_fixture().await;
	let response = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/verdict", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&VerdictSubmission {
			protocol_version: PROTOCOL_VERSION,
			verdict: Verdict::Dismissed { notes: Some("legacy route bypass".into()) },
		})
		.send()
		.await
		.unwrap();
	assert_eq!(response.status(), 403, "campaign verify must use phase finalization");
	f.database
		.external_corruption(|conn| {
			assert_eq!(
				conn.query_row("SELECT state FROM findings WHERE id=?1", [finding_id], |r| r
					.get::<_, String>(
					0
				))?,
				"validating"
			);
			assert_eq!(
				conn.query_row(
					"SELECT COUNT(*) FROM finding_verifications WHERE job_id=?1",
					[env.job_id],
					|r| r.get::<_, i64>(0)
				)?,
				0
			);
			Ok(())
		})
		.unwrap();
	f.handle.shutdown().await;
}

#[tokio::test]
async fn campaign_control_requires_phase_protocol_header() {
	let mut statuses = Vec::new();
	for operation in ["heartbeat", "complete"] {
		let (f, env, _) = campaign_verify_fixture().await;
		let body = if operation == "heartbeat" {
			serde_json::json!({"protocol_version":PROTOCOL_VERSION})
		} else {
			serde_json::json!({"protocol_version":PROTOCOL_VERSION,"outcome":"failed","error":"failed execution"})
		};
		let response = f
			.worker
			.post(format!("https://loupe-server/v1/jobs/{}/{operation}", env.job_id))
			.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
			.json(&body)
			.send()
			.await
			.unwrap();
		statuses.push(response.status().as_u16());
		assert_eq!(response.headers()["cache-control"], "no-store");
		let error: serde_json::Value = response.json().await.unwrap();
		assert_eq!(error["error"]["code"], "invalid_request");
		assert_eq!(
			error["error"]["detail"],
			serde_json::Value::Null,
			"closed errors never reflect request diagnostics"
		);
		f.database
			.external_corruption(|conn| {
				assert_eq!(
					conn.query_row("SELECT state FROM jobs WHERE id=?1", [env.job_id], |r| r
						.get::<_, String>(
						0
					))?,
					"leased"
				);
				Ok(())
			})
			.unwrap();
		f.handle.shutdown().await;
	}
	assert_eq!(
		statuses,
		vec![400, 400],
		"phase control requires its protocol header even though legacy control permits omission"
	);
}

#[tokio::test]
async fn campaign_capability_is_rejected_by_legacy_transaction_recheck() {
	let (f, env, _) = campaign_verify_fixture().await;
	let job = common::job(&f.db, f.repo_id, env.job_id);
	let hash = blake3::hash(env.job_capability.expose_secret().as_bytes());
	let result = loupe_storage::scope::with_active_lease(
		&f.db,
		loupe_storage::jobs::ActiveLease {
			identity: loupe_storage::jobs::LeaseIdentity {
				job_id: job.id,
				worker_id: job.worker_id.unwrap(),
				capability_hash: hash.as_bytes(),
			},
			now: job.lease_expires_at.unwrap() - 1,
		},
		|_| Ok(7),
	)
	.unwrap();
	assert_eq!(result, None, "transaction recheck must not grant campaign work legacy authority");
	f.handle.shutdown().await;
}

fn client(ca_cert_pem: &str, cert_pem: &str, key_pem: &str, addr: SocketAddr) -> reqwest::Client {
	reqwest::Client::builder()
		.add_root_certificate(pem_to_certificate(ca_cert_pem))
		.identity(pem_to_identity(cert_pem, key_pem))
		.resolve("loupe-server", addr)
		.use_rustls_tls()
		.build()
		.unwrap()
}

#[allow(dead_code)]
struct Fixture {
	handle: loupe_server::ServeHandle,
	addr: SocketAddr,
	db: Arc<Db>,
	admin: reqwest::Client,
	worker: reqwest::Client,
	repo_id: i64,
	ca_cert_pem: String,
	database: common::offline::OfflineDatabase,
}

async fn bring_up_with_repo_and_worker() -> Fixture {
	let tmp = tempfile::tempdir().unwrap();
	let init = run_init(
		&common::config_path(tmp.path()),
		&[common::config_hostname("loupe-server")],
		None,
	)
	.unwrap();

	let ca = Ca::from_pem(
		&std::fs::read_to_string(init.layout.ca_cert.as_path()).unwrap(),
		&std::fs::read_to_string(init.layout.ca_key.as_path()).unwrap(),
	)
	.unwrap();
	let server_cert_pem = std::fs::read_to_string(init.layout.server_cert.as_path()).unwrap();
	let server_key_pem = std::fs::read_to_string(init.layout.server_key.as_path()).unwrap();
	let ca_cert_pem = std::fs::read_to_string(init.layout.ca_cert.as_path()).unwrap();
	let ca_key_pem = std::fs::read_to_string(init.layout.ca_key.as_path()).unwrap();
	let mut database = common::offline::OfflineDatabase::new();

	let cfg = Config {
		bind_addr: "127.0.0.1:0".parse().unwrap(),
		db_path: common::config_path(database.path()),
		server_cert_pem: common::config_pem(&server_cert_pem),
		server_key_pem: common::config_pem(&server_key_pem),
		ca_cert_pem: common::config_pem(&ca_cert_pem),
		ca_key_pem: common::config_pem(&ca_key_pem),
	};
	let db = database.open();
	let admin_der = CertificateDer::pem_slice_iter(init.admin_bundle.cert_pem.as_bytes())
		.next()
		.unwrap()
		.unwrap();
	loupe_storage::registry::bootstrap_admin(
		&db,
		&loupe_tls::cert_fingerprint(admin_der.as_ref()),
		0,
	)
	.unwrap();
	let state = AppState::new(
		db.clone(),
		Arc::new(ca),
		Arc::new(loupe_server::reporters::GithubReporter::new().unwrap()),
	);
	let handle = serve(cfg, state).await.unwrap();
	let addr = handle.local_addr;
	std::mem::forget(tmp);

	let admin =
		client(&ca_cert_pem, &init.admin_bundle.cert_pem, init.admin_bundle.key_pem.expose(), addr);

	// Register a repo via the admin route, so we hit the real path.
	let req = RegisterRepoRequest {
		protocol_version: PROTOCOL_VERSION,
		clone_url: "https://github.com/acme/widget.git".into(),
		branch: Some("main".into()),
		scan_interval_seconds: None,
		reporting: ReportingSetup::GithubIssue {
			target_owner: "acme".into(),
			target_repo: "tracker".into(),
			github_pat: Some(loupe_provenance::Secret::new("ghp".into())),
		},
		scanner_config: serde_json::Value::Null,
		verification_enabled: Some(false),
		require_approval: None,
	};
	let resp = admin.post("https://loupe-server/v1/repos").json(&req).send().await.unwrap();
	assert_eq!(resp.status(), 201);
	let body: serde_json::Value = resp.json().await.unwrap();
	let repo_id = body["repo_id"].as_i64().unwrap();

	// Mint a worker.
	let resp = admin
		.post("https://loupe-server/v1/workers")
		.json(&RegisterWorkerRequest { protocol_version: PROTOCOL_VERSION, name: "w1".into() })
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 201);
	let bundle: RegisterWorkerResponse = resp.json().await.unwrap();
	let worker =
		client(&ca_cert_pem, &bundle.client_cert_pem, bundle.client_key_pem.expose(), addr);

	Fixture { handle, addr, db, admin, worker, repo_id, ca_cert_pem, database }
}

async fn register_repo(f: &Fixture, clone_url: &str, target_repo: &str) -> i64 {
	let req = RegisterRepoRequest {
		protocol_version: PROTOCOL_VERSION,
		clone_url: clone_url.into(),
		branch: Some("main".into()),
		scan_interval_seconds: None,
		reporting: ReportingSetup::GithubIssue {
			target_owner: "acme".into(),
			target_repo: target_repo.into(),
			github_pat: Some(loupe_provenance::Secret::new("ghp".into())),
		},
		scanner_config: serde_json::Value::Null,
		verification_enabled: Some(false),
		require_approval: None,
	};
	let resp = f.admin.post("https://loupe-server/v1/repos").json(&req).send().await.unwrap();
	assert_eq!(resp.status(), 201);
	let body: serde_json::Value = resp.json().await.unwrap();
	body["repo_id"].as_i64().unwrap()
}

async fn register_worker(f: &Fixture, name: &str) -> reqwest::Client {
	let resp = f
		.admin
		.post("https://loupe-server/v1/workers")
		.json(&RegisterWorkerRequest { protocol_version: PROTOCOL_VERSION, name: name.into() })
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 201);
	let bundle: RegisterWorkerResponse = resp.json().await.unwrap();
	client(&f.ca_cert_pem, &bundle.client_cert_pem, bundle.client_key_pem.expose(), f.addr)
}

async fn enqueue_scan(f: &Fixture, repo_id: i64) -> ScanResponse {
	let resp = f
		.admin
		.post(format!("https://loupe-server/v1/repos/{repo_id}/scan"))
		.json(&ScanRequest { protocol_version: PROTOCOL_VERSION, incremental: false })
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 201);
	resp.json().await.unwrap()
}

async fn lease_job(worker: &reqwest::Client) -> LeaseEnvelope {
	let resp = worker
		.post("https://loupe-server/v1/jobs/lease")
		.json(&LeaseRequest {
			protocol_version: PROTOCOL_VERSION,
			capabilities: vec!["scan:secrets".into()],
			review_capabilities: Default::default(),
			wait_seconds: 0,
		})
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());
	assert_eq!(resp.headers()["content-type"], "application/json");
	assert_eq!(resp.headers()[loupe_proto::PROTOCOL_VERSION_HEADER], PROTOCOL_VERSION.to_string());
	match resp.json::<LeaseResponse>().await.unwrap() {
		LeaseResponse::Lease(env) => *env,
		LeaseResponse::Empty { .. } => panic!("queue should not be empty"),
	}
}

async fn lease_verify_job(worker: &reqwest::Client) -> LeaseEnvelope {
	let resp = worker
		.post("https://loupe-server/v1/jobs/lease")
		.json(&LeaseRequest {
			protocol_version: PROTOCOL_VERSION,
			capabilities: vec!["verify:llm".into()],
			review_capabilities: Default::default(),
			wait_seconds: 0,
		})
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());
	assert_eq!(resp.headers()["content-type"], "application/json");
	assert_eq!(resp.headers()[loupe_proto::PROTOCOL_VERSION_HEADER], PROTOCOL_VERSION.to_string());
	match resp.json::<LeaseResponse>().await.unwrap() {
		LeaseResponse::Lease(env) => *env,
		LeaseResponse::Empty { .. } => panic!("verify queue should not be empty"),
	}
}

#[tokio::test]
async fn heartbeat_body_admission_preserves_empty_and_nonempty_semantics() {
	let f = bring_up_with_repo_and_worker().await;
	let queued = enqueue_scan(&f, f.repo_id).await;
	let lease = lease_job(&f.worker).await;
	assert_eq!(lease.job_id, queued.job_id);
	let url = format!("https://loupe-server/v1/jobs/{}/heartbeat", lease.job_id);
	let valid = format!(r#"{{"protocol_version":{PROTOCOL_VERSION}}}"#);
	let unknown = format!(r#"{{"protocol_version":{PROTOCOL_VERSION},"future":true}}"#);
	let duplicate = format!(
		r#"{{"protocol_version":{PROTOCOL_VERSION},"protocol_version":{PROTOCOL_VERSION}}}"#
	);
	for (label, content_type, body, expected, diagnostic) in [
		("empty without media type", None, "", 200, ""),
		("valid without media type", None, valid.as_str(), 200, ""),
		("valid non-json media type", Some("text/plain"), valid.as_str(), 200, ""),
		("unknown member", Some("application/json"), unknown.as_str(), 200, ""),
		("malformed", None, "{", 400, "invalid heartbeat body:"),
		("whitespace is not empty", None, " ", 400, "invalid heartbeat body:"),
		("missing version", Some("application/json"), "{}", 400, "invalid heartbeat body:"),
		("wrong type", None, r#"{"protocol_version":"wrong"}"#, 400, "invalid heartbeat body:"),
		("duplicate version", None, duplicate.as_str(), 400, "invalid heartbeat body:"),
		(
			"wrong version",
			None,
			r#"{"protocol_version":65535}"#,
			400,
			"unsupported protocol_version 65535",
		),
	] {
		let mut request =
			f.worker.post(&url).header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret());
		if let Some(content_type) = content_type {
			request = request.header("content-type", content_type);
		}
		let response = request.body(body.to_owned()).send().await.unwrap();
		assert_eq!(response.status().as_u16(), expected, "{label}");
		assert_eq!(
			response.headers()[loupe_proto::PROTOCOL_VERSION_HEADER],
			PROTOCOL_VERSION.to_string()
		);
		let text = response.text().await.unwrap();
		if expected == 200 {
			let heartbeat: loupe_proto::HeartbeatResponse = serde_json::from_str(&text).unwrap();
			assert_eq!(heartbeat.protocol_version, PROTOCOL_VERSION);
			assert!(heartbeat.lease_expires_at >= lease.lease_expires_at, "{label}");
		} else {
			assert!(text.starts_with(diagnostic), "{label}: {text}");
		}
	}
	// Rejections leave the actual lease usable, not just a fabricated request fixture.
	let response = f
		.worker
		.post(&url)
		.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
		.json(&HeartbeatRequest { protocol_version: PROTOCOL_VERSION })
		.send()
		.await
		.unwrap();
	assert_eq!(response.status(), 200);
	f.handle.shutdown().await;
}

#[tokio::test]
async fn heartbeat_body_and_protocol_checks_precede_capability_validation() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let lease = lease_job(&f.worker).await;
	let url = format!("https://loupe-server/v1/jobs/{}/heartbeat", lease.job_id);
	for (body, expected, diagnostic) in [
		("{", 400, "invalid heartbeat body:"),
		(r#"{"protocol_version":65535}"#, 400, "unsupported protocol_version 65535"),
		("", 403, ""),
	] {
		let response = f.worker.post(&url).body(body).send().await.unwrap();
		assert_eq!(response.status().as_u16(), expected);
		assert_eq!(
			response.headers()[loupe_proto::PROTOCOL_VERSION_HEADER],
			PROTOCOL_VERSION.to_string()
		);
		let text = response.text().await.unwrap();
		if !diagnostic.is_empty() {
			assert!(text.starts_with(diagnostic), "{text}");
		}
	}
	let response = f
		.worker
		.post(&url)
		.header(loupe_proto::PROTOCOL_VERSION_HEADER, "65535")
		.body("{")
		.send()
		.await
		.unwrap();
	assert_eq!(response.status(), 400);
	let text = response.text().await.unwrap();
	assert!(
		text.starts_with(&format!("unsupported {}", loupe_proto::PROTOCOL_VERSION_HEADER)),
		"{text}"
	);
	let response = f
		.worker
		.post(&url)
		.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(response.status(), 200);
	f.handle.shutdown().await;
}

#[tokio::test]
async fn ingress_heartbeat_error_does_not_reflect_supplied_values() {
	const SENTINEL: &str = "FAKE_HEARTBEAT_ERROR_SENTINEL";
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let lease = lease_job(&f.worker).await;
	let url = format!("https://loupe-server/v1/jobs/{}/heartbeat", lease.job_id);
	let positive = f
		.worker
		.post(&url)
		.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
		.json(&HeartbeatRequest { protocol_version: PROTOCOL_VERSION })
		.send()
		.await
		.unwrap();
	assert_eq!(positive.status(), 200);
	let response = f
		.worker
		.post(&url)
		.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
		.body(format!(r#"{{"protocol_version":"{SENTINEL}"}}"#))
		.send()
		.await
		.unwrap();
	assert_eq!(response.status(), 400);
	assert_eq!(
		response.headers()[loupe_proto::PROTOCOL_VERSION_HEADER],
		PROTOCOL_VERSION.to_string()
	);
	let error = response.text().await.unwrap();
	f.handle.shutdown().await;
	assert!(error.starts_with("invalid heartbeat body:"), "{error}");
	assert!(!error.contains(SENTINEL), "heartbeat rejection reflected a supplied value: {error}");
}

#[tokio::test]
async fn ingress_worker_enum_error_does_not_reflect_supplied_values() {
	const SENTINEL: &str = "FAKE_WORKER_OUTCOME_ERROR_SENTINEL";
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let lease = lease_job(&f.worker).await;
	let url = format!("https://loupe-server/v1/jobs/{}/complete", lease.job_id);
	let response = f
		.worker
		.post(&url)
		.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
		.json(&serde_json::json!({"protocol_version": PROTOCOL_VERSION, "outcome": SENTINEL}))
		.send()
		.await
		.unwrap();
	assert_eq!(response.status(), 422);
	let error = response.text().await.unwrap();
	let positive = f
		.worker
		.post(&url)
		.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Failed,
			head_sha: None,
			error: Some("controlled failure".into()),
		})
		.send()
		.await
		.unwrap();
	assert_eq!(positive.status(), 204, "valid outcome still completes the unchanged lease");
	f.handle.shutdown().await;
	assert!(error.starts_with("Failed to deserialize"), "{error}");
	assert!(!error.contains(SENTINEL), "worker rejection reflected an unknown enum value: {error}");
}

fn ingress_llm_submission(title: &str, description: &str) -> serde_json::Value {
	serde_json::json!({
		"protocol_version": PROTOCOL_VERSION,
		"severity": "high", "title": title, "description": description,
		"file_path": "src/lib.rs", "line_start": 1, "line_end": 1,
		"poc_unified": "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n old\n+#[test] fn triggers_bug() {}\n",
		"fingerprint": "d".repeat(64)
	})
}

#[tokio::test]
async fn ingress_llm_length_checks_use_trimmed_views() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let lease = lease_job(&f.worker).await;
	let url = format!("https://loupe-server/v1/jobs/{}/llm-findings", lease.job_id);
	for (title, description, expected) in [
		(format!("  {}  ", "t".repeat(7)), "d".repeat(80), 400),
		("t".repeat(8), format!("\r\n\t{}  ", "d".repeat(79)), 400),
		("t".repeat(8), "d".repeat(80), 204),
	] {
		let response = f
			.worker
			.post(&url)
			.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
			.json(&ingress_llm_submission(&title, &description))
			.send()
			.await
			.unwrap();
		assert_eq!(response.status(), expected);
	}
	let stored = common::findings(&f.db, f.repo_id);
	let (count, title, description) =
		(stored.len(), stored[0].title.expose(), stored[0].description.expose());
	assert_eq!((count, title.len(), description.len()), (1, 8, 80));
	f.handle.shutdown().await;
}

#[tokio::test]
async fn ingress_llm_route_retains_original_title_and_description() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let lease = lease_job(&f.worker).await;
	let title = "  Cafe\u{301} index permits denial of service  ";
	let description = "\r\n\tAn attacker-controlled Cafe\u{301} index reaches the slice operation without a bounds check and can reliably terminate the service process.\r\n  ";
	let response = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/llm-findings", lease.job_id))
		.header(JOB_CAPABILITY_HEADER, lease.job_capability.expose_secret())
		.json(&ingress_llm_submission(title, description))
		.send()
		.await
		.unwrap();
	assert_eq!(response.status(), 204, "exact-content fixture must first be admitted");
	let stored = common::findings(&f.db, f.repo_id);
	let (id, stored_title, stored_description) = (
		stored[0].id,
		stored[0].title.expose().to_owned(),
		stored[0].description.expose().to_owned(),
	);
	let response =
		f.admin.get(format!("https://loupe-server/v1/findings/{id}")).send().await.unwrap();
	assert_eq!(response.status(), 200);
	let detail: FindingDetail = response.json().await.unwrap();
	f.handle.shutdown().await;
	assert_eq!(
		(
			stored_title.as_str(),
			stored_description.as_str(),
			detail.title.as_str(),
			detail.description.as_str()
		),
		(title, description, title, description),
		"LLM admission must retain original title/description in storage and HTTP readback"
	);
}

/// Equal fields must remain distinct original
/// tokens, and transport/storage/readback must retain final-newline variants.
#[tokio::test]
async fn atomic_m_batch_roundtrip_preserves_equal_fields_and_final_newlines() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let lease = lease_job(&f.worker).await;
	for (index, suffix) in ["", "\n", "\n\n\n"].into_iter().enumerate() {
		let single = " Cafe\u{301} same  ";
		let exact = format!(" Cafe\u{301}\r\n\t same  {suffix}");
		let original = Finding {
			scanner_id: single.into(),
			title: single.into(),
			description: exact.clone(),
			patch_unified: Some(exact.clone()),
			poc_unified: Some(exact.clone()),
			file_path: Some("src/cafe\u{301}.rs".into()),
			..finding(single, &format!("atomic-m-{index}"))
		};
		submit_finding(&f.worker, &lease, original.clone()).await;
		let stored = common::findings(&f.db, f.repo_id)
			.into_iter()
			.find(|stored| stored.fingerprint.expose() == original.fingerprint)
			.unwrap();
		let (id, scanner, title, description, patch, poc, path) = (
			stored.id,
			stored.scanner_id.expose().to_owned(),
			stored.title.expose().to_owned(),
			stored.description.expose().to_owned(),
			stored.patch_unified.as_ref().unwrap().expose().to_owned(),
			stored.poc_unified.as_ref().unwrap().expose().to_owned(),
			stored.file_path.as_ref().unwrap().expose().to_owned(),
		);
		assert_eq!(
			(
				scanner.as_str(),
				title.as_str(),
				description.as_str(),
				patch.as_str(),
				poc.as_str(),
				path.as_str()
			),
			(single, single, exact.as_str(), exact.as_str(), exact.as_str(), "src/cafe\u{301}.rs")
		);
		let response =
			f.admin.get(format!("https://loupe-server/v1/findings/{id}")).send().await.unwrap();
		assert_eq!(response.status(), 200);
		let detail: FindingDetail = response.json().await.unwrap();
		assert_eq!(detail.scanner_id, single);
		assert_eq!(detail.title, single);
		assert_eq!(detail.description, exact);
		assert_eq!(detail.patch_unified.as_deref(), Some(exact.as_str()));
		assert_eq!(detail.poc_unified.as_deref(), Some(exact.as_str()));
		assert_eq!(detail.file_path.as_deref(), Some("src/cafe\u{301}.rs"));
	}
	f.handle.shutdown().await;
}

#[tokio::test]
async fn cloned_capability_authenticates_after_lease_owner_drops() {
	let f = bring_up_with_repo_and_worker().await;
	let queued = enqueue_scan(&f, f.repo_id).await;
	let client = loupe_worker::ServerClient::from_parts(
		f.worker.clone(),
		"https://loupe-server/".parse().unwrap(),
	);
	let response = client.lease(vec!["scan:secrets"], 0).await.unwrap();
	let loupe_proto::LeaseResponse::Lease(lease) = response else {
		panic!("expected queued lease")
	};
	assert_eq!(lease.job_id, queued.job_id);
	let capability = lease.job_capability.clone();
	drop(lease);

	let heartbeat = client.heartbeat(queued.job_id, &capability).await.unwrap();
	assert_eq!(heartbeat.protocol_version, PROTOCOL_VERSION);
	let wrong = loupe_proto::JobCapability::from_secret("0".repeat(43));
	let error = client.heartbeat(queued.job_id, &wrong).await.unwrap_err();
	assert!(error.to_string().contains("403"), "wrong capability must fail authentication");

	let worker2 = register_worker(&f, "capability-other-worker").await;
	let other =
		loupe_worker::ServerClient::from_parts(worker2, "https://loupe-server/".parse().unwrap());
	let error = other.heartbeat(queued.job_id, &capability).await.unwrap_err();
	assert!(error.to_string().contains("403"), "capability must remain bound to its worker");

	let second_handle = capability.clone();
	drop(capability);
	client.heartbeat(queued.job_id, &second_handle).await.unwrap();
	f.handle.shutdown().await;
}

async fn submit_finding(worker: &reqwest::Client, env: &LeaseEnvelope, finding: Finding) {
	let resp = worker
		.post(format!("https://loupe-server/v1/jobs/{}/findings", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&FindingsBatch { protocol_version: PROTOCOL_VERSION, findings: vec![finding] })
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);
}

async fn submit_many_findings(worker: &reqwest::Client, env: &LeaseEnvelope, count: usize) {
	for i in 0..count {
		submit_finding(worker, env, finding(&format!("Finding {i:03}"), &format!("fp-{i:03}")))
			.await;
	}
}

fn finding(title: &str, fingerprint: &str) -> Finding {
	Finding {
		scanner_id: "regex".into(),
		severity: Severity::High,
		title: title.into(),
		description: format!("{title} description"),
		file_path: Some("src/x.rs".into()),
		line_start: Some(1),
		line_end: Some(1),
		cwe: None,
		patch_unified: None,
		poc_unified: None,
		fingerprint: fingerprint.into(),
	}
}

#[tokio::test]
async fn list_routes_accept_positive_limits() {
	let f = bring_up_with_repo_and_worker().await;
	let repo_b = register_repo(&f, "https://github.com/acme/b.git", "tracker-b").await;
	let repo_c = register_repo(&f, "https://github.com/acme/c.git", "tracker-c").await;

	let repos = f.admin.get("https://loupe-server/v1/repos?limit=2").send().await.unwrap();
	assert!(repos.status().is_success());
	let repos: common::wire::ListReposResponse = repos.json().await.unwrap();
	assert_eq!(repos.repos.len(), 2);

	enqueue_scan(&f, f.repo_id).await;
	enqueue_scan(&f, repo_b).await;
	enqueue_scan(&f, repo_c).await;

	let jobs = f.admin.get("https://loupe-server/v1/jobs?limit=2").send().await.unwrap();
	assert!(jobs.status().is_success());
	let jobs: Vec<JobInfo> = jobs.json().await.unwrap();
	assert_eq!(jobs.len(), 2);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn list_routes_reject_non_positive_limits() {
	let f = bring_up_with_repo_and_worker().await;
	let paths = [
		"/v1/repos?limit=0".to_owned(),
		"/v1/jobs?limit=-1".to_owned(),
		format!("/v1/repos/{}/findings?limit=0", f.repo_id),
	];

	for path in paths {
		let resp = f.admin.get(format!("https://loupe-server{path}")).send().await.unwrap();
		assert_eq!(resp.status(), 400, "{path} should reject non-positive limits");
		let body = resp.text().await.unwrap();
		assert!(body.contains("limit must be positive"), "unexpected body for {path}: {body}");
	}

	f.handle.shutdown().await;
}

#[tokio::test]
async fn job_list_filters_by_state_and_kind() {
	let f = bring_up_with_repo_and_worker().await;
	let repo_b = register_repo(&f, "https://github.com/acme/b.git", "tracker-b").await;

	let list = |query: &str| {
		let admin = f.admin.clone();
		let url = format!("https://loupe-server/v1/jobs?{query}");
		async move {
			let resp = admin.get(url).send().await.unwrap();
			assert!(resp.status().is_success(), "{} for {}", resp.status(), resp.url());
			resp.json::<Vec<JobInfo>>().await.unwrap()
		}
	};

	let first = enqueue_scan(&f, f.repo_id).await;
	enqueue_scan(&f, repo_b).await;
	// Lease one so the two jobs sit in different states.
	let leased = lease_job(&f.worker).await;
	assert_eq!(leased.job_id, first.job_id, "oldest queued job leases first");

	let queued = list("state=queued").await;
	assert_eq!(queued.len(), 1, "exactly one job is still queued: {queued:?}");
	assert!(queued.iter().all(|j| j.state == JobState::Queued));

	let leased_jobs = list("state=leased").await;
	assert_eq!(leased_jobs.len(), 1);
	assert_eq!(leased_jobs[0].job_id, first.job_id);

	// A comma-separated set is one request for the whole "finished" group,
	// which is why the filter takes a list rather than a single value.
	assert!(list("state=succeeded,failed,cancelled").await.is_empty(), "nothing has finished yet");
	let both = list("state=queued,leased").await;
	assert_eq!(both.len(), 2, "the set matches either state: {both:?}");

	// kind composes with state as AND.
	assert_eq!(list("kind=scan").await.len(), 2);
	assert!(list("kind=verify").await.is_empty(), "no verify jobs exist yet");
	assert_eq!(list("state=queued&kind=scan").await.len(), 1);
	assert!(list("state=queued&kind=verify").await.is_empty());

	// Filters compose with limit.
	assert_eq!(list("state=queued,leased&limit=1").await.len(), 1);

	f.handle.shutdown().await;
}

/// A typo'd filter that silently returned everything would be worse than
/// an error: the caller would believe it had filtered.
#[tokio::test]
async fn job_list_rejects_unknown_state_and_kind() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;

	let cases = [
		("state=bogus", "unknown job state"),
		("state=queued,bogus", "unknown job state"),
		("state=", "state must name at least one job state"),
		("kind=bogus", "unknown job kind"),
	];
	for (query, expected) in cases {
		let resp =
			f.admin.get(format!("https://loupe-server/v1/jobs?{query}")).send().await.unwrap();
		assert_eq!(resp.status(), 400, "{query} should be rejected");
		let body = resp.text().await.unwrap();
		assert!(body.contains(expected), "unexpected body for {query}: {body}");
	}

	f.handle.shutdown().await;
}

#[tokio::test]
async fn finding_list_limit_can_exceed_default_page() {
	let f = bring_up_with_repo_and_worker().await;
	let scan = enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	assert_eq!(env.job_id, scan.job_id);
	submit_many_findings(&f.worker, &env, 101).await;

	let default_resp = f
		.admin
		.get(format!("https://loupe-server/v1/repos/{}/findings", f.repo_id))
		.send()
		.await
		.unwrap();
	assert!(default_resp.status().is_success());
	let default_body: ListFindingsResponse = default_resp.json().await.unwrap();
	assert_eq!(default_body.findings.len(), 100);

	let resp = f
		.admin
		.get(format!("https://loupe-server/v1/repos/{}/findings?limit=101", f.repo_id))
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());
	let body: ListFindingsResponse = resp.json().await.unwrap();
	assert_eq!(body.findings.len(), 101);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn end_to_end_scan_lifecycle() {
	let f = bring_up_with_repo_and_worker().await;

	// Admin enqueues a scan.
	let resp = f
		.admin
		.post(format!("https://loupe-server/v1/repos/{}/scan", f.repo_id))
		.json(&ScanRequest { protocol_version: PROTOCOL_VERSION, incremental: false })
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 201);
	let scan: ScanResponse = resp.json().await.unwrap();

	// Worker leases.
	let resp = f
		.worker
		.post("https://loupe-server/v1/jobs/lease")
		.json(&LeaseRequest {
			protocol_version: PROTOCOL_VERSION,
			capabilities: vec!["scan:secrets".into()],
			review_capabilities: Default::default(),
			wait_seconds: 0,
		})
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());
	let body: LeaseResponse = resp.json().await.unwrap();
	let env = match body {
		LeaseResponse::Lease(e) => *e,
		LeaseResponse::Empty { .. } => panic!("queue should not be empty"),
	};
	assert_eq!(env.job_id, scan.job_id);
	assert_eq!(env.repo.clone_url, "https://github.com/acme/widget.git");

	// Heartbeat extends the lease.
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/heartbeat", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());

	// Submit a finding (twice — second one must be a dedup no-op).
	let f1 = common::wire::Finding {
		scanner_id: "regex".into(),
		severity: Severity::High,
		title: "AWS access key".into(),
		description: "Found AKIA token".into(),
		file_path: Some("src/x.rs".into()),
		line_start: Some(1),
		line_end: Some(1),
		cwe: None,
		patch_unified: None,
		poc_unified: None,
		fingerprint: "fp1".into(),
	};
	for _ in 0..2 {
		let resp = f
			.worker
			.post(format!("https://loupe-server/v1/jobs/{}/findings", env.job_id))
			.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
			.json(&FindingsBatch { protocol_version: PROTOCOL_VERSION, findings: vec![f1.clone()] })
			.send()
			.await
			.unwrap();
		assert_eq!(resp.status(), 204);
	}

	// Complete with success.
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	// Findings table has exactly one row (dedup worked).
	let count: i64 = i64::try_from(common::findings(&f.db, f.repo_id).len()).unwrap();
	assert_eq!(count, 1);

	// Job is succeeded; repo's last_scanned_sha is updated.
	let job = f
		.admin
		.get(format!("https://loupe-server/v1/jobs/{}", env.job_id))
		.send()
		.await
		.unwrap()
		.json::<serde_json::Value>()
		.await
		.unwrap();
	assert_eq!(job["state"], "succeeded");
	assert_eq!(job["head_sha"], "abc123");

	// scan_history row was written.
	let history_count: i64 = f
		.database
		.external_corruption(|c| {
			Ok(c.query_row("SELECT COUNT(*) FROM scan_history", [], |r| r.get(0))?)
		})
		.unwrap();
	assert_eq!(history_count, 1);

	f.handle.shutdown().await;
}

/// A job listing has to answer "how long did this take, who ran it, and
/// why did it fail" without a second round-trip, so the lease/timing/error
/// block must be populated at each stage rather than only in the DB.
#[tokio::test]
async fn job_info_reports_lease_timing_and_failure_detail() {
	let f = bring_up_with_repo_and_worker().await;

	let get_job = |job_id: i64| {
		let admin = f.admin.clone();
		async move {
			admin
				.get(format!("https://loupe-server/v1/jobs/{job_id}"))
				.send()
				.await
				.unwrap()
				.json::<JobInfo>()
				.await
				.unwrap()
		}
	};

	// Queued: nothing has run yet, so the whole block is absent.
	let scan = enqueue_scan(&f, f.repo_id).await;
	let queued = get_job(scan.job_id).await;
	assert_eq!(queued.state, JobState::Queued);
	assert_eq!(queued.worker_id, None, "a queued job has no worker");
	assert_eq!(queued.lease_expires_at, None);
	assert_eq!(queued.started_at, None);
	assert_eq!(queued.finished_at, None);
	assert_eq!(queued.error, None);

	// Leased: worker and lease deadline become visible.
	let env = lease_job(&f.worker).await;
	let leased = get_job(env.job_id).await;
	assert_eq!(leased.state, JobState::Leased);
	assert!(leased.worker_id.is_some(), "a leased job names its worker");
	let lease_expires_at = leased.lease_expires_at.expect("leased job has a lease deadline");
	let started_at = leased.started_at.expect("leased job has a start time");
	assert!(
		lease_expires_at > started_at,
		"lease deadline {lease_expires_at} must be after start {started_at}"
	);
	assert_eq!(leased.finished_at, None, "a leased job has not finished");

	// Failed: the worker's reason reaches the listing verbatim.
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Failed,
			head_sha: None,
			error: Some("clone failed: host unreachable".into()),
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let failed = get_job(env.job_id).await;
	assert_eq!(failed.state, JobState::Failed);
	assert_eq!(failed.error.as_deref(), Some("clone failed: host unreachable"));
	let finished_at = failed.finished_at.expect("a terminal job has a finish time");
	assert!(
		finished_at >= failed.started_at.expect("still has its start time"),
		"finish {finished_at} must not precede start"
	);
	assert_eq!(failed.attempts, 1, "one lease means one attempt");

	// The same detail shows up in the list view, not just the by-id route.
	let listed: Vec<JobInfo> =
		f.admin.get("https://loupe-server/v1/jobs").send().await.unwrap().json().await.unwrap();
	let listed = listed.iter().find(|j| j.job_id == env.job_id).expect("job is listed");
	assert_eq!(listed.error.as_deref(), Some("clone failed: host unreachable"));
	assert_eq!(listed.finished_at, Some(finished_at));

	f.handle.shutdown().await;
}

#[tokio::test]
async fn failed_scan_discards_pending_findings_so_retry_can_insert_them() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let failed_scan = enqueue_scan(&f, f.repo_id).await;
	let failed_env = lease_job(&f.worker).await;
	assert_eq!(failed_env.job_id, failed_scan.job_id);
	submit_finding(&f.worker, &failed_env, finding("Partial scan finding", "fp-retryable")).await;
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", failed_env.job_id))
		.header(JOB_CAPABILITY_HEADER, failed_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Failed,
			head_sha: None,
			error: Some("scanner failed after submitting findings".into()),
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let failed_job_findings = common::findings(&f.db, f.repo_id)
		.iter()
		.filter(|finding| finding.job_id == failed_env.job_id)
		.count();
	assert_eq!(failed_job_findings, 0, "failed scans must not leave dedup-blocking findings");
	let repo = common::repo(&f.db, f.repo_id);
	assert!(repo.last_scanned_sha.is_none());
	assert!(repo.last_scanned_at.is_none());
	assert_eq!(common::job(&f.db, f.repo_id, failed_env.job_id).state, JobState::Failed);
	assert!(common::jobs(&f.db, f.repo_id)
		.iter()
		.all(|job| job.kind != loupe_core::JobKind::Verify));
	let history_count: i64 = f
		.database
		.external_corruption(|conn| {
			Ok(conn.query_row("SELECT COUNT(*) FROM scan_history", [], |row| row.get(0))?)
		})
		.unwrap();
	assert_eq!(history_count, 0, "failed scans must not record successful scan history");

	let retried_scan = enqueue_scan(&f, f.repo_id).await;
	let retried_env = lease_job(&f.worker).await;
	assert_eq!(retried_env.job_id, retried_scan.job_id);
	submit_finding(&f.worker, &retried_env, finding("Partial scan finding", "fp-retryable")).await;
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", retried_env.job_id))
		.header(JOB_CAPABILITY_HEADER, retried_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let stored = common::findings(&f.db, f.repo_id)
		.into_iter()
		.find(|finding| finding.fingerprint.expose() == "fp-retryable")
		.unwrap();
	let (finding_job_id, finding_state) = (stored.job_id, stored.state.as_str());
	let verify_jobs = common::jobs(&f.db, f.repo_id)
		.iter()
		.filter(|job| {
			job.kind == loupe_core::JobKind::Verify
				&& job.parent_job_id == Some(retried_env.job_id)
				&& job.target_finding_id == Some(stored.id)
		})
		.count();
	assert_eq!(finding_job_id, retried_env.job_id);
	assert_eq!(finding_state, "validating");
	assert_eq!(verify_jobs, 1);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn scan_success_without_head_sha_is_rejected_without_mutating_job() {
	let f = bring_up_with_repo_and_worker().await;
	let scan = enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	assert_eq!(env.job_id, scan.job_id);

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: None,
			error: None,
		})
		.send()
		.await
		.unwrap();
	let status = resp.status();
	let body = resp.text().await.unwrap_or_default();
	assert_eq!(status, 400, "{body}");
	assert!(body.contains("head_sha"), "response should explain missing head_sha: {body}");

	let (state, finished_at, lease_expires_at, history_count): (
		String,
		Option<i64>,
		Option<i64>,
		i64,
	) = f
		.database
		.external_corruption(|c| {
			let (state, finished_at, lease_expires_at) = c.query_row(
				"SELECT state, finished_at, lease_expires_at FROM jobs WHERE id = ?1",
				[env.job_id],
				|r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
			)?;
			let history_count = c.query_row(
				"SELECT COUNT(*) FROM scan_history WHERE job_id = ?1",
				[env.job_id],
				|r| r.get(0),
			)?;
			Ok((state, finished_at, lease_expires_at, history_count))
		})
		.unwrap();
	assert_eq!(state, "leased");
	assert!(finished_at.is_none());
	assert!(lease_expires_at.is_some());
	assert_eq!(history_count, 0);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn verify_success_without_verdict_is_rejected_without_mutating_job() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_env = lease_job(&f.worker).await;
	assert_eq!(scan_env.job_id, scan.job_id);
	submit_finding(&f.worker, &scan_env, finding("Needs verdict", "fp-needs-verdict")).await;
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan_env.job_id))
		.header(JOB_CAPABILITY_HEADER, scan_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let verify_env = lease_verify_job(&f.worker).await;
	let finding_id = match &verify_env.payload {
		LeasePayload::Verify { finding_id, .. } => *finding_id,
		other => panic!("expected verify payload, got {other:?}"),
	};
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", verify_env.job_id))
		.header(JOB_CAPABILITY_HEADER, verify_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	let status = resp.status();
	let body = resp.text().await.unwrap_or_default();
	assert_eq!(status, 409, "{body}");
	assert!(body.contains("verdict"), "response should explain missing verdict: {body}");

	let (job_state, finding_state, verdict_count): (String, String, i64) = f
		.database
		.external_corruption(|c| {
			let job_state =
				c.query_row("SELECT state FROM jobs WHERE id = ?1", [verify_env.job_id], |r| {
					r.get(0)
				})?;
			let finding_state =
				c.query_row("SELECT state FROM findings WHERE id = ?1", [finding_id], |r| {
					r.get(0)
				})?;
			let verdict_count = c.query_row(
				"SELECT COUNT(*) FROM finding_verifications WHERE job_id = ?1",
				[verify_env.job_id],
				|r| r.get(0),
			)?;
			Ok((job_state, finding_state, verdict_count))
		})
		.unwrap();
	assert_eq!(job_state, "leased");
	assert_eq!(finding_state, "validating");
	assert_eq!(verdict_count, 0);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn verify_success_after_verdict_is_still_accepted() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_env = lease_job(&f.worker).await;
	assert_eq!(scan_env.job_id, scan.job_id);
	submit_finding(&f.worker, &scan_env, finding("Dismissed verdict", "fp-dismissed-ok")).await;
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan_env.job_id))
		.header(JOB_CAPABILITY_HEADER, scan_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let verify_env = lease_verify_job(&f.worker).await;
	let finding_id = match &verify_env.payload {
		LeasePayload::Verify { finding_id, .. } => *finding_id,
		other => panic!("expected verify payload, got {other:?}"),
	};
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/verdict", verify_env.job_id))
		.header(JOB_CAPABILITY_HEADER, verify_env.job_capability.expose_secret())
		.json(&VerdictSubmission {
			protocol_version: PROTOCOL_VERSION,
			verdict: Verdict::Dismissed { notes: Some("false positive".into()) },
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", verify_env.job_id))
		.header(JOB_CAPABILITY_HEADER, verify_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let job_state = common::job(&f.db, f.repo_id, verify_env.job_id).state.as_str();
	let finding_state = common::finding(&f.db, f.repo_id, finding_id).state.as_str();
	assert_eq!(job_state, "succeeded");
	assert_eq!(finding_state, "dismissed");

	f.handle.shutdown().await;
}

#[tokio::test]
async fn admin_can_cancel_queued_job() {
	let f = bring_up_with_repo_and_worker().await;
	let scan = enqueue_scan(&f, f.repo_id).await;

	let resp = f
		.admin
		.post(format!("https://loupe-server/v1/jobs/{}/cancel", scan.job_id))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 200);
	let job: JobInfo = resp.json().await.unwrap();
	assert_eq!(job.job_id, scan.job_id);
	assert_eq!(job.state, JobState::Cancelled);

	let resp = f
		.worker
		.post("https://loupe-server/v1/jobs/lease")
		.json(&LeaseRequest {
			protocol_version: PROTOCOL_VERSION,
			capabilities: vec!["scan:secrets".into()],
			review_capabilities: Default::default(),
			wait_seconds: 0,
		})
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());
	let body: LeaseResponse = resp.json().await.unwrap();
	assert!(matches!(body, LeaseResponse::Empty { .. }));

	let resp = f
		.admin
		.post(format!("https://loupe-server/v1/jobs/{}/cancel", scan.job_id))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 409);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn cancel_leased_scan_discards_pending_findings_and_invalidates_worker() {
	let f = bring_up_with_repo_and_worker().await;
	let scan = enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	assert_eq!(env.job_id, scan.job_id);
	submit_finding(&f.worker, &env, finding("Cancelled scan finding", "fp-cancel-scan")).await;

	let resp = f
		.admin
		.post(format!("https://loupe-server/v1/jobs/{}/cancel", env.job_id))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 200);
	let job: JobInfo = resp.json().await.unwrap();
	assert_eq!(job.state, JobState::Cancelled);

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/heartbeat", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&HeartbeatRequest { protocol_version: PROTOCOL_VERSION })
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 403);

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Failed,
			head_sha: None,
			error: Some("worker lost race to cancel".into()),
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 403);

	let pending_findings = common::findings(&f.db, f.repo_id)
		.iter()
		.filter(|finding| finding.job_id == env.job_id)
		.count();
	assert_eq!(pending_findings, 0);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn cancel_verify_job_leaves_target_finding_validating() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_env = lease_job(&f.worker).await;
	assert_eq!(scan_env.job_id, scan.job_id);
	submit_finding(&f.worker, &scan_env, finding("Cancel verify", "fp-cancel-verify")).await;
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan_env.job_id))
		.header(JOB_CAPABILITY_HEADER, scan_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let verify_env = lease_verify_job(&f.worker).await;
	let finding_id = match &verify_env.payload {
		LeasePayload::Verify { finding_id, .. } => *finding_id,
		other => panic!("expected verify payload, got {other:?}"),
	};
	let resp = f
		.admin
		.post(format!("https://loupe-server/v1/jobs/{}/cancel", verify_env.job_id))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 200);

	let job_state = common::job(&f.db, f.repo_id, verify_env.job_id).state.as_str();
	let finding_state = common::finding(&f.db, f.repo_id, finding_id).state.as_str();
	assert_eq!(job_state, "cancelled");
	assert_eq!(finding_state, "validating");

	f.handle.shutdown().await;
}

#[tokio::test]
async fn cancel_rejects_terminal_jobs() {
	let f = bring_up_with_repo_and_worker().await;
	let scan = enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	assert_eq!(env.job_id, scan.job_id);
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let resp = f
		.admin
		.post(format!("https://loupe-server/v1/jobs/{}/cancel", env.job_id))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 409);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn admin_can_retry_failed_verify_job() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_env = lease_job(&f.worker).await;
	assert_eq!(scan_env.job_id, scan.job_id);
	submit_finding(&f.worker, &scan_env, finding("Needs verification", "fp-verify")).await;

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan_env.job_id))
		.header(JOB_CAPABILITY_HEADER, scan_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let verify_env = lease_verify_job(&f.worker).await;
	let finding_id = match &verify_env.payload {
		LeasePayload::Verify { finding_id, reviewed_sha, .. } => {
			assert_eq!(reviewed_sha.as_deref(), Some("abc123"));
			*finding_id
		},
		other => panic!("expected verify payload, got {other:?}"),
	};

	let before_deadline: i64 = f
		.database
		.external_corruption(|c| {
			Ok(c.query_row(
				"SELECT validating_deadline FROM findings WHERE id = ?1",
				[finding_id],
				|r| r.get(0),
			)?)
		})
		.unwrap();

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", verify_env.job_id))
		.header(JOB_CAPABILITY_HEADER, verify_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Failed,
			head_sha: None,
			error: Some("codex CLI exited with exit status: 1".into()),
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let retried: serde_json::Value = f
		.admin
		.post(format!("https://loupe-server/v1/jobs/{}/retry", verify_env.job_id))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert_eq!(retried["job_id"], verify_env.job_id);
	assert_eq!(retried["state"], "queued");
	assert_eq!(retried["attempts"], 0);

	let (state, attempts, error, after_deadline): (String, i64, Option<String>, i64) = f
		.database
		.external_corruption(|c| {
			Ok(c.query_row(
				"SELECT j.state, j.attempts, j.error, f.validating_deadline
				   FROM jobs j
				   JOIN findings f ON f.id = j.target_finding_id
				  WHERE j.id = ?1",
				[verify_env.job_id],
				|r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
			)?)
		})
		.unwrap();
	assert_eq!(state, "queued");
	assert_eq!(attempts, 0);
	assert!(error.is_none());
	assert!(after_deadline >= before_deadline);

	let retried_env = lease_verify_job(&f.worker).await;
	assert_eq!(retried_env.job_id, verify_env.job_id);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn terminal_inconclusive_verdict_dismisses_finding_immediately() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_env = lease_job(&f.worker).await;
	assert_eq!(scan_env.job_id, scan.job_id);
	submit_finding(&f.worker, &scan_env, finding("Missing revision", "fp-missing-rev")).await;

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan_env.job_id))
		.header(JOB_CAPABILITY_HEADER, scan_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let verify_env = lease_verify_job(&f.worker).await;
	let finding_id = match &verify_env.payload {
		LeasePayload::Verify { finding_id, reviewed_sha, .. } => {
			assert_eq!(reviewed_sha.as_deref(), Some("abc123"));
			*finding_id
		},
		other => panic!("expected verify payload, got {other:?}"),
	};

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/verdict", verify_env.job_id))
		.header(JOB_CAPABILITY_HEADER, verify_env.job_capability.expose_secret())
		.json(&VerdictSubmission {
			protocol_version: PROTOCOL_VERSION,
			verdict: Verdict::Inconclusive {
				reason: "original revision unavailable".into(),
				terminal: true,
			},
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let (state, dismissed_at, verdict): (String, Option<i64>, String) = f
		.database
		.external_corruption(|c| {
			Ok(c.query_row(
				"SELECT f.state, f.dismissed_at, v.verdict
				   FROM findings f
				   JOIN finding_verifications v ON v.finding_id = f.id
				  WHERE f.id = ?1",
				[finding_id],
				|r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
			)?)
		})
		.unwrap();
	assert_eq!(state, "dismissed");
	assert!(dismissed_at.is_some());
	assert_eq!(verdict, "inconclusive");

	f.handle.shutdown().await;
}

#[tokio::test]
async fn retry_revives_deadline_dismissed_verify_target() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_env = lease_job(&f.worker).await;
	assert_eq!(scan_env.job_id, scan.job_id);
	submit_finding(&f.worker, &scan_env, finding("Deadline retry", "fp-deadline")).await;

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan_env.job_id))
		.header(JOB_CAPABILITY_HEADER, scan_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let verify_env = lease_verify_job(&f.worker).await;
	let finding_id = match &verify_env.payload {
		LeasePayload::Verify { finding_id, .. } => *finding_id,
		other => panic!("expected verify payload, got {other:?}"),
	};

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", verify_env.job_id))
		.header(JOB_CAPABILITY_HEADER, verify_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Failed,
			head_sha: None,
			error: Some("codex CLI exited with exit status: 1".into()),
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	f.database
		.external_corruption(|c| {
			c.execute("UPDATE findings SET validating_deadline = 100 WHERE id = ?1", [finding_id])?;
			Ok(())
		})
		.unwrap();
	loupe_storage::maintenance::reap_validating(&f.db, 200).unwrap();
	let dismissed = common::finding(&f.db, f.repo_id, finding_id).state.as_str();
	assert_eq!(dismissed, "dismissed");

	let retried: serde_json::Value = f
		.admin
		.post(format!("https://loupe-server/v1/jobs/{}/retry", verify_env.job_id))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert_eq!(retried["job_id"], verify_env.job_id);
	assert_eq!(retried["state"], "queued");

	let (state, dismissed_at): (String, Option<i64>) = f
		.database
		.external_corruption(|c| {
			Ok(c.query_row(
				"SELECT state, dismissed_at FROM findings WHERE id = ?1",
				[finding_id],
				|r| Ok((r.get(0)?, r.get(1)?)),
			)?)
		})
		.unwrap();
	assert_eq!(state, "validating");
	assert!(dismissed_at.is_none());

	f.handle.shutdown().await;
}

#[tokio::test]
async fn retry_verify_recovers_deadline_dismissed_but_not_verifier_dismissed_findings() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_env = lease_job(&f.worker).await;
	assert_eq!(scan_env.job_id, scan.job_id);
	submit_finding(&f.worker, &scan_env, finding("Failed verify", "fp-failed-verify")).await;
	submit_finding(&f.worker, &scan_env, finding("Queued verify", "fp-queued-verify")).await;
	submit_finding(&f.worker, &scan_env, finding("Verifier dismissed", "fp-verifier-dismissed"))
		.await;

	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan_env.job_id))
		.header(JOB_CAPABILITY_HEADER, scan_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let failed_env = lease_verify_job(&f.worker).await;
	let failed_finding_id = match &failed_env.payload {
		LeasePayload::Verify { finding_id, .. } => *finding_id,
		other => panic!("expected verify payload, got {other:?}"),
	};
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", failed_env.job_id))
		.header(JOB_CAPABILITY_HEADER, failed_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Failed,
			head_sha: None,
			error: Some("verifier failed".into()),
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let queued_finding_id = common::findings(&f.db, f.repo_id)
		.iter()
		.find(|finding| finding.fingerprint.expose() == "fp-queued-verify")
		.unwrap()
		.id;
	assert_ne!(queued_finding_id, failed_finding_id);
	let queued_verify_job_id = common::jobs(&f.db, f.repo_id)
		.iter()
		.find(|job| {
			job.kind == loupe_core::JobKind::Verify
				&& job.state == JobState::Queued
				&& job.target_finding_id == Some(queued_finding_id)
		})
		.unwrap()
		.id;

	let terminal_finding_id = common::findings(&f.db, f.repo_id)
		.iter()
		.find(|finding| finding.fingerprint.expose() == "fp-verifier-dismissed")
		.unwrap()
		.id;
	let terminal_verify_job_id = common::jobs(&f.db, f.repo_id)
		.iter()
		.find(|job| {
			job.kind == loupe_core::JobKind::Verify
				&& job.target_finding_id == Some(terminal_finding_id)
		})
		.unwrap()
		.id;

	f.database
		.external_corruption(|c| {
			c.execute(
				"INSERT INTO finding_verifications
			   (finding_id, job_id, verdict, notes, created_at)
			 VALUES (?1, ?2, 'dismissed', 'verifier rejected it', 100)",
				(terminal_finding_id, terminal_verify_job_id),
			)?;
			c.execute(
				"UPDATE findings SET state = 'dismissed', dismissed_at = 100 WHERE id = ?1",
				[terminal_finding_id],
			)?;
			c.execute(
				"UPDATE jobs SET state = 'succeeded', finished_at = 100 WHERE id = ?1",
				[terminal_verify_job_id],
			)?;
			Ok(())
		})
		.unwrap();

	f.database
		.external_corruption(|c| {
			c.execute(
				"UPDATE findings
			    SET validating_deadline = 100
			  WHERE repo_id = ?1
			    AND state = 'validating'",
				[f.repo_id],
			)?;
			Ok(())
		})
		.unwrap();
	loupe_storage::maintenance::reap_validating(&f.db, 200).unwrap();

	let dry_run: RetryVerifyResponse = f
		.admin
		.post("https://loupe-server/v1/findings/retry-verify")
		.json(&RetryVerifyRequest {
			protocol_version: PROTOCOL_VERSION,
			dry_run: true,
			include_inconclusive: false,
			repo_id: Some(f.repo_id),
			limit: None,
		})
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert!(dry_run.dry_run);
	assert_eq!(dry_run.matched, 2);
	assert_eq!(dry_run.revived, 1);
	assert_eq!(dry_run.requeued_jobs, 1);
	assert_eq!(dry_run.created_jobs, 0);
	assert_eq!(dry_run.left_queued_or_leased, 1);

	let dismissed_count = common::findings(&f.db, f.repo_id)
		.iter()
		.filter(|finding| finding.state == loupe_core::FindingState::Dismissed)
		.count();
	assert_eq!(dismissed_count, 3, "dry-run must not revive findings");

	let applied: RetryVerifyResponse = f
		.admin
		.post("https://loupe-server/v1/findings/retry-verify")
		.json(&RetryVerifyRequest {
			protocol_version: PROTOCOL_VERSION,
			dry_run: false,
			include_inconclusive: false,
			repo_id: Some(f.repo_id),
			limit: None,
		})
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert!(!applied.dry_run);
	assert_eq!(applied.matched, 2);
	assert_eq!(applied.revived, 1);
	assert_eq!(applied.requeued_jobs, 1);
	assert_eq!(applied.created_jobs, 0);
	assert_eq!(applied.left_queued_or_leased, 1);

	let failed_state = common::finding(&f.db, f.repo_id, failed_finding_id).state.as_str();
	let queued_target =
		common::job(&f.db, f.repo_id, queued_verify_job_id).target_finding_id.unwrap();
	let queued_state = common::finding(&f.db, f.repo_id, queued_target).state.as_str();
	let terminal_state = common::finding(&f.db, f.repo_id, terminal_finding_id).state.as_str();
	assert_eq!(failed_state, "validating");
	assert_eq!(queued_state, "dismissed", "active verify work must not be touched");
	assert_eq!(terminal_state, "dismissed", "verifier-dismissed findings must stay terminal");

	let failed_job_state = common::job(&f.db, f.repo_id, failed_env.job_id).state.as_str();
	let queued_job_state = common::job(&f.db, f.repo_id, queued_verify_job_id).state.as_str();
	let terminal_job_state = common::job(&f.db, f.repo_id, terminal_verify_job_id).state.as_str();
	assert_eq!(failed_job_state, "queued");
	assert_eq!(queued_job_state, "queued");
	assert_eq!(terminal_job_state, "succeeded");

	f.handle.shutdown().await;
}

#[tokio::test]
async fn retry_verify_refreshes_validating_findings_without_active_verify_jobs() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let scan_env = lease_job(&f.worker).await;
	assert_eq!(scan_env.job_id, scan.job_id);
	for (title, fingerprint) in [
		("Failed verify", "fp-refresh-failed"),
		("Inconclusive verify", "fp-refresh-inconclusive"),
		("Queued verify", "fp-refresh-queued"),
		("Leased verify", "fp-refresh-leased"),
		("Confirmed finding", "fp-refresh-confirmed"),
		("Dismissed finding", "fp-refresh-dismissed"),
		("Reported finding", "fp-refresh-reported"),
	] {
		submit_finding(&f.worker, &scan_env, finding(title, fingerprint)).await;
	}
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan_env.job_id))
		.header(JOB_CAPABILITY_HEADER, scan_env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let findings = common::findings(&f.db, f.repo_id);
	let jobs = common::jobs(&f.db, f.repo_id);
	let ids = |fingerprint: &str| -> (i64, i64) {
		let finding = findings
			.iter()
			.find(|finding| finding.fingerprint.expose() == fingerprint)
			.unwrap_or_else(|| panic!("missing finding for {fingerprint}"));
		let job = jobs
			.iter()
			.find(|job| {
				job.kind == loupe_core::JobKind::Verify && job.target_finding_id == Some(finding.id)
			})
			.unwrap_or_else(|| panic!("missing verify job for {fingerprint}"));
		(finding.id, job.id)
	};
	let (failed_id, failed_job) = ids("fp-refresh-failed");
	let (inconclusive_id, inconclusive_job) = ids("fp-refresh-inconclusive");
	let (queued_id, queued_job) = ids("fp-refresh-queued");
	let (leased_id, leased_job) = ids("fp-refresh-leased");
	let (confirmed_id, confirmed_job) = ids("fp-refresh-confirmed");
	let (dismissed_id, dismissed_job) = ids("fp-refresh-dismissed");
	let (reported_id, reported_job) = ids("fp-refresh-reported");

	f.database
		.external_corruption(|c| {
			for finding_id in [
				failed_id,
				inconclusive_id,
				queued_id,
				leased_id,
				confirmed_id,
				dismissed_id,
				reported_id,
			] {
				c.execute(
					"UPDATE findings SET validating_deadline = 1000 WHERE id = ?1",
					[finding_id],
				)?;
			}
			c.execute(
				"UPDATE jobs
			   SET state = 'failed', finished_at = 100, error = 'verifier failed'
			 WHERE id = ?1",
				[failed_job],
			)?;
			c.execute(
				"UPDATE jobs
			   SET state = 'succeeded', finished_at = 100
			 WHERE id = ?1",
				[inconclusive_job],
			)?;
			c.execute(
				"INSERT INTO finding_verifications
			   (finding_id, job_id, verdict, notes, created_at)
			 VALUES (?1, ?2, 'inconclusive', ?3, ?4)",
				(inconclusive_id, inconclusive_job, "verifier could not decide", 100_i64),
			)?;
			let worker_id: i64 =
				c.query_row("SELECT id FROM workers WHERE name = 'w1'", [], |r| r.get(0))?;
			c.execute(
				"UPDATE jobs
			   SET state = 'leased',
			       worker_id = ?2,
			       lease_expires_at = 9999999999,
			       attempts = 1,
			       started_at = 100
			 WHERE id = ?1",
				(leased_job, worker_id),
			)?;
			c.execute(
				"UPDATE jobs
			   SET state = 'failed', finished_at = 100, error = 'terminal finding'
			 WHERE id IN (?1, ?2, ?3)",
				(confirmed_job, dismissed_job, reported_job),
			)?;
			c.execute(
				"UPDATE findings SET state = 'confirmed', confirmed_at = 100 WHERE id = ?1",
				[confirmed_id],
			)?;
			c.execute(
				"UPDATE findings SET state = 'dismissed', dismissed_at = 100 WHERE id = ?1",
				[dismissed_id],
			)?;
			c.execute(
				"INSERT INTO finding_verifications
			   (finding_id, job_id, verdict, notes, created_at)
			 VALUES (?1, ?2, 'dismissed', 'verifier rejected it', 100)",
				(dismissed_id, dismissed_job),
			)?;
			c.execute(
				"UPDATE findings SET state = 'reported', reported_at = 100 WHERE id = ?1",
				[reported_id],
			)?;
			Ok(())
		})
		.unwrap();

	let applied: RetryVerifyResponse = f
		.admin
		.post("https://loupe-server/v1/findings/retry-verify")
		.json(&RetryVerifyRequest {
			protocol_version: PROTOCOL_VERSION,
			dry_run: false,
			include_inconclusive: false,
			repo_id: Some(f.repo_id),
			limit: None,
		})
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert_eq!(applied.matched, 3);
	assert_eq!(applied.revived, 1);
	assert_eq!(applied.requeued_jobs, 1);
	assert_eq!(applied.created_jobs, 0);
	assert_eq!(applied.left_queued_or_leased, 2);

	let (failed_job_state, inconclusive_queued, queued_job_state, queued_deadline, leased_deadline): (
		String,
		i64,
		String,
		i64,
		i64,
	) = f.database.external_corruption(|c| {
			let failed_job_state =
				c.query_row("SELECT state FROM jobs WHERE id = ?1", [failed_job], |r| r.get(0))?;
			let inconclusive_queued = c.query_row(
				"SELECT COUNT(*) FROM jobs
				  WHERE kind = 'verify'
				    AND target_finding_id = ?1
				    AND state = 'queued'",
				[inconclusive_id],
				|r| r.get(0),
			)?;
			let queued_job_state =
				c.query_row("SELECT state FROM jobs WHERE id = ?1", [queued_job], |r| r.get(0))?;
			let queued_deadline = c.query_row(
				"SELECT validating_deadline FROM findings WHERE id = ?1",
				[queued_id],
				|r| r.get(0),
			)?;
			let leased_deadline = c.query_row(
				"SELECT validating_deadline FROM findings WHERE id = ?1",
				[leased_id],
				|r| r.get(0),
			)?;
			Ok((
				failed_job_state,
				inconclusive_queued,
				queued_job_state,
				queued_deadline,
				leased_deadline,
			))
		})
		.unwrap();
	assert_eq!(failed_job_state, "queued");
	assert_eq!(inconclusive_queued, 0, "inconclusive findings require the explicit flag");
	assert_eq!(queued_job_state, "queued");
	assert_eq!(queued_deadline, 1000, "queued verify work must not be refreshed");
	assert_eq!(leased_deadline, 1000, "leased verify work must not be refreshed");

	let include: RetryVerifyResponse = f
		.admin
		.post("https://loupe-server/v1/findings/retry-verify")
		.json(&RetryVerifyRequest {
			protocol_version: PROTOCOL_VERSION,
			dry_run: false,
			include_inconclusive: true,
			repo_id: Some(f.repo_id),
			limit: None,
		})
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert_eq!(include.matched, 4);
	assert_eq!(include.revived, 1);
	assert_eq!(include.requeued_jobs, 0);
	assert_eq!(include.created_jobs, 1);
	assert_eq!(include.left_queued_or_leased, 3);

	let (inconclusive_queued, confirmed_state, dismissed_state, reported_state, terminal_jobs): (
		i64,
		String,
		String,
		String,
		i64,
	) = f
		.database
		.external_corruption(|c| {
			let inconclusive_queued = c.query_row(
				"SELECT COUNT(*) FROM jobs
				  WHERE kind = 'verify'
				    AND target_finding_id = ?1
				    AND state = 'queued'",
				[inconclusive_id],
				|r| r.get(0),
			)?;
			let confirmed_state =
				c.query_row("SELECT state FROM findings WHERE id = ?1", [confirmed_id], |r| {
					r.get(0)
				})?;
			let dismissed_state =
				c.query_row("SELECT state FROM findings WHERE id = ?1", [dismissed_id], |r| {
					r.get(0)
				})?;
			let reported_state =
				c.query_row("SELECT state FROM findings WHERE id = ?1", [reported_id], |r| {
					r.get(0)
				})?;
			let terminal_jobs = c.query_row(
				"SELECT COUNT(*) FROM jobs
				  WHERE id IN (?1, ?2, ?3)
				    AND state = 'failed'",
				(confirmed_job, dismissed_job, reported_job),
				|r| r.get(0),
			)?;
			Ok((
				inconclusive_queued,
				confirmed_state,
				dismissed_state,
				reported_state,
				terminal_jobs,
			))
		})
		.unwrap();
	assert_eq!(inconclusive_queued, 1);
	assert_eq!(confirmed_state, "confirmed");
	assert_eq!(dismissed_state, "dismissed");
	assert_eq!(reported_state, "reported");
	assert_eq!(terminal_jobs, 3, "terminal findings' verify jobs must not be retried");

	f.handle.shutdown().await;
}

#[tokio::test]
async fn retry_verify_recovers_legacy_stranded_pending_findings() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			..Default::default()
		},
		0
	))
	.unwrap());

	let scan = enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	assert_eq!(env.job_id, scan.job_id);
	submit_finding(&f.worker, &env, finding("Stranded pending", "fp-stranded")).await;
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("abc123".into()),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 204);

	let stranded_id: i64 = f
		.database
		.external_corruption(|c| {
			let finding_id = c.query_row(
				"SELECT id FROM findings WHERE fingerprint = 'fp-stranded'",
				[],
				|r| r.get(0),
			)?;
			c.execute(
				"UPDATE findings
				    SET state = 'pending',
				        validating_deadline = NULL
				  WHERE id = ?1",
				[finding_id],
			)?;
			c.execute(
				"DELETE FROM jobs WHERE kind = 'verify' AND target_finding_id = ?1",
				[finding_id],
			)?;
			Ok(finding_id)
		})
		.unwrap();

	let active_scan = enqueue_scan(&f, f.repo_id).await;
	let active_env = lease_job(&f.worker).await;
	assert_eq!(active_env.job_id, active_scan.job_id);
	submit_finding(&f.worker, &active_env, finding("Still scanning", "fp-active")).await;

	let active_id = common::findings(&f.db, f.repo_id)
		.iter()
		.find(|finding| finding.fingerprint.expose() == "fp-active")
		.unwrap()
		.id;

	let dry_run: RetryVerifyResponse = f
		.admin
		.post("https://loupe-server/v1/findings/retry-verify")
		.json(&RetryVerifyRequest {
			protocol_version: PROTOCOL_VERSION,
			dry_run: true,
			include_inconclusive: false,
			repo_id: Some(f.repo_id),
			limit: None,
		})
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert!(dry_run.dry_run);
	assert_eq!(dry_run.matched, 1);
	assert_eq!(dry_run.revived, 1);
	assert_eq!(dry_run.created_jobs, 1);
	assert_eq!(dry_run.requeued_jobs, 0);
	assert_eq!(dry_run.left_queued_or_leased, 0);

	let stranded_state = common::finding(&f.db, f.repo_id, stranded_id).state.as_str();
	let active_state = common::finding(&f.db, f.repo_id, active_id).state.as_str();
	let verify_jobs = common::jobs(&f.db, f.repo_id)
		.iter()
		.filter(|job| {
			job.kind == loupe_core::JobKind::Verify
				&& job.target_finding_id.is_some_and(|id| [stranded_id, active_id].contains(&id))
		})
		.count();
	assert_eq!(stranded_state, "pending");
	assert_eq!(active_state, "pending");
	assert_eq!(verify_jobs, 0, "dry-run must not enqueue verification jobs");

	let applied: RetryVerifyResponse = f
		.admin
		.post("https://loupe-server/v1/findings/retry-verify")
		.json(&RetryVerifyRequest {
			protocol_version: PROTOCOL_VERSION,
			dry_run: false,
			include_inconclusive: false,
			repo_id: Some(f.repo_id),
			limit: None,
		})
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert!(!applied.dry_run);
	assert_eq!(applied.matched, 1);
	assert_eq!(applied.revived, 1);
	assert_eq!(applied.created_jobs, 1);
	assert_eq!(applied.requeued_jobs, 0);
	assert_eq!(applied.left_queued_or_leased, 0);

	let (stranded_state, stranded_deadline, active_state, active_deadline, verify_job_id): (
		String,
		Option<i64>,
		String,
		Option<i64>,
		i64,
	) = f
		.database
		.external_corruption(|c| {
			let (stranded_state, stranded_deadline) = c.query_row(
				"SELECT state, validating_deadline FROM findings WHERE id = ?1",
				[stranded_id],
				|r| Ok((r.get(0)?, r.get(1)?)),
			)?;
			let (active_state, active_deadline) = c.query_row(
				"SELECT state, validating_deadline FROM findings WHERE id = ?1",
				[active_id],
				|r| Ok((r.get(0)?, r.get(1)?)),
			)?;
			let verify_job_id = c.query_row(
				"SELECT id FROM jobs
				  WHERE kind = 'verify'
				    AND state = 'queued'
				    AND parent_job_id = ?1
				    AND target_finding_id = ?2",
				(env.job_id, stranded_id),
				|r| r.get(0),
			)?;
			Ok((stranded_state, stranded_deadline, active_state, active_deadline, verify_job_id))
		})
		.unwrap();
	assert_eq!(stranded_state, "validating");
	assert!(stranded_deadline.is_some());
	assert_eq!(active_state, "pending", "in-flight scan findings must not be recovered early");
	assert!(active_deadline.is_none());

	let verify_env = lease_verify_job(&f.worker).await;
	assert_eq!(verify_env.job_id, verify_job_id);
	match &verify_env.payload {
		LeasePayload::Verify { finding_id, .. } => assert_eq!(*finding_id, stranded_id),
		other => panic!("expected verify payload, got {other:?}"),
	}

	f.handle.shutdown().await;
}

#[tokio::test]
async fn prior_finding_routes_require_active_lease_for_that_repo() {
	let f = bring_up_with_repo_and_worker().await;
	let repo_b = register_repo(&f, "https://github.com/acme/other.git", "other-tracker").await;
	let worker2 = register_worker(&f, "w2").await;

	let scan_a = enqueue_scan(&f, f.repo_id).await;
	let env_a = lease_job(&f.worker).await;
	assert_eq!(env_a.job_id, scan_a.job_id);
	assert_eq!(env_a.repo_id, f.repo_id);
	submit_finding(&f.worker, &env_a, finding("Alpha overflow", "fp-alpha")).await;

	let scan_b = enqueue_scan(&f, repo_b).await;
	let env_b = lease_job(&worker2).await;
	assert_eq!(env_b.job_id, scan_b.job_id);
	assert_eq!(env_b.repo_id, repo_b);
	submit_finding(&worker2, &env_b, finding("Beta overflow", "fp-beta")).await;

	let resp = f
		.worker
		.get(format!(
			"https://loupe-server/v1/repos/{}/findings/search?q=Alpha&limit=10",
			f.repo_id
		))
		.header(JOB_CAPABILITY_HEADER, env_a.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 200);
	let hits: ListFindingsResponse = resp.json().await.unwrap();
	assert_eq!(hits.findings.len(), 1);
	let finding_a_id = hits.findings[0].id;

	let resp = f
		.worker
		.get(format!("https://loupe-server/v1/findings/{finding_a_id}"))
		.header(JOB_CAPABILITY_HEADER, env_a.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 200);
	let detail: FindingDetail = resp.json().await.unwrap();
	assert_eq!(detail.title, "Alpha overflow");

	let resp = f
		.worker
		.get(format!("https://loupe-server/v1/repos/{repo_b}/findings/search?q=Beta&limit=10"))
		.header(JOB_CAPABILITY_HEADER, env_a.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 403, "worker must not search another repo's findings");

	let resp = worker2
		.get(format!("https://loupe-server/v1/repos/{repo_b}/findings/search?q=Beta&limit=10"))
		.header(JOB_CAPABILITY_HEADER, env_b.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 200);
	let hits_b: ListFindingsResponse = resp.json().await.unwrap();
	assert_eq!(hits_b.findings.len(), 1);
	let finding_b_id = hits_b.findings[0].id;

	let resp = f
		.worker
		.get(format!("https://loupe-server/v1/findings/{finding_b_id}"))
		.header(JOB_CAPABILITY_HEADER, env_a.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(
		resp.status(),
		404,
		"a foreign-repo finding must be indistinguishable from a nonexistent one"
	);

	// The same capability must return an identical 404 for an id that
	// does not exist, so a leased worker cannot use the status code as
	// a finding-existence oracle over another repository's ids.
	let missing_id = finding_a_id.max(finding_b_id) + 10_000;
	let resp = f
		.worker
		.get(format!("https://loupe-server/v1/findings/{missing_id}"))
		.header(JOB_CAPABILITY_HEADER, env_a.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(
		resp.status(),
		404,
		"a nonexistent finding must return the same status as a foreign-repo one"
	);

	let resp = f
		.admin
		.get(format!("https://loupe-server/v1/repos/{repo_b}/findings/search?q=Beta&limit=10"))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 200, "admin search access should not require a worker lease");

	let resp = f
		.admin
		.get(format!("https://loupe-server/v1/findings/{finding_b_id}"))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 200, "admin review access should not require a worker lease");

	f.database
		.external_corruption(|c| {
			Ok(c.execute("UPDATE jobs SET lease_expires_at = 0 WHERE id = ?1", [env_a.job_id])?)
		})
		.unwrap();
	let resp = f
		.worker
		.get(format!(
			"https://loupe-server/v1/repos/{}/findings/search?q=Alpha&limit=10",
			f.repo_id
		))
		.header(JOB_CAPABILITY_HEADER, env_a.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 403, "expired leases must not authorize prior-finding search");

	let resp = f
		.worker
		.get(format!("https://loupe-server/v1/findings/{finding_a_id}"))
		.header(JOB_CAPABILITY_HEADER, env_a.job_capability.expose_secret())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 403, "expired leases must not authorize finding detail reads");

	f.handle.shutdown().await;
}

#[tokio::test]
async fn job_capabilities_bind_worker_operations_to_one_lease() {
	const CAPABILITY_HEADER: &str = "X-Loupe-Job-Capability";

	async fn lease_json(worker: &reqwest::Client) -> serde_json::Value {
		let resp = worker
			.post("https://loupe-server/v1/jobs/lease")
			.json(&LeaseRequest {
				protocol_version: PROTOCOL_VERSION,
				capabilities: vec!["scan:secrets".into()],
				review_capabilities: Default::default(),
				wait_seconds: 0,
			})
			.send()
			.await
			.unwrap();
		assert_eq!(resp.status(), 200);
		resp.json().await.unwrap()
	}

	let f = bring_up_with_repo_and_worker().await;
	let repo_b =
		register_repo(&f, "https://github.com/acme/capability-b.git", "capability-b").await;
	let scan_a = enqueue_scan(&f, f.repo_id).await;
	let scan_b = enqueue_scan(&f, repo_b).await;

	let lease_a = lease_json(&f.worker).await;
	let capability_a = lease_a["job_capability"]
		.as_str()
		.expect("lease response must issue a job capability")
		.to_owned();
	assert_eq!(lease_a["job_id"].as_i64(), Some(scan_a.job_id));

	let lease_b = lease_json(&f.worker).await;
	let capability_b = lease_b["job_capability"]
		.as_str()
		.expect("second lease response must issue a job capability")
		.to_owned();
	assert_eq!(lease_b["job_id"].as_i64(), Some(scan_b.job_id));
	assert_ne!(capability_a, capability_b, "each lease must receive a fresh capability");

	let missing = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/heartbeat", scan_a.job_id))
		.json(&HeartbeatRequest { protocol_version: PROTOCOL_VERSION })
		.send()
		.await
		.unwrap();
	assert_eq!(missing.status(), 403, "mTLS alone must not authorize a leased operation");

	let wrong = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/heartbeat", scan_a.job_id))
		.header(CAPABILITY_HEADER, &capability_b)
		.json(&HeartbeatRequest { protocol_version: PROTOCOL_VERSION })
		.send()
		.await
		.unwrap();
	assert_eq!(wrong.status(), 403, "another job's capability must be rejected");

	let accepted = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/heartbeat", scan_a.job_id))
		.header(CAPABILITY_HEADER, &capability_a)
		.json(&HeartbeatRequest { protocol_version: PROTOCOL_VERSION })
		.send()
		.await
		.unwrap();
	assert_eq!(accepted.status(), 200);

	let cross_job_submission = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/findings", scan_a.job_id))
		.header(CAPABILITY_HEADER, &capability_b)
		.json(&FindingsBatch {
			protocol_version: PROTOCOL_VERSION,
			findings: vec![finding("Cross-job injection", "cross-job-injection")],
		})
		.send()
		.await
		.unwrap();
	assert_eq!(
		cross_job_submission.status(),
		403,
		"a capability must not submit findings for a different job"
	);

	let cross_repo = f
		.worker
		.get(format!("https://loupe-server/v1/repos/{repo_b}/findings/search?q=anything&limit=10"))
		.header(CAPABILITY_HEADER, &capability_a)
		.send()
		.await
		.unwrap();
	assert_eq!(cross_repo.status(), 403, "capability must be bound to its leased repo");

	let own_repo = f
		.worker
		.get(format!("https://loupe-server/v1/repos/{repo_b}/findings/search?q=anything&limit=10"))
		.header(CAPABILITY_HEADER, &capability_b)
		.send()
		.await
		.unwrap();
	assert_eq!(own_repo.status(), 200);

	f.handle.shutdown().await;
}

#[tokio::test]
async fn llm_findings_cannot_bypass_strict_submission_validation() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	let cases = [
		serde_json::json!({
			"scanner_id": "llm-code-review",
			"severity": "low",
			"title": "test",
			"description": "test",
			"file_path": "src/lib.rs",
			"line_start": 1,
			"line_end": 1,
			"cwe": "CWE-922",
			"poc_unified": "test",
			"fingerprint": "x"
		}),
		serde_json::json!({
			"scanner_id": "llm-code-review",
			"severity": "medium",
			"title": "x",
			"description": "x",
			"file_path": "src/lib.rs",
			"line_start": 1,
			"line_end": 1,
			"cwe": "CWE-362",
			"poc_unified": "x",
			"fingerprint": "0f8b8e8ffec241b5cda804ae46519428c7b139f77ea0a43cb1833c43486146f3"
		}),
		serde_json::json!({
			"scanner_id": "llm-code-review",
			"severity": "high",
			"title": "Reject public standalone JSON-RPC binds without authentication",
			"description": "test",
			"file_path": "crates/clementine-tx-sender/src/config.rs",
			"line_start": 229,
			"line_end": 232,
			"cwe": "CWE-306",
			"poc_unified": "diff --git a/config.rs b/config.rs\n--- a/config.rs\n+++ b/config.rs\n@@ -1,1 +1,2 @@\n line\n+\n",
			"fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		}),
	];

	for finding in cases {
		let resp = f
			.worker
			.post(format!("https://loupe-server/v1/jobs/{}/findings", env.job_id))
			.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
			.json(&serde_json::json!({
				"protocol_version": PROTOCOL_VERSION,
				"findings": [finding]
			}))
			.send()
			.await
			.unwrap();
		assert_eq!(resp.status(), 400, "LLM findings must use the strict submission endpoint");
	}

	f.handle.shutdown().await;
}

#[tokio::test]
async fn oversized_llm_report_can_be_shortened_and_retried() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	let mut submission = serde_json::json!({
		"protocol_version": PROTOCOL_VERSION,
		"severity": "high",
		"title": "Unchecked index can terminate the service",
		"description": "An attacker-controlled index reaches the slice operation without any bounds check and can reliably terminate the service process.",
		"file_path": "src/lib.rs", "line_start": 1, "line_end": 1,
		"poc_unified": format!("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n old\n+{}\n", "x".repeat(60_000)),
		"fingerprint": "b".repeat(64)
	});
	let rejected = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/llm-findings", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&submission)
		.send()
		.await
		.unwrap();
	assert_eq!(rejected.status(), 400, "oversized report must be rejected before storage");
	let error = rejected.text().await.unwrap();
	assert!(error.contains("60000") && error.contains("retry"), "actionable size error: {error}");
	let count: i64 = i64::try_from(common::findings(&f.db, f.repo_id).len()).unwrap();
	assert_eq!(count, 0, "rejection must leave no dedup row");
	submission["poc_unified"] = serde_json::json!(
		"--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n old\n+#[test] fn triggers_bug() {}\n"
	);
	let accepted = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/llm-findings", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&submission)
		.send()
		.await
		.unwrap();
	assert_eq!(accepted.status(), 204, "shorter retry with same fingerprint must succeed");
	f.handle.shutdown().await;
}

#[tokio::test]
async fn github_findings_batch_checks_the_rendered_body() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	// Content fits on its own; a huge CWE makes the rendered body too long.
	let mut finding = finding("Large metadata", "oversized-metadata");
	finding.cwe = Some("x".repeat(65_536));
	let rejected = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/findings", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&FindingsBatch { protocol_version: PROTOCOL_VERSION, findings: vec![finding] })
		.send()
		.await
		.unwrap();
	assert_eq!(rejected.status(), 400, "rendered metadata must be included in validation");
	let error = rejected.text().await.unwrap();
	assert!(error.contains("65536"), "rendered body error: {error}");
	f.handle.shutdown().await;
}

#[tokio::test]
async fn oversized_verifier_patch_is_rejected_without_locking_the_verdict() {
	let f = bring_up_with_repo_and_worker().await;
	assert!(common::with_repo(&f.db, f.repo_id, |scope| loupe_storage::repos::update(
		scope,
		&loupe_storage::repos::RepoUpdate {
			verification_enabled: Some(true),
			require_approval: Some(Some(true)),
			..Default::default()
		},
		0
	))
	.unwrap());
	enqueue_scan(&f, f.repo_id).await;
	let scan = lease_job(&f.worker).await;
	let mut report = finding("Large PoC", "patch-budget");
	report.description = "d".repeat(15_000);
	report.poc_unified = Some("p".repeat(30_000));
	submit_finding(&f.worker, &scan, report).await;
	let complete = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/complete", scan.job_id))
		.header(JOB_CAPABILITY_HEADER, scan.job_capability.expose_secret())
		.json(&CompleteRequest {
			protocol_version: PROTOCOL_VERSION,
			outcome: CompleteOutcome::Succeeded,
			head_sha: Some("a".repeat(40)),
			error: None,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(complete.status(), 204);
	let verify = lease_verify_job(&f.worker).await;
	let mut verdict = VerdictSubmission {
		protocol_version: PROTOCOL_VERSION,
		verdict: Verdict::Confirmed {
			notes: Some("real bug".into()),
			patch: Some(common::wire::VerdictPatch {
				patch_unified: "x".repeat(21_000),
				notes: "fix".into(),
			}),
		},
	};
	let rejected = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/verdict", verify.job_id))
		.header(JOB_CAPABILITY_HEADER, verify.job_capability.expose_secret())
		.json(&verdict)
		.send()
		.await
		.unwrap();
	assert_eq!(rejected.status(), 400, "patch must fit alongside the original report");
	let error = rejected.text().await.unwrap();
	assert!(error.contains("60000") && error.contains("retry"), "patch size error: {error}");
	let count: i64 = f
		.database
		.external_corruption(|c| {
			Ok(c.query_row("SELECT COUNT(*) FROM finding_verifications", [], |r| r.get(0))?)
		})
		.unwrap();
	assert_eq!(count, 0, "rejection must not record a verdict");
	if let Verdict::Confirmed { patch: Some(patch), .. } = &mut verdict.verdict {
		patch.patch_unified = "small fix".into();
	}
	let accepted = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/verdict", verify.job_id))
		.header(JOB_CAPABILITY_HEADER, verify.job_capability.expose_secret())
		.json(&verdict)
		.send()
		.await
		.unwrap();
	assert_eq!(accepted.status(), 204, "shorter patch retry must succeed");
	f.handle.shutdown().await;
}

#[tokio::test]
async fn strict_llm_endpoint_rejects_placeholders_and_sets_scanner_identity() {
	let f = bring_up_with_repo_and_worker().await;
	enqueue_scan(&f, f.repo_id).await;
	let env = lease_job(&f.worker).await;
	let mut submission = serde_json::json!({
		"protocol_version": PROTOCOL_VERSION,
		"severity": "high",
		"title": "Unchecked index can terminate the service",
		"description": "An attacker-controlled index reaches the slice operation without any bounds check and can reliably terminate the service process.",
		"file_path": "src/lib.rs",
		"line_start": 1,
		"line_end": 1,
		"cwe": "CWE-129",
		"poc_unified": "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n old\n+#[test] fn triggers_bug() {}\n",
		"fingerprint": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	});

	submission["description"] = serde_json::json!("test");
	let rejected = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/llm-findings", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&submission)
		.send()
		.await
		.unwrap();
	assert_eq!(rejected.status(), 400);

	submission["description"] = serde_json::json!("An attacker-controlled index reaches the slice operation without any bounds check and can reliably terminate the service process.");
	let accepted = f
		.worker
		.post(format!("https://loupe-server/v1/jobs/{}/llm-findings", env.job_id))
		.header(JOB_CAPABILITY_HEADER, env.job_capability.expose_secret())
		.json(&submission)
		.send()
		.await
		.unwrap();
	assert_eq!(accepted.status(), 204);

	let stored = common::findings(&f.db, f.repo_id);
	let scanner_id = stored[0].scanner_id.expose();
	assert_eq!(scanner_id, "llm-code-review");
	f.handle.shutdown().await;
}

#[tokio::test]
async fn admin_cannot_lease_jobs() {
	let f = bring_up_with_repo_and_worker().await;
	let resp = f
		.admin
		.post("https://loupe-server/v1/jobs/lease")
		.json(&LeaseRequest {
			protocol_version: PROTOCOL_VERSION,
			capabilities: vec![],
			review_capabilities: Default::default(),
			wait_seconds: 0,
		})
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 403, "admin cert must not be allowed to lease");
	f.handle.shutdown().await;
}

#[tokio::test]
async fn worker_cannot_enqueue_scans() {
	let f = bring_up_with_repo_and_worker().await;
	let resp = f
		.worker
		.post(format!("https://loupe-server/v1/repos/{}/scan", f.repo_id))
		.json(&ScanRequest { protocol_version: PROTOCOL_VERSION, incremental: false })
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), 403);
	f.handle.shutdown().await;
}

#[tokio::test]
async fn long_poll_lease_wakes_on_enqueue() {
	let f = bring_up_with_repo_and_worker().await;

	// Worker starts a long-poll *before* anything's queued.
	let lease_fut = f
		.worker
		.post("https://loupe-server/v1/jobs/lease")
		.json(&LeaseRequest {
			protocol_version: PROTOCOL_VERSION,
			capabilities: vec![],
			review_capabilities: Default::default(),
			wait_seconds: 5,
		})
		.send();

	// Briefly give the lease handler time to register on the notifier.
	let admin = f.admin.clone();
	let repo_id = f.repo_id;
	let enqueue_task = async move {
		tokio::time::sleep(std::time::Duration::from_millis(50)).await;
		admin
			.post(format!("https://loupe-server/v1/repos/{}/scan", repo_id))
			.json(&ScanRequest { protocol_version: PROTOCOL_VERSION, incremental: false })
			.send()
			.await
			.unwrap();
	};

	let started = tokio::time::Instant::now();
	let (lease_resp, _) = tokio::join!(lease_fut, enqueue_task);
	let elapsed = started.elapsed();

	let resp = lease_resp.unwrap();
	assert!(resp.status().is_success());
	let body: LeaseResponse = resp.json().await.unwrap();
	assert!(matches!(body, LeaseResponse::Lease(_)), "long-poll must wake with a job");
	assert!(elapsed < std::time::Duration::from_secs(2), "long-poll woke quickly: {elapsed:?}");

	f.handle.shutdown().await;
}

#[tokio::test]
async fn empty_queue_returns_empty_lease_response() {
	let f = bring_up_with_repo_and_worker().await;
	let resp = f
		.worker
		.post("https://loupe-server/v1/jobs/lease")
		.json(&LeaseRequest {
			protocol_version: PROTOCOL_VERSION,
			capabilities: vec![],
			review_capabilities: Default::default(),
			wait_seconds: 0,
		})
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());
	let body: LeaseResponse = resp.json().await.unwrap();
	assert!(matches!(body, LeaseResponse::Empty { .. }));
	f.handle.shutdown().await;
}
