//! Embedded SQL migrations.
//!
//! All pending SQL and structural migrations share one IMMEDIATE transaction.
//! The framework owns validation, version writes, FK restoration, and commit.
//! `schema_meta.version` is authoritative; `PRAGMA user_version` mirrors it.
//! Migrations must be append-only — never edit a published version.

use rusqlite::{params, Connection};

pub(crate) mod admission;
mod error;
mod framework;
mod v3;
mod v5;
mod v6;
mod v7;
mod v8;

pub use error::{MigrationFailure, MigrationReason, MigrationStage};
use framework::apply_with_finalizer;

type MigrationResult<T = ()> = std::result::Result<T, MigrationFailure>;
type Probe<'a> = dyn FnMut(v3::Step, &Connection) -> rusqlite::Result<()> + 'a;

#[cfg(test)]
mod admission_tests;
#[cfg(test)]
mod framework_tests;

#[cfg(test)]
mod failure_tests;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod ownership_tests;
#[cfg(test)]
mod source_adoption_tests;
#[cfg(test)]
mod v3_tests;
#[cfg(test)]
mod v7_admission_tests;
#[cfg(test)]
mod v7_failure_tests;
#[cfg(test)]
mod v7_ownership_tests;
#[cfg(test)]
mod v7_tests;
#[cfg(test)]
mod v8_tests;

/// One migration step. Versions are dense (1, 2, 3, ...) and applied in
/// ascending order.
enum Migration {
	Sql { version: u32, sql: &'static str },
	Structural { version: u32, run: fn(&Connection, &mut Probe<'_>) -> MigrationResult },
}

impl Migration {
	const fn version(&self) -> u32 {
		match self {
			Self::Sql { version, .. } | Self::Structural { version, .. } => *version,
		}
	}
}

/// The full migration list. New migrations are appended here.
const MIGRATIONS: &[Migration] = &[
	Migration::Sql { version: 1, sql: V1_INITIAL },
	Migration::Sql { version: 2, sql: V2_JOB_CAPABILITIES },
	Migration::Structural { version: 3, run: v3::run },
	Migration::Sql { version: 4, sql: V4_GITHUB_APP },
	Migration::Structural { version: 5, run: v5::run },
	Migration::Sql { version: 6, sql: v6::SOURCE_METADATA },
	Migration::Structural { version: 7, run: v7::run },
	Migration::Sql { version: 8, sql: v8::SUCCESSOR_GENERATIONS },
];

/// The highest version this build knows about.
pub const LATEST_SCHEMA_VERSION: u32 = {
	// Computed at compile time so a forgotten bump is impossible.
	let mut max = 0u32;
	let mut i = 0;
	while i < MIGRATIONS.len() {
		if MIGRATIONS[i].version() > max {
			max = MIGRATIONS[i].version();
		}
		i += 1;
	}
	max
};

/// Apply any migrations whose version is higher than `schema_meta.version`.
/// The bootstrap migration (`v0 → v1`) creates `schema_meta` itself.
#[cfg(test)]
pub(crate) fn apply_pending(conn: &mut Connection) -> crate::Result<()> {
	apply_pending_with_finalizer(conn, |_, _| Ok(()))
}

/// Run startup checks and initialization before the upgrade commits. The
/// boolean identifies an actual upgrade, as opposed to reopening current data.
pub(crate) fn apply_pending_with_finalizer(
	conn: &mut Connection, finalize: impl FnOnce(&Connection, bool) -> crate::Result<()>,
) -> crate::Result<()> {
	apply_with_finalizer(conn, MIGRATIONS, finalize, &mut |_, _| Ok(()))
}

#[cfg(test)]
fn apply_migrations(conn: &mut Connection, migrations: &[Migration]) -> crate::Result<()> {
	apply_with_finalizer(conn, migrations, |_, _| Ok(()), &mut |_, _| Ok(()))
}

fn set_version(conn: &Connection, version: u32) -> rusqlite::Result<()> {
	conn.execute(
		"INSERT INTO schema_meta (id, version, applied_at) VALUES (1, ?1, strftime('%s','now'))
		 ON CONFLICT(id) DO UPDATE SET version = excluded.version, applied_at = excluded.applied_at",
		params![version],
	)?;
	Ok(())
}

/// Highest applied migration version — `0` if `schema_meta` doesn't yet exist.
pub(crate) fn current_schema_version(conn: &Connection) -> rusqlite::Result<u32> {
	read_current_version(conn)
}

fn read_current_version(conn: &Connection) -> rusqlite::Result<u32> {
	let exists: bool = conn.query_row(
		"SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='schema_meta')",
		[],
		|r| r.get(0),
	)?;
	if !exists {
		return Ok(0);
	}
	let valid: bool = conn.query_row(
		"SELECT COUNT(*) = 1 AND COALESCE(MIN(typeof(id) = 'integer' AND id = 1
		 AND typeof(version) = 'integer' AND version BETWEEN 1 AND 4294967295), 0)
		 FROM schema_meta",
		[],
		|row| row.get(0),
	)?;
	if !valid {
		return Err(rusqlite::Error::InvalidQuery);
	}
	conn.query_row("SELECT version FROM schema_meta WHERE id = 1", [], |r| r.get(0))
}

/// v1 — initial schema.
const V1_INITIAL: &str = r#"
CREATE TABLE schema_meta (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    version     INTEGER NOT NULL,
    applied_at  INTEGER NOT NULL
);

CREATE TABLE secrets (
    id              INTEGER PRIMARY KEY,
    kind            TEXT    NOT NULL,
    label           TEXT    NOT NULL,
    -- Value bytes (e.g. a GitHub PAT). Stored verbatim — the DB file
    -- itself is sealed by SQLCipher under loupe-server's master key,
    -- so per-row encryption would just double the work without
    -- adding coverage we care about.
    value           BLOB    NOT NULL,
    created_at      INTEGER NOT NULL,
    UNIQUE(kind, label)
);

CREATE TABLE workers (
    id                INTEGER PRIMARY KEY,
    name              TEXT    NOT NULL UNIQUE,
    kind              TEXT    NOT NULL DEFAULT 'worker'
                            CHECK (kind IN ('worker', 'admin')),
    cert_fingerprint  BLOB    NOT NULL UNIQUE,
    created_at        INTEGER NOT NULL,
    last_seen_at      INTEGER,
    revoked_at        INTEGER
);

CREATE TABLE registered_repos (
    id                      INTEGER PRIMARY KEY,
    clone_url               TEXT    NOT NULL UNIQUE,
    host                    TEXT    NOT NULL,
    owner                   TEXT    NOT NULL,
    repo                    TEXT    NOT NULL,
    default_branch          TEXT,
    scan_interval_seconds   INTEGER,
    scanner_config          TEXT    NOT NULL DEFAULT '{}',
    reporting               TEXT    NOT NULL,
    -- When non-zero, findings from this repo must be confirmed by a
    -- verifier-capable worker before they're dispatched. Default off
    -- so the simple regex / first-pass LLM scanners don't pay an
    -- extra round-trip for repos that don't have a verifier worker
    -- pool to pick the verify jobs up.
    verification_enabled    INTEGER NOT NULL DEFAULT 0,
    -- Tri-state approval gate. NULL → inherit the server-level
    -- default (`require_approval_default`). 0/1 → explicit per-repo
    -- override. When the effective value is true, confirmed findings
    -- park in `awaiting_approval` until a human runs `loupectl
    -- finding approve <id>` (or rejects with `finding reject`).
    require_approval        INTEGER,
    last_scanned_sha        TEXT,
    last_scanned_at         INTEGER,
    created_at              INTEGER NOT NULL,
    disabled_at             INTEGER
);
CREATE INDEX idx_repos_due
    ON registered_repos(last_scanned_at)
    WHERE scan_interval_seconds IS NOT NULL AND disabled_at IS NULL;

CREATE TABLE jobs (
    id                  INTEGER PRIMARY KEY,
    repo_id             INTEGER NOT NULL REFERENCES registered_repos(id) ON DELETE CASCADE,
    kind                TEXT    NOT NULL CHECK (kind IN ('scan', 'verify')),
    state               TEXT    NOT NULL CHECK (state IN ('queued','leased','succeeded','failed','cancelled')),
    incremental         INTEGER NOT NULL DEFAULT 0,
    since_sha           TEXT,
    head_sha            TEXT,
    parent_job_id       INTEGER REFERENCES jobs(id) ON DELETE SET NULL,
    target_finding_id   INTEGER,
    worker_id           INTEGER REFERENCES workers(id) ON DELETE SET NULL,
    lease_expires_at    INTEGER,
    attempts            INTEGER NOT NULL DEFAULT 0,
    enqueued_at         INTEGER NOT NULL,
    started_at          INTEGER,
    finished_at         INTEGER,
    error               TEXT
);
CREATE INDEX idx_jobs_queued ON jobs(state, enqueued_at);
CREATE INDEX idx_jobs_lease  ON jobs(state, lease_expires_at);
CREATE INDEX idx_jobs_repo   ON jobs(repo_id);

CREATE TABLE findings (
    id                      INTEGER PRIMARY KEY,
    repo_id                 INTEGER NOT NULL REFERENCES registered_repos(id) ON DELETE CASCADE,
    job_id                  INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    scanner_id              TEXT    NOT NULL,
    severity                TEXT    NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
    title                   TEXT    NOT NULL,
    description             TEXT    NOT NULL,
    file_path               TEXT,
    line_start              INTEGER,
    line_end                INTEGER,
    cwe                     TEXT,
    patch_unified           TEXT,
    poc_unified             TEXT,
    fingerprint             TEXT    NOT NULL,
    state                   TEXT    NOT NULL DEFAULT 'pending'
                                CHECK (state IN ('pending','validating','awaiting_approval','confirmed','dismissed','reported')),
    verification_required   INTEGER NOT NULL DEFAULT 1,
    validating_deadline     INTEGER,
    created_at              INTEGER NOT NULL,
    confirmed_at            INTEGER,
    dismissed_at            INTEGER,
    reported_at             INTEGER,
    -- Audit trail for the human-in-the-loop approval gate. Stamped
    -- when an admin runs `loupectl finding approve` / `reject` on a
    -- finding sitting in `awaiting_approval`. `*_by_cn` carries the
    -- workers.name of the admin client cert that made the call.
    approved_at             INTEGER,
    approved_by_cn          TEXT,
    rejected_at             INTEGER,
    rejected_by_cn          TEXT,
    -- Audit trail for verifier-proposed patches. Stamped when a
    -- verifier confirms a finding and includes a candidate fix on
    -- the same `submit_verdict` call. `patch_proposed_by_cn`
    -- carries the verifier worker's name; `patch_notes` is the
    -- verifier's 1–2 sentence rationale (the `patch_unified` diff
    -- itself sits in the column above).
    patch_proposed_at       INTEGER,
    patch_proposed_by_cn    TEXT,
    patch_notes             TEXT,
    UNIQUE(repo_id, fingerprint)
);
CREATE INDEX idx_findings_job   ON findings(job_id);
CREATE INDEX idx_findings_state ON findings(state);

-- Full-text-search index on the human-readable finding columns. The
-- worker-side MCP `query_prior_findings` tool reads this when an
-- agent is mid-scan and wants to know "have we seen something like
-- this before?". Backed by SQLite FTS5 with a porter-stem tokeniser
-- so search ignores plurals / verb forms; unicode61 + diacritics
-- removal keeps non-ASCII titles findable.
--
-- `content='findings'` makes this an external-content table — the
-- tokenized index lives here, but the actual column values live in
-- the source `findings` row, no duplication. The triggers below
-- keep the index in sync with INSERT / UPDATE / DELETE on findings.
CREATE VIRTUAL TABLE findings_fts USING fts5(
    title,
    description,
    file_path,
    content='findings',
    content_rowid='id',
    tokenize='porter unicode61 remove_diacritics 1'
);
CREATE TRIGGER findings_fts_ai AFTER INSERT ON findings BEGIN
    INSERT INTO findings_fts(rowid, title, description, file_path)
    VALUES (new.id, new.title, new.description, new.file_path);
END;
CREATE TRIGGER findings_fts_ad AFTER DELETE ON findings BEGIN
    INSERT INTO findings_fts(findings_fts, rowid, title, description, file_path)
    VALUES('delete', old.id, old.title, old.description, old.file_path);
END;
CREATE TRIGGER findings_fts_au AFTER UPDATE ON findings BEGIN
    INSERT INTO findings_fts(findings_fts, rowid, title, description, file_path)
    VALUES('delete', old.id, old.title, old.description, old.file_path);
    INSERT INTO findings_fts(rowid, title, description, file_path)
    VALUES (new.id, new.title, new.description, new.file_path);
END;

CREATE TABLE finding_verifications (
    id              INTEGER PRIMARY KEY,
    finding_id      INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    -- Nullable so the validating-deadline reaper can record a
    -- system-issued `inconclusive` verdict without inventing a
    -- fake verify job.
    job_id          INTEGER REFERENCES jobs(id) ON DELETE CASCADE,
    verdict         TEXT    NOT NULL CHECK (verdict IN ('confirmed','dismissed','inconclusive')),
    notes           TEXT,
    created_at      INTEGER NOT NULL
);
CREATE INDEX idx_verifications_finding ON finding_verifications(finding_id);

CREATE TABLE scan_history (
    id              INTEGER PRIMARY KEY,
    repo_id         INTEGER NOT NULL REFERENCES registered_repos(id) ON DELETE CASCADE,
    job_id          INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    head_sha        TEXT    NOT NULL,
    base_sha        TEXT,
    finding_count   INTEGER NOT NULL,
    duration_ms     INTEGER NOT NULL,
    finished_at     INTEGER NOT NULL
);
CREATE INDEX idx_history_repo ON scan_history(repo_id, finished_at DESC);
"#;

/// v2 — every active lease receives a one-time capability. Existing
/// leases are requeued because no plaintext capability exists for them.
const V2_JOB_CAPABILITIES: &str = r#"
ALTER TABLE jobs ADD COLUMN job_capability_hash BLOB;
CREATE UNIQUE INDEX idx_jobs_capability
    ON jobs(job_capability_hash)
    WHERE job_capability_hash IS NOT NULL;

-- A verifier may have committed its durable verdict immediately before
-- the server was upgraded. Treat that job as complete rather than
-- requeuing it and asking another verifier to submit a second verdict.
UPDATE jobs
   SET state = 'succeeded',
       worker_id = NULL,
       lease_expires_at = NULL,
       job_capability_hash = NULL,
       finished_at = COALESCE(
           finished_at,
           (SELECT MAX(created_at)
              FROM finding_verifications
             WHERE job_id = jobs.id)
       ),
       error = NULL
 WHERE state = 'leased'
   AND kind = 'verify'
   AND EXISTS (
       SELECT 1
         FROM finding_verifications
        WHERE job_id = jobs.id
   );

UPDATE jobs
   SET state = 'queued',
       worker_id = NULL,
       lease_expires_at = NULL,
       job_capability_hash = NULL,
       attempts = 0,
       started_at = NULL,
       finished_at = NULL,
       error = NULL,
       head_sha = NULL
 WHERE state = 'leased';
"#;

/// v4 — GitHub issue destinations may omit `pat_secret_id` to report
/// through the server-wide GitHub App. No table changes: the destination
/// is JSON inside `registered_repos.reporting`. The version bump exists so
/// a server built before app support refuses the database up front instead
/// of failing on the first repo row it cannot deserialize.
const V4_GITHUB_APP: &str = r#"
-- registered_repos.reporting: {"kind":"github_issue", ...} may now lack
-- "pat_secret_id"; such repos file issues as the GitHub App stored in
-- secrets (kind = 'github_app'). Older binaries do not understand this,
-- hence the version bump without schema changes.
"#;

#[cfg(test)]
mod tests {
	use rusqlite::Connection;

	use super::*;

	fn fresh() -> Connection {
		let mut c = Connection::open_in_memory().unwrap();
		apply_pending(&mut c).unwrap();
		c
	}

	#[test]
	fn fresh_db_reaches_latest_version() {
		let c = fresh();
		assert_eq!(current_schema_version(&c).unwrap(), LATEST_SCHEMA_VERSION);
	}

	#[test]
	fn sqlite_user_version_tracks_schema_meta() {
		let c = fresh();
		let user_version: u32 = c.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
		assert_eq!(user_version, LATEST_SCHEMA_VERSION);
	}

	#[test]
	fn newer_schema_version_is_rejected() {
		let mut c = Connection::open_in_memory().unwrap();
		c.execute_batch(
			"CREATE TABLE schema_meta (
			    id INTEGER PRIMARY KEY CHECK (id = 1),
			    version INTEGER NOT NULL,
			    applied_at INTEGER NOT NULL
			 );
			 INSERT INTO schema_meta (id, version, applied_at)
			 VALUES (1, 9999, 0);",
		)
		.unwrap();
		let err = apply_pending(&mut c).expect_err("newer DB must not be opened silently");
		let message = err.to_string();
		assert!(message.contains("9999"), "missing database version: {message}");
		assert!(
			message.contains(&format!("supports schema {LATEST_SCHEMA_VERSION}")),
			"missing supported version: {message}"
		);
	}

	#[test]
	fn applying_migrations_twice_is_a_no_op() {
		let mut c = fresh();
		// schema_meta.applied_at recorded once on the first apply; a second
		// pass must not change the version (and must not error).
		let v_before = current_schema_version(&c).unwrap();
		apply_pending(&mut c).unwrap();
		let v_after = current_schema_version(&c).unwrap();
		assert_eq!(v_before, v_after);
	}

	#[test]
	fn github_app_migration_bumps_a_v3_database_without_schema_changes() {
		let mut c = Connection::open_in_memory().unwrap();
		apply_migrations(&mut c, &MIGRATIONS[..3]).unwrap();
		assert_eq!(current_schema_version(&c).unwrap(), 3);
		let schema_before: Vec<(String, Option<String>)> = c
			.prepare("SELECT name, sql FROM sqlite_master ORDER BY name")
			.unwrap()
			.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
			.unwrap()
			.collect::<Result<_, _>>()
			.unwrap();

		apply_migrations(&mut c, &MIGRATIONS[..4]).unwrap();

		assert_eq!(current_schema_version(&c).unwrap(), 4);
		let user_version: u32 = c.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
		assert_eq!(user_version, 4);
		let schema_after: Vec<(String, Option<String>)> = c
			.prepare("SELECT name, sql FROM sqlite_master ORDER BY name")
			.unwrap()
			.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
			.unwrap()
			.collect::<Result<_, _>>()
			.unwrap();
		assert_eq!(schema_before, schema_after, "v4 is a version marker only");
	}

	#[test]
	fn capability_migration_does_not_requeue_a_recorded_verdict() {
		let mut c = Connection::open_in_memory().unwrap();
		c.execute_batch(V1_INITIAL).unwrap();
		c.execute("INSERT INTO schema_meta (id, version, applied_at) VALUES (1, 1, 0)", [])
			.unwrap();
		c.execute_batch(
			"INSERT INTO workers
			   (id, name, kind, cert_fingerprint, created_at)
			 VALUES (1, 'worker', 'worker', x'01', 0);
			 INSERT INTO registered_repos
			   (id, clone_url, host, owner, repo, scanner_config, reporting, created_at)
			 VALUES (1, 'https://github.com/o/r.git', 'github.com', 'o', 'r', '{}',
			         '{\"kind\":\"manual\"}', 0);
			 INSERT INTO jobs
			   (id, repo_id, kind, state, worker_id, lease_expires_at, attempts, enqueued_at, started_at)
			 VALUES (1, 1, 'scan', 'succeeded', NULL, NULL, 1, 0, 1),
			        (2, 1, 'verify', 'leased', 1, 100, 1, 2, 3),
			        (3, 1, 'scan', 'leased', 1, 100, 1, 4, 5);
			 INSERT INTO findings
			   (id, repo_id, job_id, scanner_id, severity, title, description,
			    fingerprint, state, created_at)
			 VALUES (1, 1, 1, 'scanner', 'medium', 'title', 'description',
			         'fingerprint', 'confirmed', 10);
			 INSERT INTO finding_verifications
			   (finding_id, job_id, verdict, notes, created_at)
			 VALUES (1, 2, 'confirmed', 'already recorded', 50);",
		)
		.unwrap();

		apply_pending(&mut c).unwrap();

		let verify: (String, Option<i64>, Option<i64>) = c
			.query_row("SELECT state, worker_id, finished_at FROM jobs WHERE id = 2", [], |row| {
				Ok((row.get(0)?, row.get(1)?, row.get(2)?))
			})
			.unwrap();
		let scan_state: String =
			c.query_row("SELECT state FROM jobs WHERE id = 3", [], |row| row.get(0)).unwrap();
		assert_eq!(
			verify,
			("succeeded".into(), None, Some(50)),
			"a persisted verdict must make its interrupted verify job terminal",
		);
		assert_eq!(scan_state, "queued", "ordinary interrupted leases must be requeued");
	}

	#[test]
	fn finding_state_check_constraint_rejects_bogus_value() {
		let c = fresh();
		// Seed dependencies: a repo and a scan job.
		c.execute(
			"INSERT INTO registered_repos
			   (clone_url, host, owner, repo, scanner_config, reporting, created_at)
			 VALUES ('u', 'github.com', 'o', 'r', '{}', '{\"kind\":\"github_issue\",\"target_owner\":\"o\",\"target_repo\":\"r\",\"pat_secret_id\":1}', 0)",
			[],
		)
		.unwrap();
		c.execute(
			"INSERT INTO jobs (repo_id, kind, state, enqueued_at) VALUES (1, 'scan', 'queued', 0)",
			[],
		)
		.unwrap();
		let bad = c.execute(
			"INSERT INTO findings (repo_id, job_id, scanner_id, severity, title, description, fingerprint, state, created_at)
			 VALUES (1, 1, 's', 'low', 't', 'd', 'fp1', 'wibble', 0)",
			[],
		);
		assert!(bad.is_err(), "expected CHECK constraint to reject 'wibble' state");
	}

	#[test]
	fn finding_fingerprint_dedup_per_repo() {
		let c = fresh();
		c.execute(
			"INSERT INTO registered_repos
			   (clone_url, host, owner, repo, scanner_config, reporting, created_at)
			 VALUES ('u', 'github.com', 'o', 'r', '{}', '{\"kind\":\"github_issue\",\"target_owner\":\"o\",\"target_repo\":\"r\",\"pat_secret_id\":1}', 0)",
			[],
		)
		.unwrap();
		c.execute(
			"INSERT INTO jobs (repo_id, kind, state, enqueued_at) VALUES (1, 'scan', 'queued', 0)",
			[],
		)
		.unwrap();
		c.execute(
			"INSERT INTO findings (repo_id, job_id, scanner_id, severity, title, description, fingerprint, created_at)
			 VALUES (1, 1, 's', 'low', 't', 'd', 'fp-dup', 0)",
			[],
		)
		.unwrap();
		let dup = c.execute(
			"INSERT INTO findings (repo_id, job_id, scanner_id, severity, title, description, fingerprint, created_at)
			 VALUES (1, 1, 's', 'low', 't', 'd', 'fp-dup', 0)",
			[],
		);
		assert!(dup.is_err(), "expected UNIQUE(repo_id, fingerprint) to reject duplicate");
	}
}
