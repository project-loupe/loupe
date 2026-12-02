//! A predecessor generation 11 at `OLD`, active, and its building successor
//! 12 at `NEW`. Campaign 3 prepares the successor through job 103; job 101
//! produced the predecessor's state in campaign 1.
use loupe_core::inventory_diff::InventoryDiff;
use loupe_core::review_payload::GeneratedProfile;
use loupe_provenance::Db as DbSource;
use rusqlite::{params, Connection};

use crate::Db;

pub(crate) const OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(crate) const NEW: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Content as one byte, so that equal bytes are equal blobs.
pub(crate) fn blob(content: u8) -> String {
	format!("{content:02x}").repeat(20)
}

pub(crate) fn fixture(old: &[(&str, u8)], new: &[(&str, u8)]) -> Db {
	let db = crate::review_tests::fixture();
	db.with_conn(|conn| {
		let profile = crate::test_support::agent("{\"languages\":[\"rust\"]}", |raw, mark| {
			GeneratedProfile::new(mark, raw)
		})
		.unwrap();
		let policy = crate::admission_policy::CampaignPolicyV2::default().canonical_bytes()?;
		let policy_text = std::str::from_utf8(&policy).unwrap();
		let digest = crate::canonical::digest(&policy);
		conn.execute("UPDATE review_generations SET generation_commit_sha=?1,workflow_contract_version=2,profile_version=3,generated_profile=?2,generated_profile_digest=?3,generated_profile_source='agent',activated_at=0,profile_created_at=5 WHERE generation_id=11",params![OLD,profile.expose(),profile.digest().as_slice()])?;
		conn.execute("UPDATE review_generations SET generation_commit_sha=?1,workflow_contract_version=2 WHERE generation_id=12",[NEW])?;
		conn.execute("UPDATE review_campaigns SET state='finished',target_commit_sha=?1,effective_policy=?2,effective_policy_digest=?3 WHERE campaign_id=1",params![OLD,policy_text,digest.as_slice()])?;
		conn.execute("INSERT INTO review_campaigns(campaign_id,repo_id,recipe,trigger,target_commit_sha,generation_id,state,effective_policy,effective_policy_digest,created_at) VALUES(3,1,'incremental','manual',?1,12,'active',?2,?3,0)",params![NEW,policy_text,digest.as_slice()])?;
		conn.execute("INSERT INTO campaign_admission_spending(campaign_id,policy_version) VALUES(3,2)", [])?;
		conn.execute_batch("INSERT INTO workers(id,name,kind,cert_fingerprint,created_at) VALUES(1,'worker','worker',zeroblob(32),0);")?;
		conn.execute("UPDATE jobs SET state='succeeded',head_sha=?1,workflow_contract_version=2 WHERE id=101",[OLD])?;
		conn.execute("DELETE FROM jobs WHERE id=102",[])?;
		conn.execute("INSERT INTO jobs(id,repo_id,kind,state,campaign_id,generation_id,head_sha,worker_id,attempts,lease_expires_at,job_capability_hash,workflow_contract_version,scheduling_band,enqueued_at,recipe) VALUES(103,1,'survey','leased',3,12,?1,1,1,10000,zeroblob(32),2,'normal',0,'{\"version\":1,\"phase\":\"survey\",\"recipe\":\"incremental\",\"assignment_key\":\"ordinary\"}')",[NEW])?;
		inventory(conn, 11, 101, old)?;
		inventory(conn, 12, 103, new)?;
		Ok(())
	})
	.unwrap();
	db
}

fn inventory(
	conn: &Connection, generation: i64, owner: i64, entries: &[(&str, u8)],
) -> crate::Result<()> {
	let mut sorted = entries.to_vec();
	sorted.sort();
	conn.execute("INSERT INTO generation_manifests(generation_id,format_version,owner_job_id,expected_entry_count,received_entry_count,expected_digest,created_at,sealed_at) VALUES(?1,1,?2,?3,?3,zeroblob(32),0,1)",params![generation,owner,sorted.len() as i64])?;
	for (position, (path, content)) in sorted.iter().enumerate() {
		conn.execute("INSERT INTO generation_inventory(generation_id,path,source_path,raw_path,blob_sha,entry_kind,git_mode,manifest_position,created_at) VALUES(?1,?2,?2,?3,?4,'tracked',33188,?5,0)",params![generation,path,path.as_bytes(),blob(*content),position as i64])?;
	}
	Ok(())
}

pub(crate) fn diff(conn: &Connection) -> InventoryDiff<DbSource> {
	let mut old = crate::inventory::ManifestReader::new(conn).unwrap();
	let mut new = crate::inventory::ManifestReader::new(conn).unwrap();
	InventoryDiff::compute(old.entries(11).unwrap(), new.entries(12).unwrap()).unwrap()
}
