//! The actual survey- and impact-catalog MCP decoders over original Sandbox
//! records: Agent carries stay inside the record, rejected arguments never
//! echo their content, admitted arguments always serialize as a valid phase
//! request, and neither catalog decodes the other's own tools.
use loupe_worker::mcp::fuzz_support::{observe_impact_record, observe_survey_record};

use crate::phase_ingress_common as common;
use crate::utils::test_logger;

const TOOLS: [&str; 13] = [
	"get_job_limits",
	"publish_profile",
	"propose_review_unit",
	"submit_lead",
	"submit_review_unit_result",
	"submit_inventory_disposition",
	"query_same_project_lead_candidates",
	"finalize_survey",
	"submit_finding",
	"classify_review_unit",
	"list_carried_review_units",
	"reopen_carried_review_unit",
	"list_changed_paths",
];
/// The impact catalog's own tools, foreign to the survey catalog.
const IMPACT_ONLY: [&str; 4] = [
	"classify_review_unit",
	"list_carried_review_units",
	"reopen_carried_review_unit",
	"list_changed_paths",
];
const FIELDS: [&str; 30] = [
	"client_review_unit_key",
	"title",
	"objective",
	"priority_band",
	"source_refs",
	"client_lead_key",
	"identity_family",
	"identity_anchor",
	"hypothesis",
	"next_proof_step",
	"counterevidence",
	"proof_gaps",
	"review_unit_id",
	"client_result_key",
	"disposition",
	"inspected_refs",
	"client_inventory_disposition_key",
	"path",
	"reason",
	"mapped_review_unit_ids",
	"query",
	"limit",
	"terminal_reason",
	"profile",
	"client_classification_key",
	"decision",
	"rationale",
	"current_refs",
	"client_reopen_key",
	"cursor",
];

/// A field value of the given shape, its strings carrying `text`.
fn value(text: &str, shape: u8) -> String {
	match shape % 10 {
		0 => format!("{text:?}"),
		1 => format!("[{{\"path\":{text:?}}}]"),
		2 => format!("{{\"k\":{text:?}}}"),
		3 => "[4,5]".to_owned(),
		4 => "7".to_owned(),
		5 => "\"mapped\"".to_owned(),
		6 => "\"high\"".to_owned(),
		7 => "\"carry\"".to_owned(),
		8 => "\"retire\"".to_owned(),
		_ => "null".to_owned(),
	}
}

pub fn do_test(data: &[u8]) {
	let Some(record) = common::record(data, &TOOLS, &FIELDS, value) else { return };
	let mut survey_foreign = vec!["submit_finding"];
	survey_foreign.extend(IMPACT_ONLY);
	common::check(&record, &survey_foreign, observe_survey_record);
	common::check(
		&record,
		&["submit_finding", "publish_profile", "submit_lead", "submit_review_unit_result"],
		observe_impact_record,
	);
}

pub fn worker_mcp_survey_ingress_test<Out: test_logger::Output>(data: &[u8], _out: Out) {
	do_test(data);
}
/// # Safety
/// The caller supplies `len` readable bytes at `data` for this call.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn worker_mcp_survey_ingress_run(data: *const u8, len: usize) {
	// SAFETY: the C runner guarantees the readable input buffer.
	do_test(unsafe { std::slice::from_raw_parts(data, len) });
}

#[cfg(test)]
mod tests {
	#[test]
	fn structured_records_cover_every_tool() {
		for tool in 0..13u8 {
			for field in 0..30u8 {
				for shape in 0..10u8 {
					super::do_test(&[1, tool, field, 1, shape, field, 0, shape]);
				}
			}
		}
	}
	#[test]
	fn raw_records_hold_the_invariants() {
		for record in [
			&br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_job_limits","arguments":{}}}"#[..],
			br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"finalize_survey","arguments":{"terminal_reason":"completed"}}}"#,
			br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"submit_lead","arguments":{"client_lead_key":"zq9sentinel-long-key!"}}}"#,
			br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"classify_review_unit","arguments":{"client_classification_key":"c-1","review_unit_id":5,"decision":"carry","rationale":"r","current_refs":[{"path":"a.rs"}]}}}"#,
			br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_changed_paths","arguments":{"cursor":3,"limit":100}}}"#,
			b"{",
		] {
			let mut data = vec![0];
			data.extend_from_slice(record);
			super::do_test(&data);
		}
	}
}
