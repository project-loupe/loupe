//! Bounded proofs for the production broker and sandbox decisions.
//! Run only through ci/kani.sh; host discovery and JSON wire parsing remain
//! exercised by their integration tests and fuzz targets.

// Proves the actual byte-level candidate selector over two
// original payloads of 0..=40 bytes and all three full 128-bit draws. Each
// payload can contain an entire 32-byte hex boundary. Tags/Marked/JSON join
// this core through unit and fuzz checks; no claim about model obedience.
#[cfg(kani)]
#[kani::proof]
// 33 exceeds the longest actual loop (32-byte comparison); window scans
// have at most nine entries, hex encoding sixteen and retries three.
#[kani::unwind(33)]
fn boundary_never_occurs_in_content_of_a_rendered_block() {
	use crate::llm::prompt::{contains_boundary, select_boundary};
	let first: [u8; 40] = kani::any();
	let second: [u8; 40] = kani::any();
	let first_len: u8 = kani::any();
	let second_len: u8 = kani::any();
	kani::assume(first_len <= 40 && second_len <= 40);
	let payloads = [&first[..usize::from(first_len)], &second[..usize::from(second_len)]];
	let candidates: [[u8; 16]; 3] = kani::any();
	let mut draws = 0;
	let mut collision = false;
	let result = select_boundary(
		|| {
			let candidate = candidates[draws];
			draws += 1;
			Ok(candidate)
		},
		|boundary| {
			let found = contains_boundary(payloads[0], boundary)
				|| contains_boundary(payloads[1], boundary);
			collision |= found;
			found
		},
	);
	assert!(draws <= 3);
	if let Ok(boundary) = result {
		for payload in payloads {
			for start in 0..payload.len().saturating_sub(31) {
				assert!(payload[start..start + 32] != boundary);
			}
		}
	}
	kani::cover!(result.is_ok() && first_len > 0, "nonempty successful selection");
	kani::cover!(collision, "complete boundary collision detected");
	kani::cover!(result.is_ok() && draws > 1, "retry succeeds");
	kani::cover!(result.is_err() && draws == 3, "three collisions reject");
}

// Full-usize numeric containment only: actual allocation identity and the
// borrowed RawValue/source carry remain runtime, type and direct fuzz checks.
#[cfg(kani)]
#[kani::proof]
fn original_token_range_is_contained_without_wrap() {
	let body: usize = kani::any();
	let length: usize = kani::any();
	let token: usize = kani::any();
	let token_length: usize = kani::any();
	let actual = crate::ingress_text::contained_token_range(body, length, token, token_length);
	let start = (token as u128).wrapping_sub(body as u128);
	let end = start.checked_add(token_length as u128);
	let expected = token >= body && end.is_some_and(|end| end <= length as u128);
	assert_eq!(actual.is_some(), expected);
	if let Some(range) = &actual {
		assert!(range.start <= range.end && range.end <= length);
		assert_eq!(range.start as u128, start);
		assert_eq!(Some(range.end as u128), end);
	}
	kani::cover!(
		actual.as_ref().is_some_and(|r| r.start == 0 && r.end > 0),
		"starts at original body"
	);
	kani::cover!(
		actual.as_ref().is_some_and(|r| r.end == length && r.start > 0),
		"ends exactly at body bound"
	);
	kani::cover!(token < body && actual.is_none(), "foreign preceding address rejected");
	kani::cover!(
		token >= body && start <= usize::MAX as u128 && end.is_some_and(|n| n > usize::MAX as u128),
		"offset addition overflow rejected"
	);
	kani::cover!(
		actual.as_ref().is_some_and(|r| r.start == length && r.end == length),
		"empty token at bound"
	);
	kani::cover!(
		token > body && start > length as u128 && actual.is_none(),
		"foreign following address rejected"
	);
}

// Length admission only. Reader framing, delimiters, allocations and async
// cancellation are deliberately outside this full-usize numeric theorem.
#[cfg(kani)]
#[kani::proof]
fn mcp_record_length_admits_only_content_and_pending_cr() {
	let current: usize = kani::any();
	let take: usize = kani::any();
	let limit: usize = kani::any();
	let pending: bool = kani::any();
	let eof: bool = kani::any();
	let sum = current as u128 + take as u128;
	// A pending CR is an actual final byte, never an empty phantom byte.
	kani::assume(!pending || sum > 0);
	kani::assume(!eof || take == 0);
	let content = sum - u128::from(pending && !eof);
	let expected = sum <= usize::MAX as u128 && content <= limit as u128;
	let actual = crate::mcp::admitted_record_len(current, take, limit, pending, eof);
	assert_eq!(actual.is_some(), expected);
	if let Some(length) = actual {
		assert_eq!(length as u128, sum);
		assert!(length as u128 <= limit as u128 + u128::from(pending && !eof));
	}
	kani::cover!(
		sum == limit as u128 && actual.is_some() && !pending,
		"exact content limit accepted"
	);
	kani::cover!(
		sum == limit as u128 + 1 && pending && !eof && actual.is_some(),
		"one pending CR admitted"
	);
	kani::cover!(
		sum == limit as u128 + 1 && pending && eof && actual.is_none(),
		"EOF CR counts as content"
	);
	kani::cover!(sum > usize::MAX as u128 && actual.is_none(), "length addition overflow rejected");
	kani::cover!(sum == 0 && limit == 0 && actual == Some(0), "empty content accepted");
	kani::cover!(sum > limit as u128 + 1 && actual.is_none(), "more than one excess byte rejected");
}

use std::ffi::OsString;
use std::path::PathBuf;

#[cfg(kani)]
use serde_json::{Map, Value};

#[cfg(kani)]
use crate::llm::model_broker::{
	apply_request_policy, strip_request_header_name, ModelBrokerBackend,
};
use crate::sandbox::{SandboxBuilder, SandboxHostFacts};

// All fixed denied names (including those longer than 12 bytes), plus an
// arbitrary byte prefix of length 0..=12. This covers proxy- plus six bytes;
// the pure core is checked even for bytes HeaderName itself would reject.
// ci: fast
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(32)]
fn strip_request_header_strips_every_listed_name() {
	let denied: [&[u8]; 13] = [
		b"authorization",
		b"cookie",
		b"x-api-key",
		b"host",
		b"content-length",
		b"connection",
		b"keep-alive",
		b"proxy-authenticate",
		b"proxy-authorization",
		b"te",
		b"trailer",
		b"transfer-encoding",
		b"upgrade",
	];
	let fixed: usize = kani::any();
	kani::assume(fixed < denied.len());
	assert!(strip_request_header_name(denied[fixed], false));
	let bytes: [u8; 12] = kani::any();
	let len: usize = kani::any();
	kani::assume(len <= bytes.len());
	let name = &bytes[..len];
	let named: bool = kani::any();
	let listed = denied.iter().any(|item| *item == name);
	let proxy = len >= 6 && name[..6] == *b"proxy-";
	let actual = strip_request_header_name(name, named);
	assert_eq!(actual, listed || proxy || named);
	kani::cover!(name == b"proxy-custom" && !named, "proxy extension is stripped");
	kani::cover!(name == b"accept" && !actual, "ordinary unlisted header is retained");
	kani::cover!(named && name == b"x-nominated", "connection-nominated header is stripped");
}

fn forbidden_flag(flag: &[u8]) -> bool {
	matches!(
		flag,
		b"--not-a-security-boundary"
			| b"--unshare-user-try"
			| b"--cap-add"
			| b"--dev-bind"
			| b"--share-net"
			| b"--unshare-all"
	)
}

const ENV_NAMES: [&str; 8] = [
	"SAFE",
	"HOME",
	"PATH",
	"ANTHROPIC_API_KEY",
	"CLAUDE_CODE_OAUTH_TOKEN",
	"CODEX_API_KEY",
	"OPENAI_API_KEY",
	"LOUPE_MASTER_KEY",
];

fn sandbox_fixture(
	network: bool, supervisor: bool, bind: bool, explicit: Option<usize>,
) -> (SandboxBuilder, SandboxHostFacts) {
	let mut builder = SandboxBuilder::fixture("/repo");
	if network {
		builder = builder.with_network(
			Default::default(),
			crate::config::SandboxRequiredHosts::fixture(vec!["api.test".into()]),
		);
	}
	if supervisor {
		builder = builder
			.with_network_supervisor(crate::sandbox::SandboxPath::fixture("/pinned-worker".into()));
	}
	if bind {
		// A flag-looking operand must never be mistaken for an option.
		builder = builder.bind_ro(
			crate::sandbox::SandboxPath::fixture("--cap-add".into()),
			"/home/scanner/config",
		);
	}
	if let Some(index) = explicit {
		builder = builder
			.set_env(ENV_NAMES[index], crate::sandbox::SandboxValue::r#static("--share-net"));
	}
	let host = SandboxHostFacts {
		launcher: PathBuf::from(if !network {
			"bwrap"
		} else if supervisor {
			"/pinned-worker"
		} else {
			"/worker"
		}),
		path: "/bin".into(),
		system_dirs: vec!["/usr"],
		system_binds: vec![(PathBuf::from("/public/passwd"), "/etc/passwd")],
		forwarded_env: vec![],
	};
	(builder, host)
}

fn golden_option<'a>(expected: &mut Vec<&'a str>, flag: &'a str, operands: &[&'a str]) {
	assert!(!forbidden_flag(flag.as_bytes()));
	assert!(flag != "--bind" || operands.get(1) != Some(&"/proc"));
	expected.push(flag);
	expected.extend_from_slice(operands);
}

fn check_sandbox_argv(
	argv: &[OsString], network: bool, supervisor: bool, bind: bool, explicit: Option<usize>,
) {
	// A complete independent golden vector makes every option position and
	// operand explicit. It also rules out additional env names/separators.
	// Compare sequentially to avoid symbolic cursor/option matching overhead.
	let mut expected = Vec::with_capacity(56);
	expected.push(if !network {
		"bwrap"
	} else if supervisor {
		"/pinned-worker"
	} else {
		"/worker"
	});
	if network {
		expected.extend_from_slice(&[
			"sandbox-exec",
			"--network",
			"public",
			"--required-host",
			"api.test",
			"--",
			"bwrap",
		]);
	}
	for flag in [
		"--die-with-parent",
		"--new-session",
		"--clearenv",
		"--unshare-user",
		"--unshare-net",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
	] {
		golden_option(&mut expected, flag, &[]);
	}
	golden_option(&mut expected, "--ro-bind-try", &["/usr", "/usr"]);
	golden_option(&mut expected, "--dir", &["/etc"]);
	golden_option(&mut expected, "--ro-bind", &["/public/passwd", "/etc/passwd"]);
	if network {
		golden_option(&mut expected, "--ro-bind", &["@LOUPE_RESOLV_CONF@", "/etc/resolv.conf"]);
	}
	golden_option(&mut expected, "--proc", &["/proc"]);
	golden_option(&mut expected, "--dev", &["/dev"]);
	golden_option(&mut expected, "--tmpfs", &["/tmp"]);
	golden_option(&mut expected, "--tmpfs", &["/home/scanner"]);
	golden_option(&mut expected, "--setenv", &["HOME", "/home/scanner"]);
	golden_option(&mut expected, "--setenv", &["TMPDIR", "/tmp"]);
	golden_option(&mut expected, "--setenv", &["PATH", "/bin"]);
	if bind {
		golden_option(&mut expected, "--ro-bind-try", &["--cap-add", "/home/scanner/config"]);
	}
	golden_option(&mut expected, "--ro-bind", &["/repo", "/workdir"]);
	golden_option(&mut expected, "--chdir", &["/home/scanner"]);
	if let Some(index) = explicit {
		golden_option(&mut expected, "--setenv", &[ENV_NAMES[index], "--share-net"]);
	}
	expected.extend_from_slice(&["--", "/bin/true", "--cap-add", "--"]);
	assert_eq!(argv.len(), expected.len());
	for (actual, expected) in argv.iter().zip(&expected) {
		assert_eq!(actual, *expected);
	}
	#[cfg(kani)]
	std::mem::forget(expected);
}

// Symbolic network/supervisor/bind choices, with one system directory, one
// public system file and at most one extra bind. Repeating a bind cannot add
// a new flag kind. Partition the eight boolean combinations before allocating
// fixtures so CBMC need not merge unrelated heap pointers before the policy.
// Unwind 64 exceeds the largest growth copy (32) and golden vector (56).
// Fixture destruction is irrelevant to argument policy and omitted.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(64)]
fn argv_never_contains_a_forbidden_flag() {
	let configuration: u8 = kani::any();
	kani::assume(configuration < 8);
	match configuration {
		0 => check_sandbox_case(false, false, false, None),
		1 => check_sandbox_case(false, false, true, None),
		2 => check_sandbox_case(false, true, false, None),
		3 => check_sandbox_case(false, true, true, None),
		4 => check_sandbox_case(true, false, false, None),
		5 => check_sandbox_case(true, false, true, None),
		6 => check_sandbox_case(true, true, false, None),
		_ => check_sandbox_case(true, true, true, None),
	}
	kani::cover!(configuration == 7, "supervised network with an extra bind");
	kani::cover!(configuration == 0, "default isolated sandbox");
}

fn check_sandbox_case(network: bool, supervisor: bool, bind: bool, explicit: Option<usize>) {
	let (builder, host) = sandbox_fixture(network, supervisor, bind, explicit);
	let args = [OsString::from("--cap-add"), OsString::from("--")];
	let argv = builder.argv(std::ffi::OsStr::new("/bin/true"), &args, &host);
	assert_eq!(argv[0], host.launcher.as_os_str());
	check_sandbox_argv(&argv, network, supervisor, bind, explicit);
	#[cfg(kani)]
	{
		std::mem::forget(argv);
		std::mem::forget(builder);
		std::mem::forget(host);
	}
}

// Eight names cover ordinary/fixed names and every secret denylist entry.
// Zero or one explicit entry suffices for the per-entry name property; the
// production loop appends each additional entry by the same projection.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(64)]
fn setenv_names_are_fixed_or_explicit() {
	let configuration: u8 = kani::any();
	kani::assume(configuration <= 8);
	match configuration {
		0 => check_sandbox_case(false, false, false, None),
		1 => check_sandbox_case(false, false, false, Some(0)),
		2 => check_sandbox_case(false, false, false, Some(1)),
		3 => check_sandbox_case(false, false, false, Some(2)),
		4 => check_sandbox_case(false, false, false, Some(3)),
		5 => check_sandbox_case(false, false, false, Some(4)),
		6 => check_sandbox_case(false, false, false, Some(5)),
		7 => check_sandbox_case(false, false, false, Some(6)),
		_ => check_sandbox_case(false, false, false, Some(7)),
	}
	kani::cover!(configuration == 0, "only fixed environment names");
	kani::cover!(configuration == 1, "ordinary explicit environment name");
	kani::cover!(configuration >= 4, "secret names require an explicit caller entry");
}

#[cfg(kani)]
fn small_value(choice: u8, tool: u8) -> Value {
	match choice {
		0 => Value::Null,
		1 => Value::String("m".into()),
		2 => Value::String("wrong".into()),
		3 => {
			let mut config = Map::new();
			config.insert("effort".into(), Value::String("low".into()));
			Value::Object(config)
		},
		4 => {
			let name = match tool {
				0 => "function",
				1 => "web_fetch",
				2 => "web_fetch_test",
				3 => "mcp",
				_ => "remote_mcp",
			};
			let mut item = Map::new();
			item.insert("type".into(), Value::String(name.into()));
			Value::Array(vec![Value::Object(item)])
		},
		5 => Value::Array(vec![]),
		_ => Value::Array(vec![Value::Null]),
	}
}

// Up to three symbolic keys from six names; seven shapes include malformed
// configs, empty/nonempty server lists and all provider-side tool classes.
// The real inner object policy is called; fuzzing covers wire parsing/serialization.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(20)]
fn request_policy_fixes_model_and_effort() {
	let claude: bool = kani::any();
	let configured_model = if kani::any() { "m" } else { "configured" };
	let configured_effort = if kani::any() { "low" } else { "high" };
	let backend = if claude {
		ModelBrokerBackend::Claude {
			model: crate::config::ConfiguredText::Builtin(configured_model),
			effort: crate::config::ConfiguredText::Builtin(configured_effort),
		}
	} else {
		ModelBrokerBackend::Codex {
			model: crate::config::ConfiguredText::Builtin(configured_model),
			effort: crate::config::ConfiguredText::Builtin(configured_effort),
			daybreak: crate::config::CodexDaybreak::Default,
		}
	};
	let keys = ["mcp_servers", "model", "other", "output_config", "reasoning", "tools"];
	let count: usize = kani::any();
	kani::assume(count <= 3);
	let chosen_keys: [usize; 3] = kani::any();
	let mut object = Map::new();
	for index in 0..count {
		let key = chosen_keys[index];
		// JSON objects have unique keys; sorted insertion represents every
		// such object without repeatedly dropping overwritten fixture values.
		kani::assume(key < keys.len());
		if index > 0 {
			kani::assume(chosen_keys[index - 1] < key);
		}
		let value: u8 = kani::any();
		let tool: u8 = kani::any();
		kani::assume(value <= 6 && tool <= 4);
		object.insert(keys[key].into(), small_value(value, tool));
	}
	let denied_servers = match object.get("mcp_servers") {
		None => false,
		Some(Value::Array(items)) => !items.is_empty(),
		Some(_) => true,
	};
	let denied_tool = object.get("tools").and_then(Value::as_array).is_some_and(|tools| {
		tools.iter().any(|tool| match tool.get("type").and_then(Value::as_str) {
			Some("web_fetch" | "web_fetch_test") => true,
			Some("mcp" | "remote_mcp") => !claude,
			_ => false,
		})
	});
	let mut value = Value::Object(object);
	let result = apply_request_policy(&mut value, &backend);
	assert_eq!(result.is_err(), denied_servers || denied_tool);
	if result.is_ok() {
		assert_eq!(value.get("model").and_then(Value::as_str), Some(configured_model));
		let field = if claude { "output_config" } else { "reasoning" };
		assert_eq!(
			value.get(field).and_then(|v| v.get("effort")).and_then(Value::as_str),
			Some(configured_effort)
		);
	}
	kani::cover!(denied_servers, "nonempty or malformed MCP server list is denied");
	kani::cover!(denied_tool && !denied_servers, "provider-side tool is denied");
	kani::cover!(matches!(result, Ok(false)), "already matching request preserves wire bytes");
	kani::cover!(matches!(result, Ok(true)) && claude, "Claude policy repairs the request");
	kani::cover!(matches!(result, Ok(true)) && !claude, "Codex policy repairs the request");
	std::mem::forget(value);
	std::mem::forget(backend);
}

#[test]
fn bounded_sandbox_golden_cases_match_launch_policy() {
	for network in [false, true] {
		for supervisor in [false, true] {
			for bind in [false, true] {
				check_sandbox_case(network, supervisor, bind, None);
			}
		}
	}
	check_sandbox_case(false, false, false, None);
	for index in 0..ENV_NAMES.len() {
		check_sandbox_case(false, false, false, Some(index));
	}
}

// Every failure class, every status, any try count and any millisecond
// clock: chains of decisions where each pause plus arbitrary elapsed time
// advances the clock. Bound: four decisions, one more than the try limit.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn phase_retry_stays_within_tries_deadline_and_retryable_statuses() {
	use std::time::Duration;

	use crate::review::retry::{classify, Decision, Failure, MAX_TRIES};
	let deadline = Duration::from_millis(kani::any());
	let mut now = Duration::from_millis(kani::any());
	let mut tries: u8 = 1;
	let mut retried = false;
	let mut finished = false;
	for _ in 0..4 {
		let failure = match kani::any::<u8>() % 3 {
			0 => Failure::Timeout,
			1 => Failure::Connection,
			_ => Failure::Status(kani::any()),
		};
		match classify(failure, tries, now, deadline) {
			Decision::Retry(pause) => {
				if let Failure::Status(status) = failure {
					assert!(status == 429 || (500..=599).contains(&status));
				}
				let start = now.checked_add(pause);
				assert!(start.is_some_and(|start| start < deadline));
				tries += 1;
				retried = true;
				let elapsed = Duration::from_millis(u64::from(kani::any::<u16>()));
				now = match start.and_then(|start| start.checked_add(elapsed)) {
					Some(next) => next,
					None => break,
				};
			},
			Decision::Final => {
				finished = true;
				break;
			},
		}
	}
	assert!(tries <= MAX_TRIES);
	kani::cover!(retried, "a transient failure is retried");
	kani::cover!(finished && tries == 1, "a first failure is final");
	kani::cover!(tries == MAX_TRIES, "the try limit is reached");
}

// Every tool, recipe and attempt state: the domain is 12 x 3 x 2 x 2 x 2, so
// the harness is exhaustive without loops.
#[cfg(kani)]
#[kani::proof]
fn survey_gate_seals_waits_for_the_profile_and_soft_stops_exactly() {
	use crate::review::gate::{admit, Admission, Denial, RecipeClass, SurveyTool};
	let tool = SurveyTool::ALL[usize::from(kani::any::<u8>() % 12)];
	let recipe = [RecipeClass::Bootstrap, RecipeClass::Ordinary, RecipeClass::Impact]
		[usize::from(kani::any::<u8>() % 3)];
	let published: bool = kani::any();
	let late: bool = kani::any();
	let sealed: bool = kani::any();
	let admission = admit(tool, recipe, published, late, sealed);
	let allowed = admission == Admission::Allow;
	// No write after a sealed receipt: only limits and a finalize replay.
	if sealed {
		assert_eq!(allowed, matches!(tool, SurveyTool::JobLimits | SurveyTool::Finalize));
	}
	// No profile-dependent call before publication on bootstrap.
	if recipe == RecipeClass::Bootstrap && !published && tool.needs_profile() {
		assert!(!allowed);
	}
	if tool == SurveyTool::PublishProfile && allowed {
		assert!(recipe == RecipeClass::Bootstrap && !published && !sealed);
	}
	// The impact tools exist only in an impact survey, which records no
	// lead, result or profile.
	if tool.impact_only() && allowed {
		assert!(recipe == RecipeClass::Impact);
	}
	if recipe == RecipeClass::Impact && tool.outside_impact() {
		assert!(!allowed);
	}
	// Passing submit_by denies exactly the inquiry-opening tools, with the
	// recipe's fixed soft-stop reason, and changes nothing else.
	let early = admit(tool, recipe, published, false, sealed);
	let late_admission = admit(tool, recipe, published, true, sealed);
	if early == Admission::Allow && late_admission != Admission::Allow {
		assert!(tool.opens_inquiry());
		assert_eq!(late_admission, Admission::Deny(Denial::soft_stop(recipe)));
	}
	if early == Admission::Allow && tool.opens_inquiry() {
		assert_eq!(late_admission, Admission::Deny(Denial::soft_stop(recipe)));
	}
	if !tool.opens_inquiry() {
		assert_eq!(early, late_admission);
	}
	kani::cover!(sealed && tool == SurveyTool::Finalize && allowed, "finalize replay after seal");
	kani::cover!(
		!sealed && recipe == RecipeClass::Bootstrap && !published && tool == SurveyTool::Lead,
		"bootstrap lead before publication"
	);
	kani::cover!(late && admission == Admission::Deny(Denial::SoftStop), "soft stop denial");
	kani::cover!(late && tool == SurveyTool::Lead && allowed, "lead stays open after submit_by");
	kani::cover!(
		late && recipe == RecipeClass::Impact && tool == SurveyTool::Classify && allowed,
		"classification stays open after submit_by"
	);
	kani::cover!(
		late && admission == Admission::Deny(Denial::ImpactSoftStop),
		"impact soft stop denial"
	);
	kani::cover!(admission == Admission::Deny(Denial::ImpactOnly), "impact tool refused elsewhere");
}

// Every drilldown tool and attempt state: the domain is 4 x 2 x 2, so the
// harness is exhaustive without loops.
#[cfg(kani)]
#[kani::proof]
fn drilldown_gate_seals_and_soft_stops_only_sibling_leads() {
	use crate::review::gate::{admit_drilldown, Admission, Denial, DrilldownTool};
	let tool = DrilldownTool::ALL[usize::from(kani::any::<u8>() % 4)];
	let late: bool = kani::any();
	let sealed: bool = kani::any();
	let admission = admit_drilldown(tool, late, sealed);
	let allowed = admission == Admission::Allow;
	// Nothing but limits and a finalize replay after a sealed receipt.
	if sealed {
		assert_eq!(allowed, matches!(tool, DrilldownTool::JobLimits | DrilldownTool::Finalize));
		if !allowed {
			assert_eq!(admission, Admission::Deny(Denial::DrilldownSealed));
		}
	}
	// Finalize is never denied, so the terminal action stays reachable.
	if tool == DrilldownTool::Finalize {
		assert!(allowed);
	}
	// Before sealing, exactly sibling leads are denied, exactly after submit_by.
	if !sealed {
		assert_eq!(!allowed, late && tool == DrilldownTool::SiblingLead);
		if !allowed {
			assert_eq!(admission, Admission::Deny(Denial::SiblingSoftStop));
		}
	}
	kani::cover!(sealed && tool == DrilldownTool::Finalize, "finalize replay after seal");
	kani::cover!(sealed && tool == DrilldownTool::Candidates && !allowed, "query after seal");
	kani::cover!(late && !sealed && !allowed, "sibling soft stop");
	kani::cover!(
		late && !sealed && tool == DrilldownTool::Candidates && allowed,
		"query after submit_by"
	);
}

// Over every launch instant with nanosecond precision and every i64 hard
// deadline; the arithmetic has no loops, so the proof is unbounded.
#[cfg(kani)]
#[kani::proof]
fn phase_timeout_never_reaches_the_hard_deadline() {
	use std::time::Duration;

	use crate::review::deadline::{invocation_timeout, KILL_MARGIN};
	let nanos: u32 = kani::any();
	kani::assume(nanos < 1_000_000_000);
	let now = Duration::new(kani::any(), nanos);
	let hard_deadline_at: i64 = kani::any();
	let timeout = invocation_timeout(now, hard_deadline_at);
	match timeout {
		Some(timeout) => {
			assert!(!timeout.is_zero());
			let end = now.checked_add(timeout).and_then(|end| end.checked_add(KILL_MARGIN));
			assert_eq!(end, Some(Duration::from_secs(hard_deadline_at as u64)));
		},
		None => {
			// No launch only when less than the margin, or nothing, is left.
			if hard_deadline_at >= 0 {
				let hard = Duration::from_secs(hard_deadline_at as u64);
				assert!(hard <= now || hard - now <= KILL_MARGIN);
			}
		},
	}
	kani::cover!(timeout.is_some(), "launch");
	kani::cover!(timeout.is_none() && hard_deadline_at > 0, "no launch near the deadline");
	kani::cover!(timeout.is_none() && hard_deadline_at < 0, "no launch for a negative deadline");
}

#[cfg(kani)]
#[kani::proof]
fn invocation_token_ceiling_is_the_smaller_cap() {
	use crate::llm::model_broker::ModelBrokerLimits;
	let config: Option<u64> = kani::any();
	let budget: Option<std::num::NonZeroU64> = kani::any();
	let limits =
		ModelBrokerLimits { request_ceiling: 1, output_ceiling_bytes: 1, token_ceiling: config };
	let ceiling = limits.with_token_budget(budget).token_ceiling;
	match (config, budget) {
		(None, None) => assert_eq!(ceiling, None),
		(Some(c), None) => assert_eq!(ceiling, Some(c)),
		(None, Some(b)) => assert_eq!(ceiling, Some(b.get())),
		(Some(c), Some(b)) => assert!(ceiling == Some(c.min(b.get()))),
	}
	kani::cover!(matches!((config, budget), (Some(c), Some(b)) if b.get() < c), "lease lowers");
	kani::cover!(matches!((config, budget), (Some(c), Some(b)) if c < b.get()), "config holds");
}
