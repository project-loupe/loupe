//! Header: limit percentage and a flags byte. Then entries, each a selector of
//! the inventories that list it, a u8-length-prefixed path, and a content and
//! mode selector per listing. Entries are sorted into two inventories unless a
//! flag asks for input order. The oracle restates the classes from unordered
//! maps: one class per path, and a move only for content that exactly one
//! deleted and one added path hold in one mode. A bounded comparison must
//! agree with it; flag bit 6 understates one stated length, bit 7 picks which.

use std::collections::BTreeMap;

use loupe_core::carry_plan::{plan_carry, CarryClass, PredecessorUnit, RefPath};
use loupe_core::inventory_diff::{Bounded, DiffError, InventoryDiff, PathFate};
use loupe_core::inventory_manifest::ManifestEntry;
use loupe_provenance::Agent;

use crate::utils::input::ByteSource;
use crate::utils::test_logger;

const MODES: [u32; 4] = [0o100644, 0o100755, 0o120000, 0o160000];
type Content = (u32, String);
type Inventory = Vec<(Vec<u8>, Content)>;

pub fn do_test(data: &[u8]) {
	let mut input = ByteSource::new(data);
	let (Some(percent), Some(flags)) = (input.u8(), input.u8()) else { return };
	let (mut old, mut new) = (Inventory::new(), Inventory::new());
	while let (Some(listing), Some(length)) = (input.u8(), input.u8()) {
		let Some(path) = input.take(usize::from(length)) else { break };
		if listing & 1 != 0 {
			let Some(content) = content(&mut input) else { break };
			old.push((path.to_vec(), content));
		}
		if listing & 2 != 0 {
			let Some(content) = content(&mut input) else { break };
			new.push((path.to_vec(), content));
		}
	}
	for inventory in [&mut old, &mut new] {
		inventory.retain(|(path, content)| entry(path, content).is_some());
		if flags & 1 == 0 {
			inventory.sort();
			inventory.dedup_by(|a, b| a.0 == b.0);
		}
	}
	let ordered = |inventory: &Inventory| inventory.is_sorted_by(|a, b| a.0 < b.0);
	let computed = InventoryDiff::compute::<()>(stream(&old), stream(&new));
	if !ordered(&old) || !ordered(&new) {
		assert_eq!(computed.err(), Some(DiffError::Unordered));
		return;
	}
	let Ok(diff) = computed else { panic!("ordered inventories must compare") };
	check_bounded(&diff, &old, &new, percent, flags);
	check(&diff, &old.iter().cloned().collect(), &new.iter().cloned().collect(), percent);
	check_plan(&diff, &old, usize::from(flags >> 1), usize::from(percent));
}

/// A bounded comparison agrees with the full one, and refuses an inventory
/// longer than stated when a flag shortens one of the stated lengths.
fn check_bounded(
	diff: &InventoryDiff<Agent>, old: &Inventory, new: &Inventory, percent: u8, flags: u8,
) {
	let mut lengths = [old.len() as u64, new.len() as u64];
	let short = usize::from(flags >> 7);
	if flags & 0x40 != 0 && lengths[short] > 0 {
		lengths[short] -= 1;
		assert!(matches!(
			InventoryDiff::compute_within::<()>(stream(old), stream(new), lengths, percent),
			Err(DiffError::Overlong) | Ok(Bounded::OverLimit)
		));
		return;
	}
	match InventoryDiff::compute_within::<()>(stream(old), stream(new), lengths, percent) {
		Ok(Bounded::Within(bounded)) => {
			assert!(!diff.counts().exceeds_percent(percent));
			assert_eq!(bounded.counts(), diff.counts());
		},
		Ok(Bounded::OverLimit) => assert!(diff.counts().exceeds_percent(percent)),
		Err(_) => panic!("ordered inventories of the stated lengths must compare"),
	}
}

fn check(
	diff: &InventoryDiff<Agent>, old: &BTreeMap<Vec<u8>, Content>,
	new: &BTreeMap<Vec<u8>, Content>, percent: u8,
) {
	let gone = |path: &Vec<u8>| old.contains_key(path) && !new.contains_key(path);
	let arrived = |path: &Vec<u8>| new.contains_key(path) && !old.contains_key(path);
	let target = |path: &Vec<u8>| {
		let content = old.get(path)?;
		let mut sources = old.iter().filter(|(path, held)| gone(path) && held.1 == content.1);
		let mut targets = new.iter().filter(|(path, held)| arrived(path) && held.1 == content.1);
		match (sources.next(), sources.next(), targets.next(), targets.next()) {
			(Some((source, _)), None, Some((target, held)), None) if source == path => {
				(held == content).then(|| target.clone())
			},
			_ => None,
		}
	};
	let moves: Vec<_> = old.keys().filter_map(|path| Some((path.clone(), target(path)?))).collect();
	let deleted: Vec<_> = old
		.keys()
		.filter(|path| gone(path) && !moves.iter().any(|(from, _)| from == *path))
		.cloned()
		.collect();
	let added: Vec<_> = new
		.keys()
		.filter(|path| arrived(path) && !moves.iter().any(|(_, to)| to == *path))
		.cloned()
		.collect();
	let changed: Vec<_> = new
		.iter()
		.filter(|(path, content)| old.get(*path).is_some_and(|held| held != *content))
		.map(|(path, _)| path.clone())
		.collect();
	let paths = |entries: &[ManifestEntry<Agent>]| -> Vec<Vec<u8>> {
		entries.iter().map(|entry| entry.raw_path().to_vec()).collect()
	};
	assert_eq!(paths(diff.added()), added);
	assert_eq!(paths(diff.changed()), changed);
	assert_eq!(paths(diff.deleted()), deleted);
	let found: Vec<_> = diff
		.moves()
		.iter()
		.map(|found| (found.from.raw_path().to_vec(), found.to.raw_path().to_vec()))
		.collect();
	assert_eq!(found, moves);
	for (entries, owner) in [(diff.added(), new), (diff.changed(), new), (diff.deleted(), old)] {
		for entry in entries {
			assert_held(entry, owner);
		}
	}
	for found in diff.moves() {
		assert_held(&found.from, old);
		assert_held(&found.to, new);
	}

	let mut differing: Vec<_> = diff.differing_paths().map(<[u8]>::to_vec).collect();
	differing.sort();
	let mut expected = [added.clone(), changed.clone(), deleted.clone()].concat();
	expected.extend(moves.iter().flat_map(|(from, to)| [from.clone(), to.clone()]));
	expected.sort();
	assert_eq!(differing, expected);

	for path in old.keys().chain(new.keys()) {
		check_lists(path);
	}

	let counts = diff.counts();
	let differing = added.len() + changed.len() + deleted.len() + moves.len();
	let unchanged = old.iter().filter(|(path, content)| new.get(*path) == Some(content)).count();
	assert_eq!(counts.unchanged, unchanged as u64);
	assert_eq!(
		counts.exceeds_percent(percent),
		differing * 100 > usize::from(percent) * (differing + unchanged),
	);

	for path in old.keys().chain(new.keys()) {
		let Ok(text) = std::str::from_utf8(path) else { continue };
		let expected = match (old.get(path), new.get(path)) {
			(Some(before), Some(after)) if before == after => PathFate::Unchanged,
			(Some(_), Some(_)) => PathFate::Changed,
			(None, _) => PathFate::Added,
			(Some(_), None) => moves
				.iter()
				.find(|(from, _)| from == path)
				.and_then(|(_, to)| std::str::from_utf8(to).ok())
				.filter(|to| crate::fixtures::path(to).is_ok())
				.map_or(PathFate::Deleted, PathFate::Moved),
		};
		assert_eq!(diff.fate(text, old.contains_key(path)), expected);
	}
}

/// One unit per representable older path. The header bytes pick which path its
/// result inspected and which unit, live, retired or unknown, it depends on.
fn check_plan(diff: &InventoryDiff<Agent>, old: &Inventory, stride: usize, offset: usize) {
	let paths: Vec<[RefPath<'_>; 1]> = old
		.iter()
		.filter_map(|(path, _)| std::str::from_utf8(path).ok())
		.filter(|path| crate::fixtures::path(path).is_ok())
		.map(|path| [RefPath { path, listed: true }])
		.collect();
	let count = paths.len();
	let pick = |index: usize, modulus: usize| (index * stride + offset) % modulus;
	let (retired, unknown) = (count, count + 1);
	let dependencies: Vec<[i64; 1]> =
		(0..count).map(|index| [pick(index, count + 2) as i64]).collect();
	let units: Vec<_> = (0..count)
		.map(|index| PredecessorUnit {
			id: index as i64,
			refs: &paths[index],
			inspected: if index % 2 == 0 { &paths[pick(index, count)] } else { &[] },
			depends_on: &dependencies[index],
		})
		.collect();
	let plans = plan_carry(&units, &[retired as i64], diff);
	assert_eq!(plans.len(), count);
	let touched_path =
		|path: &RefPath<'_>| diff.fate(path.path, path.listed) != PathFate::Unchanged;
	let mut touched: Vec<_> = (0..count)
		.map(|index| {
			units[index].refs.iter().chain(units[index].inspected).any(touched_path)
				|| pick(index, count + 2) == unknown
		})
		.collect();
	for _ in 0..count {
		let mut grew = false;
		for index in 0..count {
			let dependency = pick(index, count + 2);
			if !touched[index] && touched.get(dependency) == Some(&true) {
				touched[index] = true;
				grew = true;
			}
		}
		if !grew {
			break;
		}
	}
	let forced = diff.differing_paths().any(loupe_core::impact_paths::is_highlighted);
	for (index, plan) in plans.iter().enumerate() {
		assert_eq!(plan.id, index as i64);
		let expected = match (forced, touched[index]) {
			(true, _) => CarryClass::ForcedReReview,
			(false, true) => CarryClass::Touched,
			(false, false) => CarryClass::Untouched,
		};
		assert_eq!(plan.class, expected);
		assert_eq!(plan.reason.is_some(), touched[index]);
		let dependency = pick(index, count + 2);
		let live = (dependency < count).then_some(dependency as i64);
		assert_eq!(plan.dependencies, live.into_iter().collect::<Vec<_>>());
		let refs = &plan.refs;
		assert_eq!(refs.surviving().count() + refs.removed().count(), 1);
		for (from, to) in refs.moves() {
			assert_eq!((from, Some(to)), (paths[index][0].path, refs.refs()[0].current()));
		}
	}
}

fn check_lists(path: &[u8]) {
	use loupe_core::impact_paths::{
		forces_review_of_all, is_highlighted, is_security_model_source,
	};
	let security = is_security_model_source(path);
	let name = path.rsplit(|byte| *byte == b'/').next();
	assert_eq!(security, name.is_some_and(|name| name.eq_ignore_ascii_case(b"security.md")));
	assert_eq!(is_highlighted(path), security || forces_review_of_all(path));
	let nested = [b"nested/".as_slice(), path].concat();
	assert_eq!(is_highlighted(&nested), is_highlighted(path), "depth must not matter");
	assert_eq!(is_highlighted(&path.to_ascii_uppercase()), is_highlighted(path));
}

fn assert_held(entry: &ManifestEntry<Agent>, owner: &BTreeMap<Vec<u8>, Content>) {
	let content = (entry.git_mode(), entry.object_id().to_owned());
	assert_eq!(owner.get(entry.raw_path()), Some(&content));
}

fn content(input: &mut ByteSource<'_>) -> Option<Content> {
	let selector = input.u8()?;
	let length = if selector & 4 == 0 { 40 } else { 64 };
	Some((
		MODES[usize::from(selector & 3)],
		char::from(b'a' + (selector >> 3) % 6).to_string().repeat(length),
	))
}

fn entry(path: &[u8], content: &Content) -> Option<ManifestEntry<Agent>> {
	crate::fixtures::agent("", |mark, _| ManifestEntry::new(mark, path, content.0, &content.1)).ok()
}

fn stream(inventory: &Inventory) -> impl Iterator<Item = Result<ManifestEntry<Agent>, ()>> + '_ {
	inventory.iter().map(|(path, content)| entry(path, content).ok_or(()))
}

pub fn core_inventory_diff_test<Out: test_logger::Output>(data: &[u8], _out: Out) {
	do_test(data);
}

/// # Safety
/// `data` must point to `datalen` readable bytes for the duration of this call.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn core_inventory_diff_run(data: *const u8, datalen: usize) {
	// SAFETY: the caller provides readable bytes for the duration of this call.
	do_test(unsafe { std::slice::from_raw_parts(data, datalen) });
}
