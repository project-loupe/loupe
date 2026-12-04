use std::convert::Infallible;

use loupe_provenance::Agent;

use super::*;

const FILE: u32 = 0o100644;

fn entry(path: &[u8], mode: u32, content: u8) -> ManifestEntry<Agent> {
	crate::test_support::manifest_entry(path, mode, &format!("{content:02x}").repeat(20))
}
fn diff(old: &[(&str, u8)], new: &[(&str, u8)]) -> InventoryDiff<Agent> {
	let inventory = |entries: &[(&str, u8)]| {
		entries
			.iter()
			.map(|(path, content)| Ok(entry(path.as_bytes(), FILE, *content)))
			.collect::<Vec<Result<_, Infallible>>>()
	};
	InventoryDiff::compute(inventory(old), inventory(new)).unwrap()
}
fn paths(entries: &[ManifestEntry<Agent>]) -> Vec<&str> {
	entries.iter().map(|entry| entry.source_path().unwrap()).collect()
}
fn moves(diff: &InventoryDiff<Agent>) -> Vec<(&str, &str)> {
	diff.moves()
		.iter()
		.map(|found| (found.from.source_path().unwrap(), found.to.source_path().unwrap()))
		.collect()
}

#[test]
fn every_difference_has_one_class() {
	let diff = diff(
		&[("a", 1), ("b", 2), ("c", 3), ("old", 4), ("z", 5)],
		&[("a", 1), ("b", 9), ("new", 4), ("y", 6), ("z", 5)],
	);
	assert_eq!(paths(diff.changed()), ["b"]);
	assert_eq!(paths(diff.deleted()), ["c"]);
	assert_eq!(paths(diff.added()), ["y"]);
	assert_eq!(moves(&diff), [("old", "new")]);
	let mut differing: Vec<_> = diff.differing_paths().collect();
	differing.sort_unstable();
	assert_eq!(differing, [b"b".as_slice(), b"c", b"new", b"old", b"y"]);
	assert_eq!(
		diff.counts(),
		DiffCounts { added: 1, changed: 1, deleted: 1, moved: 1, unchanged: 2 }
	);
	assert_eq!(diff.fate("a", true), PathFate::Unchanged);
	assert_eq!(diff.fate("b", true), PathFate::Changed);
	assert_eq!(diff.fate("c", true), PathFate::Deleted);
	assert_eq!(diff.fate("old", true), PathFate::Moved("new"));
	for path in ["new", "y"] {
		for listed in [false, true] {
			assert_eq!(diff.fate(path, listed), PathFate::Added);
		}
	}
	assert_eq!(diff.fate("absent", false), PathFate::Unlisted);
}

#[test]
fn identical_and_empty_inventories_have_no_difference() {
	for inventory in [&[][..], &[("a", 1), ("b", 1)]] {
		let diff = diff(inventory, inventory);
		assert_eq!(diff.counts().unchanged, inventory.len() as u64);
		assert!(!diff.counts().exceeds_percent(0));
	}
}

#[test]
fn ambiguous_content_is_no_move() {
	for (old, new) in [
		(&[("a", 1), ("b", 1)][..], &[("c", 1)][..]),
		(&[("a", 1)], &[("b", 1), ("c", 1)]),
		(&[("a", 1), ("b", 1)], &[("c", 1), ("d", 1)]),
	] {
		let diff = diff(old, new);
		assert!(diff.moves().is_empty());
		assert_eq!(diff.deleted().len(), old.len());
		assert_eq!(diff.added().len(), new.len());
	}
}

#[test]
fn a_move_keeps_content_and_mode() {
	let ok = |entry| Ok::<_, Infallible>(entry);
	let moved =
		InventoryDiff::compute([ok(entry(b"a", 0o100755, 1))], [ok(entry(b"b", FILE, 1))]).unwrap();
	assert!(moved.moves().is_empty());
	let ambiguous = InventoryDiff::compute(
		[ok(entry(b"a", FILE, 1))],
		[ok(entry(b"b", FILE, 1)), ok(entry(b"c", 0o100755, 1))],
	)
	.unwrap();
	assert!(ambiguous.moves().is_empty(), "a second mode does not make the content unambiguous");
	let changed =
		InventoryDiff::compute([ok(entry(b"a", 0o100755, 1))], [ok(entry(b"a", FILE, 1))]).unwrap();
	assert_eq!(paths(changed.changed()), ["a"]);
}

#[test]
fn a_copy_beside_an_unchanged_original_is_an_addition() {
	let diff = diff(&[("a", 1)], &[("a", 1), ("b", 1)]);
	assert_eq!(paths(diff.added()), ["b"]);
	assert!(diff.moves().is_empty());
}

#[test]
fn a_swap_of_contents_changes_both_paths() {
	let diff = diff(&[("a", 1), ("b", 2)], &[("a", 2), ("b", 1)]);
	assert_eq!(paths(diff.changed()), ["a", "b"]);
}

#[test]
fn paths_compare_as_raw_bytes() {
	let ok = |entry| Ok::<_, Infallible>(entry);
	let diff = InventoryDiff::compute(
		[ok(entry("e\u{301}.rs".as_bytes(), FILE, 1)), ok(entry(b"x\xff", FILE, 2))],
		[ok(entry(b"x%FF", FILE, 3)), ok(entry("é.rs".as_bytes(), FILE, 4))],
	)
	.unwrap();
	assert_eq!(diff.counts().deleted, 2);
	assert_eq!(diff.counts().added, 2);
	assert_eq!(diff.fate("x%FF", false), PathFate::Added);
	assert_eq!(diff.fate("e\u{301}.rs", true), PathFate::Deleted);
}

#[test]
fn a_move_out_of_reach_of_source_refs_is_a_deleted_path() {
	let ok = |entry| Ok::<_, Infallible>(entry);
	let diff =
		InventoryDiff::compute([ok(entry(b"a", FILE, 1))], [ok(entry(b"b\xff", FILE, 1))]).unwrap();
	assert_eq!(diff.counts().moved, 1);
	assert_eq!(diff.fate("a", true), PathFate::Deleted);
}

#[test]
fn unordered_inventories_and_read_errors_are_refused() {
	let ok = |path: &[u8]| Ok(entry(path, FILE, 1));
	for bad in [[b"b", b"a"], [b"a", b"a"]] {
		let bad = || bad.iter().map(|path| ok(path.as_slice()));
		assert_eq!(InventoryDiff::compute::<()>(bad(), []).unwrap_err(), DiffError::Unordered);
		assert_eq!(
			InventoryDiff::compute::<()>([ok(b"c")], bad()).unwrap_err(),
			DiffError::Unordered
		);
	}
	assert_eq!(
		InventoryDiff::<Agent>::compute([Err("read")], []).unwrap_err(),
		DiffError::Read("read")
	);
}

#[test]
fn the_limit_is_exact_and_counts_a_move_once() {
	let counts =
		|moved, unchanged| DiffCounts { added: 0, changed: 0, deleted: 0, moved, unchanged };
	assert!(!counts(1, 9).exceeds_percent(10), "exactly ten percent");
	assert!(counts(1, 8).exceeds_percent(10), "one of nine");
	assert!(!counts(100_000, 900_000).exceeds_percent(10));
	assert!(counts(100_001, 899_999).exceeds_percent(10));
	assert!(!counts(1, 0).exceeds_percent(100));
	assert!(counts(u64::MAX, u64::MAX).exceeds_percent(49));
	let largest = DiffCounts {
		added: u64::MAX,
		changed: u64::MAX,
		deleted: u64::MAX,
		moved: u64::MAX,
		unchanged: u64::MAX,
	};
	assert!(largest.exceeds_percent(79));
	assert!(!largest.exceeds_percent(80));
}

#[test]
fn diagnostics_do_not_reveal_paths() {
	let diff = diff(&[("private-old", 1)], &[("private-new", 1)]);
	let fate = diff.fate("private-old", true);
	assert_eq!(fate, PathFate::Moved("private-new"));
	assert!(!format!("{diff:?} {fate:?} {:?}", diff.moves()).contains("private"));
}

fn listing(
	paths: impl IntoIterator<Item = String>,
) -> Vec<Result<ManifestEntry<Agent>, &'static str>> {
	paths.into_iter().map(|path| Ok(entry(path.as_bytes(), FILE, 1))).collect()
}
fn numbered(prefix: &str, count: usize) -> Vec<String> {
	(0..count).map(|index| format!("{prefix}{index:04}")).collect()
}

#[test]
fn a_bounded_difference_within_the_limit_is_the_full_difference() {
	let old = numbered("a", 20);
	let mut new = old.clone();
	new[3] = "b".into();
	new.sort();
	let Bounded::Within(bounded) =
		InventoryDiff::compute_within(listing(old.clone()), listing(new.clone()), [20, 20], 10)
			.unwrap()
	else {
		panic!("one of twenty is within ten percent");
	};
	let full = InventoryDiff::compute(listing(old), listing(new)).unwrap();
	assert_eq!(bounded.counts(), full.counts());
	assert_eq!(moves(&bounded), moves(&full));
}

#[test]
fn a_bounded_difference_stops_once_the_limit_is_certainly_exceeded() {
	// Disjoint inventories: the read error after the first ten entries of each
	// is never reached because the limit is certainly exceeded before it.
	let mut old = listing(numbered("a", 10));
	old.push(Err("unread"));
	let mut new = listing(numbered("b", 10));
	new.push(Err("unread"));
	assert!(matches!(
		InventoryDiff::compute_within(old, new, [20, 20], 10),
		Ok(Bounded::OverLimit)
	));
}

#[test]
fn a_bounded_difference_over_the_limit_at_the_end_is_over_the_limit() {
	let old = numbered("a", 10);
	let mut new = old.clone();
	new[0] = "b".into();
	new[1] = "c".into();
	new.sort();
	assert!(matches!(
		InventoryDiff::compute_within(listing(old), listing(new), [10, 10], 10),
		Ok(Bounded::OverLimit)
	));
}

#[test]
fn a_bounded_difference_refuses_an_inventory_longer_than_stated() {
	for lengths in [[2, 3], [3, 2]] {
		assert!(matches!(
			InventoryDiff::compute_within(
				listing(numbered("a", 3)),
				listing(numbered("a", 3)),
				lengths,
				100
			),
			Err(DiffError::Overlong)
		));
	}
}
