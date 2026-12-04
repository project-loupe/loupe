use std::convert::Infallible;

use loupe_provenance::Agent;

use super::*;
use crate::test_support::manifest_entry;

fn diff(old: &[(&str, u8)], new: &[(&str, u8)]) -> InventoryDiff<Agent> {
	let inventory = |entries: &[(&str, u8)]| {
		entries
			.iter()
			.map(|(path, content)| {
				let oid = format!("{content:02x}").repeat(20);
				Ok(manifest_entry(path.as_bytes(), 0o100644, &oid))
			})
			.collect::<Vec<Result<_, Infallible>>>()
	};
	InventoryDiff::compute(inventory(old), inventory(new)).unwrap()
}
/// `same` is unchanged, `edit` changed, `gone` deleted, `old` moved to `sub/new`
/// and `fresh` added.
fn mixed() -> InventoryDiff<Agent> {
	diff(
		&[("edit", 1), ("gone", 2), ("old", 3), ("same", 4)],
		&[("edit", 9), ("fresh", 8), ("same", 4), ("sub/new", 3)],
	)
}
const fn listed(path: &str) -> RefPath<'_> {
	RefPath { path, listed: true }
}
const SAME: &[RefPath<'static>] = &[listed("same")];
const EDIT: &[RefPath<'static>] = &[listed("edit")];
fn unit<'a>(id: i64, refs: &'a [RefPath<'a>], depends_on: &'a [i64]) -> PredecessorUnit<'a, 'a> {
	PredecessorUnit { id, refs, inspected: &[], depends_on }
}
fn reasons(
	units: &[PredecessorUnit<'_, '_>], retired: &[i64], diff: &InventoryDiff<Agent>,
) -> Vec<Option<TouchReason>> {
	let plans = plan_carry(units, retired, diff);
	for (unit, plan) in units.iter().zip(&plans) {
		assert_eq!(unit.id, plan.id);
		let expected =
			if plan.reason.is_some() { CarryClass::Touched } else { CarryClass::Untouched };
		assert_eq!(plan.class, expected);
	}
	plans.iter().map(|plan| plan.reason).collect()
}

#[test]
fn each_changed_ref_touches_its_unit() {
	let diff = mixed();
	assert_eq!(reasons(&[unit(1, SAME, &[])], &[], &diff), [None]);
	for path in [
		listed("edit"),
		listed("gone"),
		listed("old"),
		listed("fresh"),
		RefPath { path: "nowhere", listed: false },
	] {
		let refs = [SAME[0], path];
		assert_eq!(reasons(&[unit(1, &refs, &[])], &[], &diff), [Some(TouchReason::SourceRef)]);
		let inspected = PredecessorUnit { inspected: &refs, ..unit(1, SAME, &[]) };
		assert_eq!(reasons(&[inspected], &[], &diff), [Some(TouchReason::InspectedRef)]);
	}
	assert_eq!(reasons(&[unit(1, &[], &[])], &[], &diff), [Some(TouchReason::NoSourceRefs)]);
}

#[test]
fn touch_spreads_to_transitive_dependants_only() {
	let diff = mixed();
	let units = [
		unit(1, EDIT, &[]),
		unit(2, SAME, &[1]),
		unit(3, SAME, &[2]),
		unit(4, SAME, &[]),
		unit(5, EDIT, &[4]),
	];
	let dependency = Some(TouchReason::TouchedDependency);
	let changed = Some(TouchReason::SourceRef);
	assert_eq!(reasons(&units, &[], &diff), [changed, dependency, dependency, None, changed]);
}

#[test]
fn dependency_cycles_end() {
	let diff = mixed();
	let cycle = [unit(1, SAME, &[2]), unit(2, SAME, &[1]), unit(3, SAME, &[3])];
	assert_eq!(reasons(&cycle, &[], &diff), [None; 3]);
	let touched = [unit(1, SAME, &[2]), unit(2, SAME, &[3, 1]), unit(3, EDIT, &[])];
	let dependency = Some(TouchReason::TouchedDependency);
	assert_eq!(
		reasons(&touched, &[], &diff),
		[dependency, dependency, Some(TouchReason::SourceRef)]
	);
}

#[test]
fn a_retired_dependency_is_dropped_and_an_unknown_one_touches() {
	let diff = mixed();
	let units =
		[unit(1, SAME, &[8, 2]), unit(2, SAME, &[]), unit(3, SAME, &[9]), unit(4, SAME, &[3])];
	let plans = plan_carry(&units, &[8], &diff);
	assert_eq!(plans[0].class, CarryClass::Untouched);
	assert_eq!(plans[0].dependencies, [2]);
	assert_eq!(plans[2].reason, Some(TouchReason::UnknownDependency));
	assert!(plans[2].dependencies.is_empty());
	assert_eq!(plans[3].reason, Some(TouchReason::TouchedDependency));
	assert_eq!(plans[3].dependencies, [3]);
}

#[test]
fn a_force_all_or_security_file_forces_every_unit() {
	for name in ["sub/Cargo.lock", "SECURITY.md"] {
		let same = ("zz", 4);
		for (old, new) in [
			(vec![(name, 1), same], vec![(name, 2), same]),
			(vec![(name, 1), same], vec![same]),
			(vec![same], vec![(name, 1), same]),
			(vec![(name, 1), same], vec![("a", 1), same]),
			(vec![("a", 1), same], vec![(name, 1), same]),
		] {
			let diff = diff(&old, &new);
			assert!(forces_re_review(&diff));
			let refs = [listed("zz")];
			let units = [unit(1, &refs, &[]), unit(2, &refs, &[7])];
			let plans = plan_carry(&units, &[], &diff);
			assert!(plans.iter().all(|plan| plan.class == CarryClass::ForcedReReview));
			assert_eq!(plans[0].reason, None);
			assert_eq!(plans[1].reason, Some(TouchReason::UnknownDependency));
		}
		let unchanged = [(name, 1)];
		assert!(!forces_re_review(&diff(&unchanged, &unchanged)));
	}
	assert!(CarryClass::Untouched < CarryClass::Touched);
	assert!(CarryClass::Touched < CarryClass::ForcedReReview);
}

#[test]
fn refs_report_survivors_removals_and_moves() {
	let diff = mixed();
	let refs = [
		listed("old"),
		listed("gone"),
		listed("same"),
		RefPath { path: "nowhere", listed: false },
		listed("edit"),
		RefPath { path: "fresh", listed: false },
	];
	let plan = RefsPlan::new(&refs, &diff);
	assert!(plan.touched());
	assert_eq!(
		plan.surviving().collect::<Vec<_>>(),
		[(0, "sub/new"), (2, "same"), (4, "edit"), (5, "fresh")]
	);
	assert_eq!(plan.removed().collect::<Vec<_>>(), [(1, "gone"), (3, "nowhere")]);
	assert_eq!(plan.moves().collect::<Vec<_>>(), [("old", "sub/new")]);
	assert!(!RefsPlan::new(&refs[2..3], &diff).touched());
	let diagnostic = format!("{plan:?}");
	assert!(!diagnostic.contains("gone"), "{diagnostic}");
}
