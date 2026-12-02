//! Which units of a predecessor generation its successor may carry.
//!
//! A source ref's path and an inventory entry's raw path are compared byte for
//! byte. Storage keeps the two equal for every entry a ref can name, so a path
//! that is not UTF-8 never takes part.

use loupe_provenance::Source;

use crate::impact_paths;
use crate::inventory_diff::{InventoryDiff, PathFate};

/// A path named by a source ref, and whether the predecessor's sealed
/// manifest lists it.
#[derive(Clone, Copy)]
pub struct RefPath<'a> {
	pub path: &'a str,
	pub listed: bool,
}

/// The slices may be shorter lived than the paths they hold, which a plan
/// keeps.
#[derive(Clone, Copy)]
pub struct PredecessorUnit<'r, 'a> {
	pub id: i64,
	pub refs: &'r [RefPath<'a>],
	/// Paths the latest conclusive result inspected, if there is one.
	pub inspected: &'r [RefPath<'a>],
	pub depends_on: &'r [i64],
}

/// The fate of each ref, in the order given.
#[derive(Clone, PartialEq, Eq)]
pub struct RefsPlan<'a>(Vec<RefPlan<'a>>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RefPlan<'a> {
	/// The path as the predecessor names it.
	pub path: &'a str,
	pub fate: PathFate<'a>,
}

impl<'a> RefPlan<'a> {
	/// The path in the successor, where there is one.
	pub fn current(&self) -> Option<&'a str> {
		match self.fate {
			PathFate::Unchanged | PathFate::Changed | PathFate::Added => Some(self.path),
			PathFate::Moved(to) => Some(to),
			PathFate::Deleted | PathFate::Unlisted => None,
		}
	}
}

impl<'a> RefsPlan<'a> {
	/// For the refs of a unit, a result or a lead alike.
	pub fn new<S: Source>(refs: &[RefPath<'a>], diff: &'a InventoryDiff<S>) -> Self {
		let plan = |path: &RefPath<'a>| RefPlan {
			path: path.path,
			fate: diff.fate(path.path, path.listed),
		};
		Self(refs.iter().map(plan).collect())
	}

	pub fn refs(&self) -> &[RefPlan<'a>] {
		&self.0
	}

	pub fn touched(&self) -> bool {
		self.0.iter().any(|planned| planned.fate != PathFate::Unchanged)
	}

	/// Refs that remain, as their position and their path in the successor.
	pub fn surviving(&self) -> impl Iterator<Item = (usize, &'a str)> + '_ {
		self.0.iter().enumerate().filter_map(|(index, planned)| Some((index, planned.current()?)))
	}

	/// Refs the successor cannot name, as their position and former path.
	pub fn removed(&self) -> impl Iterator<Item = (usize, &'a str)> + '_ {
		self.0
			.iter()
			.enumerate()
			.filter(|(_, planned)| planned.current().is_none())
			.map(|(index, planned)| (index, planned.path))
	}

	/// Exact moves, as the former and the new path.
	pub fn moves(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
		self.0.iter().filter_map(|planned| match planned.fate {
			PathFate::Moved(to) => Some((planned.path, to)),
			_ => None,
		})
	}
}

impl std::fmt::Debug for RefsPlan<'_> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "RefsPlan(count={})", self.0.len())
	}
}

/// Ordered by how much is reviewed again.
// debug-ok: closed classification without content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CarryClass {
	/// The server carries the unit and its result.
	Untouched,
	/// The agent decides.
	Touched,
	/// No one may carry the unit's result.
	ForcedReReview,
}

/// The first reason that applies, in this order.
// debug-ok: closed classification without content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchReason {
	SourceRef,
	/// The inspected paths of the unit's result differ, its own refs do not.
	InspectedRef,
	/// Without refs, no change can be told to leave the unit alone.
	NoSourceRefs,
	UnknownDependency,
	TouchedDependency,
}

#[derive(Clone, PartialEq, Eq)]
pub struct UnitPlan<'a> {
	pub id: i64,
	pub class: CarryClass,
	/// Absent exactly when nothing but a force-all change concerns the unit.
	pub reason: Option<TouchReason>,
	pub refs: RefsPlan<'a>,
	pub inspected: RefsPlan<'a>,
	/// Dependencies that remain: neither retired nor unknown, by former id.
	pub dependencies: Vec<i64>,
}

/// Whether the difference forces a fresh review of every unit: a dependency
/// manifest, lockfile, build script or security-model source was added,
/// changed, deleted or moved.
pub fn forces_re_review<S: Source>(diff: &InventoryDiff<S>) -> bool {
	diff.differing_paths().any(impact_paths::is_highlighted)
}

/// Plans every unit of a predecessor, in the order given. `units` holds the
/// units that are not retired and `retired` the ids of those that are: a
/// retired dependency is dropped, one that neither names touches its
/// dependants.
pub fn plan_carry<'a, S: Source>(
	units: &[PredecessorUnit<'_, 'a>], retired: &[i64], diff: &'a InventoryDiff<S>,
) -> Vec<UnitPlan<'a>> {
	let forced = forces_re_review(diff);
	let mut by_id: Vec<(i64, usize)> =
		units.iter().enumerate().map(|(index, unit)| (unit.id, index)).collect();
	by_id.sort_unstable();
	let mut retired = retired.to_vec();
	retired.sort_unstable();
	let mut edges = Vec::new();
	let mut plans = Vec::with_capacity(units.len());
	let mut reasons = Vec::with_capacity(units.len());
	for (index, unit) in units.iter().enumerate() {
		let refs = RefsPlan::new(unit.refs, diff);
		let inspected = RefsPlan::new(unit.inspected, diff);
		let mut dependencies = Vec::new();
		let mut unknown = false;
		for &dependency in unit.depends_on {
			let start = by_id.partition_point(|&(id, _)| id < dependency);
			let before = edges.len();
			edges.extend(
				by_id[start..]
					.iter()
					.take_while(|&&(id, _)| id == dependency)
					.map(|&(_, position)| (position, index)),
			);
			if edges.len() > before {
				dependencies.push(dependency);
			} else if retired.binary_search(&dependency).is_err() {
				unknown = true;
			}
		}
		reasons.push(own_reason(
			refs.touched(),
			inspected.touched(),
			unit.refs.is_empty(),
			unknown,
		));
		plans.push(UnitPlan {
			id: unit.id,
			class: CarryClass::Untouched,
			reason: None,
			refs,
			inspected,
			dependencies,
		});
	}
	edges.sort_unstable();
	spread(&mut reasons, &edges, &mut vec![0; units.len()]);
	for (plan, reason) in plans.iter_mut().zip(reasons) {
		plan.reason = reason;
		plan.class = classify(forced, reason);
	}
	plans
}

pub(crate) fn own_reason(
	refs_touched: bool, inspected_touched: bool, no_refs: bool, unknown_dependency: bool,
) -> Option<TouchReason> {
	if refs_touched {
		Some(TouchReason::SourceRef)
	} else if inspected_touched {
		Some(TouchReason::InspectedRef)
	} else if no_refs {
		Some(TouchReason::NoSourceRefs)
	} else if unknown_dependency {
		Some(TouchReason::UnknownDependency)
	} else {
		None
	}
}

/// Touches every unit that depends on a touched one. An edge is a dependency's
/// position and its dependant's, in ascending order. `pending` is scratch space
/// for one position per unit.
pub(crate) fn spread(
	reasons: &mut [Option<TouchReason>], edges: &[(usize, usize)], pending: &mut [usize],
) {
	debug_assert!(pending.len() >= reasons.len());
	// Each unit is pending once, when it is first touched.
	let mut count = 0;
	for (index, reason) in reasons.iter().enumerate() {
		if reason.is_some() {
			pending[count] = index;
			count += 1;
		}
	}
	while count > 0 {
		count -= 1;
		let touched = pending[count];
		let start = edges.partition_point(|&(dependency, _)| dependency < touched);
		for &(dependency, dependant) in &edges[start..] {
			if dependency != touched {
				break;
			}
			if reasons[dependant].is_none() {
				reasons[dependant] = Some(TouchReason::TouchedDependency);
				pending[count] = dependant;
				count += 1;
			}
		}
	}
}

pub(crate) fn classify(forced: bool, reason: Option<TouchReason>) -> CarryClass {
	match (forced, reason) {
		(true, _) => CarryClass::ForcedReReview,
		(false, Some(_)) => CarryClass::Touched,
		(false, None) => CarryClass::Untouched,
	}
}

#[cfg(test)]
#[path = "carry_plan_tests.rs"]
mod tests;
