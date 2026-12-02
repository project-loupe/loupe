//! Differences between two complete inventories, as raw path bytes, mode and
//! object id. Nothing is normalized: a path is the same only byte for byte.

use crate::inventory_manifest::ManifestEntry;

/// Content that left exactly one path and arrived at exactly one other.
pub struct ExactMove<S: loupe_provenance::Source> {
	pub from: ManifestEntry<S>,
	pub to: ManifestEntry<S>,
}
record_impls!(ExactMove { from, to });

/// Only entries that differ are retained. In the worst case, two disjoint
/// inventories, that is every entry of both.
pub struct InventoryDiff<S: loupe_provenance::Source> {
	added: Vec<ManifestEntry<S>>,
	changed: Vec<ManifestEntry<S>>,
	deleted: Vec<ManifestEntry<S>>,
	moves: Vec<ExactMove<S>>,
	/// Positions in `moves`, ordered by target path.
	moves_by_target: Vec<usize>,
	unchanged: u64,
}
record_impls!(InventoryDiff { added, changed, deleted, moves, moves_by_target, unchanged });

// debug-ok: counters only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffCounts {
	pub added: u64,
	pub changed: u64,
	pub deleted: u64,
	pub moved: u64,
	pub unchanged: u64,
}

impl DiffCounts {
	/// Whether more than `percent` of the union of both inventories differ.
	/// A move is one differing file and one member of the union. Counting its
	/// two paths in the union would only lower the fraction.
	pub fn exceeds_percent(&self, percent: u8) -> bool {
		let differing = [self.added, self.changed, self.deleted, self.moved]
			.into_iter()
			.map(u128::from)
			.sum::<u128>();
		let union = differing + u128::from(self.unchanged);
		differing * 100 > u128::from(percent) * union
	}
}

/// How far a comparison has read, and what it found so far.
#[derive(Default)]
struct Progress {
	old_read: u64,
	new_read: u64,
	added: u64,
	changed: u64,
	deleted: u64,
	unchanged: u64,
}

impl Progress {
	/// Counts that differ no more than the final ones and leave at least as
	/// much unchanged, for inventories of the given lengths. Each move pairs
	/// one deleted with one added entry, so at least the larger of the two
	/// remains. Each later unchanged entry is read from both inventories.
	fn bound(&self, lengths: [u64; 2]) -> DiffCounts {
		let remaining =
			lengths[0].saturating_sub(self.old_read).min(lengths[1].saturating_sub(self.new_read));
		bound(self.changed, self.added.max(self.deleted), self.unchanged, remaining)
	}
}

/// Counts with the fewest differing paths, `changed` plus `unpaired`, and the
/// most unchanged ones, `unchanged` plus `remaining`, a comparison can end with.
pub(crate) fn bound(changed: u64, unpaired: u64, unchanged: u64, remaining: u64) -> DiffCounts {
	DiffCounts {
		added: 0,
		changed: changed.saturating_add(unpaired),
		deleted: 0,
		moved: 0,
		unchanged: unchanged.saturating_add(remaining),
	}
}

/// What became of one source ref's path.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PathFate<'a> {
	Unchanged,
	Changed,
	/// The target, which a source ref can name.
	Moved(&'a str),
	/// Gone, or moved to a path that no source ref can name.
	Deleted,
	/// Only the newer inventory lists the path.
	Added,
	/// Neither inventory is known to list the path.
	Unlisted,
}

impl std::fmt::Debug for PathFate<'_> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(match self {
			Self::Unchanged => "Unchanged",
			Self::Changed => "Changed",
			Self::Moved(_) => "Moved([redacted])",
			Self::Deleted => "Deleted",
			Self::Added => "Added",
			Self::Unlisted => "Unlisted",
		})
	}
}

// debug-ok: the read error keeps its own diagnostics; the rest is closed.
#[derive(Debug, PartialEq, Eq)]
pub enum DiffError<E> {
	Read(E),
	/// An inventory is not in strict raw path order.
	Unordered,
	/// An inventory holds more entries than its stated length.
	Overlong,
}

/// A difference within a limit, or the knowledge that it exceeds the limit.
pub enum Bounded<S: loupe_provenance::Source> {
	Within(InventoryDiff<S>),
	OverLimit,
}

impl<S: loupe_provenance::Source> InventoryDiff<S> {
	/// Both inventories stream in strict raw path order.
	pub fn compute<E>(
		old: impl IntoIterator<Item = Result<ManifestEntry<S>, E>>,
		new: impl IntoIterator<Item = Result<ManifestEntry<S>, E>>,
	) -> Result<Self, DiffError<E>> {
		let diff = Self::compute_until(old, new, |_| Ok(false))?;
		#[expect(clippy::expect_used, reason = "the predicate never stops the comparison")]
		Ok(diff.expect("a comparison that never stops completes"))
	}

	/// Compares until `stop` returns true for the progress so far; `None`
	/// when it did.
	fn compute_until<E>(
		old: impl IntoIterator<Item = Result<ManifestEntry<S>, E>>,
		new: impl IntoIterator<Item = Result<ManifestEntry<S>, E>>,
		mut stop: impl FnMut(&Progress) -> Result<bool, DiffError<E>>,
	) -> Result<Option<Self>, DiffError<E>> {
		let (mut old, mut new) = (Ordered::new(old.into_iter()), Ordered::new(new.into_iter()));
		let (mut added, mut changed, mut deleted) = (Vec::new(), Vec::new(), Vec::new());
		let mut progress = Progress::default();
		let (mut before, mut after) = (old.next()?, new.next()?);
		loop {
			progress.added = added.len() as u64;
			progress.changed = changed.len() as u64;
			progress.deleted = deleted.len() as u64;
			if stop(&progress)? {
				return Ok(None);
			}
			match (before.take(), after.take()) {
				(None, None) => break,
				(Some(entry), None) => {
					deleted.push(entry);
					progress.old_read += 1;
					before = old.next()?;
				},
				(None, Some(entry)) => {
					added.push(entry);
					progress.new_read += 1;
					after = new.next()?;
				},
				(Some(left), Some(right)) => match left.raw_path().cmp(right.raw_path()) {
					std::cmp::Ordering::Less => {
						deleted.push(left);
						progress.old_read += 1;
						before = old.next()?;
						after = Some(right);
					},
					std::cmp::Ordering::Greater => {
						added.push(right);
						progress.new_read += 1;
						after = new.next()?;
						before = Some(left);
					},
					std::cmp::Ordering::Equal => {
						if left == right {
							progress.unchanged += 1;
						} else {
							changed.push(right);
						}
						progress.old_read += 1;
						progress.new_read += 1;
						before = old.next()?;
						after = new.next()?;
					},
				},
			}
		}
		Ok(Some(Self::with_moves(added, changed, deleted, progress.unchanged)))
	}

	/// Like [`Self::compute`], for inventories of the given lengths, but
	/// stops as soon as more than `percent` of the union certainly differ.
	/// Until then only the differing entries are retained.
	pub fn compute_within<E>(
		old: impl IntoIterator<Item = Result<ManifestEntry<S>, E>>,
		new: impl IntoIterator<Item = Result<ManifestEntry<S>, E>>, lengths: [u64; 2], percent: u8,
	) -> Result<Bounded<S>, DiffError<E>> {
		let diff = Self::compute_until(old, new, |progress| {
			if progress.old_read > lengths[0] || progress.new_read > lengths[1] {
				return Err(DiffError::Overlong);
			}
			Ok(progress.bound(lengths).exceeds_percent(percent))
		})?;
		Ok(match diff {
			Some(diff) if !diff.counts().exceeds_percent(percent) => Bounded::Within(diff),
			_ => Bounded::OverLimit,
		})
	}

	fn with_moves(
		mut added: Vec<ManifestEntry<S>>, changed: Vec<ManifestEntry<S>>,
		mut deleted: Vec<ManifestEntry<S>>, unchanged: u64,
	) -> Self {
		let by_content = |entry: &ManifestEntry<S>, other: &ManifestEntry<S>| {
			entry.object_id().cmp(other.object_id())
		};
		// Stable sorts keep path order among entries of equal content.
		added.sort_by(by_content);
		deleted.sort_by(by_content);
		let mut pairs = Vec::new();
		each_unique_pair(&deleted, &added, by_content, |from, to| {
			if deleted[from].git_mode() == added[to].git_mode() {
				pairs.push((from, to));
			}
		});
		let froms = pairs.iter().map(|pair| pair.0);
		let tos = pairs.iter().map(|pair| pair.1);
		let (mut deleted, froms) = split(deleted, froms);
		let (mut added, tos) = split(added, tos);
		let mut moves: Vec<_> =
			froms.into_iter().zip(tos).map(|(from, to)| ExactMove { from, to }).collect();
		moves.sort_by(|a, b| a.from.raw_path().cmp(b.from.raw_path()));
		deleted.sort_by(|a, b| a.raw_path().cmp(b.raw_path()));
		added.sort_by(|a, b| a.raw_path().cmp(b.raw_path()));
		let mut moves_by_target: Vec<usize> = (0..moves.len()).collect();
		moves_by_target.sort_by(|a, b| moves[*a].to.raw_path().cmp(moves[*b].to.raw_path()));
		Self { added, changed, deleted, moves, moves_by_target, unchanged }
	}

	/// Entries of the newer inventory at paths the older one lacks, in path order.
	pub fn added(&self) -> &[ManifestEntry<S>] {
		&self.added
	}
	/// Newer entries whose mode or object id differs, in path order.
	pub fn changed(&self) -> &[ManifestEntry<S>] {
		&self.changed
	}
	/// Entries of the older inventory at paths the newer one lacks, in path order.
	pub fn deleted(&self) -> &[ManifestEntry<S>] {
		&self.deleted
	}
	/// Exact moves, in order of their older path. Neither side is also listed
	/// as deleted or added.
	pub fn moves(&self) -> &[ExactMove<S>] {
		&self.moves
	}

	/// Every path that differs, with both paths of a move, in no stated order.
	pub fn differing_paths(&self) -> impl Iterator<Item = &[u8]> {
		let moved = self.moves.iter().flat_map(|found| [&found.from, &found.to]);
		self.added
			.iter()
			.chain(&self.changed)
			.chain(&self.deleted)
			.chain(moved)
			.map(ManifestEntry::raw_path)
	}

	pub fn counts(&self) -> DiffCounts {
		DiffCounts {
			added: self.added.len() as u64,
			changed: self.changed.len() as u64,
			deleted: self.deleted.len() as u64,
			moved: self.moves.len() as u64,
			unchanged: self.unchanged,
		}
	}

	/// The fate of a source ref's path, which equals the raw bytes of the
	/// inventory entry it names. `listed` says whether the older inventory
	/// lists the path: unchanged entries are not retained here.
	pub fn fate(&self, path: &str, listed: bool) -> PathFate<'_> {
		let path = path.as_bytes();
		if contains(&self.added, path)
			|| self
				.moves_by_target
				.binary_search_by(|index| self.moves[*index].to.raw_path().cmp(path))
				.is_ok()
		{
			return PathFate::Added;
		}
		if !listed {
			return PathFate::Unlisted;
		}
		if contains(&self.changed, path) {
			return PathFate::Changed;
		}
		if contains(&self.deleted, path) {
			return PathFate::Deleted;
		}
		match self.moves.binary_search_by(|found| found.from.raw_path().cmp(path)) {
			Ok(index) => {
				self.moves[index].to.source_path().map_or(PathFate::Deleted, PathFate::Moved)
			},
			Err(_) => PathFate::Unchanged,
		}
	}
}

fn contains<S: loupe_provenance::Source>(entries: &[ManifestEntry<S>], path: &[u8]) -> bool {
	entries.binary_search_by(|entry| entry.raw_path().cmp(path)).is_ok()
}

/// Visits the positions of the keys that occur exactly once in each sorted
/// slice, in key order. Content at several old or new paths names no move.
pub(crate) fn each_unique_pair<T>(
	left: &[T], right: &[T], cmp: impl Fn(&T, &T) -> std::cmp::Ordering,
	mut visit: impl FnMut(usize, usize),
) {
	let run = |keys: &[T], start: usize| {
		let mut end = start + 1;
		while end < keys.len() && cmp(&keys[start], &keys[end]).is_eq() {
			end += 1;
		}
		end
	};
	let (mut l, mut r) = (0, 0);
	while l < left.len() && r < right.len() {
		match cmp(&left[l], &right[r]) {
			std::cmp::Ordering::Less => l += 1,
			std::cmp::Ordering::Greater => r += 1,
			std::cmp::Ordering::Equal => {
				let (left_end, right_end) = (run(left, l), run(right, r));
				if left_end == l + 1 && right_end == r + 1 {
					visit(l, r);
				}
				(l, r) = (left_end, right_end);
			},
		}
	}
}

/// Separates the entries at the ascending `positions` from the rest.
fn split<T>(entries: Vec<T>, positions: impl Iterator<Item = usize>) -> (Vec<T>, Vec<T>) {
	let mut positions = positions.peekable();
	let (mut rest, mut taken) = (Vec::new(), Vec::new());
	for (index, entry) in entries.into_iter().enumerate() {
		if positions.next_if_eq(&index).is_some() {
			taken.push(entry);
		} else {
			rest.push(entry);
		}
	}
	(rest, taken)
}

/// Refuses an inventory that does not ascend strictly by raw path.
struct Ordered<I> {
	entries: I,
	previous: Option<Vec<u8>>,
}
impl<S, E, I> Ordered<I>
where
	S: loupe_provenance::Source,
	I: Iterator<Item = Result<ManifestEntry<S>, E>>,
{
	fn new(entries: I) -> Self {
		Self { entries, previous: None }
	}
	fn next(&mut self) -> Result<Option<ManifestEntry<S>>, DiffError<E>> {
		let Some(entry) = self.entries.next().transpose().map_err(DiffError::Read)? else {
			return Ok(None);
		};
		if self.previous.as_deref().is_some_and(|previous| previous >= entry.raw_path()) {
			return Err(DiffError::Unordered);
		}
		self.previous = Some(entry.raw_path().to_vec());
		Ok(Some(entry))
	}
}

#[cfg(test)]
#[path = "inventory_diff_tests.rs"]
mod tests;
