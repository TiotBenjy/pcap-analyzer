//! Bounds shared between shards (ADR-023).
//!
//! Some memory bounds of the analyzers are global to an import (HTTP retained bodies and
//! decoders, FTP sessions, MQTT budgets...), so that their total does not grow with the number of
//! cores, and the result only depends on the number of shards when a bound is reached. Two ways:
//!
//! - [`shard_share`]: each shard gets a fixed share of the bound. Simple, but a shard that holds
//!   the busy part of the traffic (one busy pair of addresses: every flow of a pair reaches the
//!   same shard) stops at its share while the others leave theirs unused;
//! - [`SharedBudget`]: one atomic counter for the whole import, which every shard takes from and
//!   gives back to: one shard may use the whole bound. [`Lease`] gives units back when dropped,
//!   [`LocalPool`] takes them in batches (one atomic operation per batch, not per byte).
//!
//! Each group crate applies them to its own settings (`for_import` of its config, which creates
//! the fresh budgets of one import), called by the engine through `AnalyzerConfig::for_import`;
//! the settings are then cloned into every shard, sharing the budgets. A budget of stored bytes,
//! taken and never given back ([`ByteBudget`]: HTTP previews), is created afresh by the same
//! `for_import`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// A number of bytes shared by the shards of one import (the analyzer settings hold it in an
/// `Arc`, a fresh one per import from their `for_import`): each shard takes what it uses, and
/// nothing is given back (a budget of stored bytes, not of memory). Two budgets compare equal
/// when their totals are equal.
#[derive(Debug)]
pub struct ByteBudget {
    total: u64,
    remaining: AtomicU64,
}

impl ByteBudget {
    pub const fn new(total: u64) -> Self {
        Self {
            total,
            remaining: AtomicU64::new(total),
        }
    }

    /// Takes `n` bytes; false (nothing taken) when fewer remain.
    pub fn take(&self, n: u64) -> bool {
        self.remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |r| r.checked_sub(n))
            .is_ok()
    }

    /// Bytes still available.
    pub fn remaining(&self) -> u64 {
        self.remaining.load(Ordering::Acquire)
    }

    /// Bytes of the budget when it was created.
    pub const fn total(&self) -> u64 {
        self.total
    }
}

impl PartialEq for ByteBudget {
    fn eq(&self, other: &Self) -> bool {
        self.total == other.total
    }
}

impl Eq for ByteBudget {}

/// Share of `total` for one of `shards` shards, at least `min` (the smallest useful bound of
/// one shard: one maximal message, a few flows...).
pub const fn shard_share(total: usize, shards: usize, min: usize) -> usize {
    let share = total / if shards == 0 { 1 } else { shards };
    if share < min { min } else { share }
}

/// An amount (bytes, entries) shared by the analyzer instances of one import: whatever the
/// number of shards, what they hold together never exceeds [`Self::total`].
#[derive(Debug)]
pub struct SharedBudget {
    total: usize,
    remaining: AtomicUsize,
    /// Units given back beyond [`Self::total`]: a bookkeeping error (a unit given back twice),
    /// which may have let another shard exceed the bound before it was given back.
    surplus: AtomicUsize,
}

impl SharedBudget {
    pub fn new(total: usize) -> Self {
        Self {
            total,
            remaining: AtomicUsize::new(total),
            surplus: AtomicUsize::new(0),
        }
    }

    /// A new budget of `total`, to share between the clones of a configuration.
    pub fn shared(total: usize) -> Arc<Self> {
        Arc::new(Self::new(total))
    }

    pub fn total(&self) -> usize {
        self.total
    }

    /// Takes `n` units; false (nothing taken) when fewer remain.
    pub fn take(&self, n: usize) -> bool {
        self.remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |r| r.checked_sub(n))
            .is_ok()
    }

    /// Takes at most `n` units; returns how many were taken (0 when none remain).
    pub fn take_up_to(&self, n: usize) -> usize {
        match self
            .remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                (r > 0 && n > 0).then(|| r.saturating_sub(n))
            }) {
            Ok(before) => before.min(n),
            Err(_) => 0,
        }
    }

    /// Gives `n` units back. Never above [`Self::total`]: what would go beyond it is a
    /// bookkeeping error (a unit given back twice), counted in [`Self::surplus`] for the tests and
    /// the fuzz targets, and a failed assertion in debug builds.
    pub fn give_back(&self, n: usize) {
        let total = self.total;
        let before = self
            .remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                Some(r.saturating_add(n).min(total))
            })
            .unwrap_or_else(|r| r);
        let surplus = before.saturating_add(n).saturating_sub(total);
        if surplus > 0 {
            self.surplus.fetch_add(surplus, Ordering::AcqRel);
        }
        debug_assert!(
            surplus == 0,
            "{surplus} units given back beyond the total of a shared budget"
        );
    }

    /// Units given back beyond [`Self::total`] since the budget was created: 0 unless some
    /// holder gave units back twice.
    pub fn surplus(&self) -> usize {
        self.surplus.load(Ordering::Acquire)
    }

    /// Units still available.
    pub fn remaining(&self) -> usize {
        self.remaining.load(Ordering::Acquire)
    }

    /// Takes `n` units held until the returned lease is dropped; `None` when fewer remain.
    pub fn lease(self: &Arc<Self>, n: usize) -> Option<Lease> {
        self.take(n).then(|| Lease {
            budget: Arc::clone(self),
            n,
        })
    }
}

/// Units of a [`SharedBudget`], given back when dropped (whatever path ends their holder).
#[derive(Debug)]
pub struct Lease {
    budget: Arc<SharedBudget>,
    n: usize,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.budget.give_back(self.n);
    }
}

/// Units of a [`SharedBudget`] held by one analyzer instance and spent by it: taken in batches
/// ([`Self::top_up`]), given back above a reserve ([`Self::release_above`]) and when dropped.
/// What an instance holds and has spent always comes from the shared budget, so the bound holds
/// over every shard.
#[derive(Debug)]
pub struct LocalPool {
    budget: Arc<SharedBudget>,
    held: usize,
}

impl LocalPool {
    pub fn new(budget: Arc<SharedBudget>) -> Self {
        Self { budget, held: 0 }
    }

    /// Units held now, not spent yet.
    pub fn held(&self) -> usize {
        self.held
    }

    /// The units held, to spend in place: whatever is subtracted is spent.
    pub fn held_mut(&mut self) -> &mut usize {
        &mut self.held
    }

    /// Holds at least `n` units if the shared budget allows it, else everything it has left.
    pub fn top_up(&mut self, n: usize) {
        if self.held < n {
            let got = self.budget.take_up_to(n - self.held);
            self.held = self.held.saturating_add(got);
        }
    }

    /// Units spent earlier and freed now (a session that ended): held again.
    pub fn refund(&mut self, n: usize) {
        self.held = self.held.saturating_add(n);
    }

    /// Gives back to the shared budget what is held above `keep`.
    pub fn release_above(&mut self, keep: usize) {
        if self.held > keep {
            self.budget.give_back(self.held - keep);
            self.held = keep;
        }
    }

    /// The shared budget.
    pub fn budget(&self) -> &Arc<SharedBudget> {
        &self.budget
    }
}

impl Drop for LocalPool {
    fn drop(&mut self) {
        self.budget.give_back(self.held);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_is_taken_until_empty() {
        let b = ByteBudget::new(10);
        assert!(b.take(4));
        assert!(b.take(6));
        assert!(!b.take(1));
        assert!(b.take(0));
        assert_eq!((b.remaining(), b.total()), (0, 10));
        assert_eq!(b, ByteBudget::new(10));
    }

    #[test]
    fn share_is_divided_and_floored() {
        assert_eq!(shard_share(100, 4, 1), 25);
        assert_eq!(shard_share(100, 0, 1), 100);
        assert_eq!(shard_share(100, 1, 1), 100);
        assert_eq!(shard_share(10, 7, 16), 16);
        assert_eq!(shard_share(128 * 1024 * 1024, 7, 256 * 1024), 19_173_961);
    }

    #[test]
    fn a_shared_budget_never_goes_beyond_its_total() {
        let b = SharedBudget::shared(10);
        assert!(b.take(4));
        assert!(!b.take(7));
        assert_eq!(b.remaining(), 6);
        assert_eq!(b.take_up_to(100), 6);
        assert_eq!(b.take_up_to(1), 0);
        assert_eq!(b.take_up_to(0), 0);
        b.give_back(4);
        b.give_back(6);
        assert_eq!(b.remaining(), 10);
        assert_eq!(b.surplus(), 0);
        assert_eq!(b.total(), 10);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "given back beyond the total")]
    fn a_unit_given_back_twice_fails_in_debug_builds() {
        let b = SharedBudget::shared(100);
        assert!(b.take(50));
        b.give_back(30);
        b.give_back(30);
    }

    #[test]
    fn a_unit_given_back_twice_is_counted_and_never_raises_the_total() {
        let b = SharedBudget::shared(100);
        assert!(b.take(50));
        b.give_back(30);
        // What a debug build asserts, a release build counts, and keeps the bound.
        let twice = std::panic::catch_unwind(|| b.give_back(30));
        assert_eq!(twice.is_err(), cfg!(debug_assertions));
        assert_eq!(b.remaining(), 100, "never above the total");
        assert_eq!(b.surplus(), 10);
    }

    #[test]
    fn a_lease_is_given_back_when_dropped() {
        let b = SharedBudget::shared(2);
        let one = b.lease(1).unwrap();
        let two = b.lease(1).unwrap();
        assert!(b.lease(1).is_none());
        drop(one);
        assert_eq!(b.remaining(), 1);
        drop(two);
        assert_eq!(b.remaining(), 2);
    }

    #[test]
    fn pools_of_several_shards_share_one_total() {
        let b = SharedBudget::shared(100);
        let mut pools: Vec<LocalPool> = (0..7).map(|_| LocalPool::new(Arc::clone(&b))).collect();
        let mut spent = 0;
        for _ in 0..10 {
            for pool in &mut pools {
                pool.top_up(16);
                let take = pool.held().min(5);
                *pool.held_mut() -= take;
                spent += take;
                pool.release_above(4);
            }
            let held: usize = pools.iter().map(LocalPool::held).sum();
            assert_eq!(held + spent + b.remaining(), 100);
        }
        assert_eq!(spent, 100, "the whole budget is usable");
        // One pool alone can use everything the others gave back.
        pools[0].refund(spent);
        pools[0].release_above(0);
        drop(pools);
        assert_eq!(b.remaining(), 100);
    }
}
