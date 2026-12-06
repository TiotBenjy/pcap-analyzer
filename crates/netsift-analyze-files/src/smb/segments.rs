//! Reassembly of one direction of a file (`READ` or `WRITE` data) from pieces received at any
//! offset, in any order, possibly twice.
//!
//! The pieces are kept as non-overlapping parts keyed by their offset: a byte already held is
//! never replaced (the first copy wins), adjacent parts are merged, so a file read in order is a
//! single growing buffer. Memory is the bytes actually received, charged to the shared
//! [`RetentionBudget`] before they are copied; nothing is allocated from a size read in the
//! capture. The number of parts is bounded ([`MAX_PARTS`]): a file cut into more holes than that
//! is given up.

use std::collections::BTreeMap;

use crate::ftp::RetentionBudget;

/// Most separate parts (holes + 1) held for one direction of a file.
pub const MAX_PARTS: usize = 4096;

/// See the module documentation.
#[derive(Debug, Default)]
pub struct Segments {
    parts: BTreeMap<u64, Vec<u8>>,
    held: usize,
}

impl Segments {
    /// Bytes held (charged to the budget).
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.held
    }

    /// Number of separate parts.
    #[cfg(test)]
    pub fn parts(&self) -> usize {
        self.parts.len()
    }

    /// Adds `data` at `offset`, keeping only the bytes not held yet. False (nothing more is
    /// added) when the budget is spent or the file has too many parts: the caller gives the file
    /// up and calls [`Segments::release`]. A piece whose end overflows is ignored.
    pub fn insert(&mut self, offset: u64, data: &[u8], budget: &RetentionBudget) -> bool {
        let Some(end) = u64::try_from(data.len())
            .ok()
            .and_then(|n| offset.checked_add(n))
        else {
            return true;
        };
        if offset == end {
            return true;
        }
        for (start, stop) in self.uncovered(offset, end) {
            let (Some(from), Some(to)) = (
                usize::try_from(start - offset).ok(),
                usize::try_from(stop - offset).ok(),
            ) else {
                return true;
            };
            let Some(piece) = data.get(from..to) else {
                return true;
            };
            if !self.add(start, piece, budget) {
                return false;
            }
        }
        true
    }

    /// The ranges of `[offset, end)` not held yet, in order.
    fn uncovered(&self, offset: u64, end: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut cur = offset;
        if let Some((start, part)) = self.parts.range(..=offset).next_back() {
            cur = cur.max(part_end(*start, part).min(end));
        }
        for (start, part) in self.parts.range(cur..end) {
            if *start > cur {
                out.push((cur, *start));
            }
            cur = cur.max(part_end(*start, part));
            if cur >= end {
                break;
            }
        }
        if cur < end {
            out.push((cur, end));
        }
        out
    }

    /// Stores `piece` at `start` (not overlapping anything held), merged with its neighbours.
    fn add(&mut self, start: u64, piece: &[u8], budget: &RetentionBudget) -> bool {
        let before = self
            .parts
            .range(..start)
            .next_back()
            .filter(|(s, p)| part_end(**s, p) == start)
            .map(|(s, _)| *s);
        if before.is_none() && self.parts.len() >= MAX_PARTS {
            return false;
        }
        if !budget.take(piece.len()) {
            return false;
        }
        self.held = self.held.saturating_add(piece.len());
        let key = if let Some(s) = before {
            if let Some(part) = self.parts.get_mut(&s) {
                part.extend_from_slice(piece);
            }
            s
        } else {
            self.parts.insert(start, piece.to_vec());
            start
        };
        // The next part starts right where this one ends now: merge it.
        let end = self.parts.get(&key).map(|p| part_end(key, p));
        if let Some(next) = end.and_then(|e| self.parts.remove(&e))
            && let Some(part) = self.parts.get_mut(&key)
        {
            part.extend_from_slice(&next);
        }
        true
    }

    /// The whole content when the parts cover exactly `[0, size)`; `None` otherwise (the parts
    /// are kept). The bytes stay charged to the budget until [`Segments::release`].
    pub fn whole(&self, size: u64) -> Option<&[u8]> {
        if self.parts.len() != 1 {
            return None;
        }
        let part = self.parts.get(&0)?;
        (u64::try_from(part.len()).ok()? == size).then_some(part.as_slice())
    }

    /// Frees every part and gives its bytes back to the budget.
    pub fn release(&mut self, budget: &RetentionBudget) {
        budget.give_back(self.held);
        self.held = 0;
        self.parts = BTreeMap::new();
    }
}

fn part_end(start: u64, part: &[u8]) -> u64 {
    start.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget() -> RetentionBudget {
        RetentionBudget::new(1 << 20)
    }

    #[test]
    fn in_order_pieces_make_one_part() {
        let b = budget();
        let mut s = Segments::default();
        assert!(s.insert(0, b"abc", &b));
        assert!(s.insert(3, b"def", &b));
        assert_eq!(s.parts(), 1);
        assert_eq!(s.whole(6), Some(&b"abcdef"[..]));
        assert_eq!(s.whole(7), None);
    }

    #[test]
    fn out_of_order_pieces_fill_the_holes() {
        let b = budget();
        let mut s = Segments::default();
        assert!(s.insert(6, b"ghi", &b));
        assert!(s.insert(0, b"abc", &b));
        assert_eq!(s.parts(), 2);
        assert_eq!(s.whole(9), None);
        assert!(s.insert(3, b"def", &b));
        assert_eq!(s.parts(), 1);
        assert_eq!(s.whole(9), Some(&b"abcdefghi"[..]));
        assert_eq!(s.held(), 9);
    }

    #[test]
    fn overlaps_keep_the_first_copy() {
        let b = budget();
        let mut s = Segments::default();
        assert!(s.insert(2, b"CD", &b));
        assert!(s.insert(0, b"abcdef", &b));
        assert_eq!(s.whole(6), Some(&b"abCDef"[..]));
        assert!(s.insert(1, b"xxxx", &b));
        assert_eq!(s.whole(6), Some(&b"abCDef"[..]));
        assert_eq!(s.held(), 6);
        assert_eq!(b.remaining(), (1 << 20) - 6);
    }

    #[test]
    fn the_budget_and_the_part_count_are_bounded() {
        let b = RetentionBudget::new(4);
        let mut s = Segments::default();
        assert!(s.insert(0, b"abcd", &b));
        assert!(!s.insert(4, b"e", &b));
        s.release(&b);
        assert_eq!(b.remaining(), 4);
        assert_eq!(s.held(), 0);

        let b = budget();
        let mut s = Segments::default();
        for i in 0..MAX_PARTS as u64 {
            assert!(s.insert(i * 2, b"x", &b));
        }
        assert!(!s.insert(u64::MAX - 10, b"y", &b));
        // Filling a hole still works: it merges.
        assert!(s.insert(1, b"z", &b));
        assert_eq!(s.parts(), MAX_PARTS - 1);
    }

    #[test]
    fn overflowing_or_empty_pieces_are_ignored() {
        let b = budget();
        let mut s = Segments::default();
        assert!(s.insert(u64::MAX, b"ab", &b));
        assert!(s.insert(5, b"", &b));
        assert_eq!(s.parts(), 0);
    }

    #[test]
    fn pseudo_random_pieces_rebuild_the_content() {
        let content: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 251) as u8).collect();
        let b = budget();
        let mut s = Segments::default();
        let mut state = 0x1234_5678_u64;
        for _ in 0..400 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let start = (state >> 33) as usize % content.len();
            let len = ((state >> 13) as usize % 300).min(content.len() - start);
            assert!(s.insert(start as u64, &content[start..start + len], &b));
        }
        assert!(s.insert(0, &content, &b));
        assert_eq!(s.whole(content.len() as u64), Some(content.as_slice()));
        assert_eq!(s.held(), content.len());
    }
}
