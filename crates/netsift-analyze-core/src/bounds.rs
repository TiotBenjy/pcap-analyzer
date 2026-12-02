//! Bounds shared between shards (ADR-023).
//!
//! Some memory bounds of the analyzers are global to an import (HTTP retained bodies and
//! decoders, FTP sessions, MQTT budgets...): each shard gets its share, so that their total does
//! not grow with the number of cores, and the result only depends on the number of shards when a
//! bound is reached. Each group crate applies [`shard_share`] to its own settings
//! (`for_import` of its config), called by the engine through `AnalyzerConfig::for_import`.

/// Share of `total` for one of `shards` shards, at least `min` (the smallest useful bound of
/// one shard: one maximal message, a few flows...).
pub const fn shard_share(total: usize, shards: usize, min: usize) -> usize {
    let share = total / if shards == 0 { 1 } else { shards };
    if share < min { min } else { share }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_is_divided_and_floored() {
        assert_eq!(shard_share(100, 4, 1), 25);
        assert_eq!(shard_share(100, 0, 1), 100);
        assert_eq!(shard_share(100, 1, 1), 100);
        assert_eq!(shard_share(10, 7, 16), 16);
        assert_eq!(shard_share(128 * 1024 * 1024, 7, 256 * 1024), 19_173_961);
    }
}
