//! Grouping of inventory entries into chunk sets and ordering inside a set.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use super::checks::{self, Anomaly, AnomalyKind, ContinuityConfig};
use super::inventory::{CaptureMeta, Fingerprint, Inventory, InventoryEntry};
use super::naming;

/// How a group was recognized, by decreasing priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GroupKind {
    /// dumpcap default naming: `prefix_NNNNN_YYYYmmddHHMMSS.ext`.
    Dumpcap,
    /// dumpcap `-b nametimenum:2`: `prefix_YYYYmmddHHMMSS_NNNNN.ext`.
    DumpcapNameTimeNum,
    /// tcpdump `-C`: `name`, `name1`, `name2`, ...
    TcpdumpRotation,
    /// Files sharing a common name prefix (also a lone file).
    CommonPrefix,
    /// Every remaining capture of a directory.
    Folder,
    /// Several groups merged by the caller ([`ChunkGroup::merge`]).
    Merged,
}

/// Role of a member in its group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberStatus {
    /// Read during the import.
    Active,
    /// Same size, fingerprint and first timestamp as member `of`: not read.
    Duplicate { of: u32 },
    /// Not a readable capture (empty, too short, unrecognized, unreadable) but named like a
    /// member of the set: kept to report it and to account for its sequence number.
    Skipped,
}

/// One file of a chunk group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkMember {
    pub entry: InventoryEntry,
    /// Sequence number from the file name, when the naming convention has one.
    pub seq: Option<u64>,
    pub status: MemberStatus,
}

/// An ordered chunk set. The chunk id of a member is its index in `members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkGroup {
    pub kind: GroupKind,
    /// Human-readable name: the prefix or base name, or the directory for folder groups.
    pub label: String,
    pub members: Vec<ChunkMember>,
}

/// Result of [`group`]: candidate chunk sets (the caller picks one, or merges several) and the
/// entries that belong to none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grouping {
    pub groups: Vec<ChunkGroup>,
    /// Non-capture files that match no group (reported, ignored).
    pub ungrouped: Vec<InventoryEntry>,
}

impl ChunkGroup {
    /// Builds a group: orders the members and marks duplicates and non-captures.
    ///
    /// Order: by sequence number (numeric), then first timestamp (files without packets last),
    /// then name and path.
    pub fn new(
        kind: GroupKind,
        label: String,
        entries: Vec<(InventoryEntry, Option<u64>)>,
    ) -> Self {
        let mut members: Vec<ChunkMember> = entries
            .into_iter()
            .map(|(entry, seq)| ChunkMember {
                status: if entry.capture().is_some() {
                    MemberStatus::Active
                } else {
                    MemberStatus::Skipped
                },
                entry,
                seq,
            })
            .collect();
        members.sort_by(member_order);

        let mut seen: HashMap<_, u32> = HashMap::new();
        for (index, member) in members.iter_mut().enumerate() {
            if member.status != MemberStatus::Active {
                continue;
            }
            // Files without packets (identical bare headers) are never duplicates.
            let (Some(fp), Some(first_ts)) = (member.entry.fingerprint, member.entry.first_ts())
            else {
                continue;
            };
            let key = (member.entry.size, fp, first_ts);
            match seen.get(&key) {
                Some(&of) => member.status = MemberStatus::Duplicate { of },
                None => {
                    seen.insert(key, super::chunk_id(index));
                }
            }
        }
        mark_compressed_copies(&mut members);
        Self {
            kind,
            label,
            members,
        }
    }

    /// Merges several groups into one, ordered by first timestamp (sequence numbers of
    /// different sets are not comparable, so they are dropped).
    pub fn merge(groups: Vec<ChunkGroup>) -> ChunkGroup {
        let label = groups
            .iter()
            .map(|g| g.label.as_str())
            .collect::<Vec<_>>()
            .join(" + ");
        let entries = groups
            .into_iter()
            .flat_map(|g| g.members)
            .map(|m| (m.entry, None))
            .collect();
        ChunkGroup::new(GroupKind::Merged, label, entries)
    }

    /// Members that are read, with their chunk id.
    pub fn active(&self) -> impl Iterator<Item = (u32, &ChunkMember)> {
        self.members
            .iter()
            .enumerate()
            .filter(|(_, m)| m.status == MemberStatus::Active)
            .map(|(i, m)| (super::chunk_id(i), m))
    }

    /// Total size in bytes of the members that are read, for progress reporting.
    pub fn total_bytes(&self) -> u64 {
        self.active()
            .map(|(_, m)| m.entry.size)
            .fold(0, u64::saturating_add)
    }

    /// Paths of the members that are read, in group order.
    pub fn paths(&self) -> Vec<PathBuf> {
        self.active().map(|(_, m)| m.entry.path.clone()).collect()
    }

    /// Continuity anomalies known from the inventory, for a preview before the import:
    /// sequence, duplicates, unreadable members, link type and snaplen changes, reader warnings
    /// and errors met while probing; plus time gaps and overlaps when the inventory ran with
    /// `full_scan`. The authoritative list of an import is [`super::ChunkSetSource::anomalies`].
    pub fn anomalies(&self, config: &ContinuityConfig) -> Vec<Anomaly> {
        let mut out = checks::static_checks(self);
        let mut spans = Vec::new();
        let mut fully_scanned = true;
        for (chunk, member) in self.active() {
            let Some(meta) = member.entry.capture() else {
                continue;
            };
            out.extend(meta.warnings.iter().map(|w| Anomaly {
                chunk: Some(chunk),
                kind: AnomalyKind::Read(w.clone()),
            }));
            if let Some(reason) = &meta.read_error {
                out.push(Anomaly {
                    chunk: Some(chunk),
                    kind: AnomalyKind::ReadError {
                        reason: reason.clone(),
                    },
                });
            }
            match &meta.scan {
                Some(stats) => spans.extend(stats.span(chunk)),
                None => fully_scanned = false,
            }
        }
        if fully_scanned {
            out.extend(checks::timing_checks(&spans, config));
        }
        out
    }
}

/// Pool index of an entry and its sequence number.
type Numbered = (usize, Option<u64>);

/// Identity of a capture for compressed copy detection: directory, name without its
/// compression suffix, first timestamp, first packet.
type CopyKey = (PathBuf, String, i64, Fingerprint);

fn copy_key(member: &ChunkMember) -> Option<CopyKey> {
    let entry = &member.entry;
    let meta = entry.capture()?;
    let name = naming::strip_compression(&entry.name).unwrap_or(&entry.name);
    Some((
        entry.dir().to_path_buf(),
        name.to_owned(),
        meta.first_ts?,
        meta.first_packet?,
    ))
}

/// Marks a compressed copy stored next to its original (`cap.pcap` and `cap.pcap.gz`, `.zst`
/// or `.lz4`) as a duplicate, so that its packets are not read twice: same directory, same name
/// without the compression suffix, same first timestamp and first packet, and the same packet
/// count when both files were fully scanned. The uncompressed file is kept (cheaper to read);
/// without one, the first compressed copy in member order is kept (`cap.pcap.gz` next to
/// `cap.pcap.zst`).
fn mark_compressed_copies(members: &mut [ChunkMember]) {
    let mut originals: HashMap<CopyKey, usize> = HashMap::new();
    for (index, member) in members.iter().enumerate() {
        let plain = member.entry.capture().is_some_and(|m| !m.info.compressed());
        if member.status == MemberStatus::Active
            && plain
            && let Some(key) = copy_key(member)
        {
            originals.entry(key).or_insert(index);
        }
    }
    let packets = |m: &ChunkMember| m.entry.capture()?.scan.as_ref().map(|s| s.packets);
    let mut copies = Vec::new();
    for (index, member) in members.iter().enumerate() {
        let compressed_copy = naming::strip_compression(&member.entry.name).is_some()
            && member.entry.capture().is_some_and(|m| m.info.compressed());
        if member.status != MemberStatus::Active || !compressed_copy {
            continue;
        }
        let Some(key) = copy_key(member) else {
            continue;
        };
        let Some(&original) = originals.get(&key) else {
            originals.insert(key, index);
            continue;
        };
        let same_count = match (members.get(original).and_then(packets), packets(member)) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        if same_count {
            copies.push((index, original));
        }
    }
    for (index, original) in copies {
        if let Some(member) = members.get_mut(index) {
            member.status = MemberStatus::Duplicate {
                of: super::chunk_id(original),
            };
        }
    }
}

fn member_order(a: &ChunkMember, b: &ChunkMember) -> Ordering {
    let ts = |m: &ChunkMember| {
        let ts = m.entry.first_ts();
        (ts.is_none(), ts)
    };
    (a.seq.is_none(), a.seq)
        .cmp(&(b.seq.is_none(), b.seq))
        .then_with(|| ts(a).cmp(&ts(b)))
        .then_with(|| a.entry.name.cmp(&b.entry.name))
        .then_with(|| a.entry.path.cmp(&b.entry.path))
}

/// Groups the entries of an inventory, see [`group_entries`].
pub fn group(inventory: &Inventory) -> Grouping {
    group_entries(inventory.entries.clone())
}

/// Groups entries into chunk sets, by name pattern in this order of priority: dumpcap default,
/// dumpcap nametimenum, tcpdump `-C`, common prefix, whole directory.
///
/// Pattern groups (the first three) also take non-capture files that match their pattern, so an
/// empty or truncated last chunk is reported within its set. Pattern groups must contain at
/// least one capture; tcpdump groups at least two files. dumpcap groups are keyed by prefix
/// only (a recursive inventory joins sub-directories of the same ring); other groups are per
/// directory.
pub fn group_entries(entries: Vec<InventoryEntry>) -> Grouping {
    let mut pool: Vec<Option<InventoryEntry>> = entries.into_iter().map(Some).collect();
    let mut groups = Vec::new();

    let dumpcap = |pool: &[Option<InventoryEntry>],
                   parse: fn(&str) -> Option<naming::DumpcapName>| {
        let mut sets: BTreeMap<String, Vec<Numbered>> = BTreeMap::new();
        for (i, e) in pool.iter().enumerate() {
            if let Some(name) = e.as_ref().and_then(|e| parse(&e.name)) {
                sets.entry(name.prefix)
                    .or_default()
                    .push((i, Some(name.seq)));
            }
        }
        sets
    };
    for (kind, parse) in [
        (GroupKind::Dumpcap, naming::parse_dumpcap as fn(&str) -> _),
        (GroupKind::DumpcapNameTimeNum, naming::parse_nametimenum),
    ] {
        for (label, members) in dumpcap(&pool, parse) {
            take_group(&mut pool, &mut groups, kind, label, &members, 1);
        }
    }

    // tcpdump -C: (directory, base) -> members; the bare base name is number 0.
    let mut rotations: BTreeMap<(PathBuf, String), Vec<Numbered>> = BTreeMap::new();
    for (i, e) in pool.iter().enumerate() {
        let Some(e) = e else { continue };
        if let Some((base, num)) = naming::split_rotation(&e.name) {
            rotations
                .entry((e.dir().to_path_buf(), base.to_owned()))
                .or_default()
                .push((i, Some(num.unwrap_or(0))));
        }
    }
    // tcpdump -G with -C: one -C run per period, its numbers restarting at each one. Left to the
    // common-prefix fallback below, which keeps them together in the order of their packets.
    for key in timed_rotations(&pool, &rotations) {
        rotations.remove(&key);
    }
    for ((_, label), members) in rotations {
        take_group(
            &mut pool,
            &mut groups,
            GroupKind::TcpdumpRotation,
            label,
            &members,
            2,
        );
    }

    // Fallback on the remaining captures: common prefix per directory, else the directory.
    let mut by_dir: BTreeMap<PathBuf, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (i, e) in pool.iter().enumerate() {
        let Some(e) = e.as_ref().filter(|e| e.capture().is_some()) else {
            continue;
        };
        by_dir
            .entry(e.dir().to_path_buf())
            .or_default()
            .entry(naming::common_prefix_key(&e.name).to_owned())
            .or_default()
            .push(i);
    }
    for (dir, prefixes) in by_dir {
        let has_set = prefixes.values().any(|m| m.len() > 1);
        if has_set || prefixes.values().map(Vec::len).sum::<usize>() == 1 {
            for (key, members) in prefixes {
                let entries = take(&mut pool, members.iter().map(|&i| (i, None)));
                let label = if key.is_empty() {
                    entries
                        .first()
                        .map(|(e, _)| e.name.clone())
                        .unwrap_or_default()
                } else {
                    key
                };
                groups.push(ChunkGroup::new(GroupKind::CommonPrefix, label, entries));
            }
        } else {
            let all = prefixes.into_values().flatten().map(|i| (i, None));
            let entries = take(&mut pool, all);
            groups.push(ChunkGroup::new(
                GroupKind::Folder,
                dir.display().to_string(),
                entries,
            ));
        }
    }

    groups.sort_by(|a, b| (a.kind, &a.label).cmp(&(b.kind, &b.label)));
    Grouping {
        groups,
        ungrouped: pool.into_iter().flatten().collect(),
    }
}

/// Bases of tcpdump `-C` runs that are the periods of one tcpdump `-G -C` capture: in a directory, at
/// least two bases of the same [`naming::digit_shape`] whose files follow one another in time: every
/// first packet of a base before every first packet of the next one and, when the last packets are
/// known (inventory `full_scan`), none of them after the first packet of the next base. Runs that
/// interleave are separate captures of the same moment (one per interface, `eth0.pcap*` and
/// `eth1.pcap*`) and stay separate sets; a base without any packet keeps its own set too.
///
/// Without `full_scan` (import, folder watch), only first packets are known: a run that starts
/// after the first packet of the last file of another run of the same shape is taken for its next
/// period, even if that file goes on after it.
fn timed_rotations(
    pool: &[Option<InventoryEntry>],
    rotations: &BTreeMap<(PathBuf, String), Vec<Numbered>>,
) -> Vec<(PathBuf, String)> {
    let mut shapes: BTreeMap<(&Path, String), Vec<Span<'_>>> = BTreeMap::new();
    for (key, members) in rotations {
        let Some(shape) = naming::digit_shape(&key.1) else {
            continue;
        };
        let metas: Vec<&CaptureMeta> = members
            .iter()
            .filter_map(|&(i, _)| pool.get(i)?.as_ref()?.capture())
            .collect();
        let firsts = metas.iter().filter_map(|m| m.first_ts);
        let (Some(first), Some(last_first)) = (firsts.clone().min(), firsts.max()) else {
            continue;
        };
        let end = metas
            .iter()
            .filter_map(|m| m.scan.as_ref().and_then(|s| s.max_ts.or(s.last_ts)))
            .max();
        shapes
            .entry((key.0.as_path(), shape))
            .or_default()
            .push(Span {
                key,
                first,
                last_first,
                end,
            });
    }
    let mut timed = Vec::new();
    for mut spans in shapes.into_values() {
        if spans.len() < 2 {
            continue;
        }
        spans.sort_by_key(|s| (s.first, s.last_first, s.key));
        if spans.windows(2).all(|w| match w {
            [a, b] => a.last_first < b.first && a.end.is_none_or(|end| end <= b.first),
            _ => true,
        }) {
            timed.extend(spans.into_iter().map(|s| s.key.clone()));
        }
    }
    timed
}

/// Time span of a tcpdump `-C` run, see [`timed_rotations`].
struct Span<'a> {
    key: &'a (PathBuf, String),
    /// Earliest first packet of its files.
    first: i64,
    /// Latest first packet of its files.
    last_first: i64,
    /// Latest packet of its files, when the inventory read them in full.
    end: Option<i64>,
}

/// Moves `members` out of the pool into a new group when the group qualifies (at least one
/// capture and `min_len` files).
fn take_group(
    pool: &mut [Option<InventoryEntry>],
    groups: &mut Vec<ChunkGroup>,
    kind: GroupKind,
    label: String,
    members: &[(usize, Option<u64>)],
    min_len: usize,
) {
    let has_capture = members.iter().any(|&(i, _)| {
        pool.get(i)
            .and_then(Option::as_ref)
            .is_some_and(|e| e.capture().is_some())
    });
    if has_capture && members.len() >= min_len {
        let entries = take(pool, members.iter().copied());
        groups.push(ChunkGroup::new(kind, label, entries));
    }
}

fn take(
    pool: &mut [Option<InventoryEntry>],
    members: impl IntoIterator<Item = (usize, Option<u64>)>,
) -> Vec<(InventoryEntry, Option<u64>)> {
    members
        .into_iter()
        .filter_map(|(i, seq)| Some((pool.get_mut(i)?.take()?, seq)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::chunkset::inventory::{CaptureMeta, EntryKind, Fingerprint};
    use crate::source::{CaptureFormat, CaptureInfo, Compression};
    use crate::reason::ReadReason;

    fn capture_at(path: &str, first_ts: i64) -> InventoryEntry {
        let path = Path::new(path);
        InventoryEntry {
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            size: 1000,
            mtime_ns: None,
            fingerprint: Some(Fingerprint::of_bytes(path.to_string_lossy().as_bytes())),
            kind: EntryKind::Capture(Box::new(CaptureMeta {
                info: CaptureInfo {
                    format: CaptureFormat::Pcap,
                    compression: Compression::None,
                    linktypes: vec![1],
                    snaplen: Some(65535),
                },
                first_ts: Some(first_ts),
                read_error: None,
                warnings: Vec::new(),
                first_packet: Some(Fingerprint::of_bytes(b"first")),
                scan: None,
            })),
            path: path.to_path_buf(),
        }
    }

    fn capture(name: &str, first_ts: i64) -> InventoryEntry {
        capture_at(&format!("/d/{name}"), first_ts)
    }

    fn other(name: &str, kind: EntryKind) -> InventoryEntry {
        InventoryEntry {
            kind,
            fingerprint: None,
            size: 0,
            ..capture(name, 0)
        }
    }

    fn names(group: &ChunkGroup) -> Vec<&str> {
        group
            .members
            .iter()
            .map(|m| m.entry.name.as_str())
            .collect()
    }

    fn summary(grouping: &Grouping) -> Vec<(GroupKind, String, Vec<&str>)> {
        grouping
            .groups
            .iter()
            .map(|g| (g.kind, g.label.clone(), names(g)))
            .collect()
    }

    #[test]
    fn dumpcap_sorted_numerically_beyond_99999() {
        let entries = vec![
            capture("cap_100000_20240101120000.pcapng", 30),
            capture("cap_99999_20240101115900.pcapng", 20),
            capture("cap_99998_20240101115800.pcapng", 10),
            capture("cap_100001_20240101120100.pcapng", 40),
        ];
        let grouping = group_entries(entries);
        assert_eq!(
            summary(&grouping),
            vec![(
                GroupKind::Dumpcap,
                "cap".into(),
                vec![
                    "cap_99998_20240101115800.pcapng",
                    "cap_99999_20240101115900.pcapng",
                    "cap_100000_20240101120000.pcapng",
                    "cap_100001_20240101120100.pcapng",
                ]
            )]
        );
        let seqs: Vec<_> = grouping.groups[0].members.iter().map(|m| m.seq).collect();
        assert_eq!(
            seqs,
            vec![Some(99_998), Some(99_999), Some(100_000), Some(100_001)]
        );
    }

    #[test]
    fn patterns_by_priority_and_two_prefixes() {
        let entries = vec![
            capture("a_00002_20240101120000.pcapng", 2),
            capture("a_00001_20240101110000.pcapng.gz", 1),
            capture("b_00001_20240101110000.pcap", 1),
            capture("n_20240101110000_00001.pcapng", 1),
            capture("n_20240101120000_00002.pcapng", 2),
            capture("tcp.pcap2", 3),
            capture("tcp.pcap", 1),
            capture("tcp.pcap1", 2),
            capture("cap-20240101-1300.pcap", 20),
            capture("cap-20240101-1200.pcap", 10),
            capture("lonely.pcap", 5),
        ];
        let grouping = group_entries(entries);
        assert_eq!(
            summary(&grouping),
            vec![
                (
                    GroupKind::Dumpcap,
                    "a".into(),
                    vec![
                        "a_00001_20240101110000.pcapng.gz",
                        "a_00002_20240101120000.pcapng"
                    ]
                ),
                (
                    GroupKind::Dumpcap,
                    "b".into(),
                    vec!["b_00001_20240101110000.pcap"]
                ),
                (
                    GroupKind::DumpcapNameTimeNum,
                    "n".into(),
                    vec![
                        "n_20240101110000_00001.pcapng",
                        "n_20240101120000_00002.pcapng"
                    ]
                ),
                (
                    GroupKind::TcpdumpRotation,
                    "tcp.pcap".into(),
                    vec!["tcp.pcap", "tcp.pcap1", "tcp.pcap2"]
                ),
                (
                    GroupKind::CommonPrefix,
                    "cap".into(),
                    vec!["cap-20240101-1200.pcap", "cap-20240101-1300.pcap"]
                ),
                (
                    GroupKind::CommonPrefix,
                    "lonely".into(),
                    vec!["lonely.pcap"]
                ),
            ]
        );
        assert_eq!(grouping.ungrouped, vec![]);
    }

    #[test]
    fn unrelated_names_form_a_folder_group_ordered_by_time() {
        let entries = vec![
            capture("zeta.pcap", 1),
            capture("alpha.pcapng", 3),
            capture("mid.cap", 2),
            other("README.txt", EntryKind::Unrecognized),
        ];
        let grouping = group_entries(entries);
        assert_eq!(
            summary(&grouping),
            vec![(
                GroupKind::Folder,
                "/d".into(),
                vec!["zeta.pcap", "mid.cap", "alpha.pcapng"]
            )]
        );
        assert_eq!(grouping.ungrouped.len(), 1);
        assert_eq!(grouping.ungrouped[0].name, "README.txt");
    }

    #[test]
    fn single_file_is_its_own_group() {
        let grouping = group_entries(vec![capture("20240101.pcap", 1)]);
        assert_eq!(
            summary(&grouping),
            vec![(
                GroupKind::CommonPrefix,
                "20240101.pcap".into(),
                vec!["20240101.pcap"]
            )]
        );
    }

    #[test]
    fn empty_last_chunk_joins_its_set() {
        let entries = vec![
            capture("cap_00001_20240101110000.pcapng", 1),
            capture("cap_00002_20240101120000.pcapng", 2),
            other("cap_00003_20240101130000.pcapng", EntryKind::Empty),
            other("junk_00001_20240101130000.pcapng", EntryKind::TooShort),
        ];
        let grouping = group_entries(entries);
        assert_eq!(grouping.groups.len(), 1);
        let g = &grouping.groups[0];
        assert_eq!(g.members[2].status, MemberStatus::Skipped);
        assert_eq!(g.active().count(), 2);
        // A pattern set made only of non-captures is not a group.
        assert_eq!(grouping.ungrouped.len(), 1);
        assert_eq!(
            grouping.ungrouped[0].name,
            "junk_00001_20240101130000.pcapng"
        );
    }

    #[test]
    fn tcpdump_needs_two_files_and_groups_per_directory() {
        let entries = vec![
            capture_at("/x/cap.pcap", 1),
            capture_at("/x/cap.pcap1", 2),
            capture_at("/y/cap.pcap", 3),
        ];
        let grouping = group_entries(entries);
        assert_eq!(
            summary(&grouping),
            vec![
                (
                    GroupKind::TcpdumpRotation,
                    "cap.pcap".into(),
                    vec!["cap.pcap", "cap.pcap1"]
                ),
                (GroupKind::CommonPrefix, "cap".into(), vec!["cap.pcap"]),
            ]
        );
    }

    #[test]
    fn tcpdump_time_and_size_rotation_is_one_set() {
        // tcpdump -G 60 -C 1 -w 'cap-%H%M.pcap': each period numbers its own -C files; a period
        // short enough has a single file.
        let entries = vec![
            capture("cap-1201.pcap1", 70),
            capture("cap-1200.pcap", 10),
            capture("cap-1202.pcap", 130),
            capture("cap-1200.pcap2", 30),
            capture("cap-1201.pcap", 60),
            capture("cap-1200.pcap1", 20),
            capture("cap-1200.pcap10", 40),
            // Being written: not a capture yet.
            other("cap-1202.pcap1", EntryKind::Empty),
        ];
        let grouping = group_entries(entries);
        assert_eq!(
            summary(&grouping),
            vec![(
                GroupKind::CommonPrefix,
                "cap".into(),
                vec![
                    "cap-1200.pcap",
                    "cap-1200.pcap1",
                    "cap-1200.pcap2",
                    "cap-1200.pcap10",
                    "cap-1201.pcap",
                    "cap-1201.pcap1",
                    "cap-1202.pcap",
                ]
            )]
        );
        assert!(grouping.groups[0].members.iter().all(|m| m.seq.is_none()));
        assert_eq!(
            grouping
                .ungrouped
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["cap-1202.pcap1"]
        );
    }

    #[test]
    fn tcpdump_runs_of_the_same_moment_stay_separate_sets() {
        // Two interfaces, one -C run each: their files interleave in time.
        let entries = vec![
            capture("eth0.pcap", 10),
            capture("eth0.pcap1", 30),
            capture("eth1.pcap", 11),
            capture("eth1.pcap1", 31),
            // Same shape in another directory: never joined across directories.
            capture_at("/e/cap-1200.pcap", 1),
            capture_at("/e/cap-1200.pcap1", 2),
            capture_at("/f/cap-1201.pcap", 3),
            capture_at("/f/cap-1201.pcap1", 4),
        ];
        let grouping = group_entries(entries);
        assert_eq!(
            summary(&grouping),
            vec![
                (
                    GroupKind::TcpdumpRotation,
                    "cap-1200.pcap".into(),
                    vec!["cap-1200.pcap", "cap-1200.pcap1"]
                ),
                (
                    GroupKind::TcpdumpRotation,
                    "cap-1201.pcap".into(),
                    vec!["cap-1201.pcap", "cap-1201.pcap1"]
                ),
                (
                    GroupKind::TcpdumpRotation,
                    "eth0.pcap".into(),
                    vec!["eth0.pcap", "eth0.pcap1"]
                ),
                (
                    GroupKind::TcpdumpRotation,
                    "eth1.pcap".into(),
                    vec!["eth1.pcap", "eth1.pcap1"]
                ),
            ]
        );
        // A period whose first packet equals the last one of the previous period: not ordered,
        // kept apart.
        let grouping = group_entries(vec![
            capture("cap-1200.pcap", 1),
            capture("cap-1200.pcap1", 5),
            capture("cap-1201.pcap", 5),
            capture("cap-1201.pcap1", 6),
        ]);
        assert_eq!(grouping.groups.len(), 2);
        assert!(
            grouping
                .groups
                .iter()
                .all(|g| g.kind == GroupKind::TcpdumpRotation)
        );
    }

    /// Capture read in full by the inventory (`full_scan`): first and last packets known.
    fn scanned(name: &str, first_ts: i64, last_ts: i64) -> InventoryEntry {
        let mut e = capture(name, first_ts);
        if let EntryKind::Capture(meta) = &mut e.kind {
            meta.scan = Some(crate::chunkset::ChunkStats {
                packets: 2,
                first_ts: Some(first_ts),
                last_ts: Some(last_ts),
                min_ts: Some(first_ts),
                max_ts: Some(last_ts),
                complete: true,
                ..crate::chunkset::ChunkStats::default()
            });
        }
        e
    }

    #[test]
    fn a_run_that_starts_before_the_end_of_another_is_not_its_next_period() {
        // eth0 rotates fast; eth1, silent until after the first packet of the last file of eth0,
        // starts while that file still runs.
        let kinds = |g: &Grouping| -> Vec<(GroupKind, String)> {
            g.groups.iter().map(|g| (g.kind, g.label.clone())).collect()
        };
        let separate = vec![
            (GroupKind::TcpdumpRotation, "eth0.pcap".to_owned()),
            (GroupKind::TcpdumpRotation, "eth1.pcap".to_owned()),
        ];
        let full = group_entries(vec![
            scanned("eth0.pcap", 10, 19),
            scanned("eth0.pcap1", 20, 60),
            scanned("eth1.pcap", 30, 70),
            scanned("eth1.pcap1", 71, 80),
        ]);
        assert_eq!(kinds(&full), separate);
        // Ending exactly at the first packet of the next run still follows it.
        let touching = group_entries(vec![
            scanned("cap-1200.pcap", 10, 19),
            scanned("cap-1200.pcap1", 20, 30),
            scanned("cap-1201.pcap", 30, 40),
            scanned("cap-1201.pcap1", 41, 50),
        ]);
        assert_eq!(
            kinds(&touching),
            vec![(GroupKind::CommonPrefix, "cap".into())]
        );
        // First packets only (import, folder watch): the end of eth0.pcap1 is unknown, the runs
        // are taken for two periods (documented limit).
        let probed = group_entries(vec![
            capture("eth0.pcap", 10),
            capture("eth0.pcap1", 20),
            capture("eth1.pcap", 30),
            capture("eth1.pcap1", 71),
        ]);
        assert_eq!(
            kinds(&probed),
            vec![(GroupKind::CommonPrefix, "eth".into())]
        );
    }

    #[test]
    fn a_watched_time_and_size_rotation_gives_one_set_per_pass() {
        // tcpdump -G -C written while a folder watch lists it: each pass groups only the files
        // closed since the previous one, whatever the number of periods they cover.
        let passes = [
            vec![capture("cap-1200.pcap", 10), capture("cap-1200.pcap1", 20)],
            vec![
                capture("cap-1200.pcap2", 30),
                capture("cap-1201.pcap", 60),
                capture("cap-1201.pcap1", 70),
            ],
            vec![capture("cap-1201.pcap2", 80)],
            vec![capture("cap-1202.pcap", 120)],
        ];
        let mut order = Vec::new();
        for (i, files) in passes.into_iter().enumerate() {
            let grouping = group_entries(files);
            assert_eq!(grouping.groups.len(), 1, "pass {i}: {:#?}", grouping.groups);
            assert_eq!(grouping.ungrouped, [], "pass {i}");
            let group = &grouping.groups[0];
            order.extend(group.members.iter().map(|m| m.entry.first_ts()));
        }
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
        assert_eq!(order.len(), 7);
    }

    #[test]
    fn duplicates_are_marked_after_the_first() {
        let a = capture("cap_00001_20240101110000.pcapng", 1);
        let mut copy = a.clone();
        copy.path = "/d/sub/cap_00001_20240101110000.pcapng".into();
        let b = capture("cap_00002_20240101120000.pcapng", 2);
        let grouping = group_entries(vec![b, copy, a]);
        let g = &grouping.groups[0];
        assert_eq!(g.members[0].status, MemberStatus::Active);
        assert_eq!(
            g.members[0].entry.path,
            Path::new("/d/cap_00001_20240101110000.pcapng")
        );
        assert_eq!(g.members[1].status, MemberStatus::Duplicate { of: 0 });
        assert_eq!(g.members[2].status, MemberStatus::Active);
        assert_eq!(g.total_bytes(), 2000);
    }

    #[test]
    fn files_without_packets_are_not_duplicates() {
        let mut a = capture("cap_00001_20240101110000.pcapng", 1);
        if let EntryKind::Capture(meta) = &mut a.kind {
            meta.first_ts = None;
        }
        let mut b = a.clone();
        b.name = "cap_00002_20240101110000.pcapng".into();
        b.path = "/d/cap_00002_20240101110000.pcapng".into();
        let grouping = group_entries(vec![a, b]);
        let statuses: Vec<_> = grouping.groups[0]
            .members
            .iter()
            .map(|m| m.status)
            .collect();
        assert_eq!(statuses, vec![MemberStatus::Active, MemberStatus::Active]);
    }

    #[test]
    fn gzip_copy_next_to_its_original_is_a_duplicate() {
        let plain = capture("cap.pcap", 1);
        let mut gz = capture("cap.pcap.gz", 1);
        if let EntryKind::Capture(meta) = &mut gz.kind {
            meta.info.compression = Compression::Gzip;
        }
        let mut other_dir = gz.clone();
        other_dir.path = "/elsewhere/cap.pcap.gz".into();
        other_dir.fingerprint = Some(Fingerprint::of_bytes(b"other"));
        let mut later = gz.clone();
        later.name = "cap.pcap1.gz".into();
        later.path = "/d/cap.pcap1.gz".into();
        if let EntryKind::Capture(meta) = &mut later.kind {
            meta.first_ts = Some(2);
        }
        let group = ChunkGroup::new(
            GroupKind::Folder,
            "d".into(),
            vec![(gz, None), (plain, None), (other_dir, None), (later, None)],
        );
        let statuses: Vec<_> = group
            .members
            .iter()
            .map(|m| (m.entry.path.to_str().unwrap(), m.status))
            .collect();
        assert_eq!(
            statuses,
            vec![
                ("/d/cap.pcap", MemberStatus::Active),
                ("/d/cap.pcap.gz", MemberStatus::Duplicate { of: 0 }),
                ("/elsewhere/cap.pcap.gz", MemberStatus::Active),
                ("/d/cap.pcap1.gz", MemberStatus::Active),
            ]
        );
    }

    #[test]
    fn zstd_and_lz4_copies_are_duplicates_even_without_a_plain_original() {
        let compressed = |name: &str| {
            let mut entry = capture(name, 1);
            if let EntryKind::Capture(meta) = &mut entry.kind {
                meta.info.compression = Compression::Gzip;
            }
            entry
        };
        let group = ChunkGroup::new(
            GroupKind::Folder,
            "d".into(),
            vec![
                (compressed("cap.pcap.zst"), None),
                (compressed("cap.pcap.lz4"), None),
                (compressed("cap.pcap.GZ"), None),
                (compressed("other.pcap.zst"), None),
            ],
        );
        let statuses: Vec<_> = group
            .members
            .iter()
            .map(|m| (m.entry.name.as_str(), m.status))
            .collect();
        assert_eq!(
            statuses,
            vec![
                ("cap.pcap.GZ", MemberStatus::Active),
                ("cap.pcap.lz4", MemberStatus::Duplicate { of: 0 }),
                ("cap.pcap.zst", MemberStatus::Duplicate { of: 0 }),
                ("other.pcap.zst", MemberStatus::Active),
            ]
        );
    }

    #[test]
    fn merge_orders_by_time() {
        let grouping = group_entries(vec![
            capture("a_00001_20240101110000.pcapng", 5),
            capture("a_00002_20240101120000.pcapng", 15),
            capture("b_00001_20240101110000.pcapng", 10),
        ]);
        let merged = ChunkGroup::merge(grouping.groups);
        assert_eq!(merged.kind, GroupKind::Merged);
        assert_eq!(merged.label, "a + b");
        assert_eq!(
            names(&merged),
            vec![
                "a_00001_20240101110000.pcapng",
                "b_00001_20240101110000.pcapng",
                "a_00002_20240101120000.pcapng"
            ]
        );
    }

    #[test]
    fn static_anomalies() {
        let mut ethernet = capture("cap_00001_20240101110000.pcapng", 1);
        let mut wifi = capture("cap_00002_20240101120000.pcapng", 2);
        if let EntryKind::Capture(meta) = &mut wifi.kind {
            meta.info.linktypes = vec![127];
            meta.info.snaplen = Some(256);
        }
        if let EntryKind::Capture(meta) = &mut ethernet.kind {
            meta.read_error = Some(ReadReason::PacketBlockTooShort);
        }
        let entries = vec![
            ethernet,
            wifi,
            capture("cap_00005_20240101130000.pcapng", 5),
            capture("cap_00005_20240101140000.pcapng", 6),
            other("cap_00006_20240101150000.pcapng", EntryKind::TooShort),
        ];
        let grouping = group_entries(entries);
        let kinds: Vec<_> = grouping.groups[0]
            .anomalies(&ContinuityConfig::default())
            .into_iter()
            .map(|a| (a.chunk, a.kind))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (
                    Some(1),
                    AnomalyKind::LinktypeChange {
                        previous: vec![1],
                        current: vec![127]
                    }
                ),
                (
                    Some(1),
                    AnomalyKind::SnaplenChange {
                        previous: Some(65535),
                        current: Some(256)
                    }
                ),
                (
                    Some(2),
                    AnomalyKind::LinktypeChange {
                        previous: vec![127],
                        current: vec![1]
                    }
                ),
                (
                    Some(2),
                    AnomalyKind::SnaplenChange {
                        previous: Some(256),
                        current: Some(65535)
                    }
                ),
                (
                    Some(4),
                    AnomalyKind::UnreadableChunk {
                        reason: ReadReason::FileTooShort,
                        last: true
                    }
                ),
                (Some(2), AnomalyKind::MissingSequence { first: 3, last: 4 }),
                (Some(3), AnomalyKind::SequenceReused { seq: 5 }),
                (
                    Some(0),
                    AnomalyKind::ReadError {
                        reason: ReadReason::PacketBlockTooShort
                    }
                ),
            ]
        );
    }
}
