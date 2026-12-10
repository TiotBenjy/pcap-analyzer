//! Classification of extracted objects (`netsift_analyze::dissect::documents`, ADR-039,
//! ADR-049): a sniffed type, a file name and the bytes of a blob ([`netsift_fuzz::document_case`]),
//! read as a slice or as a sparse blob (head, hole of zeros, tail) so that the offsets of a ZIP
//! end record or of an OLE directory can point far into a large file. Checks that the reads stay
//! bounded and within the blob, and that the outcome is consistent and deterministic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use netsift_analyze::dissect::documents::{
    Category, DIRECTORY_BYTES, HEAD_BYTES, OLE_DIRECTORY_BYTES, Source, TAIL_BYTES, classify,
    file_name,
};
use netsift_fuzz::{DocumentCase, document_case};

/// Most reads of one classification: head, end record and directory of a ZIP archive, or OLE
/// header and directory sector, or the text probe.
const MAX_READS: usize = 3;

/// The bytes of a case as a blob: head, hole of zeros, tail (no hole: the data as is). Counts
/// and checks the reads.
struct Blob<'a> {
    head: &'a [u8],
    hole: u64,
    tail: &'a [u8],
    reads: usize,
    read_bytes: usize,
}

impl<'a> Blob<'a> {
    fn new(case: &DocumentCase<'a>) -> Self {
        let (head, hole, tail) = match case.sparse {
            Some(s) => {
                let at = usize::from(s.head).min(case.data.len());
                let (head, tail) = case.data.split_at(at);
                (head, u64::from(s.hole), tail)
            }
            None => (case.data, 0, &[][..]),
        };
        Self {
            head,
            hole,
            tail,
            reads: 0,
            read_bytes: 0,
        }
    }
}

impl Source for Blob<'_> {
    fn len(&self) -> u64 {
        self.head.len() as u64 + self.hole + self.tail.len() as u64
    }

    fn read_at(&mut self, offset: u64, max: usize) -> Vec<u8> {
        // Every read is bounded by a constant of the module, never by a field of the content.
        assert!(
            max <= DIRECTORY_BYTES.max(TAIL_BYTES).max(HEAD_BYTES),
            "read of {max} bytes"
        );
        self.reads += 1;
        let end = offset.saturating_add(max as u64).min(self.len());
        let mut out = Vec::new();
        let (head, tail_start) = (self.head.len() as u64, self.head.len() as u64 + self.hole);
        let mut at = offset;
        while at < end {
            if at < head {
                let stop = end.min(head);
                out.extend_from_slice(&self.head[at as usize..stop as usize]);
                at = stop;
            } else if at < tail_start {
                let stop = end.min(tail_start);
                out.resize(out.len() + (stop - at) as usize, 0);
                at = stop;
            } else {
                out.extend_from_slice(
                    &self.tail[(at - tail_start) as usize..(end - tail_start) as usize],
                );
                at = end;
            }
        }
        assert_eq!(out.len() as u64, end.saturating_sub(offset));
        self.read_bytes += out.len();
        out
    }
}

fuzz_target!(|data: &[u8]| {
    let Some(case) = document_case(data) else {
        return;
    };
    let name = case.name.as_deref();
    if let Some(n) = name {
        // The last segment of a path or URL: a part of it, without separator, query nor fragment.
        let last = file_name(n);
        assert!(n.contains(last));
        assert!(!last.contains(['/', '\\', '?', '#']));
    }
    let outcome = if case.unreadable {
        classify(case.mime, name, None)
    } else {
        let mut blob = Blob::new(&case);
        let c = classify(case.mime, name, Some(&mut blob));
        assert!(blob.reads <= MAX_READS, "{} reads", blob.reads);
        let bound = HEAD_BYTES + TAIL_BYTES + DIRECTORY_BYTES + OLE_DIRECTORY_BYTES;
        assert!(blob.read_bytes <= bound, "{} bytes read", blob.read_bytes);
        // Deterministic: a second reading of the same blob gives the same outcome.
        let mut again = Blob::new(&case);
        assert_eq!(classify(case.mime, name, Some(&mut again)), c);
        // Without a hole, the blob is the data: the slice reader agrees.
        if case.sparse.is_none_or(|s| s.hole == 0) {
            let mut slice: &[u8] = case.data;
            assert_eq!(classify(case.mime, name, Some(&mut slice)), c);
        }
        c
    };
    assert!(!outcome.format.is_empty() && outcome.format.len() <= 8);
    assert_eq!(
        Category::parse(outcome.category.as_str()),
        Some(outcome.category)
    );
    // A mismatch needs a name, and an image is told by its type alone.
    if name.is_none() {
        assert!(!outcome.mismatch);
    }
    if case.mime.starts_with("image/") {
        assert_eq!(outcome.category, Category::Image);
    }
});
