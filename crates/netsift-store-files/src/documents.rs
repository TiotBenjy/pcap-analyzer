//! Format and category of an extracted object (task P5.11, ADR-039): the pure classification of
//! `netsift_dissect::documents` (fuzzed on its own, ADR-049), re-exported under its former path,
//! and [`FileSource`], the bounded reads of a blob file that it classifies.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{Read, Seek, SeekFrom};

pub use netsift_dissect::documents::{
    Category, Classification, DIRECTORY_BYTES, HEAD_BYTES, OLE_DIRECTORY_BYTES, Source, TAIL_BYTES,
    classify, file_name,
};

/// A blob file, read with bounded `read_at` calls.
pub struct FileSource {
    file: std::fs::File,
    len: u64,
}

impl FileSource {
    pub fn open(path: &std::path::Path) -> std::io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl Source for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, max: usize) -> Vec<u8> {
        if offset >= self.len || self.file.seek(SeekFrom::Start(offset)).is_err() {
            return Vec::new();
        }
        let want = u64::try_from(max)
            .unwrap_or(u64::MAX)
            .min(self.len.saturating_sub(offset));
        let mut out = Vec::with_capacity(usize::try_from(want).unwrap_or(0));
        if (&mut self.file).take(want).read_to_end(&mut out).is_err() {
            return Vec::new();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use netsift_fixtures::documents as fx;

    use super::*;

    #[test]
    fn file_source_reads_bounded_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blob");
        std::fs::write(&path, fx::docx("x")).unwrap();
        let mut src = FileSource::open(&path).unwrap();
        assert_eq!(src.read_at(0, 4), b"PK\x03\x04");
        assert_eq!(src.read_at(src.len(), 4), Vec::<u8>::new());
        assert_eq!(src.read_at(u64::MAX, 4), Vec::<u8>::new());
        let c = classify("application/zip", Some("x"), Some(&mut src));
        assert_eq!(c.format, "docx");
    }

    /// The file and the bytes in memory give the same classification (the store reads files, the
    /// fuzz target and the tests of `netsift_dissect::documents` read slices).
    #[test]
    fn file_and_slice_agree() {
        let dir = tempfile::tempdir().unwrap();
        let samples: [(&str, &str, Vec<u8>); 6] = [
            ("application/zip", "a.docx", fx::docm("x")),
            ("application/zip", "a.zip", fx::apk()),
            ("application/x-ole-storage", "update.doc", fx::msi()),
            (
                "application/vnd.microsoft.portable-executable",
                "a.pdf",
                fx::pe(true),
            ),
            ("application/octet-stream", "ledger.csv", fx::CSV.to_vec()),
            ("application/octet-stream", "a.exe", fx::odt("x")),
        ];
        for (i, (mime, name, data)) in samples.iter().enumerate() {
            let path = dir.path().join(format!("blob{i}"));
            std::fs::write(&path, data).unwrap();
            let mut file = FileSource::open(&path).unwrap();
            let mut slice: &[u8] = data;
            assert_eq!(
                classify(mime, Some(name), Some(&mut file)),
                classify(mime, Some(name), Some(&mut slice)),
                "{name}"
            );
        }
    }
}
