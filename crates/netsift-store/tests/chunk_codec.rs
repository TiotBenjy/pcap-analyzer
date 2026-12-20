//! Codec of the chunks (migration 3400): stored as detected, and filled for the sessions imported
//! before it from what they recorded (compressed flag and file name).

use netsift_store::query::chunks_page;
use netsift_store::{
    ChunkCodec, ChunkFormat, ChunkRow, ChunkStatus, OpenMode, PageRequest, Session, StoreRecord,
    StoreWriter, WriterConfig,
};

fn chunk(id: u32, path: &str, format: Option<ChunkFormat>, codec: Option<ChunkCodec>) -> ChunkRow {
    ChunkRow {
        id,
        seq: Some(i64::from(id)),
        path: path.to_owned(),
        format,
        compressed: codec.is_some_and(|c| c != ChunkCodec::None),
        codec,
        linktypes: vec![1],
        snaplen: None,
        first_ts: None,
        last_ts: None,
        packets: 0,
        bytes: 0,
        file_size: 100,
        mtime_ns: None,
        head_hash: None,
        status: ChunkStatus::Ok,
    }
}

fn codecs(session: &Session) -> Vec<Option<ChunkCodec>> {
    chunks_page(session.conn(), &PageRequest::first(100))
        .unwrap()
        .items
        .into_iter()
        .map(|c| c.codec)
        .collect()
}

const PCAPNG: Option<ChunkFormat> = Some(ChunkFormat::PcapNg);

#[test]
fn codecs_are_stored_then_filled_for_older_sessions() {
    let tmp = tempfile::tempdir().unwrap();
    let rows = [
        chunk(0, "/c/a.pcapng", PCAPNG, Some(ChunkCodec::None)),
        // Detected from the content: the name does not say it.
        chunk(1, "/c/b.pcapng", PCAPNG, Some(ChunkCodec::Zstd)),
        chunk(2, "/c/c.pcapng.GZ", PCAPNG, Some(ChunkCodec::Gzip)),
        chunk(3, "/c/d.pcap.lz4", PCAPNG, Some(ChunkCodec::Lz4)),
        chunk(4, "/c/e.pcap.zst", PCAPNG, Some(ChunkCodec::Zstd)),
        // Not recognized as a capture.
        chunk(5, "/c/notes.txt", None, None),
    ];
    let session = Session::open(tmp.path(), OpenMode::Import).unwrap();
    let writer = StoreWriter::spawn(session, WriterConfig::default()).unwrap();
    for row in &rows {
        writer.send(StoreRecord::Chunk(row.clone())).unwrap();
    }
    writer.finish().unwrap();
    let session = Session::open(tmp.path(), OpenMode::ReadOnly).unwrap();
    let stored: Vec<_> = rows.iter().map(|r| r.codec).collect();
    assert_eq!(codecs(&session), stored);
    drop(session);

    // The same session as a build before migration 3400 left it.
    let session = Session::open(tmp.path(), OpenMode::ReadWrite).unwrap();
    session
        .conn()
        .execute_batch(
            "ALTER TABLE chunks DROP COLUMN codec; \
             DELETE FROM schema_migrations WHERE version = 3400;",
        )
        .unwrap();
    drop(session);
    let session = Session::open(tmp.path(), OpenMode::ReadWrite).unwrap();
    assert_eq!(
        codecs(&session),
        [
            Some(ChunkCodec::None),
            // Compressed, but the name has no known suffix: unknown.
            None,
            Some(ChunkCodec::Gzip),
            Some(ChunkCodec::Lz4),
            Some(ChunkCodec::Zstd),
            None,
        ]
    );
}
