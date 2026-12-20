use super::*;
use crate::session::{OpenMode, Session};

fn session() -> (tempfile::TempDir, Session) {
    let dir = tempfile::tempdir().unwrap();
    let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
    (dir, session)
}

/// `(flow_id, seq, response time, sha, mime, size, host, uri)`.
type Tx = (
    i64,
    i64,
    i64,
    Option<&'static str>,
    Option<&'static str>,
    i64,
    &'static str,
    &'static str,
);

const SHA_A: &str = "aa00000000000000000000000000000000000000000000000000000000000000";
const SHA_B: &str = "bb00000000000000000000000000000000000000000000000000000000000000";
const SHA_S: &str = "cc00000000000000000000000000000000000000000000000000000000000000";

fn transactions() -> Vec<Tx> {
    vec![
        (
            7,
            0,
            300,
            Some(SHA_A),
            Some("image/png"),
            1000,
            "cdn.test",
            "/a.png",
        ),
        (
            3,
            1,
            100,
            Some(SHA_A),
            Some("image/png"),
            1000,
            "www.test",
            "/logo.png",
        ),
        (
            3,
            0,
            100,
            Some(SHA_B),
            Some("image/jpeg"),
            5000,
            "www.test",
            "/photo.jpg",
        ),
        (
            9,
            0,
            50,
            Some(SHA_S),
            Some("image/svg+xml"),
            400,
            "www.test",
            "/icon.svg",
        ),
        (9, 1, 60, None, Some("text/html"), 20, "www.test", "/"),
        (
            5,
            0,
            100,
            Some(SHA_A),
            Some("image/png"),
            1000,
            "cdn.test",
            "/a.png?v=2",
        ),
    ]
}

fn insert(conn: &Connection, txs: &[Tx]) {
    for (flow, seq, ts, sha, mime, size, host, uri) in txs {
        conn.execute(
            "INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, \
             server_port, ts, end_ts, method, method_group, uri, host, status, status_key, \
             status_class, content_type, resp_ts, resp_body_len, resp_body_state, \
             resp_mime_magic, resp_sha256) \
             VALUES (?1, ?2, '10.0.0.1', 40000, '10.0.0.2', 80, ?3 - 1, ?3, 'GET', 'GET', ?4, \
             ?5, 200, 200, '2xx', 'image/x-test', ?3, ?6, 'complete', ?7, ?8)",
            params![flow, seq, ts, uri, host, size, mime, sha],
        )
        .unwrap();
    }
}

fn dump(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare(
            "SELECT id || ' ' || sha256 || ' ' || mime || ' ' || size || ' x' || occurrences || \
             ' ' || first_ts || '-' || last_ts || ' ' || flow_id || '/' || seq || ' ' || host || \
             uri || ' ' || thumb FROM objects ORDER BY id",
        )
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn one_row_per_digest_whatever_the_arrival_order() {
    let (_d1, s1) = session();
    insert(s1.conn(), &transactions());
    finalize(s1.conn()).unwrap();
    let expected = dump(s1.conn());
    assert_eq!(
        expected,
        vec![
            format!("1 {SHA_S} image/svg+xml 400 x1 50-50 9/0 www.test/icon.svg none"),
            format!("2 {SHA_B} image/jpeg 5000 x1 100-100 3/0 www.test/photo.jpg pending"),
            // First appearance: smallest (time, flow, seq) among three occurrences.
            format!("3 {SHA_A} image/png 1000 x3 100-300 3/1 www.test/logo.png pending"),
        ]
    );
    let (_d2, s2) = session();
    let mut reversed = transactions();
    reversed.reverse();
    insert(s2.conn(), &reversed);
    finalize(s2.conn()).unwrap();
    assert_eq!(dump(s2.conn()), expected);
}

#[test]
fn a_replay_keeps_the_thumbnails() {
    let (_d, mut s) = session();
    insert(s.conn(), &transactions());
    finalize(s.conn()).unwrap();
    let pending = pending_thumbs(s.conn(), 0, 10).unwrap();
    assert_eq!(
        pending
            .iter()
            .map(|p| p.sha256.as_str())
            .collect::<Vec<_>>(),
        vec![SHA_B, SHA_A]
    );
    assert_eq!(count_pending_thumbs(s.conn()).unwrap(), 2);
    // Batches by keyset.
    let first = pending_thumbs(s.conn(), 0, 1).unwrap();
    assert_eq!(first.len(), 1);
    let next = pending_thumbs(s.conn(), first[0].id, 1).unwrap();
    assert_eq!(next[0].sha256, SHA_A);
    set_thumbs(
        s.conn_mut(),
        &[ThumbUpdate {
            sha256: SHA_A.to_owned(),
            state: thumb::READY,
            width: Some(16),
            height: Some(8),
        }],
    )
    .unwrap();
    finalize(s.conn()).unwrap();
    let a = object(s.conn(), SHA_A).unwrap().unwrap();
    assert_eq!(
        (a.thumb.as_str(), a.width, a.height),
        ("ready", Some(16), Some(8))
    );
    assert_eq!(a.occurrences, 3);
    assert_eq!(pending_thumbs(s.conn(), 0, 10).unwrap().len(), 1);
    assert!(object(s.conn(), "missing").unwrap().is_none());
}

#[test]
fn pages_filters_and_stats() {
    let (_d, s) = session();
    let conn = s.conn();
    insert(conn, &transactions());
    finalize(conn).unwrap();
    let all = ObjectFilter::default();
    let page = objects_page(conn, &all, ObjectSort::Size, true, &PageRequest::first(2)).unwrap();
    assert_eq!(
        page.items.iter().map(|o| o.size).collect::<Vec<_>>(),
        vec![5000, 1000]
    );
    let next = PageRequest {
        limit: 2,
        cursor: page.next_cursor.clone(),
    };
    let rest = objects_page(conn, &all, ObjectSort::Size, true, &next).unwrap();
    assert_eq!(rest.items.len(), 1);
    assert!(rest.next_cursor.is_none());
    let time = objects_page(conn, &all, ObjectSort::Time, false, &PageRequest::first(10)).unwrap();
    assert_eq!(time.items[0].mime, "image/svg+xml");

    let count = |f: ObjectFilter| count_objects(conn, &f).unwrap();
    assert_eq!(count(all.clone()), 3);
    let png = ObjectFilter {
        mime: Some("image/png".to_owned()),
        ..ObjectFilter::default()
    };
    assert_eq!(count(png), 1);
    let host = ObjectFilter {
        host: Some("www.test".to_owned()),
        ..ObjectFilter::default()
    };
    assert_eq!(count(host), 3);
    let q = ObjectFilter {
        q: Some("PHOTO".to_owned()),
        ..ObjectFilter::default()
    };
    assert_eq!(count(q), 1, "case-insensitive");
    let wildcard = ObjectFilter {
        q: Some("%".to_owned()),
        ..ObjectFilter::default()
    };
    assert_eq!(count(wildcard), 0, "LIKE wildcards are literal");
    let sizes = ObjectFilter {
        min_size: Some(500),
        max_size: Some(1000),
        ..ObjectFilter::default()
    };
    assert_eq!(count(sizes), 1);

    let st = stats(conn, ObjectKind::Images, 10, None).unwrap();
    assert_eq!((st.count, st.bytes, st.occurrences), (3, 6400, 5));
    assert_eq!(st.types.len(), 3);
    assert_eq!(st.hosts, vec![("www.test".to_owned(), 3)]);
    // The view counted by the overview.
    let pictures: i64 = conn
        .query_row("SELECT count(*) FROM pictures", [], |r| r.get(0))
        .unwrap();
    assert_eq!(pictures, 3);
}

// ------------------------------------------------------------------------------------------
// Documents (P5.11)
// ------------------------------------------------------------------------------------------

/// A 64-hex digest made of `c` (the blobs of these tests are named, not hashed).
fn digest(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

/// Writes `data` as the blob `sha` of the session.
fn blob(s: &Session, sha: &str, data: &[u8]) {
    let path = s.blob_path(sha).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, data).unwrap();
}

/// An HTTP response body `sha` (sniffed as `mime`) of `uri` at `ts`, stored as a blob.
fn http_doc(s: &Session, flow: i64, ts: i64, uri: &str, mime: &str, sha: &str, data: &[u8]) {
    s.conn()
        .execute(
            "INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, \
             server_port, ts, end_ts, method, method_group, uri, host, status, status_key, \
             status_class, content_type, resp_ts, resp_body_len, resp_body_state, \
             resp_mime_magic, resp_sha256) \
             VALUES (?1, 0, '10.0.0.1', 40000, '10.0.0.2', 80, ?2, ?2, 'GET', 'GET', ?3, \
             'files.test', 200, 200, '2xx', 'application/octet-stream', ?2, ?4, 'complete', ?5, ?6)",
            params![flow, ts, uri, data.len(), mime, sha],
        )
        .unwrap();
    blob(s, sha, data);
}

/// An FTP download of `path` (sniffed as `mime`) at `ts`, stored as a blob.
fn ftp_doc(s: &Session, flow: i64, ts: i64, path: &str, mime: &str, sha: &str, data: &[u8]) {
    s.conn()
        .execute_batch(&format!(
            "INSERT INTO ftp_sessions (flow_id, client_ip, client_port, server_ip, server_port, \
             first_ts, last_ts) VALUES ({flow}, '10.0.0.3', 40001, '10.0.0.4', 21, {ts}, {ts}); \
             INSERT INTO ftp_transfers (flow_id, seq, ts, command, path, direction, bytes, \
             sha256, mime) VALUES ({flow}, 0, {ts}, 'RETR', '{path}', 'download', {}, '{sha}', \
             '{mime}');",
            data.len()
        ))
        .unwrap();
    blob(s, sha, data);
}

/// A session with an image and documents of every kind, two of them misleading.
fn documents_session() -> (tempfile::TempDir, Session) {
    use netsift_fixtures::documents as fx;
    let (dir, s) = session();
    let png = netsift_fixtures::images::png(8, 8, 0);
    http_doc(&s, 1, 100, "/logo.png", "image/png", &digest('1'), &png);
    http_doc(
        &s,
        2,
        200,
        "/docs/report.pdf?v=2",
        "application/pdf",
        &digest('2'),
        &fx::pdf("r"),
    );
    http_doc(
        &s,
        3,
        300,
        "/docs/notes.docx",
        "application/zip",
        &digest('3'),
        &fx::docx("n"),
    );
    http_doc(
        &s,
        4,
        400,
        "/mail/invoice.pdf",
        "application/vnd.microsoft.portable-executable",
        &digest('4'),
        &fx::pe(false),
    );
    http_doc(
        &s,
        5,
        500,
        "/pub/a.zip",
        "application/zip",
        &digest('5'),
        &fx::plain_zip(),
    );
    ftp_doc(
        &s,
        6,
        600,
        "shared/update.doc",
        "application/x-ole-storage",
        &digest('6'),
        &fx::msi(),
    );
    ftp_doc(
        &s,
        7,
        700,
        "exports/ledger.csv",
        "application/octet-stream",
        &digest('7'),
        fx::CSV,
    );
    // A blob missing on disk: classified from its type and name only.
    http_doc(
        &s,
        8,
        800,
        "/tools/viewer.jar",
        "application/zip",
        &digest('8'),
        b"",
    );
    std::fs::remove_file(s.blob_path(&digest('8')).unwrap()).unwrap();
    finalize(s.conn()).unwrap();
    (dir, s)
}

#[test]
fn objects_are_classified_from_their_blob() {
    let (_d, s) = documents_session();
    let rows: Vec<String> = s
        .conn()
        .prepare(
            "SELECT substr(sha256, 1, 1) || ' ' || format || ' ' || category || ' ' || mismatch \
             || ' ' || thumb FROM objects ORDER BY id",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![
            "1 png image 0 pending",
            "2 pdf document 0 none",
            "3 docx document 0 none",
            "4 exe executable 1 none",
            "5 zip archive 0 none",
            "6 msi executable 1 none",
            "7 csv text 0 none",
            "8 jar executable 0 none",
        ]
    );
    // No thumbnail is ever generated for a document.
    let pending = pending_thumbs(s.conn(), 0, 10).unwrap();
    assert_eq!(pending.len(), 1);
    // A replay classifies only what is not classified yet, and keeps the rest.
    s.conn()
        .execute_batch("UPDATE objects SET category = NULL, format = NULL WHERE id = 3")
        .unwrap();
    finalize(s.conn()).unwrap();
    let o = object(s.conn(), &digest('3')).unwrap().unwrap();
    assert_eq!(
        (o.format.as_deref(), o.category.as_deref()),
        (Some("docx"), Some("document"))
    );
}

#[test]
fn an_object_classified_without_its_blob_is_classified_again_once_it_is_there() {
    // P7.2: the blob of `/tools/viewer.jar` was missing at the step, which classified it from its
    // type and name; stored later (an append), it is read at the next run of the step.
    let (_d, s) = documents_session();
    let content_read = |c: char| -> i64 {
        s.conn()
            .query_row(
                "SELECT content_read FROM objects WHERE sha256 = ?1",
                [digest(c)],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(content_read('8'), 0);
    assert_eq!(content_read('2'), 1, "read from its blob");
    assert_eq!(content_read('1'), 1, "an image needs no read");
    // Still missing: a replay leaves it as it is.
    finalize(s.conn()).unwrap();
    let o = object(s.conn(), &digest('8')).unwrap().unwrap();
    assert_eq!(
        (o.format.as_deref(), o.category.as_deref(), o.mismatch),
        (Some("jar"), Some("executable"), false)
    );
    assert_eq!(content_read('8'), 0);
    // Its blob is there now: classified from its content (a Word document named .jar).
    blob(&s, &digest('8'), &netsift_fixtures::documents::docx("x"));
    finalize(s.conn()).unwrap();
    let o = object(s.conn(), &digest('8')).unwrap().unwrap();
    assert_eq!(
        (o.format.as_deref(), o.category.as_deref(), o.mismatch),
        (Some("docx"), Some("document"), true)
    );
    assert_eq!(content_read('8'), 1);
    // The others kept their classification.
    let o = object(s.conn(), &digest('4')).unwrap().unwrap();
    assert_eq!((o.format.as_deref(), o.mismatch), (Some("exe"), true));
}

#[test]
fn a_new_first_occurrence_is_classified_again() {
    // An import that adds chunks (P5.13) may bring an earlier occurrence under another name.
    let (_d, s) = documents_session();
    let before = object(s.conn(), &digest('4')).unwrap().unwrap();
    assert_eq!(
        (before.format.as_deref(), before.mismatch),
        (Some("exe"), true)
    );
    http_doc(
        &s,
        9,
        50,
        "/tools/setup.exe",
        "application/vnd.microsoft.portable-executable",
        &digest('4'),
        &netsift_fixtures::documents::pe(false),
    );
    finalize(s.conn()).unwrap();
    let after = object(s.conn(), &digest('4')).unwrap().unwrap();
    assert_eq!(after.uri.as_deref(), Some("/tools/setup.exe"));
    assert_eq!(
        (
            after.format.as_deref(),
            after.category.as_deref(),
            after.mismatch
        ),
        (Some("exe"), Some("executable"), false)
    );
    // The other rows keep their classification.
    let pdf = object(s.conn(), &digest('2')).unwrap().unwrap();
    assert_eq!(pdf.format.as_deref(), Some("pdf"));
}

#[test]
fn classification_goes_by_batches() {
    // More rows than one batch, without blobs: every one classified, images without reads.
    let (_d, s) = session();
    let conn = s.conn();
    conn.execute_batch("BEGIN").unwrap();
    for i in 0..2_500_i64 {
        let (mime, uri) = if i % 2 == 0 {
            ("image/gif", format!("/i/{i}.gif"))
        } else {
            ("application/pdf", format!("/d/{i}.pdf"))
        };
        conn.execute(
            "INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, \
             server_port, ts, end_ts, method, method_group, uri, host, status, status_key, \
             status_class, content_type, resp_ts, resp_body_len, resp_body_state, \
             resp_mime_magic, resp_sha256) \
             VALUES (?1, 0, '10.0.0.1', 40000, '10.0.0.2', 80, ?1, ?1, 'GET', 'GET', ?2, \
             'h.test', 200, 200, '2xx', 'x', ?1, 100, 'complete', ?3, ?4)",
            params![i, uri, mime, format!("{i:064x}")],
        )
        .unwrap();
    }
    finalize(conn).unwrap();
    conn.execute_batch("COMMIT").unwrap();
    let counts: Vec<(String, String, i64)> = conn
        .prepare(
            "SELECT coalesce(category, '-'), coalesce(format, '-'), count(*) FROM objects \
             GROUP BY 1, 2 ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        counts,
        vec![
            ("document".to_owned(), "pdf".to_owned(), 1250),
            ("image".to_owned(), "gif".to_owned(), 1250),
        ]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn documents_filters_and_stats() {
    let (_d, s) = documents_session();
    let conn = s.conn();
    let docs = |f: ObjectFilter| ObjectFilter {
        kind: ObjectKind::Documents,
        ..f
    };
    let count = |f: ObjectFilter| count_objects(conn, &docs(f)).unwrap();
    assert_eq!(count(ObjectFilter::default()), 7);
    let text = |v: &str| Some(v.to_owned());
    let by_category = ObjectFilter {
        category: text("executable"),
        ..ObjectFilter::default()
    };
    assert_eq!(count(by_category), 3);
    let by_format = ObjectFilter {
        format: text("docx"),
        ..ObjectFilter::default()
    };
    assert_eq!(count(by_format), 1);
    let ftp = ObjectFilter {
        source: text("ftp"),
        ..ObjectFilter::default()
    };
    assert_eq!(count(ftp), 2);
    let misleading = ObjectFilter {
        mismatch_only: true,
        ..ObjectFilter::default()
    };
    assert_eq!(count(misleading), 2);
    let digest_prefix = ObjectFilter {
        q: text("666666"),
        ..ObjectFilter::default()
    };
    assert_eq!(count(digest_prefix), 1, "digest prefix");
    let short = ObjectFilter {
        q: text("66"),
        ..ObjectFilter::default()
    };
    assert_eq!(count(short), 0, "too short for a digest");
    let path = ObjectFilter {
        q: text("ledger"),
        ..ObjectFilter::default()
    };
    assert_eq!(count(path), 1);
    // Images and documents are complements.
    let images = ObjectFilter {
        kind: ObjectKind::Images,
        ..ObjectFilter::default()
    };
    assert_eq!(count_objects(conn, &images).unwrap(), 1);
    assert_eq!(count_objects(conn, &ObjectFilter::default()).unwrap(), 8);

    // Largest first, by pages of 3.
    let mut sizes = Vec::new();
    let mut request = PageRequest::first(3);
    loop {
        let page = objects_page(
            conn,
            &docs(ObjectFilter::default()),
            ObjectSort::Size,
            true,
            &request,
        )
        .unwrap();
        sizes.extend(page.items.iter().map(|o| o.size));
        match page.next_cursor {
            Some(c) => {
                request = PageRequest {
                    limit: 3,
                    cursor: Some(c),
                }
            }
            None => break,
        }
    }
    assert_eq!(sizes.len(), 7);
    assert!(sizes.windows(2).all(|w| w[0] >= w[1]), "{sizes:?}");

    let st = stats(conn, ObjectKind::Documents, 10, None).unwrap();
    assert_eq!((st.count, st.occurrences, st.mismatches), (7, 7, 2));
    assert_eq!(
        st.categories,
        vec![
            ("executable".to_owned(), 3),
            ("document".to_owned(), 2),
            ("archive".to_owned(), 1),
            ("text".to_owned(), 1),
        ]
    );
    assert_eq!(
        st.sources,
        vec![("http".to_owned(), 5), ("ftp".to_owned(), 2)]
    );
    assert_eq!(st.formats.len(), 7);
    // Under a range: the transactions and transfers of the range only.
    let range = TimeRange::new(250, 650);
    let st = stats(conn, ObjectKind::Documents, 10, range).unwrap();
    assert_eq!((st.count, st.mismatches), (4, 2));
    assert_eq!(
        count_objects(
            conn,
            &docs(ObjectFilter {
                range,
                ..ObjectFilter::default()
            })
        )
        .unwrap(),
        4
    );
    // The view counted by the overview.
    let n: i64 = conn
        .query_row("SELECT count(*) FROM documents", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 7);
}

#[test]
fn documents_page_snapshot() {
    let (_d, s) = documents_session();
    let page = objects_page(
        s.conn(),
        &ObjectFilter {
            kind: ObjectKind::Documents,
            ..ObjectFilter::default()
        },
        ObjectSort::Time,
        false,
        &PageRequest::first(10),
    )
    .unwrap();
    let lines: Vec<String> = page
        .items
        .iter()
        .map(|o| {
            format!(
                "{} {} {} {} {} {}B {} {} mismatch={}",
                o.id,
                o.source,
                o.uri.as_deref().unwrap_or("-"),
                o.mime,
                o.format.as_deref().unwrap_or("-"),
                o.size,
                o.category.as_deref().unwrap_or("-"),
                o.thumb,
                o.mismatch
            )
        })
        .collect();
    insta::assert_snapshot!(lines.join("\n"));
}

/// Cost of the Documents queries on 200 000 HTTP images and 50 000 FTP documents, and of the
/// classification of 5 000 blobs. Run on demand in release mode:
/// `./x.sh cargo test --release -p netsift-store-files --lib objects::tests::documents_timings -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, run on demand in release mode"]
#[allow(clippy::too_many_lines)]
fn documents_timings() {
    use netsift_fixtures::documents as fx;
    const S: i64 = 1_000_000_000;
    let (_d, s) = session();
    let conn = s.conn();
    conn.execute_batch("BEGIN").unwrap();
    for i in 0..200_000_i64 {
        conn.execute(
            "INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, \
             server_port, ts, end_ts, method, method_group, uri, host, status, status_key, \
             status_class, content_type, resp_ts, resp_body_len, resp_body_state, \
             resp_mime_magic, resp_sha256) \
             VALUES (?1, 0, '10.0.0.1', 40000, '10.0.0.2', 80, ?2, ?2, 'GET', 'GET', ?3, \
             'cdn.test', 200, 200, '2xx', 'image/png', ?2, 1000, 'complete', 'image/png', ?4)",
            params![i, i * S, format!("/img/{i}.png"), format!("{i:064x}")],
        )
        .unwrap();
    }
    let kinds = [
        ("application/pdf", "pdf"),
        ("application/zip", "docx"),
        ("application/x-ole-storage", "doc"),
        ("application/vnd.microsoft.portable-executable", "exe"),
        ("application/octet-stream", "csv"),
    ];
    for i in 0..50_000_i64 {
        let (mime, ext) = kinds[usize::try_from(i).unwrap() % kinds.len()];
        let ts = i * 4 * S;
        conn.execute_batch(&format!(
            "INSERT INTO ftp_sessions (flow_id, client_ip, client_port, server_ip, server_port, \
             first_ts, last_ts) VALUES ({f}, '10.0.0.3', 40001, '10.0.0.4', 21, {ts}, {ts}); \
             INSERT INTO ftp_transfers (flow_id, seq, ts, command, path, direction, bytes, \
             sha256, mime) VALUES ({f}, 0, {ts}, 'RETR', 'files/{i}.{ext}', 'download', {b}, \
             'f{i:063x}', '{mime}');",
            f = 1_000_000 + i,
            b = 1000 + i % 5000,
        ))
        .unwrap();
    }
    let t = std::time::Instant::now();
    finalize(conn).unwrap();
    println!(
        "objects step, 250 000 objects without blobs: {:?}",
        t.elapsed()
    );
    conn.execute_batch("UPDATE objects SET category = NULL")
        .unwrap();
    let t = std::time::Instant::now();
    classify_rows(conn).unwrap();
    println!(
        "of which classification (no blob on disk): {:?}",
        t.elapsed()
    );
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    crate::testutil::keep(conn, "documents");
    let total = 200_000 * S;
    let text = |v: &str| Some(v.to_owned());
    for (name, range) in [
        ("whole", None),
        ("1 h", TimeRange::new(total / 2, total / 2 + 3_600 * S)),
        ("half", TimeRange::new(total / 4, total * 3 / 4)),
    ] {
        for (label, filter) in [
            ("all", ObjectFilter::default()),
            (
                "executable",
                ObjectFilter {
                    category: text("executable"),
                    ..ObjectFilter::default()
                },
            ),
            (
                "search",
                ObjectFilter {
                    q: text("files/4"),
                    ..ObjectFilter::default()
                },
            ),
        ] {
            let filter = ObjectFilter {
                kind: ObjectKind::Documents,
                range,
                ..filter
            };
            for sort in [ObjectSort::Time, ObjectSort::Size] {
                let t = std::time::Instant::now();
                objects_page(
                    conn,
                    &filter,
                    sort,
                    sort == ObjectSort::Size,
                    &PageRequest::first(200),
                )
                .unwrap();
                count_objects(conn, &filter).unwrap();
                println!("{name} {label} {sort:?}: page + count {:?}", t.elapsed());
            }
        }
        let t = std::time::Instant::now();
        stats(conn, ObjectKind::Documents, 50, range).unwrap();
        println!("{name}: stats {:?}", t.elapsed());
    }

    // Classification from blobs on disk.
    let blobs: [(&str, Vec<u8>); 5] = [
        ("application/pdf", fx::pdf("x")),
        ("application/zip", fx::docx("x")),
        ("application/x-ole-storage", fx::doc()),
        (
            "application/vnd.microsoft.portable-executable",
            fx::pe(false),
        ),
        ("application/octet-stream", fx::CSV.to_vec()),
    ];
    conn.execute_batch("UPDATE objects SET category = NULL")
        .unwrap();
    for (i, (_, data)) in (0..5_000_usize).zip(blobs.iter().cycle()) {
        blob(&s, &format!("f{i:063x}"), data);
    }
    // Only the objects of these blobs are left to classify.
    conn.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 4999) \
         UPDATE objects SET format = 'bin', category = 'other' \
         WHERE sha256 NOT IN (SELECT printf('f%063x', i) FROM n)",
    )
    .unwrap();
    let pending: i64 = conn
        .query_row(
            "SELECT count(*) FROM objects WHERE category IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let t = std::time::Instant::now();
    classify_rows(conn).unwrap();
    println!(
        "classification of {pending} objects with blobs: {:?}",
        t.elapsed()
    );
}

/// An SMB file stored complete (`share`: `\\server\share`, or none), first data at `ts`.
#[allow(clippy::too_many_arguments)]
fn smb_file(
    s: &Session,
    seq: u32,
    ts: i64,
    share: Option<&str>,
    path: &str,
    direction: &str,
    mime: &str,
    sha: &str,
    data: &[u8],
) {
    s.conn()
        .execute(
            "INSERT INTO smb_files (flow_id, seq, ts, end_ts, client_ip, client_port, server_ip, \
             server_port, share, path, direction, size, bytes, status, closed, sha256, mime) \
             VALUES (40, ?1, ?2, ?2, '10.0.0.5', 50000, '10.0.0.6', 445, ?3, ?4, ?5, ?6, ?6, \
             'complete', 1, ?7, ?8)",
            params![seq, ts, share, path, direction, data.len(), sha, mime],
        )
        .unwrap();
    blob(s, sha, data);
}

#[test]
fn smb_files_become_objects_with_their_unc_path() {
    use netsift_fixtures::documents as fx;
    let (_d, s) = session();
    let png = netsift_fixtures::images::png(8, 8, 1);
    let pdf = fx::pdf("smb");
    smb_file(
        &s,
        0,
        100,
        Some("\\\\FS01\\finance"),
        "reports\\q3.pdf",
        "read",
        "application/pdf",
        &digest('a'),
        &pdf,
    );
    smb_file(
        &s,
        3,
        200,
        None,
        "scan.png",
        "write",
        "image/png",
        &digest('b'),
        &png,
    );
    // The same PDF read again later: one object, two occurrences.
    smb_file(
        &s,
        4,
        300,
        Some("\\\\FS01\\finance"),
        "copy\\q3.pdf",
        "read",
        "application/pdf",
        &digest('a'),
        &pdf,
    );
    finalize(s.conn()).unwrap();
    let doc = object(s.conn(), &digest('a')).unwrap().unwrap();
    assert_eq!(doc.source, "smb");
    assert_eq!(
        doc.uri.as_deref(),
        Some("\\\\FS01\\finance\\reports\\q3.pdf")
    );
    assert_eq!(doc.host, None);
    assert_eq!((doc.flow_id, doc.seq, doc.server_port), (40, 0, 445));
    assert_eq!(doc.occurrences, 2);
    assert_eq!(doc.format.as_deref(), Some("pdf"));
    assert_eq!(doc.category.as_deref(), Some("document"));
    let img = object(s.conn(), &digest('b')).unwrap().unwrap();
    assert_eq!(img.uri.as_deref(), Some("scan.png"));
    assert_eq!(img.thumb, thumb::PENDING);

    let filter = |kind, range| ObjectFilter {
        kind,
        source: Some("smb".to_owned()),
        range,
        ..ObjectFilter::default()
    };
    assert_eq!(
        count_objects(s.conn(), &filter(ObjectKind::All, None)).unwrap(),
        2
    );
    let late = TimeRange::new(250, 400);
    assert_eq!(
        count_objects(s.conn(), &filter(ObjectKind::Documents, late)).unwrap(),
        1
    );
    assert_eq!(
        count_objects(s.conn(), &filter(ObjectKind::Images, late)).unwrap(),
        0
    );
    let page = objects_page(
        s.conn(),
        &filter(ObjectKind::Documents, late),
        ObjectSort::Time,
        false,
        &PageRequest::first(10),
    )
    .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(
        (page.items[0].occurrences, page.items[0].first_ts),
        (1, 300)
    );
    let st = stats(s.conn(), ObjectKind::Documents, 10, late).unwrap();
    assert_eq!((st.count, st.occurrences), (1, 1));
    assert_eq!(st.sources, vec![("smb".to_owned(), 1)]);
}

/// 1 200 HTTP transactions and 150 FTP transfers of 350 random digests over 100 000 ns, the type
/// sniffed by a transaction sometimes not the type of its object.
fn fill_random_objects(s: &Session) {
    let conn = s.conn();
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let mimes = ["image/png", "image/jpeg", "application/pdf", "text/plain"];
    let pick = |i: u64| mimes[usize::try_from(i).unwrap()];
    for flow in 0..1_200_i64 {
        let d = next(250);
        // The type sniffed for one digest, sometimes another one (a later transaction).
        let mime = if next(10) == 0 {
            pick(next(4))
        } else {
            pick(d % 4)
        };
        conn.execute(
            "INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, \
             server_port, ts, end_ts, method, method_group, uri, host, status, status_key, \
             status_class, content_type, resp_ts, resp_body_len, resp_body_state, \
             resp_mime_magic, resp_sha256) \
             VALUES (?1, 0, '10.0.0.1', 40000, '10.0.0.2', 80, ?2, ?2, 'GET', 'GET', ?3, ?4, \
             200, 200, '2xx', 'application/octet-stream', ?2, ?5, 'complete', ?6, ?7)",
            params![
                flow,
                i64::try_from(next(100_000)).unwrap(),
                format!("/files/{d}"),
                format!("h{}.test", next(7)),
                i64::try_from(d * 37 % 1_000).unwrap(),
                mime,
                format!("{d:064x}"),
            ],
        )
        .unwrap();
    }
    for i in 0..150_u64 {
        let d = 200 + next(100);
        ftp_doc(
            s,
            10_000 + i64::try_from(i).unwrap(),
            i64::try_from(next(100_000)).unwrap(),
            &format!("f{d}"),
            pick(d % 4),
            &format!("{d:064x}"),
            b"x",
        );
    }
    finalize(conn).unwrap();
}

/// P6.6a: under a range, every form of the objects (digests of the range gathered once, objects
/// read whole) answers as the former correlated look-ups, for every kind, sort and filter.
#[test]
fn range_forms_answer_like_the_correlated_look_ups() {
    let (_dir, s) = session();
    let conn = s.conn();
    fill_random_objects(&s);

    // The former page filter, and the objects of the former queries in the order of a page.
    let former = |filter: &ObjectFilter, sort: ObjectSort, descending: bool| -> Vec<i64> {
        let (where_sql, values) = filter_sql(filter, RangeForm::Exists);
        let key = match sort {
            ObjectSort::Time => "o.id",
            ObjectSort::Size => "o.size",
        };
        let dir = if descending { "DESC" } else { "ASC" };
        let mut stmt = conn
            .prepare(&format!(
                "SELECT o.id FROM objects o WHERE {where_sql} ORDER BY {key} {dir}, o.id {dir}"
            ))
            .unwrap();
        stmt.query_map(rusqlite::params_from_iter(values.iter()), |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let walk = |filter: &ObjectFilter, sort, descending, form| -> Vec<i64> {
        let mut ids = Vec::new();
        let mut request = PageRequest::first(9);
        loop {
            let page = page_with(conn, filter, sort, descending, &request, form).unwrap();
            ids.extend(page.items.iter().map(|o| o.id));
            match page.next_cursor {
                Some(c) => {
                    request = PageRequest {
                        limit: 9,
                        cursor: Some(c),
                    };
                }
                None => return ids,
            }
        }
    };
    let mut seen = 0;
    for range in [
        TimeRange::new(0, 100_000),
        TimeRange::new(40_000, 41_000),
        TimeRange::new(10_000, 60_000),
        TimeRange::new(99_990, 200_000),
        TimeRange::new(500_000, 600_000),
    ] {
        for kind in [ObjectKind::All, ObjectKind::Images, ObjectKind::Documents] {
            for (q, host, source) in [
                (None, None, None),
                (Some("files/1"), None, None),
                (None, Some("h3.test"), None),
                (None, None, Some("ftp")),
            ] {
                let filter = ObjectFilter {
                    kind,
                    range,
                    q: q.map(str::to_owned),
                    host: host.map(str::to_owned),
                    source: source.map(str::to_owned),
                    ..ObjectFilter::default()
                };
                for sort in [ObjectSort::Time, ObjectSort::Size] {
                    for descending in [false, true] {
                        let expected = former(&filter, sort, descending);
                        seen += expected.len();
                        for form in [RangeForm::Exists, RangeForm::PageDigests] {
                            assert_eq!(
                                walk(&filter, sort, descending, form),
                                expected,
                                "{filter:?} {sort:?} {descending} {form:?}"
                            );
                        }
                    }
                }
                assert_eq!(
                    count_with(conn, &filter, RangeForm::DigestsScan).unwrap(),
                    count_with(conn, &filter, RangeForm::Digests).unwrap(),
                    "{filter:?}"
                );
            }
            assert_eq!(
                stats_with(conn, kind, 3, range, true).unwrap(),
                stats_with(conn, kind, 3, range, false).unwrap(),
                "{kind:?} {range:?}"
            );
        }
    }
    assert!(seen > 1_000, "{seen}");
}
