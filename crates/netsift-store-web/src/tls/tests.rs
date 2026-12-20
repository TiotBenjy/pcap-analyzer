use super::*;
use crate::migrate::migrate;
use crate::records::{WriteRecord, is_row_level};
use crate::schema::SESSION_SCHEMA;

fn db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn, &SESSION_SCHEMA).unwrap();
    conn
}

fn cert(sha: char, cn: &str, self_signed: bool, not_after: i64) -> CertificateRow {
    CertificateRow {
        sha256: sha.to_string().repeat(64),
        sha1: sha.to_string().repeat(40),
        size: 512,
        stored: false,
        parsed: true,
        subject: Some(format!("CN={cn}")),
        subject_cn: Some(cn.to_owned()),
        issuer: Some(if self_signed {
            format!("CN={cn}")
        } else {
            "CN=Fixture CA".to_owned()
        }),
        issuer_cn: Some(if self_signed { cn } else { "Fixture CA" }.to_owned()),
        serial: Some("1001".to_owned()),
        not_before: Some(0),
        not_after: Some(not_after),
        san: vec![format!("DNS:{cn}")],
        key_algorithm: Some("EC".to_owned()),
        key_bits: Some(256),
        signature_algorithm: Some("ecdsa-with-SHA256".to_owned()),
        self_signed,
        is_ca: false,
    }
}

fn session(id: u64, ts: i64, version: Option<u16>, suite: Option<u16>) -> TlsSessionRow {
    TlsSessionRow {
        flow_id: id,
        dtls: false,
        id,
        ts,
        client_ip: "192.168.1.10".parse().unwrap(),
        client_port: 50_000,
        server_ip: "198.51.100.43".parse().unwrap(),
        server_port: 443,
        sni: Some(format!("host{id}.example.test")),
        mq_channel: None,
        starttls: None,
        offered_version: Some(0x0304),
        version,
        cipher_suite: suite,
        cipher_name: suite.map(|s| format!("SUITE_{s:04x}")),
        cipher_weak: (suite == Some(0x000a)).then(|| "3des".to_owned()),
        alpn_offered: vec!["h2".to_owned(), "http/1.1".to_owned()],
        alpn: Some("h2".to_owned()),
        ja3: Some("771,4865,0,29,0".to_owned()),
        ja3_hash: Some("0".repeat(32)),
        ja4: Some("t13d0101h2_000000000000_000000000000".to_owned()),
        compression: Some(0),
        resumed: false,
        outcome: TlsOutcome::Complete,
        alert: None,
        cert_status: CertStatus::Present,
        cert_issues: 0,
        client_hello: Some(ClientHelloRow {
            legacy_version: 0x0303,
            random: "00".repeat(32),
            cipher_suites: vec![0x0a0a, 0x1301, 0x000a],
            compressions: vec![0],
            extensions: vec![0, 16, 43],
            ..ClientHelloRow::default()
        }),
        server_hello: suite.map(|s| ServerHelloRow {
            legacy_version: 0x0303,
            random: "11".repeat(32),
            cipher_suite: s,
            extensions: vec![43],
            selected_version: version,
            ..ServerHelloRow::default()
        }),
        certificates: Vec::new(),
        cipher_names: vec![
            CipherNameRow {
                id: 0x1301,
                name: "TLS_AES_128_GCM_SHA256".to_owned(),
                weak: None,
            },
            CipherNameRow {
                id: 0x000a,
                name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA".to_owned(),
                weak: Some("3des".to_owned()),
            },
        ],
    }
}

/// Writes `row` as the writer does (boxed, like its record).
fn put(conn: &Connection, row: TlsSessionRow) {
    WriteRecord::insert(&Box::new(row), conn).unwrap();
}

#[test]
fn sessions_pages_filters_and_details() {
    let conn = db();
    let ca_signed = cert('a', "shared.example.test", false, 10_000);
    let expired = cert('b', "old.example.test", true, 50);
    let mut s1 = session(1, 100, Some(0x0304), Some(0x1301));
    s1.certificates = vec![ca_signed.clone()];
    let mut s2 = session(2, 200, Some(0x0303), Some(0x000a));
    s2.certificates = vec![expired, ca_signed];
    s2.cert_issues = cert_issue::EXPIRED | cert_issue::SELF_SIGNED;
    let s3 = session(3, 300, None, None);
    put(&conn, s1);
    put(&conn, s2);
    put(&conn, s3.clone());
    // A replay changes nothing.
    put(&conn, s3);

    let all = TlsSessionFilter::default();
    assert_eq!(count_sessions(&conn, &all).unwrap(), 3);
    let p1 = sessions_page(&conn, &all, true, &PageRequest::first(2)).unwrap();
    assert_eq!(
        p1.items.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![3, 2]
    );
    let p2 = sessions_page(
        &conn,
        &all,
        true,
        &PageRequest {
            limit: 2,
            cursor: p1.next_cursor,
        },
    )
    .unwrap();
    assert_eq!(p2.items.iter().map(|s| s.id).collect::<Vec<_>>(), vec![1]);
    assert_eq!(p2.next_cursor, None);
    let first = &p2.items[0];
    assert_eq!(
        first.leaf_subject_cn.as_deref(),
        Some("shared.example.test")
    );
    assert_eq!(first.alpn_offered, vec!["h2", "http/1.1"]);
    assert_eq!(first.cert_count, 1);

    let only = |f: TlsSessionFilter| -> Vec<i64> {
        sessions_page(&conn, &f, false, &PageRequest::first(10))
            .unwrap()
            .items
            .iter()
            .map(|s| s.id)
            .collect()
    };
    let f = |version, suite, q: Option<&str>, weak, issues| TlsSessionFilter {
        version,
        suite,
        q: q.map(str::to_owned),
        weak_only: weak,
        cert_issues_only: issues,
        range: None,
    };
    assert_eq!(only(f(Some(0x0303), None, None, false, false)), vec![2]);
    assert_eq!(only(f(None, Some(0x1301), None, false, false)), vec![1]);
    assert_eq!(only(f(None, None, Some("HOST3"), false, false)), vec![3]);
    assert_eq!(
        only(f(None, None, Some("198.51"), false, false)),
        vec![1, 2, 3]
    );
    assert_eq!(
        only(f(None, None, Some("%"), false, false)),
        Vec::<i64>::new()
    );
    assert_eq!(only(f(None, None, None, true, false)), vec![2]);
    assert_eq!(only(f(None, None, None, false, true)), vec![2]);
    assert_eq!(
        count_sessions(&conn, &f(None, None, None, true, false)).unwrap(),
        1
    );

    let d = session_detail(&conn, 2).unwrap().unwrap();
    assert_eq!(d.certificates.len(), 2);
    assert_eq!(
        d.certificates[0].subject_cn.as_deref(),
        Some("old.example.test")
    );
    assert_eq!(
        d.client_hello.unwrap().cipher_suites,
        vec![0x0a0a, 0x1301, 0x000a]
    );
    assert_eq!(d.server_hello.unwrap().selected_version, Some(0x0303));
    assert_eq!(
        d.cipher_names.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![0x000a, 0x1301]
    );
    assert!(session_detail(&conn, 42).unwrap().is_none());
}

#[test]
fn stats_and_certificates() {
    let conn = db();
    let shared = cert('a', "shared.example.test", false, 10_000);
    let expired = cert('b', "old.example.test", true, 50);
    for (id, version, suite) in [
        (1, Some(0x0304), Some(0x1301)),
        (2, Some(0x0304), Some(0x1301)),
        (3, Some(0x0303), Some(0x000a)),
        (4, None, None),
    ] {
        let mut s = session(id, i64::try_from(id).unwrap() * 10, version, suite);
        if id == 3 {
            s.certificates = vec![expired.clone(), shared.clone()];
            s.cert_issues = cert_issue::EXPIRED;
            s.sni = Some("host1.example.test".to_owned());
        } else if id < 3 {
            s.certificates = vec![shared.clone()];
        }
        put(&conn, s);
    }
    let st = stats(
        &conn,
        StatsLimits {
            versions: 8,
            suites: 15,
            sni: 15,
        },
        None,
    )
    .unwrap();
    assert_eq!((st.other_versions, st.other_suites), (0, 0));
    assert_eq!(st.sessions, 4);
    assert_eq!(st.weak_sessions, 1);
    assert_eq!(st.cert_issue_sessions, 1);
    assert_eq!(st.certificates, 2);
    assert_eq!(
        st.versions,
        vec![(Some(0x0304), 2), (None, 1), (Some(0x0303), 1)]
    );
    assert_eq!(st.suites[0].suite, 0x1301);
    assert_eq!(st.suites[0].count, 2);
    assert_eq!(st.suites[1].weak.as_deref(), Some("3des"));
    assert_eq!(st.pairs.len(), 2);
    assert_eq!(st.sni[0], ("host1.example.test".to_owned(), 2));

    let all = CertificateFilter::default();
    let page = certificates_page(&conn, &all, &PageRequest::first(10)).unwrap();
    let rows: Vec<_> = page
        .items
        .iter()
        .map(|c| (c.certificate.subject_cn.clone().unwrap(), c.sessions))
        .collect();
    assert_eq!(
        rows,
        vec![
            ("old.example.test".to_owned(), 1),
            ("shared.example.test".to_owned(), 3)
        ]
    );
    let problems = CertificateFilter {
        problems_only: true,
        capture_start: Some(10),
        capture_end: Some(100),
        ..CertificateFilter::default()
    };
    assert_eq!(count_certificates(&conn, &problems).unwrap(), 1);
    let q = CertificateFilter {
        q: Some("DNS:shared".to_owned()),
        ..CertificateFilter::default()
    };
    assert_eq!(count_certificates(&conn, &q).unwrap(), 1);
    assert_eq!(
        certificate(&conn, &"a".repeat(64))
            .unwrap()
            .unwrap()
            .subject_cn
            .as_deref(),
        Some("shared.example.test")
    );
    assert!(certificate(&conn, "zz").unwrap().is_none());
}

#[test]
fn stats_stay_bounded_with_many_distinct_versions_and_suites() {
    let conn = db();
    for i in 0..300u16 {
        let mut s = session(
            u64::from(i) + 1,
            i64::from(i),
            Some(0x1000 + i),
            Some(0x2000 + i),
        );
        s.cipher_names.clear();
        s.client_hello = None;
        s.server_hello = None;
        put(&conn, s);
    }
    // Two frequent ones.
    for i in 0..5u64 {
        put(&conn, session(1000 + i, 0, Some(0x0304), Some(0x1301)));
    }
    let limits = StatsLimits {
        versions: 8,
        suites: 15,
        sni: 15,
    };
    let st = stats(&conn, limits, None).unwrap();
    assert_eq!(st.versions.len(), 8);
    assert_eq!(st.versions[0], (Some(0x0304), 5));
    assert_eq!(st.other_versions, 305 - 5 - 7);
    assert_eq!(st.suites.len(), 15);
    assert_eq!(st.other_suites, 305 - 5 - 14);
    assert!(st.pairs.len() <= 9 * 16, "{}", st.pairs.len());
    let total: u64 = st.pairs.iter().map(|p| p.2).sum();
    assert_eq!(total, 305);
    assert!(st.pairs.contains(&(Some(0x0304), Some(0x1301), 5)));
    assert!(st.pairs.iter().any(|p| p.0.is_none() && p.1.is_none()));
    assert_eq!(st.sni.len(), 15);
}

#[test]
fn stored_flag_is_merged_and_a_rejected_session_leaves_nothing() {
    let conn = db();
    let mut c = cert('c', "x.example.test", false, 1);
    let mut s = session(10, 1, Some(0x0303), Some(0x1301));
    s.certificates = vec![c.clone()];
    put(&conn, s);
    c.stored = true;
    let mut s = session(11, 2, Some(0x0303), Some(0x1301));
    s.certificates = vec![c];
    put(&conn, s);
    let stored: bool = conn
        .query_row("SELECT stored FROM tls_certificates", [], |r| r.get(0))
        .unwrap();
    assert!(stored);

    conn.execute_batch(
        "CREATE TRIGGER refuse BEFORE INSERT ON tls_session_certificates \
         BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    )
    .unwrap();
    let mut s = session(12, 3, Some(0x0303), Some(0x1301));
    s.certificates = vec![cert('d', "y.example.test", false, 1)];
    let err = s.insert(&conn).unwrap_err();
    assert!(is_row_level(&err), "{err}");
    let n: i64 = conn
        .query_row(
            "SELECT (SELECT count(*) FROM tls_sessions WHERE id = 12) \
             + (SELECT count(*) FROM tls_client_hellos WHERE session_id = 12) \
             + (SELECT count(*) FROM tls_certificates WHERE sha256 LIKE 'd%')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn blob_paths_are_validated() {
    use crate::session::blob_relpath;
    let hex = "ab".repeat(32);
    assert_eq!(
        blob_relpath(&hex).unwrap(),
        std::path::Path::new("ab").join(&hex)
    );
    for bad in [
        "",
        "../etc",
        &"AB".repeat(32),
        &"ab".repeat(31),
        &format!("{}/x", "a".repeat(62)),
    ] {
        assert!(blob_relpath(bad).is_none(), "{bad}");
    }
}

#[test]
fn stats_queries_read_indexes_only() {
    let conn = db();
    let plan = |sql: &str| -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let rows = stmt.query_map([], |r| r.get::<_, String>(3)).unwrap();
        rows.map(Result::unwrap).collect::<Vec<_>>().join("\n")
    };
    for sql in [
        "SELECT cipher_suite, version, max(cipher_name), max(cipher_weak), count(*), \
         count(cipher_weak) FROM tls_sessions GROUP BY cipher_suite, version",
        "SELECT cipher_suite, version, max(cipher_name), max(cipher_weak), count(*), \
         count(cipher_weak) FROM tls_sessions WHERE +ts >= 1 AND +ts < 2 \
         GROUP BY cipher_suite, version",
        "SELECT (SELECT coalesce(sum(cert_issues != 0), 0) FROM tls_sessions), \
         (SELECT count(*) FROM tls_sessions WHERE cert_status = 'encrypted')",
        "SELECT count(*) FROM tls_certificates c WHERE EXISTS (SELECT 1 \
         FROM tls_session_certificates sc WHERE sc.sha256 = c.sha256 AND sc.ts >= 1 AND sc.ts < 2)",
    ] {
        let p = plan(sql);
        // Every read of the sessions and of their links goes through an index (no row lookup, no
        // full table scan); the grouping follows the index (no temporary tree).
        for line in p
            .lines()
            .filter(|l| l.contains("tls_session") || l.contains(" sc "))
        {
            assert!(line.contains("COVERING INDEX"), "{sql}\n{p}");
        }
        assert!(!p.contains("TEMP B-TREE"), "{sql}\n{p}");
    }
    // Without its secondary indexes (import interrupted before the step `indexes`), the same
    // queries still run: no plan names an index.
    let names: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND sql NOT LIKE 'CREATE UNIQUE%'",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for name in names {
        conn.execute_batch(&format!("DROP INDEX \"{name}\""))
            .unwrap();
    }
    let limits = StatsLimits {
        versions: 5,
        suites: 5,
        sni: 5,
    };
    assert_eq!(stats(&conn, limits, None).unwrap().sessions, 0);
}

/// The aggregates as computed before P6.6b (one statement per figure), for the equivalence test.
#[allow(clippy::too_many_lines)] // One former statement per figure.
fn stats_before(conn: &Connection, limits: StatsLimits, range: Option<TimeRange>) -> TlsStatsRows {
    let plan = PointSql::new(conn, "tls_sessions", "ts", range).unwrap();
    let w = plan.where_();
    let a = plan.and();
    let (sessions, weak, issues, encrypted, with_suite): (i64, i64, i64, i64, i64) =
        query_row_ranged(
            conn,
            &format!(
                "SELECT (SELECT count(*) FROM tls_sessions{w}), \
                 (SELECT count(*) FROM tls_sessions WHERE cipher_weak IS NOT NULL{a}), \
                 (SELECT coalesce(sum(cert_issues != 0), 0) FROM tls_sessions{w}), \
                 (SELECT count(*) FROM tls_sessions WHERE cert_status = 'encrypted'{a}), \
                 (SELECT count(*) FROM tls_sessions WHERE cipher_suite IS NOT NULL{a})"
            ),
            &[],
            range,
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    let certificates: i64 = match range {
        None => conn
            .query_row("SELECT count(*) FROM tls_certificates", [], |r| r.get(0))
            .unwrap(),
        Some(_) => query_row_ranged(
            conn,
            "SELECT count(DISTINCT sc.sha256) FROM tls_sessions s \
             JOIN tls_session_certificates sc ON sc.session_id = s.id \
             WHERE s.ts >= ?98 AND s.ts < ?99",
            &[],
            range,
            |r| r.get(0),
        )
        .unwrap(),
    };
    let versions: Vec<(Option<u16>, u64)> = query_ranged(
        conn,
        &format!(
            "SELECT version, count(*) AS n FROM tls_sessions{w} GROUP BY version \
             ORDER BY n DESC, version LIMIT ?1"
        ),
        &[&limits.versions],
        range,
        |r| Ok((r.get(0)?, unsigned(r.get(1)?))),
    )
    .unwrap();
    let listed: u64 = versions.iter().map(|(_, n)| n).sum();
    let suites: Vec<SuiteCount> = query_ranged(
        conn,
        &format!(
            "SELECT cipher_suite, max(cipher_name), max(cipher_weak), count(*) AS n \
             FROM tls_sessions WHERE cipher_suite IS NOT NULL{a} GROUP BY cipher_suite \
             ORDER BY n DESC, cipher_suite LIMIT ?1"
        ),
        &[&limits.suites],
        range,
        |r| {
            Ok(SuiteCount {
                suite: r.get(0)?,
                name: r.get(1)?,
                weak: r.get(2)?,
                count: unsigned(r.get(3)?),
            })
        },
    )
    .unwrap();
    let listed_suites: u64 = suites.iter().map(|s| s.count).sum();
    let mut pairs: Vec<(Option<u16>, Option<u16>, u64)> = query_ranged(
        conn,
        &format!(
            "WITH tv AS (SELECT version FROM tls_sessions WHERE version IS NOT NULL{a} \
                         GROUP BY version ORDER BY count(*) DESC, version LIMIT ?1), \
                  ts AS (SELECT cipher_suite FROM tls_sessions WHERE cipher_suite IS NOT NULL{a} \
                         GROUP BY cipher_suite ORDER BY count(*) DESC, cipher_suite LIMIT ?2) \
             SELECT CASE WHEN version IN (SELECT version FROM tv) THEN version END AS v, \
                    CASE WHEN cipher_suite IN (SELECT cipher_suite FROM ts) THEN cipher_suite END \
                    AS c, count(*) FROM tls_sessions WHERE cipher_suite IS NOT NULL{a} \
             GROUP BY v, c"
        ),
        &[&limits.versions, &limits.suites],
        range,
        |r| Ok((r.get(0)?, r.get(1)?, unsigned(r.get(2)?))),
    )
    .unwrap();
    pairs.sort_unstable();
    let sni = query_ranged(
        conn,
        &format!(
            "SELECT sni, count(*) AS n FROM tls_sessions WHERE sni IS NOT NULL{a} \
             GROUP BY sni ORDER BY n DESC, sni LIMIT ?1"
        ),
        &[&limits.sni],
        range,
        |r| Ok((r.get(0)?, unsigned(r.get(1)?))),
    )
    .unwrap();
    TlsStatsRows {
        sessions: unsigned(sessions),
        weak_sessions: unsigned(weak),
        cert_issue_sessions: unsigned(issues),
        encrypted_cert_sessions: unsigned(encrypted),
        certificates: unsigned(certificates),
        other_versions: unsigned(sessions).saturating_sub(listed),
        versions,
        other_suites: unsigned(with_suite).saturating_sub(listed_suites),
        suites,
        pairs,
        sni,
    }
}

/// Sessions of mixed versions, suites (some with several names), weaknesses, certificate states
/// and chains over a hundred seconds: the one-pass aggregates (P6.6b) equal the former statements,
/// over the session and over ranges of every width (narrow and wide plans), with every limit.
#[test]
fn stats_equal_the_former_statements() {
    let conn = db();
    let certs: Vec<CertificateRow> = "abcdef"
        .chars()
        .map(|c| cert(c, &format!("{c}.example.test"), c == 'f', 1_000))
        .collect();
    for i in 0..400_u64 {
        let ts = i64::try_from(i).unwrap() * 250_000_000;
        let version = [None, Some(0x0303), Some(0x0304), Some(0x0302), Some(0x0304)]
            [usize::try_from(i % 5).unwrap()];
        let suite = [
            None,
            Some(0x1301),
            Some(0x000a),
            Some(0xc02f),
            Some(0x1302),
            Some(0x1301),
        ][usize::try_from(i % 6).unwrap()];
        let mut row = session(i + 1, ts, version, suite);
        // Two names for one suite: the largest is kept, as SQLite's max().
        if suite == Some(0x1301) && i % 4 == 0 {
            row.cipher_name = Some("TLS_AES_128_GCM_SHA256".to_owned());
        }
        row.sni = (i % 7 != 0).then(|| format!("h{}.example.test", i % 13));
        row.cert_issues = u32::from(i % 9 == 0);
        row.cert_status = if i % 8 == 0 {
            CertStatus::Encrypted
        } else {
            CertStatus::Present
        };
        let chain = usize::try_from(i % 4).unwrap();
        row.certificates = certs.iter().skip(chain).take(2).cloned().collect();
        put(&conn, row);
    }
    let seconds = |s: i64| s * 1_000_000_000;
    let mut ranges = vec![None];
    for (from, to) in [
        (0, 100),
        (0, 1),
        (10, 11),
        (3, 60),
        (40, 41),
        (99, 200),
        (500, 600),
    ] {
        ranges.push(TimeRange::new(seconds(from), seconds(to)));
    }
    // Both forms of the certificates of a range are exercised.
    let forms: std::collections::BTreeSet<bool> = ranges
        .iter()
        .flatten()
        .map(|r| narrow_for_certificates(&conn, *r).unwrap())
        .collect();
    assert_eq!(forms.len(), 2);
    for range in ranges {
        for (versions, suites, sni) in [(5, 5, 5), (1, 2, 3), (0, 0, 0), (10, 10, 20)] {
            let limits = StatsLimits {
                versions,
                suites,
                sni,
            };
            let mut got = stats(&conn, limits, range).unwrap();
            got.pairs.sort_unstable();
            assert_eq!(
                got,
                stats_before(&conn, limits, range),
                "{range:?} {limits:?}"
            );
        }
        // Certificates of the range and their sessions in it, through the time copied on the
        // links (migration 2600): those of the sessions of the range, joined as before.
        let filter = CertificateFilter {
            range,
            ..CertificateFilter::default()
        };
        let listed: Vec<(String, u64)> = certificates_page(&conn, &filter, &PageRequest::first(50))
            .unwrap()
            .items
            .into_iter()
            .map(|c| (c.certificate.sha256, c.sessions))
            .collect();
        let (from, to) = range.map_or((i64::MIN, i64::MAX), |r| (r.from_ns(), r.to_ns()));
        let expected: Vec<(String, u64)> = conn
            .prepare(
                "SELECT sc.sha256, count(*) FROM tls_sessions s \
                 JOIN tls_session_certificates sc ON sc.session_id = s.id \
                 JOIN tls_certificates c ON c.sha256 = sc.sha256 \
                 WHERE s.ts >= ?1 AND s.ts < ?2 \
                 GROUP BY sc.sha256 ORDER BY lower(coalesce(min(c.subject_cn), '')), sc.sha256",
            )
            .unwrap()
            .query_map([from, to], |r| Ok((r.get(0)?, unsigned(r.get(1)?))))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(listed, expected, "{range:?}");
        assert_eq!(
            count_certificates(&conn, &filter).unwrap(),
            u64::try_from(expected.len()).unwrap()
        );
    }
}

/// More distinct (suite, version) cells than [`MAX_CELLS`] (both are 16-bit fields that a hostile
/// capture chooses): the cells are dropped past the bound and the matrix comes from a second pass,
/// with the same figures as the former statements.
#[test]
fn stats_past_the_cell_bound_equal_the_former_statements() {
    let conn = db();
    let side = 70_u16;
    for v in 0..side {
        for s in 0..side {
            let id = u64::from(v) * u64::from(side) + u64::from(s) + 1;
            let mut row = session(
                id,
                i64::try_from(id).unwrap() * 1_000_000,
                Some(0x1000 + v),
                Some(0x2000 + s),
            );
            row.cipher_names.clear();
            row.client_hello = None;
            row.server_hello = None;
            if v < 3 {
                // A few frequent suites and versions.
                row.cipher_suite = Some(0x1301);
            }
            put(&conn, row);
        }
    }
    let cells: i64 = conn
        .query_row(
            "SELECT count(*) FROM (SELECT 1 FROM tls_sessions GROUP BY cipher_suite, version)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(usize::try_from(cells).unwrap() > MAX_CELLS, "{cells}");
    for range in [None, TimeRange::new(0, 2_000_000_000)] {
        for (versions, suites, sni) in [(5, 5, 5), (8, 15, 15)] {
            let limits = StatsLimits {
                versions,
                suites,
                sni,
            };
            let mut got = stats(&conn, limits, range).unwrap();
            got.pairs.sort_unstable();
            assert_eq!(
                got,
                stats_before(&conn, limits, range),
                "{range:?} {limits:?}"
            );
            assert!(
                got.pairs.len()
                    <= (usize::try_from(versions).unwrap() + 1)
                        * (usize::try_from(suites).unwrap() + 1)
            );
        }
    }
}

/// The tally keeps one entry per suite and per version, and its cells up to [`MAX_CELLS`] only.
#[test]
fn suite_tally_is_bounded() {
    let mut tally = SuiteTally::new();
    for v in 0..300_u16 {
        for s in 0..300_u16 {
            tally.add((Some(s), Some(v)), Some("NAME"), None, 1, 0);
            assert!(tally.cells.as_ref().is_none_or(|c| c.len() <= MAX_CELLS));
        }
    }
    assert!(tally.cells.is_none());
    assert_eq!((tally.versions.len(), tally.suites.len()), (300, 300));
    assert_eq!(tally.sessions, 90_000);
}

#[test]
fn unfollowed_handshakes_add_up() {
    let conn = db();
    assert_eq!(TlsUnfollowedRow::read(&conn).unwrap(), 0);
    TlsUnfollowedRow(3).insert(&conn).unwrap();
    TlsUnfollowedRow(2).insert(&conn).unwrap();
    assert_eq!(TlsUnfollowedRow::read(&conn).unwrap(), 5);
}
