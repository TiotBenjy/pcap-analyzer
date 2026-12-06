use netsift_fixtures::proto::smb::{self, Head};

use super::*;

#[test]
fn reads_the_header_of_a_related_response() {
    let msg = smb::read_response(Head::new(7, 3, 0x11).related().with_status(0), b"abc");
    let h = header(&msg).unwrap();
    assert_eq!(h.command, command::READ);
    assert_eq!(h.message_id, 7);
    assert_eq!(h.tree_id, 3);
    assert_eq!(h.session_id, 0x11);
    assert!(h.is_response());
    assert!(h.is_related());
    assert!(!h.is_async());
    assert_eq!(header(b"\xffSMB"), None);
}

#[test]
fn walks_a_compound_chain() {
    let head = Head::new(1, 5, 9);
    let chain = smb::compound(&[
        smb::create_request(head, "docs\\a.pdf", 1),
        smb::read_request(head.related(), smb::RELATED_FILE, 0, 4096),
        smb::close_request(head.related(), smb::RELATED_FILE),
    ]);
    let parts: Vec<&[u8]> = compound(&chain).collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(create_request(parts[0]).unwrap().name, "docs\\a.pdf");
    let read = read_request(parts[1]).unwrap();
    assert!(read.file_id.is_related());
    assert_eq!(read.length, 4096);
    assert!(close_request(parts[2]).unwrap().is_related());
}

#[test]
fn a_compound_offset_that_cannot_be_followed_ends_the_chain() {
    let mut msg = smb::close_request(Head::new(1, 1, 1), (1, 2));
    msg[20..24].copy_from_slice(&10u32.to_le_bytes()); // inside the header
    assert_eq!(compound(&msg).count(), 1);
    msg[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(compound(&msg).count(), 1);
    assert_eq!(compound(&[0u8; 10]).count(), 0);
}

#[test]
fn reads_tree_create_close_and_set_info() {
    let head = Head::new(2, 0, 9);
    assert_eq!(
        tree_connect_request(&smb::tree_connect_request(head, "\\\\FS01\\finance")).as_deref(),
        Some("\\\\FS01\\finance")
    );
    assert_eq!(
        tree_connect_response(&smb::tree_connect_response(head, 2)),
        Some(share_type::PIPE)
    );
    let r = create_response(&smb::create_response(head, (4, 5), 1234, false)).unwrap();
    assert_eq!(r.end_of_file, 1234);
    assert_eq!(
        r.file_id,
        FileId {
            persistent: 4,
            volatile: 5
        }
    );
    assert!(!r.is_directory());
    assert!(!r.looks_like_pipe());
    assert!(
        create_response(&smb::create_response_pipe(head, (4, 5)))
            .unwrap()
            .looks_like_pipe()
    );
    assert!(
        create_response(&smb::create_response(head, (4, 5), 0, true))
            .unwrap()
            .is_directory()
    );
    assert_eq!(
        close_response(&smb::close_response(head, Some(99))),
        Some(Some(99))
    );
    assert_eq!(close_response(&smb::close_response(head, None)), Some(None));
    assert_eq!(
        set_end_of_file(&smb::set_end_of_file(head, (4, 5), 777)),
        Some((
            FileId {
                persistent: 4,
                volatile: 5
            },
            777
        ))
    );
}

#[test]
fn locates_read_and_write_data() {
    let head = Head::new(3, 1, 1);
    let msg = smb::read_response(head, b"hello");
    let span = read_response(&msg).unwrap();
    assert_eq!(&msg[span.offset..span.end().unwrap()], b"hello");
    let msg = smb::write_request(head, (1, 2), 4096, b"world");
    let w = write_request(&msg).unwrap();
    assert_eq!(w.offset, 4096);
    assert_eq!(&msg[w.data.offset..w.data.end().unwrap()], b"world");
    // The head alone is enough: the data offset is not checked against the bytes present.
    assert_eq!(write_request(&msg[..112]), Some(w));
}

#[test]
fn a_data_offset_inside_the_fixed_part_is_refused() {
    let mut msg = smb::read_response(Head::new(3, 1, 1), b"hello");
    msg[66] = 10;
    assert_eq!(read_response(&msg), None);
    let mut msg = smb::write_request(Head::new(3, 1, 1), (1, 2), 0, b"x");
    msg[66..68].copy_from_slice(&20u16.to_le_bytes());
    assert_eq!(write_request(&msg), None);
}

#[test]
fn reads_a_transform_header() {
    let t = transform(&smb::transform(0x42, &[1, 2, 3])).unwrap();
    assert_eq!(t.original_size, 3);
    assert_eq!(t.session_id, 0x42);
}

#[test]
fn names_are_bounded_and_sanitized() {
    let long: Vec<u8> = std::iter::repeat_n([b'a', 0], 5000).flatten().collect();
    assert_eq!(utf16_name(&long).chars().count(), MAX_NAME_BYTES / 2);
    assert_eq!(
        utf16_name(&[0x0a, 0, b'b', 0, 0x00, 0xd8]),
        "\u{fffd}b\u{fffd}"
    );
    assert_eq!(utf16_name(b"a"), "");
    // A right-to-left override hiding an extension.
    let rlo: Vec<u8> = "a\u{202e}fdp.exe"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(utf16_name(&rlo), "a\u{fffd}fdp.exe");
}

#[test]
fn truncations_never_panic() {
    let head = Head::new(1, 1, 1);
    let messages = [
        smb::tree_connect_request(head, "\\\\S\\x"),
        smb::tree_connect_response(head, 1),
        smb::create_request(head, "a.txt", 1),
        smb::create_response(head, (1, 1), 10, false),
        smb::read_request(head, (1, 1), 0, 10),
        smb::read_response(head, b"0123456789"),
        smb::write_request(head, (1, 1), 0, b"0123456789"),
        smb::write_response(head, 10),
        smb::close_request(head, (1, 1)),
        smb::close_response(head, Some(10)),
        smb::set_end_of_file(head, (1, 1), 10),
        smb::transform(1, b"xyz"),
    ];
    for msg in &messages {
        for n in 0..=msg.len() {
            let m = &msg[..n];
            let _ = header(m);
            let _ = compound(m).count();
            let _ = tree_connect_request(m);
            let _ = tree_connect_response(m);
            let _ = create_request(m);
            let _ = create_response(m);
            let _ = close_request(m);
            let _ = close_response(m);
            let _ = read_request(m);
            let _ = read_response(m);
            let _ = write_request(m);
            let _ = set_end_of_file(m);
            let _ = transform(m);
        }
    }
}

proptest::proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(proptest::num::u8::ANY, 0..400)) {
        let _ = header(&data);
        for m in compound(&data) {
            let _ = create_request(m);
            let _ = create_response(m);
            let _ = read_response(m);
            let _ = write_request(m);
            let _ = set_end_of_file(m);
            let _ = tree_connect_request(m);
        }
        let _ = utf16_name(&data);
    }
}
