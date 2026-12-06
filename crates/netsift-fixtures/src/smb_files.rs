//! Files read and written over SMB2/3 (MS-SMB2) for the SMB file extraction (Documents and
//! Pictures views): a client session that negotiates, authenticates with NTLM, connects to a share
//! and opens, reads, writes and closes files, as Windows does (large reads and writes, several
//! requests in flight answered out of order, compound `CREATE` + `READ` + `CLOSE` chains,
//! `SET_INFO` end of file before writing), plus a partial read and an SMB3 encrypted session.
//!
//! Hosts are in documentation ranges and are not used by the other scenarios.

use std::ops::Range;

use crate::documents;
use crate::images;
use crate::packet::Host;
use crate::proto::smb::{self, FileId, Head, RELATED_FILE};
use crate::scenario::{Scenario, SmbNtlm, TcpOptions, TcpSession};
use crate::time::NS_PER_MS;

/// Hosts of the SMB file sessions.
pub mod smb_hosts {
    use super::Host;

    /// LAN workstation, 192.168.1.71.
    pub fn workstation() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x71], [192, 168, 1, 71])
    }

    /// Second LAN workstation (encrypted session), 192.168.1.72.
    pub fn laptop() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x72], [192, 168, 1, 72])
    }

    /// LAN file server, 192.168.1.73.
    pub fn file_server() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x73], [192, 168, 1, 73])
    }
}

/// Share of the showcase.
pub const SHARE: &str = "\\\\FILESRV02\\projects";
/// Tree id the server gives to [`SHARE`].
const TREE: u32 = 5;
/// Session id of the showcase sessions.
const SESSION: u64 = 0x0000_4400_0000_0021;
/// Largest read or write of the client (Windows uses up to 8 MiB with SMB 3).
pub const IO_SIZE: usize = 1024 * 1024;

/// An SMB2 client session over one TCP connection (see the module documentation).
pub struct SmbClient<'a> {
    s: TcpSession<'a>,
    next_msg: u64,
    next_file: u64,
    tree: u32,
}

impl<'a> SmbClient<'a> {
    /// Opens the connection, negotiates SMB 3.1.1 without encryption, authenticates `user` with
    /// NTLM and connects to `share` (tree [`TREE`]).
    pub fn connect(
        sc: &'a mut Scenario,
        client: Host,
        server: Host,
        user: &str,
        share: &str,
    ) -> Self {
        Self::connect_on(sc, client, server, user, share, &TcpOptions::new(445))
    }

    /// The workstation of [`smb_hosts`] connecting to [`SHARE`] with TCP segments of `mss` bytes.
    pub fn connect_with_mss(sc: &'a mut Scenario, mss: u16) -> Self {
        let mut opts = TcpOptions::new(445);
        opts.mss = mss;
        Self::connect_on(
            sc,
            smb_hosts::workstation(),
            smb_hosts::file_server(),
            "jdoe",
            SHARE,
            &opts,
        )
    }

    fn connect_on(
        sc: &'a mut Scenario,
        client: Host,
        server: Host,
        user: &str,
        share: &str,
        opts: &TcpOptions,
    ) -> Self {
        let auth = SmbNtlm::v2(user, "CONTOSO");
        let s = sc.tcp_open(client, server, opts);
        let mut c = Self {
            s,
            next_msg: 0,
            next_file: 0x100,
            tree: 0,
        };
        c.authenticate(&auth);
        c.tree_connect(share, TREE, 1);
        c
    }

    fn authenticate(&mut self, auth: &SmbNtlm) {
        const MORE_PROCESSING: u32 = 0xC000_0016;
        self.s
            .client_send(&smb::nbss(&smb::smb2_negotiate_request()));
        self.s.server_send(&smb::nbss(&smb::smb2_negotiate_response(
            auth.dialect,
            0x0001,
            auth.server_guid,
        )));
        self.s
            .client_send(&smb::nbss(&smb::smb2_session_setup_request(
                &smb::ntlmssp_negotiate(),
            )));
        self.s
            .server_send(&smb::nbss(&smb::smb2_session_setup_response(
                MORE_PROCESSING,
                &smb::ntlmssp_challenge(auth.server_challenge, &auth.domain),
            )));
        self.s
            .client_send(&smb::nbss(&smb::smb2_session_setup_request(
                &smb::ntlmssp_authenticate(
                    &auth.domain,
                    &auth.user,
                    &auth.workstation,
                    &auth.lm_response,
                    &auth.nt_response,
                ),
            )));
        self.s
            .server_send(&smb::nbss(&smb::smb2_session_setup_response(0, &[])));
        self.next_msg = 3;
        self.pause();
    }

    /// Connects to `path` (`\\server\share`), answered with tree `tree` of `share_type`.
    pub fn tree_connect(&mut self, path: &str, tree: u32, share_type: u8) {
        let m = self.msg();
        self.s.client_send(&smb::nbss(&smb::tree_connect_request(
            Head::new(m, 0, SESSION),
            path,
        )));
        self.s.server_send(&smb::nbss(&smb::tree_connect_response(
            Head::new(m, tree, SESSION),
            share_type,
        )));
        self.tree = tree;
        self.pause();
    }

    fn msg(&mut self) -> u64 {
        let m = self.next_msg;
        self.next_msg += 1;
        m
    }

    fn head(&self, m: u64) -> Head {
        Head::new(m, self.tree, SESSION)
    }

    fn pause(&mut self) {
        self.s.scenario().advance(2 * NS_PER_MS);
    }

    /// Opens `name`, of `size` bytes when opened.
    pub fn open(&mut self, name: &str, size: u64) -> FileId {
        let m = self.msg();
        let file = (self.next_file, self.next_file + 0x1000);
        self.next_file += 1;
        self.s
            .client_send(&smb::nbss(&smb::create_request(self.head(m), name, 1)));
        self.s.server_send(&smb::nbss(&smb::create_response(
            self.head(m),
            file,
            size,
            false,
        )));
        self.pause();
        file
    }

    /// Reads `data` at `offset` of `file` (one request, one response).
    pub fn read(&mut self, file: FileId, offset: u64, data: &[u8]) {
        let m = self.msg();
        let len = u32::try_from(data.len()).expect("read fits");
        self.s.client_send(&smb::nbss(&smb::read_request(
            self.head(m),
            file,
            offset,
            len,
        )));
        self.s
            .server_send(&smb::nbss(&smb::read_response(self.head(m), data)));
    }

    /// Writes `data` at `offset` of `file`.
    pub fn write(&mut self, file: FileId, offset: u64, data: &[u8]) {
        let m = self.msg();
        self.s.client_send(&smb::nbss(&smb::write_request(
            self.head(m),
            file,
            offset,
            data,
        )));
        let count = u32::try_from(data.len()).expect("write fits");
        self.s
            .server_send(&smb::nbss(&smb::write_response(self.head(m), count)));
    }

    /// Sets the end of `file` to `size` (`SET_INFO`), as Windows does before writing.
    pub fn set_size(&mut self, file: FileId, size: u64) {
        let m = self.msg();
        self.s
            .client_send(&smb::nbss(&smb::set_end_of_file(self.head(m), file, size)));
        // SET_INFO response: StructureSize 2.
        let mut resp = smb::error_response(self.head(m), 0x0011);
        resp.truncate(64);
        resp.extend_from_slice(&2u16.to_le_bytes());
        self.s.server_send(&smb::nbss(&resp));
    }

    /// Closes `file`; the response reports `size` when given.
    pub fn close(&mut self, file: FileId, size: Option<u64>) {
        let m = self.msg();
        self.s
            .client_send(&smb::nbss(&smb::close_request(self.head(m), file)));
        self.s
            .server_send(&smb::nbss(&smb::close_response(self.head(m), size)));
        self.pause();
    }

    /// Opens, reads in order by [`IO_SIZE`] pieces, and closes `name`.
    pub fn read_file(&mut self, name: &str, content: &[u8]) {
        let file = self.open(name, len(content));
        for (i, piece) in content.chunks(IO_SIZE).enumerate() {
            self.read(file, (i * IO_SIZE) as u64, piece);
        }
        self.close(file, Some(len(content)));
    }

    /// Opens `name`, sends one `READ` per `piece` bytes (credits: all in flight at once), and
    /// answers them in the order of `order` (indices of the pieces), then closes it.
    pub fn read_file_out_of_order(
        &mut self,
        name: &str,
        content: &[u8],
        piece: usize,
        order: &[usize],
    ) {
        let file = self.open(name, len(content));
        let pieces: Vec<&[u8]> = content.chunks(piece).collect();
        let first = self.next_msg;
        for (i, p) in pieces.iter().enumerate() {
            let m = self.msg();
            let req = smb::read_request(
                self.head(m).with_credit_charge(1),
                file,
                (i * piece) as u64,
                u32::try_from(p.len()).expect("fits"),
            );
            self.s.client_send(&smb::nbss(&req));
        }
        for &i in order {
            let m = first + i as u64;
            self.s
                .server_send(&smb::nbss(&smb::read_response(self.head(m), pieces[i])));
        }
        self.close(file, None);
    }

    /// Creates `name` (overwrite), sets its size, writes it by [`IO_SIZE`] pieces and closes it.
    pub fn write_file(&mut self, name: &str, content: &[u8]) {
        let m = self.msg();
        let file = (self.next_file, self.next_file + 0x1000);
        self.next_file += 1;
        self.s
            .client_send(&smb::nbss(&smb::create_request(self.head(m), name, 5)));
        self.s.server_send(&smb::nbss(&smb::create_response(
            self.head(m),
            file,
            0,
            false,
        )));
        self.set_size(file, len(content));
        for (i, piece) in content.chunks(IO_SIZE).enumerate() {
            self.write(file, (i * IO_SIZE) as u64, piece);
        }
        self.close(file, Some(len(content)));
    }

    /// Reads a small file with one compound `CREATE` + `READ` + `CLOSE` request, answered by
    /// one compound response.
    pub fn read_file_compound(&mut self, name: &str, content: &[u8]) {
        let (c, r, x) = (self.msg(), self.msg(), self.msg());
        let file = (self.next_file, self.next_file + 0x1000);
        self.next_file += 1;
        let size = u32::try_from(content.len()).expect("fits");
        self.s.client_send(&smb::nbss(&smb::compound(&[
            smb::create_request(self.head(c), name, 1),
            smb::read_request(self.head(r).related(), RELATED_FILE, 0, size),
            smb::close_request(self.head(x).related(), RELATED_FILE),
        ])));
        self.s.server_send(&smb::nbss(&smb::compound(&[
            smb::create_response(self.head(c), file, len(content), false),
            smb::read_response(self.head(r).related(), content),
            smb::close_response(self.head(x).related(), Some(len(content))),
        ])));
        self.pause();
    }

    /// Opens `name` (of `content.len()` bytes) and reads only its first `keep` bytes.
    pub fn read_file_partly(&mut self, name: &str, content: &[u8], keep: usize) {
        let file = self.open(name, len(content));
        self.read(file, 0, &content[..keep]);
        self.close(file, None);
    }

    /// Writes `name` but the server refuses the second write (`STATUS_DISK_FULL`).
    pub fn write_file_refused(&mut self, name: &str, content: &[u8]) {
        const STATUS_DISK_FULL: u32 = 0xC000_007F;
        let m = self.msg();
        let file = (self.next_file, self.next_file + 0x1000);
        self.next_file += 1;
        self.s
            .client_send(&smb::nbss(&smb::create_request(self.head(m), name, 5)));
        self.s.server_send(&smb::nbss(&smb::create_response(
            self.head(m),
            file,
            0,
            false,
        )));
        let half = content.len() / 2;
        self.write(file, 0, &content[..half]);
        let m = self.msg();
        self.s.client_send(&smb::nbss(&smb::write_request(
            self.head(m),
            file,
            half as u64,
            &content[half..],
        )));
        self.s.server_send(&smb::nbss(&smb::error_response(
            self.head(m).with_status(STATUS_DISK_FULL),
            0x0009,
        )));
        self.close(file, None);
    }

    /// Closes the connection; returns the range of its packets.
    pub fn finish(self) -> Range<usize> {
        self.s.close()
    }
}

fn len(content: &[u8]) -> u64 {
    content.len() as u64
}

/// An SMB 3.1.1 session that turns encryption on after authenticating: every following message
/// is an SMB3 transform (`\xfdSMB`), including a large encrypted read. Returns its packets.
pub fn encrypted_session(sc: &mut Scenario, client: Host, server: Host) -> Range<usize> {
    let auth = SmbNtlm::v2("mlopez", "CONTOSO");
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(445));
    s.client_send(&smb::nbss(&smb::smb2_negotiate_request()));
    s.server_send(&smb::nbss(&smb::smb2_negotiate_response(
        0x0311,
        0x0001,
        auth.server_guid,
    )));
    s.client_send(&smb::nbss(&smb::smb2_session_setup_request(
        &smb::ntlmssp_negotiate(),
    )));
    s.server_send(&smb::nbss(&smb::smb2_session_setup_response(
        0xC000_0016,
        &smb::ntlmssp_challenge(auth.server_challenge, &auth.domain),
    )));
    s.client_send(&smb::nbss(&smb::smb2_session_setup_request(
        &smb::ntlmssp_authenticate(
            &auth.domain,
            &auth.user,
            &auth.workstation,
            &auth.lm_response,
            &auth.nt_response,
        ),
    )));
    s.server_send(&smb::nbss(&smb::smb2_session_setup_response(0, &[])));
    // Opaque ciphertext: a tree connect, a create, then a large read.
    let noise = |n: usize, seed: u8| -> Vec<u8> {
        (0..n)
            .map(|i| {
                u8::try_from(i % 256)
                    .unwrap_or(0)
                    .wrapping_mul(31)
                    .wrapping_add(seed)
            })
            .collect()
    };
    s.client_send(&smb::nbss(&smb::transform(SESSION, &noise(120, 1))));
    s.server_send(&smb::nbss(&smb::transform(SESSION, &noise(80, 2))));
    s.client_send(&smb::nbss(&smb::transform(SESSION, &noise(160, 3))));
    s.server_send(&smb::nbss(&smb::transform(SESSION, &noise(152, 4))));
    s.client_send(&smb::nbss(&smb::transform(SESSION, &noise(113, 5))));
    s.server_send(&smb::nbss(&smb::transform(SESSION, &noise(200_000, 6))));
    s.close()
}

/// Content of the files of [`smb_files_showcase`], in the order of the showcase.
pub fn board_report() -> Vec<u8> {
    documents::pdf("Q3 board report, projects share")
}

/// Image read by 64 KiB pieces answered out of order (an uncompressed BMP of about 190 KiB).
pub fn site_plan() -> Vec<u8> {
    images::bmp(320, 200, 2)
}

/// Archive written by the client, larger than one I/O (two `WRITE`s of up to 1 MiB).
pub fn backup_archive() -> Vec<u8> {
    let filler: Vec<u8> = (0..1_300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    documents::zip(&[
        ("backup/manifest.txt", b"projects share backup\r\n"),
        ("backup/data.bin", &filler),
    ])
}

/// Photo written by the client.
pub fn badge_photo() -> Vec<u8> {
    images::jpeg(160, 120, 1)
}

/// Word document read by one compound request.
pub fn offer_letter() -> Vec<u8> {
    documents::docx("Offer letter template")
}

/// Archive of which only the first part is read.
pub fn dataset() -> Vec<u8> {
    documents::zip(&[("dataset/readings.csv", documents::CSV)])
        .into_iter()
        .chain(std::iter::repeat_n(0x5a, 200_000))
        .collect()
}

/// Paths of the showcase, relative to [`SHARE`].
pub mod paths {
    pub const REPORT: &str = "reports\\q3-board.pdf";
    pub const SITE_PLAN: &str = "plans\\site-plan.bmp";
    pub const BACKUP: &str = "backups\\projects-2026-12.zip";
    pub const BADGE: &str = "badges\\new-hire.jpg";
    pub const OFFER: &str = "templates\\offer-letter.docx";
    pub const DATASET: &str = "data\\readings-2026.zip";
    pub const REFUSED: &str = "uploads\\notes.txt";
}

/// Complete files of [`smb_files_showcase`], stored as objects: the PDF, the BMP, the ZIP, the
/// JPEG and the DOCX (each read or written once).
pub const SMB_OBJECTS: usize = 5;
/// Of which images (Pictures view).
pub const SMB_IMAGES: usize = 2;
/// Files of the showcase seen in part only: the dataset read in part, the refused write.
pub const SMB_PARTIAL: usize = 2;

/// SMB file transfers on a projects share, starting at the scenario clock: a PDF read in order,
/// an image read by pieces answered out of order, a ZIP and a JPEG written (the ZIP by two large
/// writes), a DOCX read by a compound request, a file read in part, a write refused by the
/// server, and an encrypted SMB 3.1.1 session from a second workstation.
pub fn smb_files_showcase(sc: &mut Scenario) {
    let (ws, laptop, fs) = (
        smb_hosts::workstation(),
        smb_hosts::laptop(),
        smb_hosts::file_server(),
    );
    {
        let mut c = SmbClient::connect(sc, ws, fs, "jdoe", SHARE);
        c.read_file(paths::REPORT, &board_report());
        let plan = site_plan();
        let pieces = plan.len().div_ceil(64 * 1024);
        let order: Vec<usize> = (0..pieces).rev().collect();
        c.read_file_out_of_order(paths::SITE_PLAN, &plan, 64 * 1024, &order);
        c.write_file(paths::BACKUP, &backup_archive());
        c.write_file(paths::BADGE, &badge_photo());
        c.read_file_compound(paths::OFFER, &offer_letter());
        let data = dataset();
        c.read_file_partly(paths::DATASET, &data, 64 * 1024);
        c.write_file_refused(paths::REFUSED, b"meeting notes\r\nbudget: draft\r\n");
        c.finish();
    }
    sc.advance(500 * NS_PER_MS);
    encrypted_session(sc, laptop, fs);
    sc.advance(500 * NS_PER_MS);
}
