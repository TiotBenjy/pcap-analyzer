//! IBM MQ channels (TCP 1414 and a non-standard port) for the IBM MQ view: an encoder of
//! transmission segments and MQI structures ([`wire`]), and scenarios: an application on a
//! little-endian client channel (user ID data, MQCONNX with security parameters, MQOPEN, MQPUT,
//! MQGET, MQCLOSE, MQDISC), a mainframe client in EBCDIC and big endian (MQPUT1 with a version-3
//! object descriptor), a connection refused with `MQRC_NOT_AUTHORIZED`, a message channel
//! between two queue managers (transmission queue headers), a client channel on another port, and
//! traffic that must not be taken for IBM MQ; then (phase 2) a message longer than a segment,
//! shared conversations, a connection picked up in the middle, repeated refusals, privileged
//! users and system channels, a public queue manager and TLS channels named by their SNI.
//!
//! The layouts follow what is public (`docs/specs/ibm-mq.md`): the MQI structures of the IBM MQ
//! documentation, and the transmission segment header, initial data, user ID data and MQCONN
//! request as written by the Metasploit Framework modules (BSD-3-Clause). Where the wire form is
//! not published (segment type of message data on a message channel, content of the security
//! parameters, pointers inside structures), the encoder picks a value that the parser does not
//! rely on, and says so.
//!
//! Hosts are invented RFC 1918 addresses. Every password is a fake, fixture-only value.

use crate::packet::Host;
use crate::scenario::{Scenario, TcpOptions, TcpSession};
use crate::time::NS_PER_MS;

/// IBM MQ port.
pub const PORT: u16 = 1414;
/// Port of the second listener of `QM1` (detected by its initial data).
pub const CUSTOM_PORT: u16 = 1415;

/// Encoder of IBM MQ transmission segments and MQI structures.
pub mod wire {
    /// Byte order of the integers written.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Order {
        Big,
        Little,
    }

    impl Order {
        pub fn u16(self, v: u16) -> [u8; 2] {
            match self {
                Self::Big => v.to_be_bytes(),
                Self::Little => v.to_le_bytes(),
            }
        }

        pub fn u32(self, v: u32) -> [u8; 4] {
            match self {
                Self::Big => v.to_be_bytes(),
                Self::Little => v.to_le_bytes(),
            }
        }

        pub fn i32(self, v: i32) -> [u8; 4] {
            self.u32(v.cast_unsigned())
        }

        /// `ByteOrder` byte of the segment header.
        pub fn byte(self) -> u8 {
            match self {
                Self::Big => 1,
                Self::Little => 2,
            }
        }

        /// Native `MQENC_*` of a platform with this byte order (273 on AIX or z/OS without S/390
        /// floats, 546 on x86).
        pub fn encoding(self) -> u32 {
            match self {
                Self::Big => 0x111,
                Self::Little => 0x222,
            }
        }
    }

    /// Character set of the text fields written.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Charset {
        /// ASCII (CCSID 819).
        Ascii,
        /// EBCDIC (CCSID 500), invariant characters only.
        Ebcdic,
    }

    impl Charset {
        pub fn ccsid(self) -> u16 {
            match self {
                Self::Ascii => 819,
                Self::Ebcdic => 500,
            }
        }

        fn byte(self, c: char) -> u8 {
            match self {
                Self::Ascii => u8::try_from(c).expect("ASCII text"),
                Self::Ebcdic => ebcdic(c),
            }
        }
    }

    /// EBCDIC (CCSID 500) code of an invariant character.
    fn ebcdic(c: char) -> u8 {
        let from = |base: u8, first: char| {
            base + u8::try_from(u32::from(c) - u32::from(first)).expect("letter or digit")
        };
        match c {
            ' ' => 0x40,
            '.' => 0x4b,
            '<' => 0x4c,
            '(' => 0x4d,
            '+' => 0x4e,
            '&' => 0x50,
            '*' => 0x5c,
            ')' => 0x5d,
            ';' => 0x5e,
            ',' => 0x6b,
            '>' => 0x6e,
            '?' => 0x6f,
            '\'' => 0x7d,
            '=' => 0x7e,
            '"' => 0x7f,
            '-' => 0x60,
            '/' => 0x61,
            '%' => 0x6c,
            '_' => 0x6d,
            ':' => 0x7a,
            'a'..='i' => from(0x81, 'a'),
            'j'..='r' => from(0x91, 'j'),
            's'..='z' => from(0xa2, 's'),
            'A'..='I' => from(0xc1, 'A'),
            'J'..='R' => from(0xd1, 'J'),
            'S'..='Z' => from(0xe2, 'S'),
            '0'..='9' => from(0xf0, '0'),
            _ => panic!("no invariant EBCDIC code for {c:?}"),
        }
    }

    /// Fixed-width text field, padded with blanks.
    pub fn name(s: &str, width: usize, cs: Charset) -> Vec<u8> {
        assert!(s.chars().count() <= width, "{s:?} longer than {width}");
        let mut out: Vec<u8> = s.chars().map(|c| cs.byte(c)).collect();
        out.resize(width, cs.byte(' '));
        out
    }

    /// Transmission segment header.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Tsh {
        /// `TSHM` form with the conversation and request identifiers.
        pub multiplexed: Option<(u32, u32)>,
        pub order: Order,
        pub segment_type: u8,
        pub ctl_flags1: u8,
        pub encoding: u32,
        pub ccsid: u16,
    }

    impl Tsh {
        /// `TSH ` header with the native encoding of `order`, ASCII.
        pub fn new(order: Order, segment_type: u8) -> Self {
            Self {
                multiplexed: None,
                order,
                segment_type,
                ctl_flags1: 0x30,
                encoding: order.encoding(),
                ccsid: Charset::Ascii.ccsid(),
            }
        }

        /// `TSHM` header.
        #[must_use]
        pub fn conversation(mut self, conversation: u32, request: u32) -> Self {
            self.multiplexed = Some((conversation, request));
            self
        }

        #[must_use]
        pub fn charset(mut self, cs: Charset) -> Self {
            self.ccsid = cs.ccsid();
            self
        }

        /// The segment: header then `data`.
        pub fn encode(&self, data: &[u8]) -> Vec<u8> {
            let header = if self.multiplexed.is_some() { 36 } else { 28 };
            let len = u32::try_from(header + data.len()).expect("segment fits");
            let mut out = Vec::with_capacity(header + data.len());
            match self.multiplexed {
                None => out.extend_from_slice(b"TSH "),
                Some(_) => out.extend_from_slice(b"TSHM"),
            }
            out.extend(len.to_be_bytes());
            if let Some((conversation, request)) = self.multiplexed {
                out.extend(conversation.to_be_bytes());
                out.extend(request.to_be_bytes());
            }
            out.push(self.order.byte());
            out.push(self.segment_type);
            out.push(self.ctl_flags1);
            out.push(0);
            out.extend([0u8; 8]);
            out.extend(self.order.u32(self.encoding));
            out.extend(self.order.u16(self.ccsid));
            out.extend([0u8; 2]);
            out.extend_from_slice(data);
            out
        }
    }

    /// Segment types used by the scenarios.
    pub mod seg {
        pub const INITIAL_DATA: u8 = 0x01;
        pub const USER_ID: u8 = 0x08;
        pub const CONN: u8 = 0x81;
        pub const DISC: u8 = 0x82;
        pub const OPEN: u8 = 0x83;
        pub const CLOSE: u8 = 0x84;
        pub const GET: u8 = 0x85;
        pub const PUT: u8 = 0x86;
        pub const PUT1: u8 = 0x87;
        /// Reply to a request type.
        pub const fn reply(request: u8) -> u8 {
            request + 0x10
        }
        /// Message data on a message channel. The type is not published; the parser finds the
        /// transmission queue header whatever the type, so any undocumented value does.
        pub const MESSAGE_DATA: u8 = 0x04;
    }

    /// Initial data (`ID  `).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct IdSpec {
        pub fap_level: u8,
        pub channel: String,
        pub queue_manager: String,
        pub max_msg_batch: u16,
        pub max_trans_size: u32,
        pub max_msg_size: u32,
        pub heartbeat: u32,
        pub conversations_per_socket: u32,
        pub ini_err_flags1: u8,
        pub product_id: String,
        pub mqm_id: String,
    }

    impl IdSpec {
        /// What a client of IBM MQ 9.4 sends on `channel` to `queue_manager`.
        pub fn new(channel: &str, queue_manager: &str) -> Self {
            Self {
                fap_level: 13,
                channel: channel.into(),
                queue_manager: queue_manager.into(),
                max_msg_batch: 50,
                max_trans_size: 32_748,
                max_msg_size: 4_194_304,
                heartbeat: 300,
                conversations_per_socket: 10,
                ini_err_flags1: 0,
                product_id: "MQMM09040000".into(),
                mqm_id: String::new(),
            }
        }

        /// 208 bytes, through the MQM identifier.
        pub fn encode(&self, order: Order, cs: Charset) -> Vec<u8> {
            let mut out = b"ID  ".to_vec();
            out.push(self.fap_level);
            out.extend([0x26, 0, self.ini_err_flags1]); // CapFlag1, ECapFlag1, IniErrFlg1.
            out.extend([0u8; 2]);
            out.extend(order.u16(self.max_msg_batch));
            out.extend(order.u32(self.max_trans_size));
            out.extend(order.u32(self.max_msg_size));
            out.extend(order.u32(999_999_999)); // SeqWrapVal.
            out.extend(name(&self.channel, 20, cs));
            out.extend([0x51, 0]); // CapFlag2, ECapFlag2.
            out.extend(order.u16(cs.ccsid()));
            out.extend(name(&self.queue_manager, 48, cs));
            out.extend(order.u32(self.heartbeat));
            out.extend(order.u16(138)); // EFLLength.
            out.extend([0, 0]); // IniErrFlg2, reserved.
            out.extend([0x00, 0xff]); // Header compression list.
            out.extend([0x00]);
            out.extend([0xff; 15]); // Message compression list.
            out.extend([0u8; 2]);
            out.extend(order.u32(0)); // SSLKeyRst.
            out.extend(order.u32(self.conversations_per_socket));
            out.extend([0x08, 0, 0, 0]); // CapFlag3, ECapFlag3, reserved.
            out.extend(order.u32(4242)); // ProcessId.
            out.extend(order.u32(1)); // ThreadId.
            out.extend(order.u32(27)); // TraceId.
            out.extend(name(&self.product_id, 12, cs));
            out.extend(name(&self.mqm_id, 48, cs));
            out
        }
    }

    /// User ID data (`UID `): short user ID, 12-byte password field (NUL padded), long user ID,
    /// security identifier length.
    pub fn uid(user: &str, password: &[u8], cs: Charset) -> Vec<u8> {
        assert!(password.len() <= 12, "the password field has 12 bytes");
        let mut out = b"UID ".to_vec();
        out.extend(name(user, 12, cs));
        let mut pw = password.to_vec();
        pw.resize(12, 0);
        out.extend(pw);
        out.extend(name(user, 64, cs));
        out.push(0);
        out.extend([0u8; 39]);
        out
    }

    /// API header: reply length, completion code, reason, object handle.
    pub fn api_header(
        order: Order,
        reply_length: u32,
        comp_code: u32,
        reason: u32,
        hobj: u32,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend(order.u32(reply_length));
        out.extend(order.u32(comp_code));
        out.extend(order.u32(reason));
        out.extend(order.u32(hobj));
        out
    }

    /// MQCONN request fields: queue manager, application name and type, accounting token.
    pub fn conn(
        order: Order,
        queue_manager: &str,
        appl_name: &str,
        appl_type: i32,
        cs: Charset,
    ) -> Vec<u8> {
        let mut out = name(queue_manager, 48, cs);
        out.extend(name(appl_name, 28, cs));
        out.extend(order.i32(appl_type));
        out.extend([0u8; 32]);
        out
    }

    /// MQCSP version 1 with 8-byte pointers. The user ID and password referenced by its offsets
    /// are not written: their wire form is not published, and the password is protected by
    /// IBM MQ 8.0 and later on a channel without TLS.
    pub fn csp(order: Order, auth_type: i32) -> Vec<u8> {
        let mut out = b"CSP ".to_vec();
        out.extend(order.u32(1));
        out.extend(order.i32(auth_type));
        out.resize(56, 0);
        out
    }

    /// MQOD fields written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OdSpec {
        pub version: u32,
        /// Size of a pointer on the wire (0, 4 or 8): changes the size of versions 2 and later.
        pub pointer: usize,
        pub object_type: i32,
        pub name: String,
        pub queue_manager: String,
        pub dynamic: String,
        pub alternate_user: String,
    }

    impl OdSpec {
        /// Version-1 descriptor of a queue.
        pub fn queue(name: &str) -> Self {
            Self {
                version: 1,
                pointer: 8,
                object_type: 1,
                name: name.into(),
                queue_manager: String::new(),
                dynamic: "AMQ.*".into(),
                alternate_user: String::new(),
            }
        }

        /// Size of the structure.
        pub fn size(&self) -> usize {
            let w = self.pointer;
            let v2 = 168 + 24 + 2 * w;
            let v3 = v2 + 136;
            let v4 = v3 + 3 * (w + 16) + 4;
            match self.version {
                1 => 168,
                2 => v2,
                3 => v3,
                _ if w == 8 => v4.next_multiple_of(8),
                _ => v4,
            }
        }

        pub fn encode(&self, order: Order, cs: Charset) -> Vec<u8> {
            let mut out = b"OD  ".to_vec();
            out.extend(order.u32(self.version));
            out.extend(order.i32(self.object_type));
            out.extend(name(&self.name, 48, cs));
            out.extend(name(&self.queue_manager, 48, cs));
            out.extend(name(&self.dynamic, 48, cs));
            out.extend(name(&self.alternate_user, 12, cs));
            out.resize(self.size(), 0);
            out
        }
    }

    /// MQMD fields written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MdSpec {
        pub version: u32,
        pub msg_type: i32,
        pub expiry: i32,
        pub encoding: i32,
        pub ccsid: i32,
        pub format: String,
        pub priority: i32,
        pub persistence: i32,
        pub msg_id: [u8; 24],
        pub correl_id: [u8; 24],
        pub reply_to_q: String,
        pub reply_to_qmgr: String,
        pub user: String,
        pub appl_type: i32,
        pub appl_name: String,
        pub put_date: String,
        pub put_time: String,
    }

    impl MdSpec {
        /// Version-2 datagram in text format (`MQSTR`), identifiers derived from `seed`.
        pub fn datagram(user: &str, appl_type: i32, appl_name: &str, seed: u8) -> Self {
            let mut msg_id = *b"AMQ QM1         \0\0\0\0\0\0\0\0";
            msg_id[23] = seed;
            Self {
                version: 2,
                msg_type: 8,
                expiry: -1,
                encoding: 546,
                ccsid: 1208,
                format: "MQSTR".into(),
                priority: 4,
                persistence: 1,
                msg_id,
                correl_id: [0; 24],
                reply_to_q: String::new(),
                reply_to_qmgr: String::new(),
                user: user.into(),
                appl_type,
                appl_name: appl_name.into(),
                put_date: "20261201".into(),
                put_time: "09300000".into(),
            }
        }

        pub fn encode(&self, order: Order, cs: Charset) -> Vec<u8> {
            let mut out = b"MD  ".to_vec();
            out.extend(order.u32(self.version));
            out.extend(order.i32(0)); // Report.
            out.extend(order.i32(self.msg_type));
            out.extend(order.i32(self.expiry));
            out.extend(order.i32(0)); // Feedback.
            out.extend(order.i32(self.encoding));
            out.extend(order.i32(self.ccsid));
            out.extend(name(&self.format, 8, cs));
            out.extend(order.i32(self.priority));
            out.extend(order.i32(self.persistence));
            out.extend(self.msg_id);
            out.extend(self.correl_id);
            out.extend(order.i32(0)); // BackoutCount.
            out.extend(name(&self.reply_to_q, 48, cs));
            out.extend(name(&self.reply_to_qmgr, 48, cs));
            out.extend(name(&self.user, 12, cs));
            out.extend([0u8; 32]); // AccountingToken.
            out.extend(name("", 32, cs)); // ApplIdentityData.
            out.extend(order.i32(self.appl_type));
            out.extend(name(&self.appl_name, 28, cs));
            out.extend(name(&self.put_date, 8, cs));
            out.extend(name(&self.put_time, 8, cs));
            out.extend(name("", 4, cs)); // ApplOriginData.
            if self.version >= 2 {
                out.extend([0u8; 24]); // GroupId.
                out.extend(order.i32(1)); // MsgSeqNumber.
                out.extend(order.i32(0)); // Offset.
                out.extend(order.i32(0)); // MsgFlags.
                out.extend(order.i32(-1)); // OriginalLength.
            }
            out
        }
    }

    /// MQPMO of `version` with pointers of `pointer` bytes.
    pub fn pmo(order: Order, version: u32, pointer: usize, options: i32, cs: Charset) -> Vec<u8> {
        let len = match (version, pointer) {
            (1, _) => 128,
            (2, w) => 144 + 2 * w,
            (_, w) => (144 + 2 * w).next_multiple_of(8) + 24,
        };
        let mut out = b"PMO ".to_vec();
        out.extend(order.u32(version));
        out.extend(order.i32(options));
        out.extend([0u8; 20]);
        out.extend(name("", 48, cs));
        out.extend(name("", 48, cs));
        out.resize(len, 0);
        out
    }

    /// MQGMO of `version`.
    pub fn gmo(order: Order, version: u32, options: i32, wait: i32, cs: Charset) -> Vec<u8> {
        let len = [72, 80, 100, 112][usize::try_from(version - 1).expect("version 1 to 4")];
        let mut out = b"GMO ".to_vec();
        out.extend(order.u32(version));
        out.extend(order.i32(options));
        out.extend(order.i32(wait));
        out.extend([0u8; 8]);
        out.extend(name("", 48, cs));
        if version >= 2 {
            out.extend(order.i32(3)); // MQMO_MATCH_MSG_ID | MQMO_MATCH_CORREL_ID.
            out.extend([b' '; 4]);
        }
        if version >= 3 {
            out.extend([0u8; 16]);
            out.extend(order.i32(-1));
        }
        out.resize(len, 0);
        out
    }

    /// MQXQH: remote queue and queue manager, then a version-1 MQMD.
    pub fn xqh(
        order: Order,
        remote_q: &str,
        remote_qmgr: &str,
        md: &MdSpec,
        cs: Charset,
    ) -> Vec<u8> {
        let mut out = b"XQH ".to_vec();
        out.extend(order.u32(1));
        out.extend(name(remote_q, 48, cs));
        out.extend(name(remote_qmgr, 48, cs));
        let mut v1 = md.clone();
        v1.version = 1;
        out.extend(v1.encode(order, cs));
        out
    }
}

use wire::{Charset, IdSpec, MdSpec, OdSpec, Order, Tsh, seg};

/// Hosts of the IBM MQ connections.
pub mod mq_hosts {
    use super::Host;

    /// Queue manager `QM1`, 192.168.1.45.
    pub fn qm1() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x45], [192, 168, 1, 45])
    }

    /// Queue manager `QM2`, 192.168.1.46.
    pub fn qm2() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x46], [192, 168, 1, 46])
    }

    /// Application server (`orders-service`), 192.168.1.70.
    pub fn app() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x70], [192, 168, 1, 70])
    }

    /// Mainframe batch (EBCDIC, big endian), 192.168.1.71.
    pub fn mainframe() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x71], [192, 168, 1, 71])
    }

    /// Workstation of an unauthorized user, 192.168.1.72.
    pub fn intruder() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x72], [192, 168, 1, 72])
    }

    /// Queue manager `QMCLOUD` of a hosting provider, public address 82.165.30.45 (behind the
    /// router).
    pub fn cloud_qmgr() -> Host {
        Host::v4(crate::scenarios::hosts::router().mac, [82, 165, 30, 45])
    }
}

/// `MQAT_UNIX`.
pub const MQAT_UNIX: i32 = 6;
/// `MQAT_JAVA`.
pub const MQAT_JAVA: i32 = 28;
/// `MQAT_BATCH`.
pub const MQAT_BATCH: i32 = 32;
/// `MQRC_NOT_AUTHORIZED`.
pub const MQRC_NOT_AUTHORIZED: u32 = 2035;
/// `MQRC_NO_MSG_AVAILABLE`.
pub const MQRC_NO_MSG_AVAILABLE: u32 = 2033;

const GAP_NS: i64 = 30 * NS_PER_MS;

/// Reply to a call: completion code, reason, object handle, data after the API header.
#[derive(Clone, Copy)]
struct Reply<'b> {
    cc: u32,
    rc: u32,
    hobj: u32,
    body: &'b [u8],
}

impl<'b> Reply<'b> {
    const OK: Reply<'static> = Reply {
        cc: 0,
        rc: 0,
        hobj: 0,
        body: &[],
    };

    fn ok(hobj: u32, body: &'b [u8]) -> Self {
        Self {
            hobj,
            body,
            ..Reply::OK
        }
    }

    fn failed(rc: u32) -> Self {
        Self {
            cc: 2,
            rc,
            ..Reply::OK
        }
    }
}

/// Client side of one channel instance: the header of each segment and the current request.
struct Channel<'s, 'a> {
    s: &'s mut TcpSession<'a>,
    order: Order,
    cs: Charset,
    /// Conversation of the `TSHM` headers after the initial data; `None`: `TSH ` only.
    conversation: Option<u32>,
    request: u32,
}

impl Channel<'_, '_> {
    fn header(&self, segment_type: u8) -> Tsh {
        let t = Tsh::new(self.order, segment_type).charset(self.cs);
        match self.conversation {
            Some(c) => t.conversation(c, self.request),
            None => t,
        }
    }

    /// Initial data both ways (always `TSH `), as negotiated by the queue manager.
    fn negotiate(&mut self, client: &IdSpec, server: &IdSpec) {
        let t = Tsh::new(self.order, seg::INITIAL_DATA).charset(self.cs);
        self.s
            .client_send(&t.encode(&client.encode(self.order, self.cs)));
        self.s
            .server_send(&t.encode(&server.encode(self.order, self.cs)));
        self.s.scenario().advance(GAP_NS);
    }

    /// A call: request with `body` after the API header (object handle `hobj`), then the reply.
    fn call(&mut self, request_type: u8, hobj: u32, body: &[u8], reply: &Reply<'_>) {
        let Reply {
            cc,
            rc,
            hobj: reply_hobj,
            body: reply,
        } = *reply;
        self.request += 1;
        let req = self.header(request_type);
        let rep = self.header(seg::reply(request_type));
        let header = if self.conversation.is_some() { 36 } else { 28 };
        let len = |b: &[u8]| u32::try_from(header + 16 + b.len()).expect("segment fits");
        let mut data = wire::api_header(self.order, len(body), 0, 0, hobj);
        data.extend_from_slice(body);
        self.s.client_send(&req.encode(&data));
        let mut data = wire::api_header(self.order, len(reply), cc, rc, reply_hobj);
        data.extend_from_slice(reply);
        self.s.server_send(&rep.encode(&data));
        self.s.scenario().advance(GAP_NS);
    }
}

/// `orders-service` on a little-endian client channel `APP1.SVRCONN` to `QM1` (shared
/// conversations, `TSHM`): user ID data with a password, MQCONNX with security parameters,
/// MQOPEN of `ORDERS.IN` and two MQPUT (the second with a version-3 MQPMO), MQOPEN of
/// `ORDERS.REPLY`, an MQGET that returns a reply and one that finds nothing, MQCLOSE, MQDISC.
pub fn app_session(sc: &mut Scenario, client: Host, qmgr: Host, port: u16, password: &str) {
    let mut s = sc.tcp_open(client, qmgr, &TcpOptions::new(port));
    let mut ch = Channel {
        s: &mut s,
        order: Order::Little,
        cs: Charset::Ascii,
        conversation: Some(1),
        request: 0,
    };
    let id = IdSpec::new("APP1.SVRCONN", "QM1");
    ch.negotiate(&id, &id);
    let uid = wire::uid("appuser", password.as_bytes(), ch.cs);
    let segment = ch.header(seg::USER_ID).encode(&uid);
    ch.s.client_send(&segment);
    let mut conn = wire::conn(ch.order, "QM1", "orders-service", MQAT_JAVA, ch.cs);
    conn.extend(wire::csp(ch.order, 1));
    ch.call(seg::CONN, 0, &conn, &Reply::OK);
    let open = OdSpec::queue("ORDERS.IN").encode(ch.order, ch.cs);
    ch.call(seg::OPEN, 0, &open, &Reply::ok(1, &open));
    for (i, (pmo_version, text)) in [
        (2, &br#"{"order":42,"qty":3}"#[..]),
        (3, &br#"{"order":43,"qty":1}"#[..]),
    ]
    .into_iter()
    .enumerate()
    {
        let md = MdSpec::datagram(
            "appuser",
            MQAT_JAVA,
            "orders-service",
            u8::try_from(i).expect("small"),
        );
        let mut put = md.encode(ch.order, ch.cs);
        put.extend(wire::pmo(ch.order, pmo_version, 8, 0x44, ch.cs));
        put.extend(ch.order.u32(u32::try_from(text.len()).expect("small")));
        put.extend_from_slice(text);
        let mut reply = md.encode(ch.order, ch.cs);
        reply.extend(wire::pmo(ch.order, pmo_version, 8, 0x44, ch.cs));
        ch.call(seg::PUT, 1, &put, &Reply::ok(1, &reply));
    }
    let open = OdSpec::queue("ORDERS.REPLY").encode(ch.order, ch.cs);
    ch.call(seg::OPEN, 0, &open, &Reply::ok(2, &open));
    let mut md = MdSpec::datagram("", 0, "", 0);
    md.format = String::new();
    let mut get = md.encode(ch.order, ch.cs);
    get.extend(wire::gmo(ch.order, 4, 0x4001, 5000, ch.cs));
    get.extend(ch.order.u32(4096));
    let mut reply_md = MdSpec::datagram("svcuser", MQAT_UNIX, "order-processor", 9);
    reply_md.msg_type = 2;
    let text = br#"{"order":42,"status":"accepted"}"#;
    let mut reply = reply_md.encode(ch.order, ch.cs);
    reply.extend(wire::gmo(ch.order, 4, 0x4001, 5000, ch.cs));
    reply.extend(ch.order.u32(u32::try_from(text.len()).expect("small")));
    reply.extend_from_slice(text);
    ch.call(seg::GET, 2, &get, &Reply::ok(2, &reply));
    ch.call(seg::GET, 2, &get, &Reply::failed(MQRC_NO_MSG_AVAILABLE));
    ch.call(seg::CLOSE, 1, &[0; 4], &Reply::OK);
    ch.call(seg::CLOSE, 2, &[0; 4], &Reply::OK);
    ch.call(seg::DISC, 0, &[], &Reply::OK);
    s.close();
}

/// Mainframe batch job on `BATCH.SVRCONN` to `QMZ1`, big endian and EBCDIC, `TSH ` only: user ID
/// data without password, MQCONN, then MQPUT1 of `PAYROLL.REQUEST` with a version-3 MQOD (4-byte
/// pointers), a version-1 MQMD and MQPMO.
pub fn mainframe_session(sc: &mut Scenario, client: Host, qmgr: Host) {
    let mut s = sc.tcp_open(client, qmgr, &TcpOptions::new(PORT));
    let mut ch = Channel {
        s: &mut s,
        order: Order::Big,
        cs: Charset::Ebcdic,
        conversation: None,
        request: 0,
    };
    let mut id = IdSpec::new("BATCH.SVRCONN", "QMZ1");
    id.product_id = "MQMM09030000".into();
    ch.negotiate(&id, &id);
    let segment = ch
        .header(seg::USER_ID)
        .encode(&wire::uid("PAYBATCH", b"", ch.cs));
    ch.s.client_send(&segment);
    let conn = wire::conn(ch.order, "QMZ1", "PAYROLL", MQAT_BATCH, ch.cs);
    ch.call(seg::CONN, 0, &conn, &Reply::OK);
    let mut od = OdSpec::queue("PAYROLL.REQUEST");
    od.version = 3;
    od.pointer = 4;
    let mut md = MdSpec::datagram("PAYBATCH", MQAT_BATCH, "PAYROLL", 1);
    md.version = 1;
    md.encoding = 785;
    md.ccsid = 500;
    let text = wire::name("PAY RUN 2026 12", 15, ch.cs);
    let mut put1 = od.encode(ch.order, ch.cs);
    put1.extend(md.encode(ch.order, ch.cs));
    put1.extend(wire::pmo(ch.order, 1, 4, 0, ch.cs));
    put1.extend(ch.order.u32(u32::try_from(text.len()).expect("small")));
    put1.extend(&text);
    ch.call(seg::PUT1, 0, &put1, &Reply::OK);
    ch.call(seg::DISC, 0, &[], &Reply::OK);
    s.close();
}

/// A user without authority: MQCONN refused with `MQRC_NOT_AUTHORIZED`, then the client closes.
pub fn rejected_session(sc: &mut Scenario, client: Host, qmgr: Host, password: &str) {
    let mut s = sc.tcp_open(client, qmgr, &TcpOptions::new(PORT));
    let mut ch = Channel {
        s: &mut s,
        order: Order::Little,
        cs: Charset::Ascii,
        conversation: Some(1),
        request: 0,
    };
    let id = IdSpec::new("SYSTEM.DEF.SVRCONN", "QM1");
    ch.negotiate(&id, &id);
    let segment = ch
        .header(seg::USER_ID)
        .encode(&wire::uid("guest", password.as_bytes(), ch.cs));
    ch.s.client_send(&segment);
    let conn = wire::conn(ch.order, "QM1", "amqsputc", MQAT_UNIX, ch.cs);
    ch.call(seg::CONN, 0, &conn, &Reply::failed(MQRC_NOT_AUTHORIZED));
    s.close();
}

/// Sender channel `QM1.TO.QM2` from `QM1` to `QM2`: initial data, then two messages for
/// `INVOICES` behind their transmission queue headers.
pub fn message_channel(sc: &mut Scenario, sender: Host, receiver: Host) {
    let mut s = sc.tcp_open(sender, receiver, &TcpOptions::new(PORT));
    let order = Order::Little;
    let cs = Charset::Ascii;
    let mut id = IdSpec::new("QM1.TO.QM2", "QM1");
    id.conversations_per_socket = 0;
    let t = Tsh::new(order, seg::INITIAL_DATA);
    s.client_send(&t.encode(&id.encode(order, cs)));
    id.queue_manager = "QM2".into();
    s.server_send(&t.encode(&id.encode(order, cs)));
    for (i, text) in [&b"invoice 1001"[..], &b"invoice 1002"[..]]
        .into_iter()
        .enumerate()
    {
        let md = MdSpec::datagram(
            "billing",
            MQAT_UNIX,
            "billing-batch",
            u8::try_from(i).expect("small"),
        );
        let mut data = wire::xqh(order, "INVOICES", "QM2", &md, cs);
        data.extend_from_slice(text);
        s.client_send(&Tsh::new(order, seg::MESSAGE_DATA).encode(&data));
        s.scenario().advance(GAP_NS);
    }
    s.close();
}

/// Traffic that is not IBM MQ: binary on 1414, and on another port a stream starting with `TSH `
/// whose byte order and segment type are not those of initial data.
pub fn not_mq(sc: &mut Scenario, client: Host, server: Host) {
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(PORT));
    s.client_send(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00]);
    s.server_send(b"no\r\n");
    s.close();
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(1416));
    let mut fake = b"TSH \0\0\0\x30".to_vec();
    fake.extend([7, 0x81, 0, 0]);
    fake.resize(48, b'x');
    s.client_send(&fake);
    s.close();
}

/// One API segment: the API header (`cc`, `rc`, `hobj`, reply length of the whole segment), then
/// `body`, behind `t`.
fn api_segment(t: Tsh, order: Order, cc: u32, rc: u32, hobj: u32, body: &[u8]) -> Vec<u8> {
    let header = if t.multiplexed.is_some() { 36 } else { 28 };
    let len = u32::try_from(header + 16 + body.len()).expect("segment fits");
    let mut data = wire::api_header(order, len, cc, rc, hobj);
    data.extend_from_slice(body);
    t.encode(&data)
}

/// Text of `len` bytes for a long message: a JSON document of order lines, cut at `len`.
pub fn bulk_text(len: usize) -> Vec<u8> {
    let mut out = b"{\"batch\":7,\"lines\":[".to_vec();
    let mut i = 0u32;
    while out.len() < len {
        out.extend(format!("{{\"sku\":\"A-{i:04}\",\"qty\":{}}},", i % 9 + 1).bytes());
        i += 1;
    }
    out.truncate(len);
    out
}

/// Length of the long message of [`long_message_session`].
pub const LONG_MESSAGE_LEN: usize = 2_600;
/// Transmission segment size negotiated by [`long_message_session`].
pub const LONG_MESSAGE_SEGMENT: usize = 1_024;

/// `bulk-loader` on `APP1.SVRCONN` to `QM1` with a negotiated segment size of 1 KiB: an MQPUT
/// whose message ([`LONG_MESSAGE_LEN`] bytes) spans four segments. The first segment holds the
/// MQMD, the MQPMO, the length and the start of the data; the next ones carry the rest of the
/// data with the same type, conversation and request identifier. That continuation form is not
/// published: it is the assumption 6 of `docs/specs/ibm-mq.md`.
pub fn long_message_session(sc: &mut Scenario, client: Host, qmgr: Host) {
    let mut s = sc.tcp_open(client, qmgr, &TcpOptions::new(PORT));
    let mut ch = Channel {
        s: &mut s,
        order: Order::Little,
        cs: Charset::Ascii,
        conversation: Some(1),
        request: 0,
    };
    let mut id = IdSpec::new("APP1.SVRCONN", "QM1");
    id.max_trans_size = u32::try_from(LONG_MESSAGE_SEGMENT).expect("small");
    ch.negotiate(&id, &id);
    let conn = wire::conn(ch.order, "QM1", "bulk-loader", MQAT_JAVA, ch.cs);
    ch.call(seg::CONN, 0, &conn, &Reply::OK);
    let open = OdSpec::queue("ORDERS.BULK").encode(ch.order, ch.cs);
    ch.call(seg::OPEN, 0, &open, &Reply::ok(3, &open));
    let text = bulk_text(LONG_MESSAGE_LEN);
    let md = MdSpec::datagram("appuser", MQAT_JAVA, "bulk-loader", 7);
    let mut put = md.encode(ch.order, ch.cs);
    put.extend(wire::pmo(ch.order, 2, 8, 0x44, ch.cs));
    put.extend(ch.order.u32(u32::try_from(text.len()).expect("small")));
    ch.request += 1;
    let t = ch.header(seg::PUT);
    // First segment: API header, structures, length and as much data as fits.
    let room = LONG_MESSAGE_SEGMENT - 36 - 16 - put.len();
    let (first, rest) = text.split_at(room);
    let mut body = put.clone();
    body.extend_from_slice(first);
    let mut data = wire::api_header(ch.order, 0, 0, 0, 3);
    data.extend_from_slice(&body);
    let segment = t.encode(&data);
    assert_eq!(segment.len(), LONG_MESSAGE_SEGMENT);
    ch.s.client_send(&segment);
    for part in rest.chunks(LONG_MESSAGE_SEGMENT - 36) {
        ch.s.client_send(&t.encode(part));
    }
    let mut reply = md.encode(ch.order, ch.cs);
    reply.extend(wire::pmo(ch.order, 2, 8, 0x44, ch.cs));
    let rep = ch.header(seg::reply(seg::PUT));
    let segment = api_segment(rep, ch.order, 0, 0, 3, &reply);
    ch.s.server_send(&segment);
    ch.s.scenario().advance(GAP_NS);
    ch.call(seg::CLOSE, 3, &[0; 4], &Reply::OK);
    ch.call(seg::DISC, 0, &[], &Reply::OK);
    s.close();
}

/// Two conversations of `inventory-sync` sharing one channel instance (`TSHM`, `SHARECNV`):
/// each opens a queue and gets the same object handle (1); their MQPUT requests cross and the
/// replies come back in the other order, matched by request identifier.
pub fn shared_conversations_session(sc: &mut Scenario, client: Host, qmgr: Host) {
    let mut s = sc.tcp_open(client, qmgr, &TcpOptions::new(PORT));
    let order = Order::Little;
    let cs = Charset::Ascii;
    let id = IdSpec::new("APP1.SVRCONN", "QM1");
    let t = Tsh::new(order, seg::INITIAL_DATA);
    s.client_send(&t.encode(&id.encode(order, cs)));
    s.server_send(&t.encode(&id.encode(order, cs)));
    let h = |conv: u32, req: u32, ty: u8| Tsh::new(order, ty).conversation(conv, req);
    for conv in [1, 2] {
        let conn = wire::conn(order, "QM1", "inventory-sync", MQAT_UNIX, cs);
        s.client_send(&api_segment(h(conv, 1, seg::CONN), order, 0, 0, 0, &conn));
        s.server_send(&api_segment(
            h(conv, 1, seg::reply(seg::CONN)),
            order,
            0,
            0,
            0,
            &[],
        ));
    }
    for (conv, queue) in [(1, "STOCK.EAST"), (2, "STOCK.WEST")] {
        let open = OdSpec::queue(queue).encode(order, cs);
        s.client_send(&api_segment(h(conv, 2, seg::OPEN), order, 0, 0, 0, &open));
        let reply = h(conv, 2, seg::reply(seg::OPEN));
        s.server_send(&api_segment(reply, order, 0, 0, 1, &open));
    }
    s.scenario().advance(GAP_NS);
    let mut replies = Vec::new();
    for (conv, text) in [(1u32, &b"east 120"[..]), (2, &b"west 75"[..])] {
        let md = MdSpec::datagram(
            "invsync",
            MQAT_UNIX,
            "inventory-sync",
            u8::try_from(conv).expect("small"),
        );
        let mut put = md.encode(order, cs);
        put.extend(wire::pmo(order, 2, 8, 0x44, cs));
        put.extend(order.u32(u32::try_from(text.len()).expect("small")));
        put.extend_from_slice(text);
        s.client_send(&api_segment(h(conv, 3, seg::PUT), order, 0, 0, 1, &put));
        let mut reply = md.encode(order, cs);
        reply.extend(wire::pmo(order, 2, 8, 0x44, cs));
        replies.push(api_segment(
            h(conv, 3, seg::reply(seg::PUT)),
            order,
            0,
            0,
            1,
            &reply,
        ));
    }
    s.scenario().advance(GAP_NS);
    for reply in replies.iter().rev() {
        s.server_send(reply);
    }
    s.scenario().advance(GAP_NS);
    for conv in [2, 1] {
        s.client_send(&api_segment(h(conv, 4, seg::DISC), order, 0, 0, 0, &[]));
        s.server_send(&api_segment(
            h(conv, 4, seg::reply(seg::DISC)),
            order,
            0,
            0,
            0,
            &[],
        ));
    }
    s.close();
}

/// A connection of `orders-service` whose start was not captured (handshake, initial data,
/// MQCONN and MQOPEN): an MQPUT to object handle 1 (unknown to the capture), an MQGET on handle
/// 2, then MQDISC.
pub fn midstream_session(sc: &mut Scenario, client: Host, qmgr: Host) {
    let mut s = sc.tcp_open(client, qmgr, &TcpOptions::new(PORT));
    let mut ch = Channel {
        s: &mut s,
        order: Order::Little,
        cs: Charset::Ascii,
        conversation: Some(1),
        request: 0,
    };
    let id = IdSpec::new("APP1.SVRCONN", "QM1");
    ch.negotiate(&id, &id);
    let conn = wire::conn(ch.order, "QM1", "orders-service", MQAT_JAVA, ch.cs);
    ch.call(seg::CONN, 0, &conn, &Reply::OK);
    let open = OdSpec::queue("ORDERS.IN").encode(ch.order, ch.cs);
    ch.call(seg::OPEN, 0, &open, &Reply::ok(1, &open));
    let cut = ch.s.scenario().len();
    let text = br#"{"order":51,"qty":2}"#;
    let md = MdSpec::datagram("appuser", MQAT_JAVA, "orders-service", 51);
    let mut put = md.encode(ch.order, ch.cs);
    put.extend(wire::pmo(ch.order, 2, 8, 0x44, ch.cs));
    put.extend(ch.order.u32(u32::try_from(text.len()).expect("small")));
    put.extend_from_slice(text);
    let mut reply = md.encode(ch.order, ch.cs);
    reply.extend(wire::pmo(ch.order, 2, 8, 0x44, ch.cs));
    ch.call(seg::PUT, 1, &put, &Reply::ok(1, &reply));
    let mut md = MdSpec::datagram("", 0, "", 0);
    md.format = String::new();
    let mut get = md.encode(ch.order, ch.cs);
    get.extend(wire::gmo(ch.order, 4, 0x4001, 5000, ch.cs));
    get.extend(ch.order.u32(4096));
    ch.call(seg::GET, 2, &get, &Reply::failed(MQRC_NO_MSG_AVAILABLE));
    ch.call(seg::DISC, 0, &[], &Reply::OK);
    let whole = s.close();
    sc.remove_packets(whole.start..cut);
}

/// Repeated refused MQCONN from one workstation: one connection per password.
pub fn brute_force(sc: &mut Scenario, client: Host, qmgr: Host, passwords: &[&str]) {
    for password in passwords {
        rejected_session(sc, client, qmgr, password);
        sc.advance(200 * NS_PER_MS);
    }
}

/// `user` on `channel` to `QM1`, user ID data with `password` (or none), MQCONN accepted, then
/// MQDISC: `mqm` on `SYSTEM.DEF.SVRCONN` (a default channel the CHLAUTH rules block), or an
/// operator on `SYSTEM.ADMIN.SVRCONN`.
pub fn admin_session(
    sc: &mut Scenario,
    client: Host,
    qmgr: Host,
    channel: &str,
    user: &str,
    password: &str,
) {
    let mut s = sc.tcp_open(client, qmgr, &TcpOptions::new(PORT));
    let mut ch = Channel {
        s: &mut s,
        order: Order::Little,
        cs: Charset::Ascii,
        conversation: Some(1),
        request: 0,
    };
    let id = IdSpec::new(channel, "QM1");
    ch.negotiate(&id, &id);
    let segment = ch
        .header(seg::USER_ID)
        .encode(&wire::uid(user, password.as_bytes(), ch.cs));
    ch.s.client_send(&segment);
    let conn = wire::conn(ch.order, "QM1", "MQ Explorer", MQAT_JAVA, ch.cs);
    ch.call(seg::CONN, 0, &conn, &Reply::OK);
    ch.call(seg::DISC, 0, &[], &Reply::OK);
    s.close();
}

/// `orders-service` in clear text to the public queue manager `QMCLOUD` (channel
/// `CLOUD.SVRCONN`): MQCONN, MQPUT1 of `PARTNER.ORDERS`, MQDISC.
pub fn cloud_session(sc: &mut Scenario, client: Host, qmgr: Host) {
    let mut s = sc.tcp_open(client, qmgr, &TcpOptions::new(PORT));
    let mut ch = Channel {
        s: &mut s,
        order: Order::Little,
        cs: Charset::Ascii,
        conversation: Some(1),
        request: 0,
    };
    let id = IdSpec::new("CLOUD.SVRCONN", "QMCLOUD");
    ch.negotiate(&id, &id);
    let conn = wire::conn(ch.order, "QMCLOUD", "orders-service", MQAT_JAVA, ch.cs);
    ch.call(seg::CONN, 0, &conn, &Reply::OK);
    let od = OdSpec::queue("PARTNER.ORDERS");
    let md = MdSpec::datagram("appuser", MQAT_JAVA, "orders-service", 21);
    let text = br#"{"partner":"acme","order":42}"#;
    let mut put1 = od.encode(ch.order, ch.cs);
    put1.extend(md.encode(ch.order, ch.cs));
    put1.extend(wire::pmo(ch.order, 1, 8, 0, ch.cs));
    put1.extend(ch.order.u32(u32::try_from(text.len()).expect("small")));
    put1.extend_from_slice(text);
    ch.call(seg::PUT1, 0, &put1, &Reply::OK);
    ch.call(seg::DISC, 0, &[], &Reply::OK);
    s.close();
}

/// Port of the TLS channel announced only by its server name.
pub const TLS_SNI_PORT: u16 = 1420;

/// TLS channels: `APP1.SVRCONN` on 1414 and the sender channel `TO.QM2` on [`TLS_SNI_PORT`],
/// each announcing its channel as server name (`<mapped name>.chl.mq.ibm.com`).
pub fn tls_sessions(sc: &mut Scenario, client: Host, qmgr: Host) {
    use crate::scenario::TlsHandshake;
    for (port, sni) in [
        (PORT, "app12e-svrconn.chl.mq.ibm.com"),
        (TLS_SNI_PORT, "to2e-qm2.chl.mq.ibm.com"),
    ] {
        let mut hs = TlsHandshake::tls13(sni);
        hs.alpn = Vec::new();
        hs.tcp = TcpOptions::new(port);
        sc.tls_handshake(client, qmgr, &hs);
        sc.advance(GAP_NS);
    }
}

/// Fake passwords of [`brute_force`] in the showcase.
pub const GUESSES: [&str; 5] = [
    "guess1-fixt",
    "guess2-fixt",
    "guess3-fixt",
    "guess4-fixt",
    "guess5-fixt",
];

/// Every connection of the view, two seconds apart: the application and mainframe clients, a
/// refused connection, a message channel, a client on another port, a long message, two shared
/// conversations, a connection picked up in the middle, repeated refusals, `mqm` on a default
/// channel, an operator on the administration channel, a public queue manager, two TLS channels,
/// then traffic that is not IBM MQ.
pub fn ibm_mq_showcase(sc: &mut Scenario) {
    use mq_hosts::{app, cloud_qmgr, intruder, mainframe, qm1, qm2};
    let step = 2_000 * NS_PER_MS;
    app_session(sc, app(), qm1(), PORT, "mq-fixture");
    sc.advance(step);
    mainframe_session(sc, mainframe(), qm2());
    sc.advance(step);
    rejected_session(sc, intruder(), qm1(), "guess-fixt");
    sc.advance(step);
    message_channel(sc, qm1(), qm2());
    sc.advance(step);
    app_session(sc, app(), qm1(), CUSTOM_PORT, "mq-fixture");
    sc.advance(step);
    long_message_session(sc, app(), qm1());
    sc.advance(step);
    shared_conversations_session(sc, app(), qm1());
    sc.advance(step);
    midstream_session(sc, app(), qm1());
    sc.advance(step);
    brute_force(sc, intruder(), qm1(), &GUESSES);
    sc.advance(step);
    admin_session(
        sc,
        intruder(),
        qm1(),
        "SYSTEM.DEF.SVRCONN",
        "mqm",
        "mqm-fixture",
    );
    sc.advance(step);
    admin_session(sc, app(), qm1(), "SYSTEM.ADMIN.SVRCONN", "opsuser", "");
    sc.advance(step);
    cloud_session(sc, app(), cloud_qmgr());
    sc.advance(step);
    tls_sessions(sc, app(), qm1());
    sc.advance(step);
    not_mq(sc, intruder(), qm1());
}

/// One periodic background connection for long demo captures: `orders-service` puts one order
/// on `ORDERS.IN` of `QM1` (shared conversations, no user ID data), every other round also gets
/// a reply from `ORDERS.REPLY`.
pub fn ibm_mq_round(sc: &mut Scenario, round: usize) {
    use mq_hosts::{app, qm1};
    let mut s = sc.tcp_open(app(), qm1(), &TcpOptions::new(PORT));
    let mut ch = Channel {
        s: &mut s,
        order: Order::Little,
        cs: Charset::Ascii,
        conversation: Some(1),
        request: 0,
    };
    let id = IdSpec::new("APP1.SVRCONN", "QM1");
    ch.negotiate(&id, &id);
    let conn = wire::conn(ch.order, "QM1", "orders-service", MQAT_JAVA, ch.cs);
    ch.call(seg::CONN, 0, &conn, &Reply::OK);
    let open = OdSpec::queue("ORDERS.IN").encode(ch.order, ch.cs);
    ch.call(seg::OPEN, 0, &open, &Reply::ok(1, &open));
    let text = format!("{{\"order\":{},\"qty\":{}}}", 100 + round, round % 5 + 1);
    let seed = u8::try_from(round % 200).expect("small");
    let md = MdSpec::datagram("appuser", MQAT_JAVA, "orders-service", seed);
    let mut put = md.encode(ch.order, ch.cs);
    put.extend(wire::pmo(ch.order, 2, 8, 0x44, ch.cs));
    put.extend(ch.order.u32(u32::try_from(text.len()).expect("small")));
    put.extend_from_slice(text.as_bytes());
    let mut reply = md.encode(ch.order, ch.cs);
    reply.extend(wire::pmo(ch.order, 2, 8, 0x44, ch.cs));
    ch.call(seg::PUT, 1, &put, &Reply::ok(1, &reply));
    if round.is_multiple_of(2) {
        let open = OdSpec::queue("ORDERS.REPLY").encode(ch.order, ch.cs);
        ch.call(seg::OPEN, 0, &open, &Reply::ok(2, &open));
        let mut md = MdSpec::datagram("", 0, "", 0);
        md.format = String::new();
        let mut get = md.encode(ch.order, ch.cs);
        get.extend(wire::gmo(ch.order, 4, 0x4001, 5000, ch.cs));
        get.extend(ch.order.u32(4096));
        let mut reply_md = MdSpec::datagram("svcuser", MQAT_UNIX, "order-processor", seed);
        reply_md.msg_type = 2;
        let answer = format!("{{\"order\":{},\"status\":\"accepted\"}}", 100 + round);
        let mut body = reply_md.encode(ch.order, ch.cs);
        body.extend(wire::gmo(ch.order, 4, 0x4001, 5000, ch.cs));
        body.extend(ch.order.u32(u32::try_from(answer.len()).expect("small")));
        body.extend_from_slice(answer.as_bytes());
        ch.call(seg::GET, 2, &get, &Reply::ok(2, &body));
    }
    ch.call(seg::DISC, 0, &[], &Reply::OK);
    s.close();
}
