//! IBM MQ channel protocol (TCP 1414), pure and bounded, reduced to what is publicly documented.
//!
//! IBM does not publish the channel protocol (the "Formats and Protocols" are licensed). What is
//! decoded here comes from (detail and limits: `docs/specs/ibm-mq.md`):
//!
//! - IBM MQ documentation: a channel carries *transmission segments*, whose first 8 bytes are the
//!   channel protocol header and whose 10th byte identifies, on an MQI channel, the MQI call and
//!   whether the segment holds its request or its reply ([`MqiCall`]); the MQI structures
//!   (MQOD, MQMD, MQPMO, MQGMO, MQXQH, MQCSP) and constants; the mapping of a channel name to the
//!   TLS server name a channel requests ([`channel_from_sni`]);
//! - the Metasploit Framework modules for IBM MQ (BSD-3-Clause), which write the transmission
//!   segment header (`TSH `, `TSHM`), the initial data (`ID  `), the user ID data (`UID `) and the
//!   MQCONN request with the field names used below.
//!
//! Entry points: [`segment_header`] (one header, "incomplete" kept apart from "invalid"),
//! [`decode_body`] (the data of one segment, from a prefix of at most [`MAX_PREFIX`] bytes), and
//! [`starts_initial_data`] (strict detection of a channel on any port), [`channel_from_sni`].
//!
//! Every field is read at a fixed offset of a fixed-size structure or found by its eyecatcher and
//! version in a bounded window: no length read from the capture drives an allocation, and a
//! structure that is not where expected is reported absent, never guessed. The only inferences
//! are the ones listed as unpublished assumptions in the spec (byte order of the API header from
//! the plausibility of its values, byte order of a structure from its version, structures looked
//! for in bounded windows, length field before message data).

use std::fmt;

mod structs;
mod text;

pub use structs::{
    GetOptions, Id, MQMD_V1_LEN, MQMD_V2_LEN, MQOD_V1_LEN, MQPMO_V1_LEN, MQXQH_LEN, MessageDesc,
    MessageDescV2, ObjectDesc, PutOptions, SecurityParams, TransmissionHeader, hex,
};
pub use text::{Charset, decode as decode_text, is_object_name};

/// IANA port of IBM MQ (`ibm-mqseries`).
pub const PORT: u16 = 1414;
/// Size of a `TSH ` header.
pub const TSH_LEN: usize = 28;
/// Size of a `TSHM` header (with conversation and request identifiers).
pub const TSHM_LEN: usize = 36;
/// Largest segment length accepted; IBM documents 32 KB buffers for TCP channels.
pub const MAX_SEGMENT_LEN: u32 = 1 << 20;
/// Bytes of a segment decoded; the rest of a larger segment is only counted.
pub const MAX_PREFIX: usize = 64 * 1024;
/// Largest message length accepted in a length field (IBM MQ maximum message length, 100 MB).
pub const MAX_MESSAGE_LEN: u32 = 104_857_600;
/// Bytes of message data kept.
pub const MAX_EXCERPT: usize = 512;
/// Size of the API header that starts the data of an MQI call segment.
pub const API_HEADER_LEN: usize = 16;
/// Size of the MQCONN request fields read (queue manager, application name and type, accounting
/// token).
pub const CONN_LEN: usize = 112;
/// Window, after the API header, in which the first MQI structure of a call is looked for.
const STRUCT_WINDOW: usize = 64;
/// Largest size of a version-4 MQOD (8-byte pointers, padded to a multiple of 8).
const MQOD_V4_MAX_LEN: usize = 424;
/// Window, at the start of a segment of another type, in which an MQXQH is looked for.
const XQH_WINDOW: usize = 64;

/// Byte order of the integers of a header or structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ByteOrder {
    /// Big endian (`ByteOrder` 1, `MQENC_INTEGER_NORMAL`).
    Big,
    /// Little endian (`ByteOrder` 2, `MQENC_INTEGER_REVERSED`).
    Little,
}

impl ByteOrder {
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Big => Self::Little,
            Self::Little => Self::Big,
        }
    }

    pub const fn u16(self, b: [u8; 2]) -> u16 {
        match self {
            Self::Big => u16::from_be_bytes(b),
            Self::Little => u16::from_le_bytes(b),
        }
    }

    pub const fn u32(self, b: [u8; 4]) -> u32 {
        match self {
            Self::Big => u32::from_be_bytes(b),
            Self::Little => u32::from_le_bytes(b),
        }
    }

    /// Integer byte order of an `MQENC_*` encoding, `None` when undefined.
    pub const fn of_encoding(encoding: u32) -> Option<Self> {
        match encoding & 0x0f {
            1 => Some(Self::Big),
            2 => Some(Self::Little),
            _ => None,
        }
    }
}

/// Cursor over a fixed-size structure: once a read fails, every later read fails.
pub(crate) struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
    order: ByteOrder,
    failed: bool,
}

impl<'a> Cur<'a> {
    pub(crate) const fn new(buf: &'a [u8], order: ByteOrder) -> Self {
        Self {
            buf,
            pos: 0,
            order,
            failed: false,
        }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.failed {
            return None;
        }
        let s = self
            .pos
            .checked_add(n)
            .and_then(|end| self.buf.get(self.pos..end));
        if let Some(s) = s {
            self.pos = self.pos.saturating_add(n);
            Some(s)
        } else {
            self.failed = true;
            None
        }
    }

    pub(crate) fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let o = self.order;
        self.array().map(|b| o.u16(b))
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        let o = self.order;
        self.array().map(|b| o.u32(b))
    }

    pub(crate) fn i32(&mut self) -> Option<i32> {
        self.u32().map(u32::cast_signed)
    }

    pub(crate) fn text(&mut self, n: usize, cs: Charset) -> Option<String> {
        self.take(n).map(|b| text::decode(b, cs))
    }
}

/// Form of the transmission segment header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderForm {
    /// `TSH `, 28 bytes.
    Tsh,
    /// `TSHM`, 36 bytes: conversation and request identifiers (shared conversations).
    Tshm,
}

impl HeaderForm {
    /// Size of the header.
    pub const fn size(self) -> usize {
        match self {
            Self::Tsh => TSH_LEN,
            Self::Tshm => TSHM_LEN,
        }
    }

    pub const fn eyecatcher(self) -> &'static [u8; 4] {
        match self {
            Self::Tsh => b"TSH ",
            Self::Tshm => b"TSHM",
        }
    }
}

/// Direction of an MQI call segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallDir {
    Request,
    Reply,
}

/// MQI call identified by the segment type (IBM: "Identifying the API call in a send or receive
/// exit program"); the request code is listed, the reply is the request plus `0x10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MqiCall {
    Conn,
    Disc,
    Open,
    Close,
    Get,
    Put,
    Put1,
    Set,
    Inq,
    Cmit,
    Back,
    Stat,
    Sub,
    SubRq,
    XaStart,
    XaEnd,
    XaOpen,
    XaClose,
    XaPrepare,
    XaCommit,
    XaRollback,
    XaForget,
    XaRecover,
    XaComplete,
}

impl MqiCall {
    /// Every call with its request code.
    pub const ALL: [(Self, u8); 24] = [
        (Self::Conn, 0x81),
        (Self::Disc, 0x82),
        (Self::Open, 0x83),
        (Self::Close, 0x84),
        (Self::Get, 0x85),
        (Self::Put, 0x86),
        (Self::Put1, 0x87),
        (Self::Set, 0x88),
        (Self::Inq, 0x89),
        (Self::Cmit, 0x8a),
        (Self::Back, 0x8b),
        (Self::Stat, 0x8d),
        (Self::Sub, 0x8e),
        (Self::SubRq, 0x8f),
        (Self::XaStart, 0xa1),
        (Self::XaEnd, 0xa2),
        (Self::XaOpen, 0xa3),
        (Self::XaClose, 0xa4),
        (Self::XaPrepare, 0xa5),
        (Self::XaCommit, 0xa6),
        (Self::XaRollback, 0xa7),
        (Self::XaForget, 0xa8),
        (Self::XaRecover, 0xa9),
        (Self::XaComplete, 0xaa),
    ];

    /// Call and direction of a segment type.
    pub fn from_code(code: u8) -> Option<(Self, CallDir)> {
        Self::ALL.iter().find_map(|&(call, req)| {
            if code == req {
                Some((call, CallDir::Request))
            } else if code == req.wrapping_add(0x10) {
                Some((call, CallDir::Reply))
            } else {
                None
            }
        })
    }

    /// Segment type of the request.
    pub fn request_code(self) -> u8 {
        Self::ALL
            .iter()
            .find_map(|&(c, code)| (c == self).then_some(code))
            .unwrap_or(0)
    }

    /// Segment type of the request or reply.
    pub fn code(self, dir: CallDir) -> u8 {
        match dir {
            CallDir::Request => self.request_code(),
            CallDir::Reply => self.request_code().wrapping_add(0x10),
        }
    }

    /// Name of the call (`MQCONN`, `xa_start`...).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Conn => "MQCONN",
            Self::Disc => "MQDISC",
            Self::Open => "MQOPEN",
            Self::Close => "MQCLOSE",
            Self::Get => "MQGET",
            Self::Put => "MQPUT",
            Self::Put1 => "MQPUT1",
            Self::Set => "MQSET",
            Self::Inq => "MQINQ",
            Self::Cmit => "MQCMIT",
            Self::Back => "MQBACK",
            Self::Stat => "MQSTAT",
            Self::Sub => "MQSUB",
            Self::SubRq => "MQSUBRQ",
            Self::XaStart => "xa_start",
            Self::XaEnd => "xa_end",
            Self::XaOpen => "xa_open",
            Self::XaClose => "xa_close",
            Self::XaPrepare => "xa_prepare",
            Self::XaCommit => "xa_commit",
            Self::XaRollback => "xa_rollback",
            Self::XaForget => "xa_forget",
            Self::XaRecover => "xa_recover",
            Self::XaComplete => "xa_complete",
        }
    }
}

/// Segment type (10th byte of a `TSH ` segment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmentType {
    /// `0x01`: initial data, the negotiation that starts a channel.
    InitialData,
    /// `0x08`: user ID data.
    UserId,
    /// An MQI call (`0x81` to `0xBA`).
    Call(MqiCall, CallDir),
    /// A type that is not publicly documented (heartbeats, status, message data...).
    Other(u8),
}

impl SegmentType {
    pub fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::InitialData,
            0x08 => Self::UserId,
            _ => MqiCall::from_code(code).map_or(Self::Other(code), |(c, d)| Self::Call(c, d)),
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::InitialData => 0x01,
            Self::UserId => 0x08,
            Self::Call(c, d) => c.code(d),
            Self::Other(code) => code,
        }
    }
}

/// Transmission segment header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentHeader {
    pub form: HeaderForm,
    /// `MQSegmLen`: length of the whole segment, header included (always big endian).
    pub length: u32,
    /// Conversation of a shared channel instance (`TSHM`), read as an opaque big-endian value.
    pub conversation_id: Option<u32>,
    /// Request identifier (`TSHM`), opaque big-endian value.
    pub request_id: Option<u32>,
    /// Byte order of the header fields that follow and of the initial data.
    pub byte_order: ByteOrder,
    pub segment_type: SegmentType,
    pub ctl_flags1: u8,
    pub ctl_flags2: u8,
    /// Logical unit of work identifier.
    pub luw_id: Id<8>,
    /// `MQENC_*` of the data.
    pub encoding: u32,
    /// Character set of the text fields of the data.
    pub ccsid: u16,
}

impl SegmentHeader {
    pub const fn header_len(&self) -> usize {
        self.form.size()
    }

    /// Bytes of data after the header.
    pub fn data_len(&self) -> usize {
        usize::try_from(self.length)
            .unwrap_or(usize::MAX)
            .saturating_sub(self.header_len())
    }

    pub fn charset(&self) -> Charset {
        Charset::from_ccsid(self.ccsid)
    }

    /// Byte order expected for the integers of the MQI data: the encoding's, else the header's.
    pub fn data_order(&self) -> ByteOrder {
        ByteOrder::of_encoding(self.encoding).unwrap_or(self.byte_order)
    }
}

/// Outcome of [`segment_header`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderStatus {
    /// More bytes are needed to decide.
    Incomplete,
    /// Not a transmission segment header.
    Invalid,
    Valid(SegmentHeader),
}

/// Transmission segment header at the start of `buf`.
pub fn segment_header(buf: &[u8]) -> HeaderStatus {
    let eye = buf.get(..4).unwrap_or(buf);
    let form = if eye == b"TSH " {
        HeaderForm::Tsh
    } else if eye == b"TSHM" {
        HeaderForm::Tshm
    } else if eye.len() < 4 && b"TSHM".starts_with(eye) {
        return HeaderStatus::Incomplete;
    } else {
        return HeaderStatus::Invalid;
    };
    let Some(h) = buf.get(..form.size()) else {
        // The length can already rule the header out.
        if let Some(b) = crate::bytes::array(buf, 4) {
            let length = u32::from_be_bytes(b);
            if !(header_len_u32(form)..=MAX_SEGMENT_LEN).contains(&length) {
                return HeaderStatus::Invalid;
            }
        }
        return HeaderStatus::Incomplete;
    };
    parse_header(h, form).map_or(HeaderStatus::Invalid, HeaderStatus::Valid)
}

const fn header_len_u32(form: HeaderForm) -> u32 {
    match form {
        HeaderForm::Tsh => 28,
        HeaderForm::Tshm => 36,
    }
}

fn parse_header(h: &[u8], form: HeaderForm) -> Option<SegmentHeader> {
    let mut c = Cur::new(h, ByteOrder::Big);
    c.skip(4)?;
    let length = c.u32()?;
    if !(header_len_u32(form)..=MAX_SEGMENT_LEN).contains(&length) {
        return None;
    }
    let (conversation_id, request_id) = match form {
        HeaderForm::Tsh => (None, None),
        HeaderForm::Tshm => (Some(c.u32()?), Some(c.u32()?)),
    };
    let byte_order = match c.u8()? {
        1 => ByteOrder::Big,
        2 => ByteOrder::Little,
        _ => return None,
    };
    c.order = byte_order;
    let segment_type = SegmentType::from_code(c.u8()?);
    Some(SegmentHeader {
        form,
        length,
        conversation_id,
        request_id,
        byte_order,
        segment_type,
        ctl_flags1: c.u8()?,
        ctl_flags2: c.u8()?,
        luw_id: Id(c.array()?),
        encoding: c.u32()?,
        ccsid: c.u16()?,
    })
}

/// Initial data (`ID  `): the channel negotiation. Fields after the FAP level are present only
/// when the segment is long enough (older levels are shorter).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitialData {
    /// FAP (protocol) level.
    pub fap_level: u8,
    pub cap_flags1: Option<u8>,
    pub ecap_flags1: Option<u8>,
    /// Negotiation error flags (set in a reply that refuses a value).
    pub ini_err_flags1: Option<u8>,
    pub max_msg_batch: Option<u16>,
    /// Maximum transmission (segment) size.
    pub max_trans_size: Option<u32>,
    pub max_msg_size: Option<u32>,
    pub seq_wrap: Option<u32>,
    pub channel: Option<String>,
    pub cap_flags2: Option<u8>,
    pub ecap_flags2: Option<u8>,
    pub ccsid: Option<u16>,
    pub queue_manager: Option<String>,
    /// Heartbeat interval, seconds.
    pub heartbeat: Option<u32>,
    pub efl_length: Option<u16>,
    pub ini_err_flags2: Option<u8>,
    pub ssl_key_reset: Option<u32>,
    /// Conversations per socket (`SHARECNV`).
    pub conversations_per_socket: Option<u32>,
    pub cap_flags3: Option<u8>,
    pub ecap_flags3: Option<u8>,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub trace_id: Option<u32>,
    /// Product identifier: four characters then the version (`VVRRMMFF`).
    pub product_id: Option<String>,
    pub mqm_id: Option<String>,
}

impl InitialData {
    /// Version announced by the product identifier (`MQMM09040000` -> `9.4.0.0`).
    pub fn product_version(&self) -> Option<String> {
        let id = self.product_id.as_deref()?;
        let digits = id.get(4..12)?;
        if id.len() != 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let part = |i: usize| digits.get(i..i.saturating_add(2))?.parse::<u8>().ok();
        Some(format!(
            "{}.{}.{}.{}",
            part(0)?,
            part(2)?,
            part(4)?,
            part(6)?
        ))
    }
}

/// Initial data at the start of the segment data, in the byte order of the header.
pub fn initial_data(data: &[u8], order: ByteOrder, cs: Charset) -> Option<InitialData> {
    if data.get(..4)? != b"ID  " {
        return None;
    }
    let mut c = Cur::new(data, order);
    c.skip(4)?;
    let mut id = InitialData {
        fap_level: c.u8()?,
        ..InitialData::default()
    };
    id.cap_flags1 = c.u8();
    id.ecap_flags1 = c.u8();
    id.ini_err_flags1 = c.u8();
    c.skip(2);
    id.max_msg_batch = c.u16();
    id.max_trans_size = c.u32();
    id.max_msg_size = c.u32();
    id.seq_wrap = c.u32();
    id.channel = c.text(20, cs);
    id.cap_flags2 = c.u8();
    id.ecap_flags2 = c.u8();
    id.ccsid = c.u16();
    id.queue_manager = c.text(48, cs);
    id.heartbeat = c.u32();
    id.efl_length = c.u16();
    id.ini_err_flags2 = c.u8();
    c.skip(1);
    c.skip(18); // Header and message compression lists.
    c.skip(2);
    id.ssl_key_reset = c.u32();
    id.conversations_per_socket = c.u32();
    id.cap_flags3 = c.u8();
    id.ecap_flags3 = c.u8();
    c.skip(2);
    id.process_id = c.u32();
    id.thread_id = c.u32();
    id.trace_id = c.u32();
    id.product_id = c.text(12, cs);
    id.mqm_id = c.text(48, cs);
    Some(id)
}

/// A password field: never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Password {
    /// Bytes without trailing padding (at most 12).
    pub bytes: Vec<u8>,
    /// Text when every byte is a printable character of the segment's charset.
    pub text: Option<String>,
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Password")
            .field("len", &self.bytes.len())
            .field("value", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// User ID data (`UID `): the user the client announces at channel start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdData {
    /// Short user ID (12 characters).
    pub user_id: String,
    /// Password field (12 bytes), absent when empty.
    pub password: Option<Password>,
    /// Long user ID (64 characters), when present.
    pub long_user_id: Option<String>,
    /// Length of the security identifier that follows, when present.
    pub sid_len: Option<u8>,
}

impl UserIdData {
    /// The long user ID when set, else the short one.
    pub fn user(&self) -> &str {
        match &self.long_user_id {
            Some(long) if !long.is_empty() => long,
            _ => &self.user_id,
        }
    }
}

/// User ID data at the start of the segment data.
pub fn user_id(data: &[u8], cs: Charset) -> Option<UserIdData> {
    if data.get(..4)? != b"UID " {
        return None;
    }
    let mut c = Cur::new(data, ByteOrder::Big);
    c.skip(4)?;
    let user_id = c.text(12, cs)?;
    let raw: [u8; 12] = c.array()?;
    let bytes = text::trim_padding(&raw, cs).to_vec();
    let password = (!bytes.is_empty()).then(|| Password {
        text: bytes
            .iter()
            .map(|&b| cs.char_of(b))
            .collect::<Option<String>>(),
        bytes,
    });
    Some(UserIdData {
        user_id,
        password,
        long_user_id: c.text(64, cs),
        sid_len: c.u8(),
    })
}

/// API header at the start of the data of an MQI call segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiHeader {
    pub order: ByteOrder,
    /// Length announced for the call data (`ReplyLength`).
    pub reply_length: u32,
    /// `MQCC_*`: 0 ok, 1 warning, 2 failed.
    pub comp_code: u32,
    /// `MQRC_*` reason code.
    pub reason: u32,
    /// Object handle.
    pub hobj: u32,
}

/// API header, in the byte order where completion code, reason and length are plausible
/// (`hint` first).
pub fn api_header(data: &[u8], hint: ByteOrder) -> Option<ApiHeader> {
    let raw: [u8; API_HEADER_LEN] = crate::bytes::array(data, 0)?;
    [hint, hint.other()].into_iter().find_map(|order| {
        let mut c = Cur::new(&raw, order);
        let h = ApiHeader {
            order,
            reply_length: c.u32()?,
            comp_code: c.u32()?,
            reason: c.u32()?,
            hobj: c.u32()?,
        };
        let plausible = h.comp_code <= 2
            && h.reason <= 0xffff
            && h.reply_length <= MAX_MESSAGE_LEN.saturating_mul(2);
        plausible.then_some(h)
    })
}

/// MQCONN request fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnInfo {
    pub queue_manager: String,
    pub appl_name: String,
    /// `MQAT_*` (6 UNIX, 11 Windows, 28 Java...).
    pub appl_type: i32,
    /// Security parameters (MQCONNX), when found after the fixed fields.
    pub csp: Option<SecurityParams>,
}

fn conn_info(body: &[u8], hint: ByteOrder, cs: Charset) -> Option<ConnInfo> {
    let fixed = body.get(..CONN_LEN)?;
    let queue_manager = text::decode(fixed.get(..48)?, cs);
    let appl_name = text::decode(fixed.get(48..76)?, cs);
    let raw: [u8; 4] = crate::bytes::array(fixed, 76)?;
    // Read in the byte order of the API header (no other guess).
    let appl_type = hint.u32(raw).cast_signed();
    // The position of MQCSP in an MQCONNX request is not published: any offset after the fixed
    // fields, eyecatcher and version checked.
    let csp = structs::find(
        body,
        CONN_LEN,
        body.len(),
        1,
        structs::CSP,
        structs::MQCSP_MAX_VERSION,
        hint,
    )
    .and_then(|(off, v, o)| structs::security_params(body, off, v, o));
    Some(ConnInfo {
        queue_manager,
        appl_name,
        appl_type,
        csp,
    })
}

/// Message data of a put or get.
#[derive(Clone, PartialEq, Eq)]
pub struct MessageData {
    /// Message length from the length field before the data, consistent with the segment (equal
    /// to the bytes left, or larger: continued in later segments).
    pub declared_len: u32,
    /// Bytes of message data in this segment (from the header's length).
    pub in_segment: usize,
    /// At most [`MAX_EXCERPT`] first bytes.
    pub excerpt: Vec<u8>,
}

impl fmt::Debug for MessageData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageData")
            .field("declared_len", &self.declared_len)
            .field("in_segment", &self.in_segment)
            .field("excerpt", &excerpt_debug(&self.excerpt))
            .finish()
    }
}

/// Text of printable UTF-8 data, hexadecimal otherwise (debug output and snapshots).
fn excerpt_debug(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(t) if !t.chars().any(char::is_control) => t.to_owned(),
        _ => format!("hex:{}", hex(bytes)),
    }
}

/// What a call segment holds after its API header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallDetail {
    /// Nothing decoded (other calls, replies without structure, structures not found).
    None,
    Conn(ConnInfo),
    Open(ObjectDesc),
    Put {
        /// MQPUT1 only.
        od: Option<ObjectDesc>,
        md: MessageDesc,
        pmo: Option<PutOptions>,
        message: Option<MessageData>,
    },
    Get {
        md: MessageDesc,
        gmo: Option<GetOptions>,
        /// Request: buffer length offered by the application.
        buffer_len: Option<u32>,
        /// Reply: the message returned.
        message: Option<MessageData>,
    },
}

/// An MQI call segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub call: MqiCall,
    pub dir: CallDir,
    /// `None` when the data is shorter than an API header or its values are not plausible.
    pub api: Option<ApiHeader>,
    pub detail: CallDetail,
}

/// Decoded data of one segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    InitialData(InitialData),
    UserId(UserIdData),
    Call(Call),
    /// An MQXQH (message channel) found at the start of a segment of another type.
    Transmission(TransmissionHeader),
    /// Nothing decoded: undocumented type, structure absent or cut by the prefix.
    Opaque,
}

/// Decodes the data of a segment. `data` is what is available after the header (at most
/// [`MAX_PREFIX`] bytes are looked at); its full length is [`SegmentHeader::data_len`].
pub fn decode_body(h: &SegmentHeader, data: &[u8]) -> Body {
    let data = data
        .get(..data.len().min(MAX_PREFIX).min(h.data_len()))
        .unwrap_or_default();
    let cs = h.charset();
    match h.segment_type {
        SegmentType::InitialData => {
            initial_data(data, h.byte_order, cs).map_or(Body::Opaque, Body::InitialData)
        }
        SegmentType::UserId => user_id(data, cs).map_or(Body::Opaque, Body::UserId),
        SegmentType::Call(call, dir) => Body::Call(decode_call(h, data, call, dir)),
        SegmentType::Other(_) => structs::find(
            data,
            0,
            XQH_WINDOW,
            1,
            structs::XQH,
            structs::MQXQH_MAX_VERSION,
            h.data_order(),
        )
        .and_then(|(off, _, o)| structs::transmission_header(data, off, o, cs))
        .map_or(Body::Opaque, Body::Transmission),
    }
}

fn decode_call(h: &SegmentHeader, data: &[u8], call: MqiCall, dir: CallDir) -> Call {
    let hint = h.data_order();
    let api = api_header(data, hint);
    let hint = api.map_or(hint, |a| a.order);
    let body = data.get(API_HEADER_LEN..).unwrap_or_default();
    // Bytes of the segment after the API header, from the header's length.
    let body_total = h.data_len().saturating_sub(API_HEADER_LEN);
    let cs = h.charset();
    let detail = match (call, dir) {
        (MqiCall::Conn, CallDir::Request) => conn_info(body, hint, cs).map(CallDetail::Conn),
        (MqiCall::Open, _) => first(body, structs::OD, structs::MQOD_MAX_VERSION, hint)
            .and_then(|(off, v, o)| structs::object_desc(body.get(off..)?, v, o, cs))
            .map(CallDetail::Open),
        (MqiCall::Put | MqiCall::Put1, _) => put(body, body_total, call, hint, cs),
        (MqiCall::Get, _) => get(body, body_total, dir, hint, cs),
        _ => None,
    };
    Call {
        call,
        dir,
        api,
        detail: detail.unwrap_or(CallDetail::None),
    }
}

/// First structure of a call: eyecatcher and version within [`STRUCT_WINDOW`] bytes of the
/// start of the body, on a 4-byte boundary.
fn first(body: &[u8], eye: [u8; 4], max: u32, hint: ByteOrder) -> Option<(usize, u32, ByteOrder)> {
    structs::find(body, 0, STRUCT_WINDOW, 4, eye, max, hint)
}

/// MQPUT / MQPUT1 request or reply: [MQOD (MQPUT1)] MQMD MQPMO, length, data.
fn put(
    body: &[u8],
    total: usize,
    call: MqiCall,
    hint: ByteOrder,
    cs: Charset,
) -> Option<CallDetail> {
    let (od, md_from, md_to) = if call == MqiCall::Put1 {
        let (off, v, o) = first(body, structs::OD, structs::MQOD_MAX_VERSION, hint)?;
        let od = structs::object_desc(body.get(off..)?, v, o, cs)?;
        // The size of an MQOD after version 1 depends on pointers: the MQMD is looked for from
        // the end of version 1 (168 bytes) to the largest version-4 size (424 bytes: three
        // MQCHARV and 8-byte pointers, padded to a multiple of 8).
        let from = off.checked_add(MQOD_V1_LEN)?;
        (Some(od), from, off.checked_add(MQOD_V4_MAX_LEN)?)
    } else {
        (None, 0, STRUCT_WINDOW)
    };
    let (md_off, md_v, md_o) = structs::find(
        body,
        md_from,
        md_to,
        4,
        structs::MD,
        structs::MQMD_MAX_VERSION,
        hint,
    )?;
    let md = structs::message_desc(body.get(md_off..)?, md_v, md_o, cs, md_v)?;
    let pmo_off = md_off.checked_add(structs::message_desc_len(md_v))?;
    let pmo = (body.get(pmo_off..pmo_off.saturating_add(4)) == Some(structs::PMO.as_slice()))
        .then(|| {
            structs::version_order(
                body,
                pmo_off.saturating_add(4),
                structs::MQPMO_MAX_VERSION,
                md_o,
            )
        })
        .flatten();
    let (pmo, message) = match pmo {
        Some((v, o)) => {
            let opts = body
                .get(pmo_off..)
                .and_then(|b| structs::put_options(b, v, o, cs));
            let message = structs::put_options_lens(v)
                .iter()
                .filter_map(|len| pmo_off.checked_add(*len))
                .find_map(|at| message_at(body, total, at, o));
            (opts, message)
        }
        None => (None, None),
    };
    Some(CallDetail::Put {
        od,
        md,
        pmo,
        message,
    })
}

/// MQGET request (MQMD MQGMO, buffer length) or reply (MQMD MQGMO, length, data).
fn get(
    body: &[u8],
    total: usize,
    dir: CallDir,
    hint: ByteOrder,
    cs: Charset,
) -> Option<CallDetail> {
    let (md_off, md_v, md_o) = first(body, structs::MD, structs::MQMD_MAX_VERSION, hint)?;
    let md = structs::message_desc(body.get(md_off..)?, md_v, md_o, cs, md_v)?;
    let gmo_off = md_off.checked_add(structs::message_desc_len(md_v))?;
    let gmo = (body.get(gmo_off..gmo_off.saturating_add(4)) == Some(structs::GMO.as_slice()))
        .then(|| {
            structs::version_order(
                body,
                gmo_off.saturating_add(4),
                structs::MQGMO_MAX_VERSION,
                md_o,
            )
        })
        .flatten();
    let Some((v, o)) = gmo else {
        return Some(CallDetail::Get {
            md,
            gmo: None,
            buffer_len: None,
            message: None,
        });
    };
    let opts = body
        .get(gmo_off..)
        .and_then(|b| structs::get_options(b, v, o, cs));
    let len_at = gmo_off.checked_add(structs::get_options_len(v))?;
    let (buffer_len, message) = match dir {
        CallDir::Request => (crate::bytes::array(body, len_at).map(|b| o.u32(b)), None),
        CallDir::Reply => (None, message_at(body, total, len_at, o)),
    };
    Some(CallDetail::Get {
        md,
        gmo: opts,
        buffer_len,
        message,
    })
}

/// Message data after a 32-bit length at `at`. The length must match the segment (equal to the
/// bytes left, or larger and below [`MAX_MESSAGE_LEN`]: the message continues in later segments);
/// otherwise there is no message.
fn message_at(body: &[u8], total: usize, at: usize, order: ByteOrder) -> Option<MessageData> {
    let raw: [u8; 4] = crate::bytes::array(body, at)?;
    let len = order.u32(raw);
    let after = at.checked_add(4)?;
    let left = total.checked_sub(after)?;
    let len_usize = usize::try_from(len).ok()?;
    if len_usize != left && (len_usize < left || len > MAX_MESSAGE_LEN) {
        return None;
    }
    let excerpt = body
        .get(after..)
        .unwrap_or_default()
        .iter()
        .take(MAX_EXCERPT.min(left))
        .copied()
        .collect();
    Some(MessageData {
        declared_len: len,
        in_segment: left,
        excerpt,
    })
}

/// Outcome of [`starts_initial_data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detect {
    /// More bytes are needed.
    Incomplete,
    No,
    Yes,
}

/// Largest initial data segment accepted by [`starts_initial_data`].
pub const MAX_ID_SEGMENT: u32 = 4096;

/// Strict detection of a channel from the first bytes a side sends: a `TSH ` or `TSHM` header of
/// an initial data segment of at most [`MAX_ID_SEGMENT`] bytes, whose data starts with `ID  `, a
/// non-zero FAP level and, when present, a channel and queue manager name made of the characters
/// IBM allows in object names.
pub fn starts_initial_data(buf: &[u8]) -> Detect {
    let h = match segment_header(buf) {
        HeaderStatus::Incomplete => return Detect::Incomplete,
        HeaderStatus::Invalid => return Detect::No,
        HeaderStatus::Valid(h) => h,
    };
    if h.segment_type != SegmentType::InitialData || h.length > MAX_ID_SEGMENT {
        return Detect::No;
    }
    let data = buf.get(h.header_len()..).unwrap_or_default();
    // Through the queue manager name: 96 bytes of initial data, or the whole segment.
    let need = h.data_len().min(96);
    let Some(id) = data.get(..need) else {
        return Detect::Incomplete;
    };
    if id.get(..4) != Some(b"ID  ".as_slice()) || id.get(4).is_none_or(|&l| l == 0) {
        return Detect::No;
    }
    let cs = h.charset();
    // A name cut by the end of a short initial data is checked on what is present.
    let names_ok = [24..44, 48..96].into_iter().all(|r| {
        id.get(r.start..r.end.min(id.len()))
            .is_none_or(|n| is_object_name(n, cs))
    });
    if names_ok { Detect::Yes } else { Detect::No }
}

/// Suffix of the TLS server name a channel requests (IBM MQ: "How IBM MQ provides multiple
/// certificates capability").
pub const SNI_SUFFIX: &str = ".chl.mq.ibm.com";
/// Longest channel name (`MQ_CHANNEL_NAME_LENGTH`).
pub const MAX_CHANNEL_NAME: usize = 20;

/// Channel name of a TLS server name `<mapped name>.chl.mq.ibm.com`, as IBM maps it: upper case
/// letters folded to lower case, digits unchanged, any other character written as its two-digit
/// lowercase hexadecimal ASCII code followed by a hyphen (`TO.QMGR1` -> `to2e-qmgr1`). `None` for
/// another name or a label that is not such a mapping.
pub fn channel_from_sni(sni: &str) -> Option<String> {
    let cut = sni.len().checked_sub(SNI_SUFFIX.len())?;
    let (label, suffix) = (sni.get(..cut)?, sni.get(cut..)?);
    if !suffix.eq_ignore_ascii_case(SNI_SUFFIX) || label.is_empty() {
        return None;
    }
    let b = label.as_bytes();
    if b.len() > MAX_CHANNEL_NAME.saturating_mul(3) {
        return None;
    }
    let hex_digit = |c: u8| matches!(c, b'0'..=b'9' | b'a'..=b'f');
    let mut out = String::new();
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        let next = (b.get(i.saturating_add(1)), b.get(i.saturating_add(2)));
        if let (Some(&d), Some(&b'-')) = next
            && hex_digit(c)
            && hex_digit(d)
        {
            let code = u8::from_str_radix(label.get(i..i.saturating_add(2))?, 16).ok()?;
            if !(0x21..0x7f).contains(&code) {
                return None;
            }
            out.push(char::from(code));
            i = i.saturating_add(3);
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(char::from(c.to_ascii_uppercase()));
            i = i.saturating_add(1);
        } else {
            return None;
        }
    }
    (out.len() <= MAX_CHANNEL_NAME).then_some(out)
}

/// Name of an `MQAT_*` application type (IBM MQ constants).
pub const fn appl_type_name(v: i32) -> Option<&'static str> {
    Some(match v {
        -1 => "UNKNOWN",
        0 => "NO_CONTEXT",
        1 => "CICS",
        2 => "ZOS",
        3 => "IMS",
        4 => "OS2",
        5 => "DOS",
        6 => "UNIX",
        7 => "QMGR",
        8 => "OS400",
        9 => "WINDOWS",
        10 => "CICS_VSE",
        11 => "WINDOWS_NT",
        12 => "VMS",
        13 => "NSK",
        14 => "VOS",
        15 => "OPEN_TP1",
        18 => "VM",
        19 => "IMS_BRIDGE",
        20 => "XCF",
        21 => "CICS_BRIDGE",
        22 => "NOTES_AGENT",
        23 => "TPF",
        25 => "USER",
        26 => "BROKER",
        28 => "JAVA",
        29 => "DQM",
        30 => "CHANNEL_INITIATOR",
        31 => "WLM",
        32 => "BATCH",
        33 => "RRS_BATCH",
        34 => "SIB",
        _ => return None,
    })
}

/// Name of an `MQOT_*` object type.
pub const fn object_type_name(v: i32) -> Option<&'static str> {
    Some(match v {
        1 => "Q",
        2 => "NAMELIST",
        3 => "PROCESS",
        4 => "STORAGE_CLASS",
        5 => "Q_MGR",
        6 => "CHANNEL",
        7 => "AUTH_INFO",
        8 => "TOPIC",
        10 => "CF_STRUC",
        11 => "LISTENER",
        12 => "SERVICE",
        _ => return None,
    })
}

/// Name of the most common `MQRC_*` reason codes.
pub const fn reason_name(v: u32) -> Option<&'static str> {
    Some(match v {
        0 => "NONE",
        2009 => "CONNECTION_BROKEN",
        2033 => "NO_MSG_AVAILABLE",
        2035 => "NOT_AUTHORIZED",
        2042 => "OBJECT_IN_USE",
        2053 => "Q_FULL",
        2058 => "Q_MGR_NAME_ERROR",
        2059 => "Q_MGR_NOT_AVAILABLE",
        2063 => "SECURITY_ERROR",
        2080 => "TRUNCATED_MSG_FAILED",
        2085 => "UNKNOWN_OBJECT_NAME",
        2161 => "Q_MGR_QUIESCING",
        2195 => "UNEXPECTED_ERROR",
        2538 => "HOST_NOT_AVAILABLE",
        2540 => "UNKNOWN_CHANNEL_NAME",
        2594 => "PASSWORD_PROTECTION_ERROR",
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
