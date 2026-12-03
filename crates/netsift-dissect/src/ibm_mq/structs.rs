//! MQI structures carried by the calls, as published by IBM (C declarations of MQOD, MQMD,
//! MQPMO, MQGMO, MQXQH, MQCSP): fixed offsets from the start of the structure, identified by
//! their eyecatcher (`OD  `, `MD  `, `PMO `, `GMO `, `XQH `, `CSP `) and version.
//!
//! The byte order of their integers is not stated anywhere for the wire: it is taken from the
//! structure itself (the order in which its `Version` is a valid version), the segment's
//! encoding only breaking a tie. Only the fields that do not depend on the size of a pointer are
//! read (pointers make the later versions of MQOD, MQPMO and MQCSP platform-dependent).

use std::fmt;

use super::text::Charset;
use super::{ByteOrder, Cur};

/// Size of the version-1 MQOD (fields before the first pointer of version 2).
pub const MQOD_V1_LEN: usize = 168;
/// Size of a version-1 MQMD (also the `MsgDesc` of MQXQH).
pub const MQMD_V1_LEN: usize = 324;
/// Size of a version-2 MQMD.
pub const MQMD_V2_LEN: usize = 364;
/// Size of a version-1 MQPMO.
pub const MQPMO_V1_LEN: usize = 128;
/// Size of a version-1 MQXQH (with its version-1 MQMD).
pub const MQXQH_LEN: usize = 428;
/// Fields of MQCSP read: eyecatcher, version, authentication type.
pub const MQCSP_HEAD_LEN: usize = 12;

/// Sizes of MQGMO by version (no pointer in this structure).
const MQGMO_LEN: [usize; 4] = [72, 80, 100, 112];

/// Highest version of each structure (IBM MQ 9.4).
pub(crate) const MQOD_MAX_VERSION: u32 = 4;
pub(crate) const MQMD_MAX_VERSION: u32 = 2;
pub(crate) const MQPMO_MAX_VERSION: u32 = 3;
pub(crate) const MQGMO_MAX_VERSION: u32 = 4;
pub(crate) const MQXQH_MAX_VERSION: u32 = 1;
pub(crate) const MQCSP_MAX_VERSION: u32 = 3;

pub(crate) const OD: [u8; 4] = *b"OD  ";
pub(crate) const MD: [u8; 4] = *b"MD  ";
pub(crate) const PMO: [u8; 4] = *b"PMO ";
pub(crate) const GMO: [u8; 4] = *b"GMO ";
pub(crate) const XQH: [u8; 4] = *b"XQH ";
pub(crate) const CSP: [u8; 4] = *b"CSP ";

/// Byte order in which the 32-bit value at `off` is a version from 1 to `max`; `hint` first.
pub(crate) fn version_order(
    buf: &[u8],
    off: usize,
    max: u32,
    hint: ByteOrder,
) -> Option<(u32, ByteOrder)> {
    let raw: [u8; 4] = crate::bytes::array(buf, off)?;
    [hint, hint.other()].into_iter().find_map(|o| {
        let v = o.u32(raw);
        (1..=max).contains(&v).then_some((v, o))
    })
}

/// Offset in `buf`, from `from` to `to` (inclusive), of a structure with eyecatcher `eye` and a
/// valid version, with its version and byte order.
pub(crate) fn find(
    buf: &[u8],
    from: usize,
    to: usize,
    step: usize,
    eye: [u8; 4],
    max_version: u32,
    hint: ByteOrder,
) -> Option<(usize, u32, ByteOrder)> {
    let mut off = from;
    while off <= to {
        if buf.get(off..off.checked_add(4)?)? == eye.as_slice()
            && let Some((v, o)) = version_order(buf, off.checked_add(4)?, max_version, hint)
        {
            return Some((off, v, o));
        }
        off = off.checked_add(step.max(1))?;
    }
    None
}

/// MQOD: object descriptor (MQOPEN, MQPUT1). Version-1 fields only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectDesc {
    pub version: u32,
    pub order: ByteOrder,
    /// `MQOT_*` (1 queue, 5 queue manager, 8 topic...).
    pub object_type: i32,
    pub object_name: String,
    pub object_qmgr: String,
    pub dynamic_q_name: String,
    /// User whose authority is checked instead of the connection's (`MQOO_ALTERNATE_USER_AUTHORITY`).
    pub alternate_user_id: String,
}

/// MQOD at the start of `buf` (eyecatcher checked by the caller through [`find`]).
pub(crate) fn object_desc(
    buf: &[u8],
    version: u32,
    order: ByteOrder,
    cs: Charset,
) -> Option<ObjectDesc> {
    let mut c = Cur::new(buf.get(..MQOD_V1_LEN)?, order);
    c.skip(8)?;
    Some(ObjectDesc {
        version,
        order,
        object_type: c.i32()?,
        object_name: c.text(48, cs)?,
        object_qmgr: c.text(48, cs)?,
        dynamic_q_name: c.text(48, cs)?,
        alternate_user_id: c.text(12, cs)?,
    })
}

/// Fields added by version 2 of MQMD (message groups and segmentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageDescV2 {
    pub group_id: Id<24>,
    pub msg_seq_number: i32,
    pub offset: i32,
    pub msg_flags: i32,
    pub original_length: i32,
}

/// MQMD: message descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageDesc {
    pub version: u32,
    pub order: ByteOrder,
    pub report: i32,
    /// `MQMT_*` (1 request, 2 reply, 4 report, 8 datagram).
    pub msg_type: i32,
    /// Lifetime in tenths of a second, -1 unlimited.
    pub expiry: i32,
    pub feedback: i32,
    /// Encoding of the message data (`MQENC_*`).
    pub encoding: i32,
    /// Character set of the message data.
    pub ccsid: i32,
    /// Format name of the message data (`MQSTR`, `MQHRF2`...).
    pub format: String,
    pub priority: i32,
    /// `MQPER_*` (0 not persistent, 1 persistent, 2 as queue definition).
    pub persistence: i32,
    pub msg_id: Id<24>,
    pub correl_id: Id<24>,
    pub backout_count: i32,
    pub reply_to_q: String,
    pub reply_to_qmgr: String,
    /// User identifier of the identity context.
    pub user_identifier: String,
    pub appl_identity_data: String,
    /// `MQAT_*` of the application that put the message.
    pub put_appl_type: i32,
    pub put_appl_name: String,
    /// `YYYYMMDD` (GMT).
    pub put_date: String,
    /// `HHMMSSTH` (GMT).
    pub put_time: String,
    pub appl_origin_data: String,
    pub v2: Option<MessageDescV2>,
}

/// Opaque identifier bytes, shown in hexadecimal.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Id<const N: usize>(pub [u8; N]);

impl<const N: usize> fmt::Debug for Id<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

/// Lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            s.push(char::from(
                DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    s
}

/// MQMD at the start of `buf`; `max_version` limits the layout read (MQXQH holds a version-1
/// MQMD whatever its `Version` field says).
pub(crate) fn message_desc(
    buf: &[u8],
    version: u32,
    order: ByteOrder,
    cs: Charset,
    layout: u32,
) -> Option<MessageDesc> {
    let v2 = version >= 2 && layout >= 2;
    let len = if v2 { MQMD_V2_LEN } else { MQMD_V1_LEN };
    let mut c = Cur::new(buf.get(..len)?, order);
    c.skip(8)?;
    Some(MessageDesc {
        version,
        order,
        report: c.i32()?,
        msg_type: c.i32()?,
        expiry: c.i32()?,
        feedback: c.i32()?,
        encoding: c.i32()?,
        ccsid: c.i32()?,
        format: c.text(8, cs)?,
        priority: c.i32()?,
        persistence: c.i32()?,
        msg_id: Id(c.array()?),
        correl_id: Id(c.array()?),
        backout_count: c.i32()?,
        reply_to_q: c.text(48, cs)?,
        reply_to_qmgr: c.text(48, cs)?,
        user_identifier: c.text(12, cs)?,
        appl_identity_data: {
            c.skip(32)?; // AccountingToken: opaque, not kept.
            c.text(32, cs)?
        },
        put_appl_type: c.i32()?,
        put_appl_name: c.text(28, cs)?,
        put_date: c.text(8, cs)?,
        put_time: c.text(8, cs)?,
        appl_origin_data: c.text(4, cs)?,
        v2: if v2 {
            Some(MessageDescV2 {
                group_id: Id(c.array()?),
                msg_seq_number: c.i32()?,
                offset: c.i32()?,
                msg_flags: c.i32()?,
                original_length: c.i32()?,
            })
        } else {
            None
        },
    })
}

/// Size of an MQMD of this version.
pub(crate) const fn message_desc_len(version: u32) -> usize {
    if version >= 2 {
        MQMD_V2_LEN
    } else {
        MQMD_V1_LEN
    }
}

/// MQPMO: put message options. Version-1 fields only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutOptions {
    pub version: u32,
    pub order: ByteOrder,
    /// `MQPMO_*` flags.
    pub options: i32,
    pub resolved_q_name: String,
    pub resolved_qmgr_name: String,
}

pub(crate) fn put_options(
    buf: &[u8],
    version: u32,
    order: ByteOrder,
    cs: Charset,
) -> Option<PutOptions> {
    let mut c = Cur::new(buf.get(..MQPMO_V1_LEN)?, order);
    c.skip(8)?;
    let options = c.i32()?;
    c.skip(20)?; // Timeout, Context, Known/Unknown/InvalidDestCount.
    Some(PutOptions {
        version,
        order,
        options,
        resolved_q_name: c.text(48, cs)?,
        resolved_qmgr_name: c.text(48, cs)?,
    })
}

/// Possible sizes of an MQPMO of this version: version 2 and 3 hold two pointers, whose size on
/// the wire (none, 4 or 8 bytes) is not published.
pub(crate) fn put_options_lens(version: u32) -> &'static [usize] {
    match version {
        1 => &[MQPMO_V1_LEN],
        2 => &[144, 152, 160],
        _ => &[168, 176, 184],
    }
}

/// MQGMO: get message options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetOptions {
    pub version: u32,
    pub order: ByteOrder,
    /// `MQGMO_*` flags.
    pub options: i32,
    /// Milliseconds, -1 unlimited.
    pub wait_interval: i32,
    pub resolved_q_name: String,
    /// `MQMO_*` (version 2 and later).
    pub match_options: Option<i32>,
    /// Length of the message data returned (version 3 and later, -1 when not set).
    pub returned_length: Option<i32>,
}

pub(crate) fn get_options(
    buf: &[u8],
    version: u32,
    order: ByteOrder,
    cs: Charset,
) -> Option<GetOptions> {
    let mut c = Cur::new(buf.get(..get_options_len(version))?, order);
    c.skip(8)?;
    let options = c.i32()?;
    let wait_interval = c.i32()?;
    c.skip(8)?; // Signal1, Signal2.
    let resolved_q_name = c.text(48, cs)?;
    let match_options = if version >= 2 {
        let m = c.i32()?;
        c.skip(4)?; // GroupStatus, SegmentStatus, Segmentation, Reserved1.
        Some(m)
    } else {
        None
    };
    let returned_length = if version >= 3 {
        c.skip(16)?; // MsgToken.
        Some(c.i32()?)
    } else {
        None
    };
    Some(GetOptions {
        version,
        order,
        options,
        wait_interval,
        resolved_q_name,
        match_options,
        returned_length,
    })
}

/// Size of an MQGMO of this version.
pub(crate) fn get_options_len(version: u32) -> usize {
    let i = usize::try_from(version.clamp(1, MQGMO_MAX_VERSION).saturating_sub(1)).unwrap_or(0);
    MQGMO_LEN.get(i).copied().unwrap_or(72)
}

/// MQXQH: transmission queue header, in front of each message sent on a message channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransmissionHeader {
    /// Offset of the structure in the segment data.
    pub offset: usize,
    pub remote_q_name: String,
    pub remote_qmgr_name: String,
    /// Descriptor of the original message (version-1 layout).
    pub md: Option<MessageDesc>,
}

pub(crate) fn transmission_header(
    buf: &[u8],
    offset: usize,
    order: ByteOrder,
    cs: Charset,
) -> Option<TransmissionHeader> {
    let s = buf.get(offset..)?;
    let mut c = Cur::new(s.get(..104)?, order);
    c.skip(8)?;
    let remote_q_name = c.text(48, cs)?;
    let remote_qmgr_name = c.text(48, cs)?;
    let md = s.get(104..).and_then(|m| {
        if m.get(..4)? != MD.as_slice() {
            return None;
        }
        let (v, o) = version_order(m, 4, MQMD_MAX_VERSION, order)?;
        message_desc(m, v, o, cs, 1)
    });
    Some(TransmissionHeader {
        offset,
        remote_q_name,
        remote_qmgr_name,
        md,
    })
}

/// MQCSP: connection security parameters (MQCONNX). Only the header is read: the user ID and
/// password are referenced by offsets or pointers whose wire form is not published, and the
/// password is protected by MQ 8.0 and later when the channel has no TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityParams {
    /// Offset of the structure in the call body.
    pub offset: usize,
    pub version: u32,
    /// `MQCSP_AUTH_*`: 0 none, 1 user ID and password, 2 token.
    pub auth_type: i32,
}

pub(crate) fn security_params(
    buf: &[u8],
    offset: usize,
    version: u32,
    order: ByteOrder,
) -> Option<SecurityParams> {
    let s = buf.get(offset..)?;
    let mut c = Cur::new(s.get(..MQCSP_HEAD_LEN)?, order);
    c.skip(8)?;
    Some(SecurityParams {
        offset,
        version,
        auth_type: c.i32()?,
    })
}
