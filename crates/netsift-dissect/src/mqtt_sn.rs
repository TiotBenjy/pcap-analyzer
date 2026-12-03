//! MQTT-SN 1.2 messages (MQTT For Sensor Networks, protocol specification version 1.2, IBM, 2013,
//! published by OASIS), pure and bounded.
//!
//! An MQTT-SN message travels alone in a UDP datagram: a length (one octet, or `0x01` then two
//! octets for longer messages) that counts the whole message, a message type, then the variable
//! part. A forwarder that relays a wireless node wraps the message in an encapsulation header
//! (type `0xFE`: control octet, wireless node identifier), see [`parse_datagram`].
//!
//! - [`header`]: length and type, "truncated" kept apart from "malformed";
//! - [`parse_datagram`]: the optional encapsulation, then one message (an error keeps the
//!   encapsulation header, [`DatagramError`]); bytes after the message
//!   are counted ([`Datagram::trailing`]), never decoded;
//! - [`parse_message`]: one message at the start of a buffer.
//!
//! Every fixed-size message must have exactly its size; a datagram shorter than the announced
//! length (snapshot length of the capture) is decoded on what it holds ([`Message::truncated`]).
//! Topic names and client identifiers are UTF-8 (invalid, or holding U+0000: malformed, as
//! MQTT requires of the names a gateway maps them to), bounded when kept ([`MAX_TOPIC`],
//! [`MAX_CLIENT_ID`]). Payloads and will messages are never interpreted: an excerpt of
//! [`MAX_EXCERPT`] bytes and their length. MQTT-SN 1.2 carries no credentials.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use crate::mqtt::{Excerpt, Text};

/// Largest message length (two-octet length field).
pub const MAX_LENGTH: usize = 65_535;
/// Longest client identifier kept, in bytes (the specification allows 1 to 23 characters).
pub const MAX_CLIENT_ID: usize = 256;
/// Longest client identifier the specification allows, in bytes.
pub const SPEC_CLIENT_ID: usize = 23;
/// Longest topic name kept, in bytes.
pub const MAX_TOPIC: usize = 1024;
/// Bytes of payload kept (PUBLISH data, will message).
pub const MAX_EXCERPT: usize = 512;
/// Bytes of a wireless node identifier kept (encapsulation).
pub const MAX_NODE_ID: usize = 64;
/// Bytes of a gateway address kept (GWINFO sent by a client).
pub const MAX_GW_ADD: usize = 64;
/// Protocol identifier of MQTT-SN 1.2 in a CONNECT.
pub const PROTOCOL_ID: u8 = 0x01;
/// Length octet that announces a two-octet length.
const LONG_LENGTH: u8 = 0x01;

/// Message type (the octet after the length).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MsgType {
    Advertise = 0x00,
    Searchgw = 0x01,
    Gwinfo = 0x02,
    Connect = 0x04,
    Connack = 0x05,
    Willtopicreq = 0x06,
    Willtopic = 0x07,
    Willmsgreq = 0x08,
    Willmsg = 0x09,
    Register = 0x0A,
    Regack = 0x0B,
    Publish = 0x0C,
    Puback = 0x0D,
    Pubcomp = 0x0E,
    Pubrec = 0x0F,
    Pubrel = 0x10,
    Subscribe = 0x12,
    Suback = 0x13,
    Unsubscribe = 0x14,
    Unsuback = 0x15,
    Pingreq = 0x16,
    Pingresp = 0x17,
    Disconnect = 0x18,
    Willtopicupd = 0x1A,
    Willtopicresp = 0x1B,
    Willmsgupd = 0x1C,
    Willmsgresp = 0x1D,
    /// Encapsulation header of a forwarder.
    Encapsulated = 0xFE,
}

/// Which side may send a message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Client,
    Gateway,
    /// Client or gateway (PUBLISH, REGISTER, acknowledgements, PINGREQ, DISCONNECT...).
    Either,
}

impl MsgType {
    /// Type of the code, `None` for the reserved ones (0x03, 0x11, 0x19, 0x1E to 0xFD, 0xFF).
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0x00 => Self::Advertise,
            0x01 => Self::Searchgw,
            0x02 => Self::Gwinfo,
            0x04 => Self::Connect,
            0x05 => Self::Connack,
            0x06 => Self::Willtopicreq,
            0x07 => Self::Willtopic,
            0x08 => Self::Willmsgreq,
            0x09 => Self::Willmsg,
            0x0A => Self::Register,
            0x0B => Self::Regack,
            0x0C => Self::Publish,
            0x0D => Self::Puback,
            0x0E => Self::Pubcomp,
            0x0F => Self::Pubrec,
            0x10 => Self::Pubrel,
            0x12 => Self::Subscribe,
            0x13 => Self::Suback,
            0x14 => Self::Unsubscribe,
            0x15 => Self::Unsuback,
            0x16 => Self::Pingreq,
            0x17 => Self::Pingresp,
            0x18 => Self::Disconnect,
            0x1A => Self::Willtopicupd,
            0x1B => Self::Willtopicresp,
            0x1C => Self::Willmsgupd,
            0x1D => Self::Willmsgresp,
            0xFE => Self::Encapsulated,
            _ => return None,
        })
    }

    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Specification name (`CONNECT`, `WILLTOPICREQ`...).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Advertise => "ADVERTISE",
            Self::Searchgw => "SEARCHGW",
            Self::Gwinfo => "GWINFO",
            Self::Connect => "CONNECT",
            Self::Connack => "CONNACK",
            Self::Willtopicreq => "WILLTOPICREQ",
            Self::Willtopic => "WILLTOPIC",
            Self::Willmsgreq => "WILLMSGREQ",
            Self::Willmsg => "WILLMSG",
            Self::Register => "REGISTER",
            Self::Regack => "REGACK",
            Self::Publish => "PUBLISH",
            Self::Puback => "PUBACK",
            Self::Pubcomp => "PUBCOMP",
            Self::Pubrec => "PUBREC",
            Self::Pubrel => "PUBREL",
            Self::Subscribe => "SUBSCRIBE",
            Self::Suback => "SUBACK",
            Self::Unsubscribe => "UNSUBSCRIBE",
            Self::Unsuback => "UNSUBACK",
            Self::Pingreq => "PINGREQ",
            Self::Pingresp => "PINGRESP",
            Self::Disconnect => "DISCONNECT",
            Self::Willtopicupd => "WILLTOPICUPD",
            Self::Willtopicresp => "WILLTOPICRESP",
            Self::Willmsgupd => "WILLMSGUPD",
            Self::Willmsgresp => "WILLMSGRESP",
            Self::Encapsulated => "ENCAPSULATED",
        }
    }

    /// Who may send this type (sections 5.4 and 6 of the specification). GWINFO is sent by a
    /// gateway, or by a client answering a SEARCHGW on its behalf.
    pub const fn sender(self) -> Sender {
        match self {
            Self::Searchgw
            | Self::Connect
            | Self::Willtopic
            | Self::Willmsg
            | Self::Subscribe
            | Self::Unsubscribe
            | Self::Willtopicupd
            | Self::Willmsgupd => Sender::Client,
            Self::Advertise
            | Self::Connack
            | Self::Willtopicreq
            | Self::Willmsgreq
            | Self::Suback
            | Self::Unsuback
            | Self::Willtopicresp
            | Self::Willmsgresp => Sender::Gateway,
            Self::Gwinfo
            | Self::Register
            | Self::Regack
            | Self::Publish
            | Self::Puback
            | Self::Pubcomp
            | Self::Pubrec
            | Self::Pubrel
            | Self::Pingreq
            | Self::Pingresp
            | Self::Disconnect
            | Self::Encapsulated => Sender::Either,
        }
    }
}

impl fmt::Display for MsgType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why a message could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// The buffer ends before a field needed to decode the message (or its header).
    Truncated,
    /// A length that does not fit, a fixed-size message of the wrong size, an invalid string, a
    /// reserved topic id type, an encapsulation inside an encapsulation.
    Malformed,
    /// A reserved message type (code kept).
    ReservedType(u8),
    /// A CONNECT with a protocol identifier other than [`PROTOCOL_ID`] (code kept).
    UnsupportedProtocol(u8),
}

/// Length and type of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Length of the whole message, length field included.
    pub length: u16,
    /// Bytes of the length and type fields (2, or 4 with the two-octet length).
    pub header_len: u8,
    /// Type code as sent.
    pub code: u8,
    /// `None` for a reserved code.
    pub msg_type: Option<MsgType>,
}

impl Header {
    /// Bytes of the variable part announced.
    pub fn body_len(&self) -> usize {
        usize::from(self.length).saturating_sub(usize::from(self.header_len))
    }

    /// The two-octet form was used for a length that fits in one octet (tolerated).
    pub fn non_minimal(&self) -> bool {
        self.header_len == 4 && self.length <= 255
    }
}

/// Length and type at the start of `buf`.
pub fn header(buf: &[u8]) -> Result<Header, ParseError> {
    let (length, header_len) = match buf {
        [] => return Err(ParseError::Truncated),
        [0, ..] => return Err(ParseError::Malformed),
        [LONG_LENGTH, rest @ ..] => match rest {
            [hi, lo, ..] => (u16::from_be_bytes([*hi, *lo]), 4u8),
            _ => return Err(ParseError::Truncated),
        },
        [len, ..] => (u16::from(*len), 2u8),
    };
    if usize::from(length) < usize::from(header_len) {
        return Err(ParseError::Malformed);
    }
    let code = *buf
        .get(usize::from(header_len).saturating_sub(1))
        .ok_or(ParseError::Truncated)?;
    Ok(Header {
        length,
        header_len,
        code,
        msg_type: MsgType::from_code(code),
    })
}

/// Quality of service of a PUBLISH, SUBSCRIBE or SUBACK (flags bits 6-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Qos {
    /// Code `0b11`: publish without connection, to a predefined topic id or a short topic name.
    MinusOne,
    Zero,
    One,
    Two,
}

impl Qos {
    /// Level as the specification writes it (-1 to 2).
    pub const fn level(self) -> i8 {
        match self {
            Self::MinusOne => -1,
            Self::Zero => 0,
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

/// How the topic of a PUBLISH, SUBSCRIBE or UNSUBSCRIBE is given (flags bits 1-0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopicIdType {
    /// `0b00`: a topic id registered by REGISTER (PUBLISH), or a topic name (SUBSCRIBE).
    Normal,
    /// `0b01`: a topic id known in advance by client and gateway.
    Predefined,
    /// `0b10`: a short topic name of two characters, carried in place of the topic id.
    Short,
}

/// The flags octet of CONNECT, WILLTOPIC, PUBLISH, SUBSCRIBE, SUBACK and UNSUBSCRIBE.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Flags(pub u8);

impl fmt::Debug for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Flags({:#04x}", self.0)?;
        if self.dup() {
            f.write_str(" dup")?;
        }
        if self.qos() != Qos::Zero {
            write!(f, " qos{}", self.qos().level())?;
        }
        for (set, name) in [
            (self.retain(), " retain"),
            (self.will(), " will"),
            (self.clean_session(), " clean"),
        ] {
            if set {
                f.write_str(name)?;
            }
        }
        match self.topic_id_type() {
            Some(TopicIdType::Normal) => {}
            Some(TopicIdType::Predefined) => f.write_str(" predefined")?,
            Some(TopicIdType::Short) => f.write_str(" short")?,
            None => f.write_str(" reserved-type")?,
        }
        f.write_str(")")
    }
}

impl Flags {
    pub const DUP: u8 = 0x80;
    pub const QOS: u8 = 0x60;
    pub const RETAIN: u8 = 0x10;
    pub const WILL: u8 = 0x08;
    pub const CLEAN_SESSION: u8 = 0x04;
    pub const TOPIC_ID_TYPE: u8 = 0x03;

    pub const fn dup(self) -> bool {
        self.0 & Self::DUP != 0
    }

    pub const fn qos(self) -> Qos {
        match (self.0 >> 5) & 3 {
            0 => Qos::Zero,
            1 => Qos::One,
            2 => Qos::Two,
            _ => Qos::MinusOne,
        }
    }

    pub const fn retain(self) -> bool {
        self.0 & Self::RETAIN != 0
    }

    pub const fn will(self) -> bool {
        self.0 & Self::WILL != 0
    }

    pub const fn clean_session(self) -> bool {
        self.0 & Self::CLEAN_SESSION != 0
    }

    /// `None` for the reserved `0b11`.
    pub const fn topic_id_type(self) -> Option<TopicIdType> {
        match self.0 & Self::TOPIC_ID_TYPE {
            0 => Some(TopicIdType::Normal),
            1 => Some(TopicIdType::Predefined),
            2 => Some(TopicIdType::Short),
            _ => None,
        }
    }
}

/// Label of a return code (CONNACK, REGACK, PUBACK, SUBACK, WILLTOPICRESP, WILLMSGRESP).
pub const fn return_code_name(code: u8) -> &'static str {
    match code {
        0x00 => "accepted",
        0x01 => "congestion",
        0x02 => "invalid-topic-id",
        0x03 => "not-supported",
        _ => "reserved",
    }
}

/// Topic of a PUBLISH, SUBSCRIBE or UNSUBSCRIBE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Topic {
    /// Topic id registered by REGISTER or returned by a SUBACK (PUBLISH only).
    Id(u16),
    /// Predefined topic id (its name is configured, never sent).
    Predefined(u16),
    /// Short topic name: the two octets of the topic id field, as sent.
    Short([u8; 2]),
    /// Topic name or filter (SUBSCRIBE and UNSUBSCRIBE only).
    Name(Text),
}

/// Address of a gateway announced by a client in a GWINFO.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GwAddress {
    /// At most [`MAX_GW_ADD`] first bytes.
    pub bytes: Vec<u8>,
    /// Full length sent.
    pub len: usize,
}

impl GwAddress {
    /// The address when its length is the one of an IP address, with a port when two more
    /// octets follow (4, 6, 16 or 18 octets; the format depends on the network, not fixed by
    /// the specification).
    pub fn ip(&self) -> Option<(IpAddr, Option<u16>)> {
        let b = self.bytes.as_slice();
        if self.len != b.len() {
            return None;
        }
        match b {
            [a, b, c, d] => Some((IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)), None)),
            [a, b, c, d, hi, lo] => Some((
                IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                Some(u16::from_be_bytes([*hi, *lo])),
            )),
            _ => {
                let ip: [u8; 16] = b.get(..16)?.try_into().ok()?;
                let ip = IpAddr::V6(Ipv6Addr::from(ip));
                match b.get(16..) {
                    Some([]) => Some((ip, None)),
                    Some([hi, lo]) => Some((ip, Some(u16::from_be_bytes([*hi, *lo])))),
                    _ => None,
                }
            }
        }
    }
}

impl fmt::Debug for GwAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("GwAddress");
        match self.ip() {
            Some((ip, port)) => d.field("ip", &ip).field("port", &port),
            None => d.field("bytes", &self.bytes).field("len", &self.len),
        };
        d.finish()
    }
}

/// A CONNECT message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Connect {
    /// Will (bit 3) and Clean Session (bit 2); the other bits are not used.
    pub flags: Flags,
    /// Keep alive, in seconds.
    pub duration: u16,
    pub client_id: Text,
}

/// The will topic of a WILLTOPIC or WILLTOPICUPD; `None` in the message: the will is deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WillTopic {
    /// `QoS` (bits 6-5) and Retain (bit 4).
    pub flags: Flags,
    pub topic: Text,
}

/// A REGISTER message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Register {
    /// 0 from a client (the gateway assigns it in the REGACK), the assigned id from a gateway.
    pub topic_id: u16,
    pub msg_id: u16,
    pub topic_name: Text,
}

/// REGACK or PUBACK: topic id, message id, return code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TopicAck {
    pub topic_id: u16,
    pub msg_id: u16,
    pub code: u8,
}

/// A PUBLISH message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publish {
    pub flags: Flags,
    /// [`Topic::Id`], [`Topic::Predefined`] or [`Topic::Short`].
    pub topic: Topic,
    /// 0 for `QoS` 0 and -1.
    pub msg_id: u16,
    pub data: Excerpt,
}

/// SUBSCRIBE or UNSUBSCRIBE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscribe {
    /// DUP, requested `QoS` (SUBSCRIBE) and topic id type.
    pub flags: Flags,
    pub msg_id: u16,
    /// [`Topic::Name`] (a filter, wildcards allowed), [`Topic::Predefined`] or
    /// [`Topic::Short`].
    pub topic: Topic,
}

/// A SUBACK message.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Suback {
    /// Granted `QoS` (bits 6-5).
    pub flags: Flags,
    /// Id assigned to a topic name without wildcard, 0 otherwise.
    pub topic_id: u16,
    pub msg_id: u16,
    pub code: u8,
}

/// Variable part of a decoded message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Advertise {
        gw_id: u8,
        /// Seconds until the next ADVERTISE.
        duration: u16,
    },
    Searchgw {
        /// Broadcast radius (hops).
        radius: u8,
    },
    Gwinfo {
        gw_id: u8,
        /// Present when a client answers on behalf of the gateway.
        gw_add: Option<GwAddress>,
    },
    Connect(Connect),
    Connack {
        code: u8,
    },
    Willtopicreq,
    Willtopic(Option<WillTopic>),
    Willmsgreq,
    Willmsg(Excerpt),
    Register(Register),
    Regack(TopicAck),
    Publish(Box<Publish>),
    Puback(TopicAck),
    Pubcomp {
        msg_id: u16,
    },
    Pubrec {
        msg_id: u16,
    },
    Pubrel {
        msg_id: u16,
    },
    Subscribe(Subscribe),
    Suback(Suback),
    Unsubscribe(Subscribe),
    Unsuback {
        msg_id: u16,
    },
    Pingreq {
        /// Present when a sleeping client wakes up to fetch its buffered messages.
        client_id: Option<Text>,
    },
    Pingresp,
    Disconnect {
        /// Present when the client goes to sleep for that many seconds.
        duration: Option<u16>,
    },
    Willtopicupd(Option<WillTopic>),
    Willtopicresp {
        code: u8,
    },
    Willmsgupd(Excerpt),
    Willmsgresp {
        code: u8,
    },
}

/// A decoded message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub msg_type: MsgType,
    pub body: Body,
    /// The buffer ended before the announced length (variable part decoded on what it held).
    pub truncated: bool,
    /// Decodable, but against a rule of the specification: client id empty or longer than 23
    /// octets, unused CONNECT flags set, `QoS` -1 with a registered topic id, message id 0 at
    /// `QoS` 1 or 2 (or not 0 at `QoS` 0 and -1), empty or wildcard topic in a REGISTER,
    /// requested `QoS` -1 in a SUBSCRIBE or granted in a SUBACK, DUP at `QoS` 0 or -1, a reserved
    /// registered topic id (0x0000, 0xFFFF) in a PUBLISH, a WILLTOPIC without topic or at `QoS` -1.
    pub protocol_error: bool,
}

impl Message {
    /// Size of the message announced, in bytes.
    pub fn size(&self) -> usize {
        usize::from(self.header.length)
    }
}

/// Encapsulation header of a forwarder (section 5.5 of the specification).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Forwarder {
    /// Control octet: broadcast radius in bits 1-0, the others reserved.
    pub ctrl: u8,
    /// At most [`MAX_NODE_ID`] first bytes of the wireless node identifier.
    pub node_id: Vec<u8>,
    /// Full length of the wireless node identifier.
    pub node_id_len: usize,
}

impl Forwarder {
    pub const fn radius(&self) -> u8 {
        self.ctrl & 3
    }

    /// Reserved bits of the control octet are set.
    pub const fn reserved_bits(&self) -> bool {
        self.ctrl & 0xFC != 0
    }
}

impl fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Forwarder")
            .field("ctrl", &self.ctrl)
            .field("node_id", &Hex(&self.node_id))
            .field("node_id_len", &self.node_id_len)
            .finish()
    }
}

/// Bytes shown in hexadecimal by `Debug`.
struct Hex<'a>(&'a [u8]);

impl fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// One UDP datagram of MQTT-SN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// Encapsulation header, when relayed by a forwarder.
    pub forwarder: Option<Forwarder>,
    pub message: Message,
    /// Bytes of the datagram after the message (not decoded).
    pub trailing: usize,
}

impl Datagram {
    /// The datagram holds one whole message and nothing else.
    pub fn exact(&self) -> bool {
        self.trailing == 0 && !self.message.truncated
    }
}

/// Why a datagram could not be decoded, with the encapsulation header when it was read: an
/// unreadable message relayed by a forwarder stays attached to its wireless node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramError {
    pub error: ParseError,
    /// Encapsulation header decoded before the error (the message inside it is the failing part).
    pub forwarder: Option<Forwarder>,
}

impl From<ParseError> for DatagramError {
    fn from(error: ParseError) -> Self {
        Self {
            error,
            forwarder: None,
        }
    }
}

/// Decodes a datagram: an optional encapsulation header, then one message. When the
/// encapsulation header is readable but the message inside is not, the error carries the
/// [`Forwarder`].
pub fn parse_datagram(buf: &[u8]) -> Result<Datagram, DatagramError> {
    let h = header(buf)?;
    let (forwarder, rest) = if h.msg_type == Some(MsgType::Encapsulated) {
        let end = usize::from(h.length);
        let enc = buf.get(..end).ok_or(ParseError::Truncated)?;
        let fields = enc
            .get(usize::from(h.header_len)..)
            .ok_or(ParseError::Truncated)?;
        let [ctrl, node @ ..] = fields else {
            return Err(ParseError::Malformed.into());
        };
        let kept = node.len().min(MAX_NODE_ID);
        let forwarder = Forwarder {
            ctrl: *ctrl,
            node_id: node.get(..kept).unwrap_or_default().to_vec(),
            node_id_len: node.len(),
        };
        (Some(forwarder), buf.get(end..).unwrap_or_default())
    } else {
        (None, buf)
    };
    match parse_message(rest) {
        Ok((message, used)) => Ok(Datagram {
            forwarder,
            message,
            trailing: rest.len().saturating_sub(used),
        }),
        Err(error) => Err(DatagramError { error, forwarder }),
    }
}

/// Decodes the message at the start of `buf`; returns it with the bytes it took (its length, or
/// less when `buf` is shorter).
pub fn parse_message(buf: &[u8]) -> Result<(Message, usize), ParseError> {
    let h = header(buf)?;
    let Some(msg_type) = h.msg_type else {
        return Err(ParseError::ReservedType(h.code));
    };
    if msg_type == MsgType::Encapsulated {
        return Err(ParseError::Malformed);
    }
    let end = usize::from(h.length).min(buf.len());
    let body = buf
        .get(usize::from(h.header_len)..end)
        .ok_or(ParseError::Truncated)?;
    let mut r = Reader {
        buf: body,
        pos: 0,
        limit: h.body_len(),
        protocol_error: false,
    };
    let body = decode_body(&mut r, msg_type)?;
    let message = Message {
        header: h,
        msg_type,
        body,
        truncated: end < usize::from(h.length),
        protocol_error: r.protocol_error,
    };
    Ok((message, end))
}

/// Cursor over the available bytes of a variable part whose announced length is `limit`.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    limit: usize,
    protocol_error: bool,
}

impl<'a> Reader<'a> {
    /// Requires the announced variable part to be exactly `n` bytes.
    fn exact(&self, n: usize) -> Result<(), ParseError> {
        if self.limit == n {
            Ok(())
        } else {
            Err(ParseError::Malformed)
        }
    }

    /// Requires the announced variable part to be at least `n` bytes.
    fn at_least(&self, n: usize) -> Result<(), ParseError> {
        if self.limit >= n {
            Ok(())
        } else {
            Err(ParseError::Malformed)
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let end = self.pos.checked_add(n).ok_or(ParseError::Malformed)?;
        if end > self.limit {
            return Err(ParseError::Malformed);
        }
        let slice = self.buf.get(self.pos..end).ok_or(ParseError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ParseError> {
        match self.take(1)? {
            [b] => Ok(*b),
            _ => Err(ParseError::Truncated),
        }
    }

    fn u16(&mut self) -> Result<u16, ParseError> {
        match self.take(2)? {
            [a, b] => Ok(u16::from_be_bytes([*a, *b])),
            _ => Err(ParseError::Truncated),
        }
    }

    /// Announced bytes left, and the ones available of them.
    fn rest(&mut self) -> (usize, &'a [u8]) {
        let len = self.limit.saturating_sub(self.pos);
        let avail = self.buf.get(self.pos..).unwrap_or_default();
        let avail = avail.get(..len.min(avail.len())).unwrap_or_default();
        self.pos = self.limit;
        (len, avail)
    }

    /// The rest of the message as an excerpt.
    fn excerpt(&mut self) -> Excerpt {
        let (len, avail) = self.rest();
        Excerpt {
            bytes: avail
                .get(..avail.len().min(MAX_EXCERPT))
                .unwrap_or_default()
                .to_vec(),
            len: u64::try_from(len).unwrap_or(u64::MAX),
        }
    }

    /// The rest of the message as a UTF-8 string of at most `max` bytes kept.
    fn text(&mut self, max: usize) -> Result<Text, ParseError> {
        let (len, avail) = self.rest();
        let complete = avail.len() == len;
        let valid = match std::str::from_utf8(avail) {
            Ok(s) => s,
            // Cut inside a character by the end of the datagram: keep what precedes it.
            Err(e) if !complete && e.error_len().is_none() => {
                std::str::from_utf8(avail.get(..e.valid_up_to()).unwrap_or_default())
                    .map_err(|_| ParseError::Malformed)?
            }
            Err(_) => return Err(ParseError::Malformed),
        };
        if valid.contains('\0') {
            return Err(ParseError::Malformed);
        }
        let (value, cut) = cut_str(valid, max);
        Ok(Text {
            value: value.to_owned(),
            truncated: cut || !complete,
        })
    }

    fn flag_error(&mut self, cond: bool) {
        self.protocol_error |= cond;
    }
}

/// Longest prefix of `s` of at most `max` bytes ending on a character boundary.
fn cut_str(s: &str, max: usize) -> (&str, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    (s.get(..end).unwrap_or_default(), true)
}

fn decode_body(r: &mut Reader<'_>, t: MsgType) -> Result<Body, ParseError> {
    Ok(match t {
        MsgType::Advertise => {
            r.exact(3)?;
            Body::Advertise {
                gw_id: r.u8()?,
                duration: r.u16()?,
            }
        }
        MsgType::Searchgw => {
            r.exact(1)?;
            Body::Searchgw { radius: r.u8()? }
        }
        MsgType::Gwinfo => gwinfo(r)?,
        MsgType::Connect => Body::Connect(connect(r)?),
        MsgType::Connack => {
            r.exact(1)?;
            Body::Connack { code: r.u8()? }
        }
        MsgType::Willtopicreq => {
            r.exact(0)?;
            Body::Willtopicreq
        }
        MsgType::Willmsgreq => {
            r.exact(0)?;
            Body::Willmsgreq
        }
        MsgType::Willtopic => Body::Willtopic(will_topic(r)?),
        MsgType::Willtopicupd => Body::Willtopicupd(will_topic(r)?),
        MsgType::Willmsg => Body::Willmsg(r.excerpt()),
        MsgType::Willmsgupd => Body::Willmsgupd(r.excerpt()),
        MsgType::Register => {
            r.at_least(4)?;
            let topic_id = r.u16()?;
            let msg_id = r.u16()?;
            let topic_name = r.text(MAX_TOPIC)?;
            r.flag_error(topic_name.value.is_empty() && !topic_name.truncated);
            r.flag_error(topic_name.value.contains(['+', '#']));
            Body::Register(Register {
                topic_id,
                msg_id,
                topic_name,
            })
        }
        MsgType::Regack => Body::Regack(topic_ack(r)?),
        MsgType::Puback => Body::Puback(topic_ack(r)?),
        MsgType::Publish => Body::Publish(Box::new(publish(r)?)),
        MsgType::Pubcomp => Body::Pubcomp { msg_id: msg_id(r)? },
        MsgType::Pubrec => Body::Pubrec { msg_id: msg_id(r)? },
        MsgType::Pubrel => Body::Pubrel { msg_id: msg_id(r)? },
        MsgType::Unsuback => Body::Unsuback { msg_id: msg_id(r)? },
        MsgType::Subscribe => Body::Subscribe(subscribe(r, true)?),
        MsgType::Unsubscribe => Body::Unsubscribe(subscribe(r, false)?),
        MsgType::Suback => Body::Suback(suback(r)?),
        MsgType::Pingreq => pingreq(r)?,
        MsgType::Pingresp => {
            r.exact(0)?;
            Body::Pingresp
        }
        MsgType::Disconnect => {
            let duration = match r.limit {
                0 => None,
                2 => Some(r.u16()?),
                _ => return Err(ParseError::Malformed),
            };
            Body::Disconnect { duration }
        }
        MsgType::Willtopicresp => {
            r.exact(1)?;
            Body::Willtopicresp { code: r.u8()? }
        }
        MsgType::Willmsgresp => {
            r.exact(1)?;
            Body::Willmsgresp { code: r.u8()? }
        }
        MsgType::Encapsulated => return Err(ParseError::Malformed),
    })
}

fn gwinfo(r: &mut Reader<'_>) -> Result<Body, ParseError> {
    r.at_least(1)?;
    let gw_id = r.u8()?;
    let (len, avail) = r.rest();
    let gw_add = (len > 0).then(|| GwAddress {
        bytes: avail
            .get(..avail.len().min(MAX_GW_ADD))
            .unwrap_or_default()
            .to_vec(),
        len,
    });
    Ok(Body::Gwinfo { gw_id, gw_add })
}

fn suback(r: &mut Reader<'_>) -> Result<Suback, ParseError> {
    r.exact(6)?;
    let flags = Flags(r.u8()?);
    r.flag_error(flags.qos() == Qos::MinusOne);
    Ok(Suback {
        flags,
        topic_id: r.u16()?,
        msg_id: r.u16()?,
        code: r.u8()?,
    })
}

fn pingreq(r: &mut Reader<'_>) -> Result<Body, ParseError> {
    let client_id = if r.limit == 0 {
        None
    } else {
        let id = r.text(MAX_CLIENT_ID)?;
        r.flag_error(id.value.len() > SPEC_CLIENT_ID);
        Some(id)
    };
    Ok(Body::Pingreq { client_id })
}

fn msg_id(r: &mut Reader<'_>) -> Result<u16, ParseError> {
    r.exact(2)?;
    r.u16()
}

fn topic_ack(r: &mut Reader<'_>) -> Result<TopicAck, ParseError> {
    r.exact(5)?;
    Ok(TopicAck {
        topic_id: r.u16()?,
        msg_id: r.u16()?,
        code: r.u8()?,
    })
}

fn connect(r: &mut Reader<'_>) -> Result<Connect, ParseError> {
    r.at_least(4)?;
    let flags = Flags(r.u8()?);
    let protocol_id = r.u8()?;
    if protocol_id != PROTOCOL_ID {
        return Err(ParseError::UnsupportedProtocol(protocol_id));
    }
    let duration = r.u16()?;
    let client_id = r.text(MAX_CLIENT_ID)?;
    r.flag_error(flags.0 & !(Flags::WILL | Flags::CLEAN_SESSION) != 0);
    r.flag_error(client_id.value.is_empty() && !client_id.truncated);
    r.flag_error(client_id.value.len() > SPEC_CLIENT_ID);
    Ok(Connect {
        flags,
        duration,
        client_id,
    })
}

fn will_topic(r: &mut Reader<'_>) -> Result<Option<WillTopic>, ParseError> {
    if r.limit == 0 {
        return Ok(None);
    }
    let flags = Flags(r.u8()?);
    let topic = r.text(MAX_TOPIC)?;
    r.flag_error(flags.qos() == Qos::MinusOne);
    r.flag_error(topic.value.is_empty() && !topic.truncated);
    Ok(Some(WillTopic { flags, topic }))
}

/// A topic id field: registered, predefined or short, by the flags.
fn topic_field(r: &mut Reader<'_>, kind: TopicIdType) -> Result<Topic, ParseError> {
    let raw = r.u16()?;
    Ok(match kind {
        TopicIdType::Normal => Topic::Id(raw),
        TopicIdType::Predefined => Topic::Predefined(raw),
        TopicIdType::Short => Topic::Short(raw.to_be_bytes()),
    })
}

fn publish(r: &mut Reader<'_>) -> Result<Publish, ParseError> {
    r.at_least(5)?;
    let flags = Flags(r.u8()?);
    let kind = flags.topic_id_type().ok_or(ParseError::Malformed)?;
    let topic = topic_field(r, kind)?;
    let msg_id = r.u16()?;
    let qos = flags.qos();
    match qos {
        Qos::MinusOne | Qos::Zero => {
            r.flag_error(msg_id != 0 || flags.dup());
            r.flag_error(qos == Qos::MinusOne && kind == TopicIdType::Normal);
        }
        Qos::One | Qos::Two => r.flag_error(msg_id == 0),
    }
    // Topic ids 0x0000 and 0xFFFF are reserved (section 5.3.11).
    r.flag_error(matches!(topic, Topic::Id(0 | 0xFFFF)));
    Ok(Publish {
        flags,
        topic,
        msg_id,
        data: r.excerpt(),
    })
}

fn subscribe(r: &mut Reader<'_>, sub: bool) -> Result<Subscribe, ParseError> {
    r.at_least(3)?;
    let flags = Flags(r.u8()?);
    let kind = flags.topic_id_type().ok_or(ParseError::Malformed)?;
    let msg_id = r.u16()?;
    let topic = match kind {
        TopicIdType::Normal => {
            let name = r.text(MAX_TOPIC)?;
            if name.value.is_empty() && !name.truncated {
                return Err(ParseError::Malformed);
            }
            Topic::Name(name)
        }
        TopicIdType::Predefined | TopicIdType::Short => {
            r.exact(5)?;
            topic_field(r, kind)?
        }
    };
    r.flag_error(sub && flags.qos() == Qos::MinusOne);
    Ok(Subscribe {
        flags,
        msg_id,
        topic,
    })
}

/// True when `datagram` is exactly one valid CONNECT of MQTT-SN 1.2, possibly encapsulated by a
/// forwarder, without any protocol error: protocol id 1, only the Will and Clean Session flags,
/// a client identifier of 1 to 23 octets without control characters. The detection rule on a
/// port that is not an MQTT-SN one.
pub fn is_strict_connect(datagram: &[u8]) -> bool {
    let Ok(d) = parse_datagram(datagram) else {
        return false;
    };
    if !d.exact() || d.message.protocol_error {
        return false;
    }
    if d.forwarder.as_ref().is_some_and(Forwarder::reserved_bits) {
        return false;
    }
    match &d.message.body {
        Body::Connect(c) => {
            !c.client_id.truncated && !c.client_id.value.chars().any(char::is_control)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
