//! LDAP binds (RFC 4511 4.2), parsed with `ldap-parser`.
//!
//! The client stream is cut into BER messages (`LDAPMessage` SEQUENCE, length read from the
//! header and bounded); a `BindRequest` with simple authentication and a non-empty password is a
//! plain-text credential (DN and password). A SASL bind (RFC 4513 5.2) with the `GSS-SPNEGO`,
//! `GSSAPI` or `NTLM` mechanism gives the identity of an NTLMSSP AUTHENTICATE (account, domain,
//! workstation) or the realm and service of a Kerberos ticket ([`netsift_analyze_core::gss`]), as
//! metadata only: no secret, no recovery line. The server stream gives the `BindResponse` result
//! code, matched by message id (`saslBindInProgress` leaves the result unknown). Anonymous and
//! unauthenticated binds (empty password) carry nothing and are ignored, as are the other SASL
//! mechanisms and Microsoft's `sicily` binds. A stream that stops looking like LDAP (`StartTLS`,
//! a SASL security layer, garbage) is abandoned; a bind larger than 16 KiB (a Kerberos ticket
//! with very large authorization data) is skipped unparsed.

use std::fmt;

use ldap_parser::FromBer as _;
use ldap_parser::ldap::{AuthenticationChoice, LdapMessage, ProtocolOp};
use netsift_analyze_core::gss::{self, GssToken};
use netsift_analyze_core::ntlmssp::NtlmMessage;
use netsift_flow::{FlowId, FlowKey};

use super::text::{MAX_IDENTITY, MAX_SECRET, bounded, clip};
use super::{MAX_PER_FLOW, base_credential};
use crate::analyzer::RecordSink;
use crate::record::{Credential, SecretState, TrafficRecord};

/// LDAP and Global Catalog ports.
pub(crate) const PORTS: [u16; 2] = [389, 3268];
/// Largest server message buffered whole: a bind response fits in well under 1 KiB; bigger
/// messages (search results...) are skipped unparsed, without buffering.
const MAX_MESSAGE: usize = 4 * 1024;
/// Largest client `BindRequest` buffered whole: a simple bind is small, a SASL bind carries a
/// Kerberos ticket (a few KiB with its authorization data). Other client messages keep the
/// bound of [`MAX_MESSAGE`].
const MAX_BIND: usize = 16 * 1024;
/// Tag of a `BindRequest` (`[APPLICATION 0]`, constructed).
const BIND_REQUEST: u8 = 0x60;
/// Binds waiting for their response, per flow.
const MAX_PENDING: usize = 8;
/// `invalidCredentials` result code.
const INVALID_CREDENTIALS: u32 = 49;
/// `saslBindInProgress` result code: the exchange goes on.
const SASL_BIND_IN_PROGRESS: u32 = 14;
/// SASL mechanisms whose tokens are GSS-API tokens or NTLMSSP messages.
const GSS_MECHANISMS: [&str; 3] = ["GSS-SPNEGO", "GSSAPI", "NTLM"];

/// Splits a byte stream into BER `SEQUENCE` messages. `Debug` shows lengths only.
struct BerStream {
    /// Largest `BindRequest` parsed (other messages: [`MAX_MESSAGE`]).
    max: usize,
    buf: Vec<u8>,
    /// Bytes of an oversized message still to skip.
    skip: usize,
    broken: bool,
}

/// Total length (header + content) of the BER `SEQUENCE` at the start of `buf`: `Ok(None)`
/// when more bytes are needed, `Err` when it is not a `SEQUENCE` with a definite length.
fn message_len(buf: &[u8]) -> Result<Option<usize>, ()> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    if tag != 0x30 {
        return Err(());
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    if first < 0x80 {
        return Ok(Some(2 + usize::from(first)));
    }
    let n = usize::from(first & 0x7f);
    if n == 0 || n > 4 {
        return Err(()); // Indefinite length (forbidden in LDAP) or absurd.
    }
    let Some(bytes) = buf.get(2..2 + n) else {
        return Ok(None);
    };
    let len = bytes
        .iter()
        .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
    Ok(Some(2 + n + len))
}

/// Tag of the protocol operation of the `LDAPMessage` at the start of `buf` (after its message
/// id): `None` while the bytes are missing, `Some(0)` when the header is not understood.
fn op_tag(buf: &[u8]) -> Option<u8> {
    let first = *buf.get(1)?;
    let header = if first < 0x80 {
        2
    } else {
        2 + usize::from(first & 0x7f)
    };
    if *buf.get(header)? != 0x02 {
        return Some(0);
    }
    let id_len = *buf.get(header + 1)?;
    if id_len >= 0x80 {
        return Some(0);
    }
    buf.get(header + 2 + usize::from(id_len)).copied()
}

impl fmt::Debug for BerStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BerStream")
            .field("max", &self.max)
            .field("buffered", &self.buf.len())
            .field("skip", &self.skip)
            .field("broken", &self.broken)
            .finish()
    }
}

impl BerStream {
    const fn new(max: usize) -> Self {
        Self {
            max,
            buf: Vec::new(),
            skip: 0,
            broken: false,
        }
    }

    /// Whether a message of `total` bytes at the start of the buffer is parsed: up to
    /// [`MAX_MESSAGE`], or up to [`Self::max`] for a `BindRequest`. `None` while its operation is
    /// not known yet.
    fn parsed(&self, total: usize) -> Option<bool> {
        if total <= MAX_MESSAGE {
            Some(true)
        } else if total > self.max {
            Some(false)
        } else {
            op_tag(&self.buf).map(|t| t == BIND_REQUEST)
        }
    }

    /// Appends `data` and calls `f` on every complete message small enough to parse.
    fn push(&mut self, mut data: &[u8], mut f: impl FnMut(&[u8])) {
        while !data.is_empty() && !self.broken {
            if self.skip > 0 {
                let n = self.skip.min(data.len());
                self.skip -= n;
                data = data.get(n..).unwrap_or_default();
                continue;
            }
            // Never buffer more than one header plus a bounded message (a larger bound for a
            // bind once its operation is known).
            let limit = match message_len(&self.buf) {
                Ok(Some(total)) if self.parsed(total) == Some(true) => total.max(MAX_MESSAGE),
                _ => MAX_MESSAGE,
            };
            let room = (limit + 8).saturating_sub(self.buf.len());
            let take = room.min(data.len());
            self.buf
                .extend_from_slice(data.get(..take).unwrap_or_default());
            data = data.get(take..).unwrap_or_default();
            loop {
                match message_len(&self.buf) {
                    Err(()) => {
                        self.broken = true;
                        self.buf.clear();
                        return;
                    }
                    Ok(None) => break,
                    Ok(Some(total)) if self.parsed(total) == Some(false) => {
                        // Oversized: drop what is buffered and skip the rest of it.
                        let have = self.buf.len().min(total);
                        self.buf.drain(..have);
                        self.skip = total - have;
                        if self.skip > 0 {
                            break;
                        }
                    }
                    Ok(Some(total)) => {
                        let Some(msg) = self
                            .buf
                            .get(..total)
                            .filter(|_| self.parsed(total).is_some())
                        else {
                            break; // Incomplete.
                        };
                        f(msg);
                        self.buf.drain(..total);
                    }
                }
            }
        }
    }

    fn reset(&mut self) {
        // Message boundaries are lost after a gap.
        self.buf.clear();
        self.broken = true;
    }
}

/// State of one LDAP connection. `Debug` shows no DN nor password.
pub(crate) struct LdapFlow {
    id: FlowId,
    key: FlowKey,
    client: BerStream,
    server: BerStream,
    pending: Vec<(u32, Credential)>,
    emitted: usize,
}

/// What one client message holds.
enum Bind {
    Simple {
        id: u32,
        version: u8,
        dn: String,
        password: String,
    },
    /// A SASL bind whose token named an identity.
    Sasl {
        id: u32,
        version: u8,
        dn: String,
        mechanism: &'static str,
        token: GssToken,
    },
    Other,
}

fn parse_client(msg: &[u8]) -> Bind {
    let Ok((_, m)) = LdapMessage::from_ber(msg) else {
        return Bind::Other;
    };
    match m.protocol_op {
        ProtocolOp::BindRequest(req) => match req.authentication {
            AuthenticationChoice::Simple(pw) if !pw.is_empty() => Bind::Simple {
                id: m.message_id.0,
                version: req.version,
                dn: clip(&req.name.0, MAX_IDENTITY),
                password: bounded(&pw, MAX_SECRET),
            },
            AuthenticationChoice::Sasl(sasl) => {
                let Some(mechanism) = GSS_MECHANISMS
                    .into_iter()
                    .find(|m| m.eq_ignore_ascii_case(&sasl.mechanism.0))
                else {
                    return Bind::Other;
                };
                let token = sasl.credentials.as_deref().and_then(gss::parse);
                match token {
                    Some(
                        token @ (GssToken::Kerberos(_)
                        | GssToken::Ntlm(NtlmMessage::Authenticate(_))),
                    ) if !matches!(&token, GssToken::Ntlm(NtlmMessage::Authenticate(a)) if a.anonymous) => {
                        Bind::Sasl {
                            id: m.message_id.0,
                            version: req.version,
                            dn: clip(&req.name.0, MAX_IDENTITY),
                            mechanism,
                            token,
                        }
                    }
                    _ => Bind::Other,
                }
            }
            AuthenticationChoice::Simple(_) => Bind::Other,
        },
        _ => Bind::Other,
    }
}

/// `(message id, result code)` of a `BindResponse`.
fn parse_server(msg: &[u8]) -> Option<(u32, u32)> {
    let (_, m) = LdapMessage::from_ber(msg).ok()?;
    match m.protocol_op {
        ProtocolOp::BindResponse(resp) => Some((m.message_id.0, resp.result.result_code.0)),
        _ => None,
    }
}

impl fmt::Debug for LdapFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapFlow")
            .field("id", &self.id)
            .field("client", &self.client)
            .field("server", &self.server)
            .field("pending", &self.pending.len())
            .field("emitted", &self.emitted)
            .finish_non_exhaustive()
    }
}

impl LdapFlow {
    pub(crate) fn new(id: FlowId, key: FlowKey) -> Self {
        Self {
            id,
            key,
            client: BerStream::new(MAX_BIND),
            server: BerStream::new(MAX_MESSAGE),
            pending: Vec::new(),
            emitted: 0,
        }
    }

    pub(crate) fn client_data(
        &mut self,
        data: &[u8],
        gap: bool,
        ts: i64,
        out: &mut dyn RecordSink<TrafficRecord>,
    ) {
        if gap {
            self.client.reset();
        }
        let mut binds = Vec::new();
        self.client.push(data, |msg| {
            let bind = parse_client(msg);
            if !matches!(bind, Bind::Other) {
                binds.push(bind);
            }
        });
        for bind in binds {
            let (id, cred) = match bind {
                Bind::Simple {
                    id,
                    version,
                    dn,
                    password,
                } => {
                    let mut cred = base_credential(
                        "ldap",
                        "ldap",
                        self.id,
                        &self.key,
                        ts,
                        SecretState::Plaintext,
                    );
                    cred.username = Some(dn).filter(|d| !d.is_empty());
                    cred.secret = Some(password);
                    cred.details
                        .push(("version".to_owned(), version.to_string()));
                    (id, cred)
                }
                Bind::Sasl {
                    id,
                    version,
                    dn,
                    mechanism,
                    token,
                } => (id, self.sasl_credential(ts, version, dn, mechanism, token)),
                Bind::Other => continue,
            };
            if self.pending.len() >= MAX_PENDING {
                let (_, old) = self.pending.remove(0);
                self.emit(old, out);
            }
            self.pending.push((id, cred));
        }
    }

    pub(crate) fn server_data(
        &mut self,
        data: &[u8],
        gap: bool,
        out: &mut dyn RecordSink<TrafficRecord>,
    ) {
        if gap {
            self.server.reset();
        }
        let mut results = Vec::new();
        self.server.push(data, |msg| {
            if let Some(r) = parse_server(msg) {
                results.push(r);
            }
        });
        for (id, code) in results {
            if let Some(i) = self.pending.iter().position(|(p, _)| *p == id) {
                let (_, mut cred) = self.pending.remove(i);
                if code == SASL_BIND_IN_PROGRESS {
                    // The outcome comes in a later bind of the exchange.
                    self.emit(cred, out);
                    continue;
                }
                let result = if code == 0 { "accepted" } else { "rejected" };
                cred.details.push(("result".to_owned(), result.to_owned()));
                if code != 0 {
                    let label = if code == INVALID_CREDENTIALS {
                        format!("{code} (invalidCredentials)")
                    } else {
                        code.to_string()
                    };
                    cred.details.push(("result_code".to_owned(), label));
                }
                self.emit(cred, out);
            }
        }
    }

    /// The metadata of a SASL bind: NTLM identity or Kerberos service.
    fn sasl_credential(
        &self,
        ts: i64,
        version: u8,
        dn: String,
        mechanism: &'static str,
        token: GssToken,
    ) -> Credential {
        let kind = match token {
            GssToken::Kerberos(_) => "kerberos",
            GssToken::Ntlm(_) => "ntlm",
        };
        let mut cred = base_credential(
            "ldap",
            kind,
            self.id,
            &self.key,
            ts,
            SecretState::MetadataOnly,
        );
        match token {
            GssToken::Ntlm(NtlmMessage::Authenticate(auth)) => {
                cred.username = auth.user.as_deref().map(|u| clip(u, MAX_IDENTITY));
                cred.domain = auth.domain.as_deref().map(|d| clip(d, MAX_IDENTITY));
                cred.workstation = auth.workstation.as_deref().map(|w| clip(w, MAX_IDENTITY));
            }
            GssToken::Kerberos(svc) => {
                // The realm of the ticket, not a domain of the client (whose name is encrypted).
                if !svc.realm.is_empty() {
                    cred.details.push(("realm".to_owned(), svc.realm));
                }
                if !svc.service.is_empty() {
                    cred.details.push(("service".to_owned(), svc.service));
                }
            }
            GssToken::Ntlm(_) => {}
        }
        // A SASL bind names no DN in general; one that does is kept as context.
        if !dn.is_empty() {
            cred.details.push(("dn".to_owned(), dn));
        }
        cred.details
            .push(("mechanism".to_owned(), mechanism.to_owned()));
        cred.details
            .push(("version".to_owned(), version.to_string()));
        cred
    }

    pub(crate) fn end(&mut self, out: &mut dyn RecordSink<TrafficRecord>) {
        for (_, cred) in std::mem::take(&mut self.pending) {
            self.emit(cred, out);
        }
    }

    fn emit(&mut self, cred: Credential, out: &mut dyn RecordSink<TrafficRecord>) {
        if self.emitted < MAX_PER_FLOW {
            self.emitted += 1;
            out.emit(TrafficRecord::Credential(cred));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_lengths() {
        assert_eq!(message_len(&[]), Ok(None));
        assert_eq!(message_len(&[0x30]), Ok(None));
        assert_eq!(message_len(&[0x30, 0x05]), Ok(Some(7)));
        assert_eq!(message_len(&[0x30, 0x82, 0x01]), Ok(None));
        assert_eq!(message_len(&[0x30, 0x82, 0x01, 0x00]), Ok(Some(260)));
        assert_eq!(message_len(&[0x30, 0x80]), Err(()));
        assert_eq!(message_len(&[0x04, 0x01]), Err(()));
    }

    #[test]
    fn oversized_messages_are_skipped_without_buffering() {
        let mut s = BerStream::new(MAX_MESSAGE);
        let mut seen = Vec::new();
        // A 70 000-byte message, then a small one, fed in pieces.
        let big_len = 70_000usize;
        let mut big = vec![0x30, 0x83];
        big.extend_from_slice(&u32::try_from(big_len).unwrap().to_be_bytes()[1..]);
        big.extend(std::iter::repeat_n(0u8, big_len));
        let small = [0x30, 0x03, 0x02, 0x01, 0x07];
        let mut all = big.clone();
        all.extend_from_slice(&small);
        for piece in all.chunks(1000) {
            s.push(piece, |m| seen.push(m.to_vec()));
            assert!(s.buf.len() <= MAX_MESSAGE + 8);
        }
        assert_eq!(seen, vec![small.to_vec()]);
    }

    #[test]
    fn only_a_bind_may_exceed_the_message_bound() {
        // `LDAPMessage` of `len` content bytes: message id 7, then an operation tagged `op`.
        let message = |op: u8, len: usize| {
            let op_len = len - 3 - 4;
            let mut m = vec![0x30, 0x82];
            m.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            m.extend_from_slice(&[0x02, 0x01, 0x07, op, 0x82]);
            m.extend_from_slice(&u16::try_from(op_len).unwrap().to_be_bytes());
            m.extend(std::iter::repeat_n(0u8, op_len));
            m
        };
        let mut s = BerStream::new(MAX_BIND);
        let mut seen = Vec::new();
        let search = message(0x63, 10_000);
        let bind = message(BIND_REQUEST, 10_000);
        let mut all = search.clone();
        all.extend_from_slice(&bind);
        for piece in all.chunks(700) {
            s.push(piece, |m| {
                seen.push(m.first().copied().zip(m.get(7).copied()));
            });
            assert!(s.buf.len() <= MAX_BIND + 8);
        }
        // The search request is skipped, the bind parsed.
        assert_eq!(seen, [Some((0x30, BIND_REQUEST))]);
        // A bind beyond `MAX_BIND` is skipped too.
        let mut s = BerStream::new(MAX_BIND);
        let mut n = 0;
        s.push(&message(BIND_REQUEST, MAX_BIND + 10), |_| n += 1);
        assert_eq!(n, 0);
    }

    #[test]
    fn garbage_breaks_the_stream() {
        let mut s = BerStream::new(MAX_MESSAGE);
        let mut n = 0;
        s.push(b"\x16\x03\x01 TLS", |_| n += 1);
        assert!(s.broken);
        s.push(&[0x30, 0x00], |_| n += 1);
        assert_eq!(n, 0);
    }
}
