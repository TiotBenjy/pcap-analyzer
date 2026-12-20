//! LDAP recognized by content (RFC 4511 4.1.1): the client's first `LDAPMessage` is a request
//! whose BER lengths add up exactly, and the server's first one starts like a response of the
//! matching type with the same message id (its envelope, id and operation header: a response
//! can be large, a search result entry of a directory root several KiB).

use super::{Decision, Side, Wake};
use crate::classify::AppProto;

/// Largest request examined: a bind or a search request is far smaller.
const MAX_MESSAGE: usize = 4096;
/// Largest response envelope accepted (a response is checked from its first bytes only).
const MAX_RESPONSE: usize = 16 * 1024 * 1024;
/// Bytes of a response's operation content checked ([`op_shape`]).
const SHAPE: usize = 3;
/// Bytes enough to judge the start of a response: envelope, message id and operation headers
/// (6 bytes each at most), and [`SHAPE`].
const RESPONSE_START: usize = 3 * 6 + 4 + SHAPE;

/// Header of a BER element at the start of `buf`: (tag, header length, content length).
/// `Ok(None)` when more bytes are needed; `Err` for a multi-byte tag, an indefinite length (both
/// absent from LDAP) or a length over four bytes.
fn header(buf: &[u8]) -> Result<Option<(u8, usize, usize)>, ()> {
    let (Some(&tag), Some(&first)) = (buf.first(), buf.get(1)) else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f {
        return Err(());
    }
    if first < 0x80 {
        return Ok(Some((tag, 2, usize::from(first))));
    }
    let n = usize::from(first & 0x7f);
    if n == 0 || n > 4 {
        return Err(());
    }
    let Some(bytes) = buf.get(2..2 + n) else {
        return Ok(None);
    };
    let len = bytes
        .iter()
        .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
    Ok(Some((tag, 2 + n, len)))
}

/// A complete element inside an already complete buffer: (tag, content, rest).
fn element(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, hl, len) = header(buf).ok()??;
    let end = hl.checked_add(len)?;
    Some((tag, buf.get(hl..end)?, buf.get(end..)?))
}

/// A decoded `LDAPMessage` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Message {
    id: u32,
    /// Tag of the `protocolOp` (`[APPLICATION n]`).
    op: u8,
}

/// The message at the start of `buf`: `Ok(None)` when more bytes are needed.
fn message(buf: &[u8]) -> Result<Option<Message>, ()> {
    let Some((tag, hl, len)) = header(buf)? else {
        return Ok(None);
    };
    let total = hl.checked_add(len).ok_or(())?;
    if tag != 0x30 || total > MAX_MESSAGE {
        return Err(());
    }
    let Some(body) = buf.get(hl..total) else {
        return Ok(None);
    };
    // messageID: INTEGER (0 .. 2^31 - 1).
    let (tag, id, rest) = element(body).ok_or(())?;
    if tag != 0x02 || id.is_empty() || id.len() > 4 || id.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(());
    }
    let id = id.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
    // protocolOp, then optional controls ([0] constructed) filling the message exactly.
    let (op, content, rest) = element(rest).ok_or(())?;
    if !op_shape(op, content) {
        return Err(());
    }
    if !rest.is_empty() {
        match element(rest) {
            Some((0xa0, _, [])) => {}
            _ => return Err(()),
        }
    }
    Ok(Some(Message { id, op }))
}

/// The start of the response at the start of `buf`: its envelope, message id, operation tag
/// and the first bytes of the operation (`Ok(None)` when more bytes are needed).
fn response_start(buf: &[u8]) -> Result<Option<Message>, ()> {
    let Some((tag, hl, len)) = header(buf)? else {
        return Ok(None);
    };
    if tag != 0x30 || len > MAX_RESPONSE {
        return Err(());
    }
    let body = buf.get(hl..).unwrap_or_default();
    let Some((tag, id_hl, id_len)) = header(body)? else {
        return Ok(None);
    };
    let id_end = id_hl.checked_add(id_len).ok_or(())?;
    if tag != 0x02 || id_len == 0 || id_len > 4 || id_end > len {
        return Err(());
    }
    let Some(id) = body.get(id_hl..id_end) else {
        return Ok(None);
    };
    if id.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(());
    }
    let id = id.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
    let rest = body.get(id_end..).unwrap_or_default();
    let Some((op, op_hl, op_len)) = header(rest)? else {
        return Ok(None);
    };
    let op_end = id_end
        .checked_add(op_hl)
        .and_then(|n| n.checked_add(op_len))
        .ok_or(())?;
    if op_end > len {
        return Err(());
    }
    let want = op_len.min(SHAPE);
    let Some(content) = rest.get(op_hl..op_hl + want) else {
        return Ok(None);
    };
    // The shape of a response is judged on its first bytes only (`op_shape` of the responses
    // looks at no more).
    if !op_shape(op, content) {
        return Err(());
    }
    Ok(Some(Message { id, op }))
}

/// True when `content` starts like the operation `op` (its first element).
fn op_shape(op: u8, content: &[u8]) -> bool {
    let first = content.first().copied();
    match op {
        // BindRequest: version INTEGER 1 to 3.
        0x60 => matches!(content, [0x02, 0x01, 1..=3, ..]),
        // UnbindRequest: NULL.
        0x42 => content.is_empty(),
        // Search, Modify, Add, ModifyDN, Compare requests; SearchResultEntry and Reference: a DN.
        0x63 | 0x66 | 0x68 | 0x6c | 0x6e | 0x64 | 0x73 => first == Some(0x04),
        // DelRequest: the DN itself; AbandonRequest: a message id.
        0x4a => !content.is_empty(),
        0x50 => (1..=4).contains(&content.len()),
        // ExtendedRequest: requestName [0].
        0x77 => first == Some(0x80),
        // LDAPResult of the responses: resultCode ENUMERATED.
        0x61 | 0x65 | 0x67 | 0x69 | 0x6b | 0x6d | 0x6f | 0x78 => {
            matches!(content, [0x0a, 0x01, ..])
        }
        // IntermediateResponse: optional fields only.
        0x79 => true,
        _ => false,
    }
}

/// True when `response` can answer `request`.
fn answers(request: u8, response: u8) -> bool {
    match request {
        0x60 => response == 0x61,
        0x63 => matches!(response, 0x64 | 0x65 | 0x73),
        0x66 => response == 0x67,
        0x68 => response == 0x69,
        0x4a => response == 0x6b,
        0x6c => response == 0x6d,
        0x6e => response == 0x6f,
        0x77 => matches!(response, 0x78 | 0x79),
        // Unbind and Abandon are never answered.
        _ => false,
    }
}

/// LDAP request from `client` (the first speaker), answered by `server`.
pub(super) fn client_first(client: &[u8], server: &[u8]) -> Decision {
    let request = match message(client) {
        Err(()) => return Decision::No,
        // The rest of the request, as long as its envelope announced.
        Ok(None) => {
            return Decision::Pending(match header(client) {
                Ok(Some((_, hl, len))) => Wake::Len(hl.saturating_add(len)),
                _ => Wake::Prefix(Side::Speaker, 8),
            });
        }
        Ok(Some(m)) => m,
    };
    // Requests that get a response (Unbind and Abandon never do).
    if ![0x60, 0x63, 0x66, 0x68, 0x4a, 0x6c, 0x6e, 0x77].contains(&request.op) {
        return Decision::No;
    }
    match response_start(server) {
        // A response is judged on its first bytes ([`RESPONSE_START`]).
        Ok(None) => Decision::Pending(Wake::Prefix(Side::Other, RESPONSE_START)),
        Ok(Some(r)) if r.id == request.id && answers(request.op, r.op) => {
            Decision::Yes(AppProto::Ldap, false)
        }
        _ => Decision::No,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, u8::try_from(content.len()).unwrap()];
        v.extend_from_slice(content);
        v
    }

    fn msg(id: u8, op: &[u8]) -> Vec<u8> {
        tlv(0x30, &[&tlv(0x02, &[id])[..], op].concat())
    }

    fn bind(id: u8) -> Vec<u8> {
        let body = [
            &tlv(0x02, &[3])[..],
            &tlv(0x04, b"cn=admin"),
            &tlv(0x80, b"pw"),
        ]
        .concat();
        msg(id, &tlv(0x60, &body))
    }

    fn bind_response(id: u8) -> Vec<u8> {
        let body = [&tlv(0x0a, &[0])[..], &tlv(0x04, b""), &tlv(0x04, b"")].concat();
        msg(id, &tlv(0x61, &body))
    }

    #[test]
    fn bind_and_response() {
        assert_eq!(
            client_first(&bind(1), &bind_response(1)),
            Decision::Yes(AppProto::Ldap, false)
        );
        assert!(matches!(client_first(&bind(1), b""), Decision::Pending(_)));
        let b = bind(1);
        assert!(matches!(
            client_first(&b[..b.len() - 1], b""),
            Decision::Pending(_)
        ));
        // Wrong id, wrong response type, unanswered request.
        assert_eq!(client_first(&bind(1), &bind_response(2)), Decision::No);
        let search_done = msg(1, &tlv(0x65, &[0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]));
        assert_eq!(client_first(&bind(1), &search_done), Decision::No);
        assert_eq!(client_first(&msg(1, &[0x42, 0x00]), b""), Decision::No);
    }

    /// A search of the directory root answered by an entry larger than any request.
    #[test]
    fn large_responses_are_judged_on_their_start() {
        let search = msg(
            2,
            &tlv(0x63, &[&tlv(0x04, b"")[..], &tlv(0x0a, &[0])].concat()),
        );
        let attrs = vec![b'a'; 6000];
        let mut entry_body = tlv(0x04, b"");
        entry_body.extend_from_slice(&[0x30, 0x82]);
        entry_body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
        entry_body.extend_from_slice(&attrs);
        let mut op = vec![0x64, 0x82];
        op.extend_from_slice(&u16::try_from(entry_body.len()).unwrap().to_be_bytes());
        op.extend_from_slice(&entry_body);
        let mut body = tlv(0x02, &[2]);
        body.extend_from_slice(&op);
        let mut entry = vec![0x30, 0x82];
        entry.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        entry.extend_from_slice(&body);
        assert!(entry.len() > MAX_MESSAGE);
        // Its first bytes are enough, the rest may not even have arrived.
        for cut in [16, 64, entry.len()] {
            assert_eq!(
                client_first(&search, &entry[..cut]),
                Decision::Yes(AppProto::Ldap, false),
                "{cut}"
            );
        }
        assert!(matches!(
            client_first(&search, &entry[..8]),
            Decision::Pending(_)
        ));
        // Another id, or an operation longer than its envelope.
        let mut other = entry.clone();
        other[6] = 3;
        assert_eq!(client_first(&search, &other), Decision::No);
        let mut long = entry.clone();
        long[8] = 0xff;
        assert_eq!(client_first(&search, &long), Decision::No);
    }

    #[test]
    fn lengths_must_add_up() {
        let mut b = bind(1);
        b.push(0); // a trailing byte inside the SEQUENCE
        b[1] += 1;
        assert_eq!(client_first(&b, &bind_response(1)), Decision::No);
        // Bad version, not a SEQUENCE, indefinite length, oversized.
        let mut v4 = bind(1);
        v4[9] = 4;
        assert_eq!(client_first(&v4, &bind_response(1)), Decision::No);
        assert_eq!(client_first(b"\x31\x00", b""), Decision::No);
        assert_eq!(client_first(b"\x30\x80\x02\x01\x01", b""), Decision::No);
        assert_eq!(client_first(b"\x30\x82\x40\x00", b""), Decision::No);
        assert_eq!(client_first(b"\x30\x84\xff\xff\xff\xff", b""), Decision::No);
    }

    #[test]
    fn hostile_bytes_never_panic() {
        let good = [bind(7), bind_response(7)].concat();
        for cut in 0..good.len() {
            let (a, b) = good.split_at(cut);
            let _ = client_first(a, b);
            let _ = client_first(b, a);
        }
        for seed in 0..64u8 {
            let data: Vec<u8> = (0..40u8)
                .map(|i| i.wrapping_mul(seed).wrapping_add(0x30))
                .collect();
            let _ = client_first(&data, &data);
        }
    }
}
