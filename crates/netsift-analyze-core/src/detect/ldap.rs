//! LDAP recognized by content (RFC 4511 4.1.1): the client's first `LDAPMessage` is a request
//! whose BER lengths add up exactly, and the server's first one is a response of the matching
//! type with the same message id.

use super::Decision;
use crate::classify::AppProto;

/// Largest message examined: a bind or a search request is far smaller.
const MAX_MESSAGE: usize = 4096;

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
        Ok(None) => return Decision::Pending,
        Ok(Some(m)) => m,
    };
    // Requests that get a response (Unbind and Abandon never do).
    if ![0x60, 0x63, 0x66, 0x68, 0x4a, 0x6c, 0x6e, 0x77].contains(&request.op) {
        return Decision::No;
    }
    match message(server) {
        Ok(None) => Decision::Pending,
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
        assert_eq!(client_first(&bind(1), b""), Decision::Pending);
        let b = bind(1);
        assert_eq!(client_first(&b[..b.len() - 1], b""), Decision::Pending);
        // Wrong id, wrong response type, unanswered request.
        assert_eq!(client_first(&bind(1), &bind_response(2)), Decision::No);
        let search_done = msg(1, &tlv(0x65, &[0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]));
        assert_eq!(client_first(&bind(1), &search_done), Decision::No);
        assert_eq!(client_first(&msg(1, &[0x42, 0x00]), b""), Decision::No);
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
