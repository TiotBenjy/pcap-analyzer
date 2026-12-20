//! GSS-API tokens (RFC 2743, 3.1) of SASL `GSSAPI` / `GSS-SPNEGO` exchanges (LDAP binds, SMTP and
//! IMAP `AUTH`): what they say about who authenticates, without decrypting anything.
//!
//! - an NTLMSSP message, bare or wrapped in SPNEGO (RFC 4178), is read by [`crate::ntlmssp`];
//! - a Kerberos `AP-REQ` (RFC 4120, 5.5.1), bare, in a Kerberos GSS token (RFC 4121, 4.1) or in
//!   the `mechToken` of an SPNEGO `NegTokenInit`, gives the realm and the name of the **service**
//!   of its ticket, the only principal sent in clear (the client's name is inside the encrypted
//!   authenticator).
//!
//! The DER reader is minimal and bounded: definite lengths of at most four bytes, at most
//! [`MAX_NESTING`] wrappings, a length beyond the input taken as what is there (a cut token still
//! gives the fields at its start). Nothing is allocated from a length read on the wire.

use crate::credential::text::{MAX_IDENTITY, bounded};
use crate::ntlmssp::{self, NtlmMessage};

/// Wrappings (GSS, SPNEGO) followed before giving up.
const MAX_NESTING: usize = 3;
/// Name components of a service principal kept.
const MAX_COMPONENTS: usize = 4;

/// Kerberos V5 mechanism (1.2.840.113554.1.2.2) and its Microsoft variant (1.2.840.48018.1.2.2).
const KRB5_OIDS: [&[u8]; 2] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02],
    &[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02],
];
/// SPNEGO (1.3.6.1.5.5.2).
const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
/// `KRB_AP_REQ` token identifier of a Kerberos GSS token.
const TOK_AP_REQ: [u8; 2] = [0x01, 0x00];

/// The service a Kerberos ticket was issued for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KerberosService {
    /// Realm of the ticket (`CORP.EXAMPLE`).
    pub realm: String,
    /// Service principal, components joined by `/` (`ldap/dc01.corp.example`).
    pub service: String,
}

/// What a GSS token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GssToken {
    Ntlm(NtlmMessage),
    Kerberos(KerberosService),
}

/// Reads a GSS-API token (or a bare NTLMSSP message or `AP-REQ`).
pub fn parse(blob: &[u8]) -> Option<GssToken> {
    if let Some(msg) = ntlmssp::parse(blob) {
        return Some(GssToken::Ntlm(msg));
    }
    kerberos(blob, 0).map(GssToken::Kerberos)
}

fn kerberos(blob: &[u8], nesting: usize) -> Option<KerberosService> {
    if nesting > MAX_NESTING {
        return None;
    }
    let (tag, content, _) = tlv(blob)?;
    match tag {
        // InitialContextToken: [APPLICATION 0] { thisMech OID, innerToken }.
        0x60 => {
            let (oid_tag, oid, inner) = tlv(content)?;
            if oid_tag != 0x06 {
                return None;
            }
            if KRB5_OIDS.contains(&oid) {
                let ap_req = inner.strip_prefix(&TOK_AP_REQ)?;
                return ap_req_service(ap_req);
            }
            if oid == SPNEGO_OID {
                // NegotiationToken: [0] NegTokenInit SEQUENCE { ..., [2] mechToken OCTET STRING }.
                let (t, init, _) = tlv(inner)?;
                if t != 0xa0 {
                    return None;
                }
                let (t, fields, _) = tlv(init)?;
                if t != 0x30 {
                    return None;
                }
                let (t, token, _) = tlv(child(fields, 0xa2)?)?;
                if t != 0x04 {
                    return None;
                }
                return kerberos(token, nesting + 1);
            }
            None
        }
        // A bare AP-REQ.
        0x6e => ap_req_service(blob),
        _ => None,
    }
}

/// Realm and service of the ticket of an `AP-REQ` (`[APPLICATION 14] SEQUENCE { ..., [3] Ticket }`).
fn ap_req_service(ap_req: &[u8]) -> Option<KerberosService> {
    let (t, body, _) = tlv(ap_req)?;
    if t != 0x6e {
        return None;
    }
    let (t, fields, _) = tlv(body)?;
    if t != 0x30 {
        return None;
    }
    // Ticket ::= [APPLICATION 1] SEQUENCE { tkt-vno [0], realm [1], sname [2], enc-part [3] }.
    let (t, ticket, _) = tlv(child(fields, 0xa3)?)?;
    if t != 0x61 {
        return None;
    }
    let (t, ticket, _) = tlv(ticket)?;
    if t != 0x30 {
        return None;
    }
    let realm = general_string(child(ticket, 0xa1)?)?;
    // PrincipalName ::= SEQUENCE { name-type [0], name-string [1] SEQUENCE OF KerberosString }.
    let (t, sname, _) = tlv(child(ticket, 0xa2)?)?;
    if t != 0x30 {
        return None;
    }
    let (t, mut names, _) = tlv(child(sname, 0xa1)?)?;
    if t != 0x30 {
        return None;
    }
    let mut parts = Vec::new();
    while parts.len() < MAX_COMPONENTS {
        let Some((t, value, rest)) = tlv(names) else {
            break;
        };
        if t == 0x1b {
            parts.push(bounded(value, MAX_IDENTITY));
        }
        names = rest;
    }
    let service = parts.join("/");
    (!realm.is_empty() || !service.is_empty()).then_some(KerberosService { realm, service })
}

fn general_string(explicit: &[u8]) -> Option<String> {
    let (t, value, _) = tlv(explicit)?;
    (t == 0x1b).then(|| bounded(value, MAX_IDENTITY))
}

/// Content of the first element tagged `tag` among the elements of `content`.
fn child(mut content: &[u8], tag: u8) -> Option<&[u8]> {
    while let Some((t, value, rest)) = tlv(content) {
        if t == tag {
            return Some(value);
        }
        content = rest;
    }
    None
}

/// `(tag, content, rest)` of the DER element at the start of `input` (single-byte tags, definite
/// lengths of at most four bytes). A length beyond the input yields what is there.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = rest.get(..n)?;
        let len = bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, rest.get(n..)?)
    };
    let len = len.min(rest.len());
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn ap_req(realm: &str, names: &[&str]) -> Vec<u8> {
        let strings: Vec<u8> = names.iter().flat_map(|n| der(0x1b, n.as_bytes())).collect();
        let sname = der(
            0x30,
            &[der(0xa0, &der(0x02, &[2])), der(0xa1, &der(0x30, &strings))].concat(),
        );
        let ticket = der(
            0x61,
            &der(
                0x30,
                &[
                    der(0xa0, &der(0x02, &[5])),
                    der(0xa1, &der(0x1b, realm.as_bytes())),
                    der(0xa2, &sname),
                    der(0xa3, &der(0x30, &[0u8; 200])),
                ]
                .concat(),
            ),
        );
        der(
            0x6e,
            &der(
                0x30,
                &[
                    der(0xa0, &der(0x02, &[5])),
                    der(0xa1, &der(0x02, &[14])),
                    der(0xa2, &der(0x03, &[0, 0, 0, 0, 0])),
                    der(0xa3, &ticket),
                    der(0xa4, &der(0x30, &[0u8; 64])),
                ]
                .concat(),
            ),
        )
    }

    fn krb5_token(ap_req: &[u8]) -> Vec<u8> {
        der(
            0x60,
            &[
                der(0x06, KRB5_OIDS[0]),
                TOK_AP_REQ.to_vec(),
                ap_req.to_vec(),
            ]
            .concat(),
        )
    }

    fn spnego(mech_token: &[u8]) -> Vec<u8> {
        let init = der(
            0x30,
            &[
                der(0xa0, &der(0x30, &der(0x06, KRB5_OIDS[1]))),
                der(0xa2, &der(0x04, mech_token)),
            ]
            .concat(),
        );
        der(0x60, &[der(0x06, SPNEGO_OID), der(0xa0, &init)].concat())
    }

    #[test]
    fn kerberos_services_are_read_from_every_wrapping() {
        let req = ap_req("CORP.EXAMPLE", &["ldap", "dc01.corp.example"]);
        let want = Some(GssToken::Kerberos(KerberosService {
            realm: "CORP.EXAMPLE".to_owned(),
            service: "ldap/dc01.corp.example".to_owned(),
        }));
        assert_eq!(parse(&req), want);
        assert_eq!(parse(&krb5_token(&req)), want);
        assert_eq!(parse(&spnego(&krb5_token(&req))), want);
        // Cut after the ticket name: still read.
        let token = spnego(&krb5_token(&req));
        assert_eq!(parse(token.get(..token.len() - 150).unwrap()), want);
    }

    #[test]
    fn other_tokens_are_ignored_without_panic() {
        let req = ap_req("R", &["host", "h"]);
        let token = spnego(&krb5_token(&req));
        for cut in 0..token.len() {
            let _ = parse(token.get(..cut).unwrap());
        }
        let mut noise = token.clone();
        for (i, b) in noise.iter_mut().enumerate() {
            if i % 7 == 3 {
                *b ^= 0x5a;
            }
        }
        let _ = parse(&noise);
        assert_eq!(parse(b""), None);
        assert_eq!(parse(&[0x60, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(parse(&[0x60, 0x89]), None);
        // Nesting is bounded.
        let mut deep = krb5_token(&req);
        for _ in 0..10 {
            deep = spnego(&deep);
        }
        assert_eq!(parse(&deep), None);
    }
}
