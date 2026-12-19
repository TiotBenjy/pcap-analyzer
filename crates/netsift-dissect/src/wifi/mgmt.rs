//! Bounded parsing of IEEE 802.11 management frame bodies: beacon (subtype 8), probe response
//! (5), probe request (4) and association request (0). Only the clear-text management header is
//! decoded: the fixed parameters (Capabilities) and the information elements (IE), as `(id, len,
//! data)` triplets, from which the SSID, the channel (DS Parameter Set) and the announced
//! encryption are extracted. No EAPOL, key, nonce or encrypted content is ever read.
//!
//! Every read is bounds checked ([`crate::bytes`]), no allocation is proportional to an
//! unchecked length field, and a truncated element is ignored (the scan stops).

use crate::bytes::{le16, u8_at};

/// Information element identifiers read here.
const IE_SSID: u8 = 0;
const IE_DS_PARAMETER: u8 = 3;
const IE_RSN: u8 = 48;
const IE_VENDOR: u8 = 221;

/// Maximum SSID length (IEEE 802.11): longer elements are ignored.
pub const MAX_SSID: usize = 32;

/// Capabilities Information "Privacy" bit (WEP or better advertised).
const CAP_PRIVACY: u16 = 0x0010;

/// WPA vendor-specific element: OUI `00:50:F2`, vendor type 1.
const WPA_OUI: [u8; 3] = [0x00, 0x50, 0xf2];
const WPA_OUI_TYPE: u8 = 1;
/// RSN / WPA2 suite selector OUI (`00:0F:AC`).
const RSN_OUI: [u8; 3] = [0x00, 0x0f, 0xac];
/// AKM suite types that mean WPA3 (SAE, FT-SAE).
const AKM_SAE: u8 = 8;
const AKM_FT_SAE: u8 = 9;

/// Upper bound on the number of information elements scanned (defensive: the scan also stops at
/// the first truncated element, so this is only reached on pathological input).
const MAX_ELEMENTS: usize = 256;

/// Announced link encryption of an access point, weakest first so that `Ord` ranks them and the
/// store keeps the strongest seen for a BSSID (`open` < `wep` < `wpa` < `wpa2` < `wpa3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Encryption {
    /// No encryption advertised.
    #[default]
    Open,
    /// WEP (Privacy bit set, no RSN/WPA element).
    Wep,
    /// WPA (vendor-specific element, OUI `00:50:F2` type 1).
    Wpa,
    /// WPA2 (RSN element).
    Wpa2,
    /// WPA3 (RSN element advertising an SAE AKM suite).
    Wpa3,
}

impl Encryption {
    /// Stable label stored in the database and shown in the UI.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wep => "wep",
            Self::Wpa => "wpa",
            Self::Wpa2 => "wpa2",
            Self::Wpa3 => "wpa3",
        }
    }

    /// Numeric rank (0 = open .. 4 = wpa3): the store keeps the maximum seen for a BSSID.
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// The encryption of a stored rank (unknown ranks fall back to [`Self::Open`]).
    pub const fn from_rank(rank: u8) -> Self {
        match rank {
            1 => Self::Wep,
            2 => Self::Wpa,
            3 => Self::Wpa2,
            4 => Self::Wpa3,
            _ => Self::Open,
        }
    }
}

/// Parsed management frame body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MgmtBody {
    /// SSID element (IE 0), raw bytes, at most [`MAX_SSID`]; `None` when absent, `Some(empty)`
    /// for a wildcard SSID (probe request to every network).
    pub ssid: Option<Vec<u8>>,
    /// DS Parameter Set channel (IE 3), when present.
    pub channel: Option<u8>,
    /// Encryption advertised by the Capabilities and the RSN/WPA elements (beacon, probe
    /// response and association request; [`Encryption::Open`] for a probe request).
    pub encryption: Encryption,
}

/// Offset of the IEs and whether a Capabilities field precedes them, for a management subtype.
/// Returns `None` for a subtype whose body this module does not parse.
fn layout(subtype: u8) -> Option<(usize, Option<usize>)> {
    match subtype {
        // Beacon (8) / probe response (5): timestamp (8) + beacon interval (2) + capabilities (2).
        8 | 5 => Some((12, Some(10))),
        // Association request (0): capabilities (2) + listen interval (2).
        0 => Some((4, Some(0))),
        // Probe request (4): information elements only, no fixed field.
        4 => Some((0, None)),
        _ => None,
    }
}

/// Parses the body of a management frame of `subtype` (the bytes after the 24-byte MAC header).
pub fn parse(subtype: u8, body: &[u8]) -> MgmtBody {
    let Some((ie_off, caps_off)) = layout(subtype) else {
        return MgmtBody::default();
    };
    let privacy = caps_off
        .and_then(|off| le16(body, off))
        .is_some_and(|caps| caps & CAP_PRIVACY != 0);
    let ies = body.get(ie_off..).unwrap_or_default();

    let mut out = MgmtBody::default();
    let mut rsn = false;
    let mut wpa = false;
    let mut wpa3 = false;
    let mut cursor = 0usize;
    for _ in 0..MAX_ELEMENTS {
        let (Some(id), Some(len)) = (u8_at(ies, cursor), u8_at(ies, cursor.saturating_add(1)))
        else {
            break;
        };
        let len = usize::from(len);
        let Some(start) = cursor.checked_add(2) else {
            break;
        };
        let Some(end) = start.checked_add(len) else {
            break;
        };
        let Some(data) = ies.get(start..end) else {
            // Truncated element: stop (no allocation sized on the unchecked length).
            break;
        };
        match id {
            IE_SSID if out.ssid.is_none() && len <= MAX_SSID => out.ssid = Some(data.to_vec()),
            IE_DS_PARAMETER if out.channel.is_none() => out.channel = u8_at(data, 0),
            IE_RSN => {
                rsn = true;
                if rsn_has_sae(data) {
                    wpa3 = true;
                }
            }
            IE_VENDOR if is_wpa_vendor(data) => wpa = true,
            _ => {}
        }
        cursor = end;
    }
    out.encryption = if wpa3 {
        Encryption::Wpa3
    } else if rsn {
        Encryption::Wpa2
    } else if wpa {
        Encryption::Wpa
    } else if privacy {
        Encryption::Wep
    } else {
        Encryption::Open
    };
    out
}

/// Whether a vendor-specific element announces WPA (OUI `00:50:F2`, type 1).
fn is_wpa_vendor(data: &[u8]) -> bool {
    data.get(..3) == Some(&WPA_OUI[..]) && u8_at(data, 3) == Some(WPA_OUI_TYPE)
}

/// Whether an RSN element lists an SAE AKM suite (WPA3). Layout: version (2), group cipher
/// suite (4), pairwise suite count (2) + suites (4 each), AKM suite count (2) + suites (4 each).
fn rsn_has_sae(data: &[u8]) -> bool {
    let Some(pairwise_count) = le16(data, 2 + 4) else {
        return false;
    };
    // version + group cipher + pairwise count + pairwise suites.
    let Some(akm_count_off) = usize::from(pairwise_count)
        .checked_mul(4)
        .and_then(|n| n.checked_add(2 + 4 + 2))
    else {
        return false;
    };
    let Some(akm_count) = le16(data, akm_count_off) else {
        return false;
    };
    let Some(akm_off) = akm_count_off.checked_add(2) else {
        return false;
    };
    for i in 0..usize::from(akm_count) {
        let Some(base) = i.checked_mul(4).and_then(|n| n.checked_add(akm_off)) else {
            break;
        };
        let Some(suite) = data.get(base..base.saturating_add(4)) else {
            break;
        };
        if suite.get(..3) == Some(&RSN_OUI[..])
            && matches!(u8_at(suite, 3), Some(AKM_SAE | AKM_FT_SAE))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds an information element `(id, data)`.
    fn ie(id: u8, data: &[u8]) -> Vec<u8> {
        let mut v = vec![id, u8::try_from(data.len()).unwrap()];
        v.extend_from_slice(data);
        v
    }

    /// Beacon fixed fields (timestamp, interval) with the given capabilities, then `ies`.
    fn beacon(caps: u16, ies: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; 8]; // timestamp
        v.extend_from_slice(&100u16.to_le_bytes()); // beacon interval
        v.extend_from_slice(&caps.to_le_bytes());
        v.extend_from_slice(ies);
        v
    }

    /// RSN element body advertising one AKM suite of `akm_type`.
    fn rsn(akm_type: u8) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&1u16.to_le_bytes()); // version
        v.extend_from_slice(&[0x00, 0x0f, 0xac, 4]); // group cipher (CCMP)
        v.extend_from_slice(&1u16.to_le_bytes()); // pairwise count
        v.extend_from_slice(&[0x00, 0x0f, 0xac, 4]); // pairwise CCMP
        v.extend_from_slice(&1u16.to_le_bytes()); // AKM count
        v.extend_from_slice(&[0x00, 0x0f, 0xac, akm_type]);
        v
    }

    #[test]
    fn open_beacon_with_ssid_and_channel() {
        let ies = [ie(IE_SSID, b"HomeNet"), ie(IE_DS_PARAMETER, &[6])].concat();
        let body = beacon(0, &ies);
        let m = parse(8, &body);
        assert_eq!(m.ssid.as_deref(), Some(&b"HomeNet"[..]));
        assert_eq!(m.channel, Some(6));
        assert_eq!(m.encryption, Encryption::Open);
    }

    #[test]
    fn privacy_without_rsn_is_wep() {
        let body = beacon(CAP_PRIVACY, &ie(IE_SSID, b"old"));
        assert_eq!(parse(8, &body).encryption, Encryption::Wep);
    }

    #[test]
    fn rsn_element_is_wpa2_and_sae_is_wpa3() {
        let wpa2 = beacon(
            CAP_PRIVACY,
            &[ie(IE_SSID, b"s"), ie(IE_RSN, &rsn(2))].concat(),
        );
        assert_eq!(parse(8, &wpa2).encryption, Encryption::Wpa2);
        let wpa3 = beacon(
            CAP_PRIVACY,
            &[ie(IE_SSID, b"s"), ie(IE_RSN, &rsn(AKM_SAE))].concat(),
        );
        assert_eq!(parse(8, &wpa3).encryption, Encryption::Wpa3);
    }

    #[test]
    fn wpa_vendor_element() {
        let mut vendor = vec![0x00, 0x50, 0xf2, 0x01, 0x01, 0x00];
        vendor.extend_from_slice(&[0x00, 0x50, 0xf2, 0x02]);
        let body = beacon(
            CAP_PRIVACY,
            &[ie(IE_SSID, b"s"), ie(IE_VENDOR, &vendor)].concat(),
        );
        assert_eq!(parse(8, &body).encryption, Encryption::Wpa);
    }

    #[test]
    fn probe_request_keeps_only_ssid() {
        let body = ie(IE_SSID, b"search");
        let m = parse(4, &body);
        assert_eq!(m.ssid.as_deref(), Some(&b"search"[..]));
        assert_eq!(m.encryption, Encryption::Open);
    }

    #[test]
    fn wildcard_probe_request() {
        let body = ie(IE_SSID, b"");
        assert_eq!(parse(4, &body).ssid.as_deref(), Some(&b""[..]));
    }

    #[test]
    fn truncated_element_is_ignored_without_panic() {
        // SSID claims 10 bytes but only 3 follow.
        let body = beacon(0, &[0u8, 10, b'a', b'b', b'c']);
        let m = parse(8, &body);
        assert_eq!(m.ssid, None);
    }

    #[test]
    fn oversized_ssid_is_dropped() {
        let body = beacon(0, &ie(IE_SSID, &[b'x'; 40]));
        assert_eq!(parse(8, &body).ssid, None);
    }

    #[test]
    fn empty_and_short_bodies_do_not_panic() {
        for subtype in [0u8, 4, 5, 8, 1, 11] {
            for len in 0..20usize {
                let _ = parse(subtype, &vec![0u8; len]);
            }
        }
    }

    #[test]
    fn unparsed_subtype_is_empty() {
        assert_eq!(
            parse(11, &beacon(CAP_PRIVACY, &ie(IE_SSID, b"x"))),
            MgmtBody::default()
        );
    }
}
