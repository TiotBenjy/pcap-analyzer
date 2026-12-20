//! Tokens sent where a user name is expected (P7.1, ADR-057).
//!
//! Several brokers and services take an access token as the user name (MQTT brokers that
//! authenticate devices by token, for instance): shown as a user name, it would be a secret in
//! clear. [`looks_like_token`] tells such a value from an ordinary user name. The criterion only
//! looks at the shape of the value, without any dictionary:
//!
//! 1. a **JWT**: three base64url segments separated by dots, the first one starting with `eyJ`
//!    (`{"` encoded), the last one possibly empty (unsigned token);
//! 2. a **known prefix** ([`PREFIXES`]: GitHub, GitLab, Slack, `Bearer `, `SharedAccessSignature `)
//!    followed by at least 16 token characters (`&` and `%` allowed);
//! 3. a **random string**: only token characters (`A-Z a-z 0-9 - _ . ~ + / =`), whose longest
//!    piece between `-`, `_`, `.` or `~` is
//!    - at least [`MIN_MIXED`] characters with upper case, lower case and digits, and a class
//!      change (upper, lower, digit, other) between at least 45 % of its neighbouring characters;
//!    - or at least [`MIN_LONG`] characters with letters and digits and a class change between at
//!      least 30 % of its neighbouring characters (hexadecimal and lower-case keys).
//!
//! Ordinary names never match: words have long runs of one class (`LivingRoomSensor2024A`: 35 %
//! of changes), e-mail addresses and paths hold characters outside the set (`@`, `/`, `?` and
//! blanks), UUIDs and MAC-based names are split into pieces shorter than [`MIN_MIXED`].
//!
//! A hexadecimal string of [`MIN_LONG`] characters or more (an API key, but also an MD5 or SHA
//! digest, or a serial number written in hexadecimal) is taken for a token. This false positive
//! is kept on purpose (P7.5): the safe side. Such a value then goes where secrets go (masked by
//! default, served by the detail routes only) instead of being shown in clear as a name; telling
//! a random key from a digest by its shape alone is not possible.

/// Prefixes of well-known token formats.
pub const PREFIXES: &[&str] = &[
    "Bearer ",
    "SharedAccessSignature ",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "glpat-",
    "xoxa-",
    "xoxb-",
    "xoxp-",
];
/// Characters after a known prefix.
const MIN_AFTER_PREFIX: usize = 16;
/// Shortest random piece with upper case, lower case and digits.
pub const MIN_MIXED: usize = 20;
/// Shortest random piece with letters and digits of any case.
pub const MIN_LONG: usize = 32;
/// Longest value examined, in bytes (a user name is bounded by its parser well below).
const MAX_LEN: usize = 8192;

/// True when `value`, sent as a user name, has the shape of a token (see the module).
pub fn looks_like_token(value: &str) -> bool {
    let v = value.trim();
    if v.len() < MIN_MIXED || v.len() > MAX_LEN {
        return false;
    }
    is_jwt(v) || has_known_prefix(v) || is_random(v)
}

fn is_base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'='
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-_.~+/=".contains(&b)
}

fn is_jwt(v: &str) -> bool {
    let mut parts = v.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    header.starts_with("eyJ")
        && header.len() >= 10
        && !payload.is_empty()
        && [header, payload, signature]
            .iter()
            .all(|p| p.bytes().all(is_base64url))
}

fn has_known_prefix(v: &str) -> bool {
    PREFIXES.iter().any(|p| {
        let head = v.get(..p.len());
        let matches = if p.ends_with(' ') {
            head.is_some_and(|h| h.eq_ignore_ascii_case(p))
        } else {
            head == Some(*p)
        };
        let rest = v.get(p.len()..).unwrap_or_default();
        matches
            && rest.len() >= MIN_AFTER_PREFIX
            && rest
                .bytes()
                .all(|b| is_token_char(b) || b == b'&' || b == b'%')
    })
}

/// Class of a character: upper case, lower case, digit, other.
fn class(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        0
    } else if b.is_ascii_lowercase() {
        1
    } else if b.is_ascii_digit() {
        2
    } else {
        3
    }
}

fn is_random(v: &str) -> bool {
    if !v.bytes().all(is_token_char) {
        return false;
    }
    let Some(piece) = v
        .split(['-', '_', '.', '~'])
        .max_by_key(|p| p.len())
        .map(str::as_bytes)
    else {
        return false;
    };
    let has = |c: u8| piece.iter().any(|b| class(*b) == c);
    let (upper, lower, digit) = (has(0), has(1), has(2));
    let changes = piece
        .windows(2)
        .filter(|w| matches!(w, [a, b] if class(*a) != class(*b)))
        .count();
    // Percentage of neighbouring characters of different classes.
    let ratio = changes.saturating_mul(100) / piece.len().saturating_sub(1).max(1);
    (piece.len() >= MIN_MIXED && upper && lower && digit && ratio >= 45)
        || (piece.len() >= MIN_LONG && (upper || lower) && digit && ratio >= 30)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_recognized() {
        for t in [
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZXYxIn0.c2lnbmF0dXJlLXZhbHVl",
            "eyJhbGciOiJub25lIn0.eyJzdWIiOiJkZXYxIn0.",
            "8sYtq8IG2BJjK5oGPVyp",
            "A1b2C3d4E5f6G7h8I9j0K",
            "3f9b1c77a2e4d5c6b7a8f9e0d1c2b3a4f5e6d7c8",
            "3F9B1C77A2E4D5C6B7A8F9E0D1C2B3A4",
            "k3j5h2l9m8n7b6v5c4x3z2a1q9w8e7r6t5y4",
            "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
            "glpat-xxxxxxxxxxxxxxxxxxxx",
            "Bearer abcdefghijklmnop0123",
            "SharedAccessSignature sr=hub&sig=abcdefghijklmnop",
        ] {
            assert!(looks_like_token(t), "{t}");
        }
    }

    #[test]
    fn ordinary_names_are_not_tokens() {
        for n in [
            "",
            "alice",
            "admin",
            "sensor-01",
            "mqtt_user",
            "homeassistant",
            "alice@example.com",
            "LivingRoomSensor2024A",
            "ESP32SensorKitchenRoom01",
            "device_temperature_kitchen_floor2",
            "ESP8266Client-a4cf12ab34cd",
            "550e8400-e29b-41d4-a716-446655440000",
            "myhub.azure-devices.net/device1/?api-version=2021-04-12",
            "user?x-amz-customauthorizer-name=auth",
            "AQUARIUM_CONTROLLER_UNIT_000123456789",
            "thisisaverylongusernamewithoutdigits",
            "Bearer short",
            "eyJ.eyJ.x",
            "sk-room1-kitchen",
            "sk-livingroom-sensor-01",
            "John Smith 2024 Main Office Building",
        ] {
            assert!(!looks_like_token(n), "{n}");
        }
    }

    #[test]
    fn hostile_values_never_panic() {
        let long = "a1B".repeat(4000);
        assert!(!looks_like_token(&long), "longer than examined");
        for v in [
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            "Bearer \u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            let _ = looks_like_token(v);
        }
    }
}
