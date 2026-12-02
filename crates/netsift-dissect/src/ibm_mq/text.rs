//! Fixed-width character fields of IBM MQ structures (names blank-padded to 12, 20, 48 bytes...)
//! and the character set they are written in, chosen from the CCSID of the segment.
//!
//! Only what is needed to display names is decoded: ASCII-compatible code pages keep printable
//! ASCII, UTF-8 (CCSID 1208) is decoded, EBCDIC code pages keep their invariant characters (the
//! letters, digits and punctuation that have the same code point in every EBCDIC CCSID, which
//! covers the characters IBM allows in object names: `A-Z a-z 0-9 . / _ %`). Anything else becomes
//! U+FFFD, as do control characters and invisible or bidirectional formatting characters.

/// Character set of the text fields of a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Charset {
    /// ASCII-compatible single-byte code page (437, 819, 850, 1252...): printable ASCII kept.
    Ascii,
    /// UTF-8 (CCSID 1208).
    Utf8,
    /// EBCDIC code page (37, 500, 1047...): invariant characters kept.
    Ebcdic,
}

/// EBCDIC CCSIDs (single and mixed byte) recognized; every other CCSID is read as ASCII.
const EBCDIC_CCSIDS: &[u16] = &[
    37, 273, 277, 278, 280, 284, 285, 290, 297, 420, 423, 424, 500, 833, 836, 838, 870, 871, 875,
    880, 905, 918, 924, 930, 933, 935, 937, 939, 1025, 1026, 1027, 1047, 1097, 1112, 1122, 1123,
    1130, 1132, 1137, 1140, 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148, 1149, 1153, 1154, 1155,
    1156, 1157, 1158, 1159, 1160, 1164, 1364, 1371, 1388, 1390, 1399, 4396, 4971, 5026, 5035, 5123,
    8482, 9030, 12712, 13121, 13124, 16684, 16804, 28709,
];

impl Charset {
    /// Character set of a CCSID.
    pub fn from_ccsid(ccsid: u16) -> Self {
        if ccsid == 1208 {
            Self::Utf8
        } else if EBCDIC_CCSIDS.binary_search(&ccsid).is_ok() {
            Self::Ebcdic
        } else {
            Self::Ascii
        }
    }

    /// Blank used to pad fixed-width fields.
    pub const fn blank(self) -> u8 {
        match self {
            Self::Ebcdic => 0x40,
            Self::Ascii | Self::Utf8 => 0x20,
        }
    }

    /// Character of one byte (single-byte charsets), `None` when it is not kept.
    pub fn char_of(self, b: u8) -> Option<char> {
        match self {
            Self::Ascii | Self::Utf8 => (0x20..0x7f).contains(&b).then_some(char::from(b)),
            Self::Ebcdic => ebcdic_invariant(b),
        }
    }
}

/// Invariant characters of EBCDIC (same code point in CCSID 37, 500, 1047 and the national
/// variants): space, letters, digits and common punctuation.
fn ebcdic_invariant(b: u8) -> Option<char> {
    let offset = |base: u8, first: u8| char::from(first.wrapping_add(b.wrapping_sub(base)));
    Some(match b {
        0x40 => ' ',
        0x4b => '.',
        0x4c => '<',
        0x4d => '(',
        0x4e => '+',
        0x50 => '&',
        0x5c => '*',
        0x5d => ')',
        0x5e => ';',
        0x60 => '-',
        0x61 => '/',
        0x6b => ',',
        0x6c => '%',
        0x6d => '_',
        0x6e => '>',
        0x6f => '?',
        0x7a => ':',
        0x7d => '\'',
        0x7e => '=',
        0x7f => '"',
        0x81..=0x89 => offset(0x81, b'a'),
        0x91..=0x99 => offset(0x91, b'j'),
        0xa2..=0xa9 => offset(0xa2, b's'),
        0xc1..=0xc9 => offset(0xc1, b'A'),
        0xd1..=0xd9 => offset(0xd1, b'J'),
        0xe2..=0xe9 => offset(0xe2, b'S'),
        0xf0..=0xf9 => offset(0xf0, b'0'),
        _ => return None,
    })
}

/// True for characters never stored as is: controls, and invisible or bidirectional formatting.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// The field without its trailing padding (blanks of the charset and NUL bytes).
pub(crate) fn trim_padding(bytes: &[u8], charset: Charset) -> &[u8] {
    let blank = charset.blank();
    let end = bytes
        .iter()
        .rposition(|&b| b != 0 && b != blank)
        .map_or(0, |i| i.saturating_add(1));
    bytes.get(..end).unwrap_or_default()
}

/// Text of a fixed-width field, trailing padding removed, unknown or hidden characters replaced
/// by U+FFFD.
pub fn decode(bytes: &[u8], charset: Charset) -> String {
    let bytes = trim_padding(bytes, charset);
    match charset {
        Charset::Utf8 => String::from_utf8_lossy(bytes)
            .chars()
            .map(|c| if hidden(c) { '\u{fffd}' } else { c })
            .collect(),
        Charset::Ascii | Charset::Ebcdic => bytes
            .iter()
            .map(|&b| charset.char_of(b).unwrap_or('\u{fffd}'))
            .collect(),
    }
}

/// True when the field holds a valid IBM MQ object name (characters `A-Z a-z 0-9 . / _ %`),
/// possibly empty, followed only by padding.
pub fn is_object_name(bytes: &[u8], charset: Charset) -> bool {
    trim_padding(bytes, charset).iter().all(|&b| {
        charset
            .char_of(b)
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '_' | '%'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ccsid_charsets() {
        assert!(EBCDIC_CCSIDS.is_sorted());
        assert_eq!(Charset::from_ccsid(500), Charset::Ebcdic);
        assert_eq!(Charset::from_ccsid(37), Charset::Ebcdic);
        assert_eq!(Charset::from_ccsid(1047), Charset::Ebcdic);
        assert_eq!(Charset::from_ccsid(1208), Charset::Utf8);
        assert_eq!(Charset::from_ccsid(437), Charset::Ascii);
        assert_eq!(Charset::from_ccsid(819), Charset::Ascii);
        assert_eq!(Charset::from_ccsid(0), Charset::Ascii);
    }

    #[test]
    fn ebcdic_names() {
        // "QM1.Z_a/%" in EBCDIC, blank padded.
        let name = [
            0xd8, 0xd4, 0xf1, 0x4b, 0xe9, 0x6d, 0x81, 0x61, 0x6c, 0x40, 0x40,
        ];
        assert_eq!(decode(&name, Charset::Ebcdic), "QM1.Z_a/%");
        assert!(is_object_name(&name, Charset::Ebcdic));
        assert_eq!(decode(&[0xc1, 0x15, 0xc2], Charset::Ebcdic), "A\u{fffd}B");
        // Every letter and digit.
        let all: Vec<u8> = (0x81..=0x89)
            .chain(0x91..=0x99)
            .chain(0xa2..=0xa9)
            .chain(0xc1..=0xc9)
            .chain(0xd1..=0xd9)
            .chain(0xe2..=0xe9)
            .chain(0xf0..=0xf9)
            .collect();
        assert_eq!(
            decode(&all, Charset::Ebcdic),
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        );
    }

    #[test]
    fn ascii_and_utf8() {
        assert_eq!(decode(b"QM1     ", Charset::Ascii), "QM1");
        assert_eq!(decode(b"QM1\0\0\0\0", Charset::Ascii), "QM1");
        assert_eq!(decode(b"   ", Charset::Ascii), "");
        assert_eq!(decode(b"a\x07b\xe9", Charset::Ascii), "a\u{fffd}b\u{fffd}");
        assert_eq!(decode("été ".as_bytes(), Charset::Utf8), "été");
        assert_eq!(
            decode("a\u{202e}b\u{1}".as_bytes(), Charset::Utf8),
            "a\u{fffd}b\u{fffd}"
        );
        assert!(is_object_name(b"APP1.SVRCONN        ", Charset::Ascii));
        assert!(is_object_name(b"    ", Charset::Ascii));
        assert!(!is_object_name(b"GET / HTTP", Charset::Ascii));
        assert!(!is_object_name(b"QM 1", Charset::Ascii));
    }
}
