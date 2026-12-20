//! Paths of capture files and folders on Windows (P7.4): drive paths (`C:\captures`), UNC shares
//! (`\\server\share\captures`), their verbatim forms (`\\?\C:\...`, `\\?\UNC\server\share\...`),
//! which `std::fs::canonicalize` returns on Windows, and device paths (`\\.\pipe\...`), never
//! read. The rules are applied to the text, so that they are tested on every platform; only
//! [`canonicalize`] and [`is_within`] use them on Windows.
//!
//! - [`canonicalize`]: the canonical form shown and stored (catalog sources, chunk paths), without
//!   the verbatim prefix when the plain form names the same file ([`simplify_verbatim`]);
//! - [`is_within`]: containment of a canonical path in a canonical folder (links of an inventory or
//!   of a folder watch confined to the folder, ADR-059), compared in verbatim form
//!   ([`to_verbatim`]) whatever form each side has, component by component and without case.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

/// Longest plain path Windows opens without the verbatim prefix (`MAX_PATH`, terminator included).
const MAX_PLAIN: usize = 259;
/// Device names Windows reserves in a plain path, whatever the extension.
const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Form of a Windows path, from its first characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinPathKind {
    /// `C:\...`
    Disk,
    /// `\\server\share\...` (or with `/`).
    Unc,
    /// `\\?\C:\...`
    VerbatimDisk,
    /// `\\?\UNC\server\share\...`
    VerbatimUnc,
    /// A volume by its name: `\\?\Volume{...}\...`.
    VerbatimVolume,
    /// A device (`\\.\pipe\x`, `\\.\COM1`, `\??\...`, any other verbatim path such as
    /// `\\?\pipe\x`, `\\?\NUL` or `\\?\GLOBALROOT\...`): never a capture.
    Device,
    /// Relative, rooted without drive (`\x`), or not a Windows path.
    Other,
}

fn is_sep(byte: u8) -> bool {
    byte == b'\\' || byte == b'/'
}

/// The form of `text` as a Windows path.
pub fn windows_kind(text: &str) -> WinPathKind {
    match text.as_bytes() {
        [b'\\', b'\\', b'?', b'\\', ..] => {
            let rest = text.get(4..).unwrap_or_default();
            if disk_prefix(rest) {
                WinPathKind::VerbatimDisk
            } else if rest
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case("UNC\\"))
            {
                WinPathKind::VerbatimUnc
            } else if volume_prefix(rest) {
                WinPathKind::VerbatimVolume
            } else {
                // The object namespace (`GLOBALROOT`, `pipe`, `COM1`, `NUL`, `PhysicalDrive0`...):
                // devices, never files of a capture.
                WinPathKind::Device
            }
        }
        [b'\\', b'?', b'?', b'\\', ..] => WinPathKind::Device,
        [first, second, b'.' | b'?', fourth, ..]
            if is_sep(*first) && is_sep(*second) && is_sep(*fourth) =>
        {
            WinPathKind::Device
        }
        [first, second, third, ..] if is_sep(*first) && is_sep(*second) && !is_sep(*third) => {
            WinPathKind::Unc
        }
        _ if disk_prefix(text) => WinPathKind::Disk,
        _ => WinPathKind::Other,
    }
}

/// `X:\` or `X:/` at the start of `text`.
fn disk_prefix(text: &str) -> bool {
    let b = text.as_bytes();
    matches!(b, [l, b':', s, ..] if l.is_ascii_alphabetic() && (*s == b'\\' || *s == b'/'))
}

/// `Volume{...}\` at the start of the text after a verbatim prefix.
fn volume_prefix(text: &str) -> bool {
    text.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("Volume{"))
        && text
            .find('}')
            .is_some_and(|end| text.as_bytes().get(end + 1) == Some(&b'\\'))
}

/// True for a device path (`\\.\`, `//./`, `\??\`, a verbatim path other than a drive, a share or a
/// volume) or a plain path with a reserved device name (`C:\caps\COM1.pcap`, `\\srv\share\NUL`): an
/// import, an append or a watch never reads one (opening a pipe or a port could block, and none
/// is a capture file).
pub fn is_device_path(text: &str) -> bool {
    match windows_kind(text) {
        WinPathKind::Device => true,
        WinPathKind::Disk | WinPathKind::Unc => text.split(['\\', '/']).any(reserved_name),
        _ => false,
    }
}

/// True when this platform opens a file named `name`, joined to a plain folder path, as a device:
/// on Windows, a reserved name ([`reserved_name`]), such as `COM1.pcap` created on a share from
/// another system. A folder listing (inventory, folder watch) skips such entries.
pub fn opens_as_device(name: &std::ffi::OsStr) -> bool {
    cfg!(windows) && reserved_name(&name.to_string_lossy())
}

/// A device name Windows reserves in a plain path (`CON`, `NUL.txt`, `com1 .pcap`, `AUX.`...):
/// with or without extension, case ignored, trailing spaces and dots ignored.
pub fn reserved_name(c: &str) -> bool {
    let stem = c
        .split('.')
        .next()
        .unwrap_or(c)
        .trim_end_matches([' ', '.']);
    let numbered = |p: &str| {
        stem.chars().count() == 4
            && stem.get(..3).is_some_and(|s| s.eq_ignore_ascii_case(p))
            && stem
                .chars()
                .nth(3)
                .is_some_and(|d| d.is_ascii_digit() || matches!(d, '¹' | '²' | '³'))
    };
    RESERVED.iter().any(|r| stem.eq_ignore_ascii_case(r))
        || numbered("COM")
        || numbered("LPT")
        || stem.eq_ignore_ascii_case("CONIN$")
        || stem.eq_ignore_ascii_case("CONOUT$")
}

/// The plain form of a verbatim path, when it names the same file: `\\?\C:\x` gives `C:\x`,
/// `\\?\UNC\server\share\x` gives `\\server\share\x`. `None` for any other path, or when the plain
/// form would be read differently (a component `.` or `..`, a reserved device name such as `CON`
/// or `NUL.txt`, a trailing dot or space, a character a plain path forbids) or is too long for it.
pub fn simplify_verbatim(text: &str) -> Option<String> {
    let (plain, rest) = match windows_kind(text) {
        WinPathKind::VerbatimDisk => {
            let rest = text.get(4..)?;
            (rest.get(..3)?.to_owned(), rest.get(3..)?)
        }
        WinPathKind::VerbatimUnc => {
            let rest = text.get(8..)?;
            let mut parts = rest.splitn(3, '\\');
            let (server, share) = (parts.next()?, parts.next()?);
            if !plain_component(server) || !plain_component(share) {
                return None;
            }
            (
                format!("\\\\{server}\\{share}\\"),
                parts.next().unwrap_or(""),
            )
        }
        _ => return None,
    };
    if !rest.is_empty() && !rest.split('\\').all(plain_component) {
        // An empty component is a doubled or trailing separator: kept verbatim too.
        return None;
    }
    let out = format!("{plain}{rest}");
    (out.len() <= MAX_PLAIN).then_some(out)
}

/// A component Windows reads the same in a plain path.
fn plain_component(c: &str) -> bool {
    if c.is_empty() || c == "." || c == ".." || c.ends_with(['.', ' ']) {
        return false;
    }
    if c.chars()
        .any(|ch| ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '|' | '?' | '*'))
    {
        return false;
    }
    !reserved_name(c)
}

/// The verbatim form of a drive or UNC path (`C:\x` gives `\\?\C:\x`, `\\server\share\x` gives
/// `\\?\UNC\server\share\x`, `/` read as `\`); any other path unchanged. Only for comparisons:
/// two forms of one folder then compare equal.
pub fn to_verbatim(text: &str) -> Cow<'_, str> {
    match windows_kind(text) {
        WinPathKind::Disk => Cow::Owned(format!("\\\\?\\{}", text.replace('/', "\\"))),
        WinPathKind::Unc => Cow::Owned(format!(
            "\\\\?\\UNC\\{}",
            text.get(2..).unwrap_or_default().replace('/', "\\")
        )),
        _ => Cow::Borrowed(text),
    }
}

/// True when the Windows path `path` is `root` or inside it, both canonical (so with the case of
/// the names on disk): their verbatim forms compared component by component, separators doubled
/// or trailing ignored. Case is compared too, except for the drive letter, the `UNC` prefix, the
/// server and the share, which a canonical form may write either way.
pub fn windows_within(path: &str, root: &str) -> bool {
    let (path, root) = (to_verbatim(path), to_verbatim(root));
    let parts = |t: &str| -> Vec<String> {
        t.split('\\')
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let (path, root) = (parts(&path), parts(&root));
    // `?` then the drive, or `UNC`, the server and the share: names whose case does not name a
    // different file.
    let prefix = if root.get(1).is_some_and(|c| c.eq_ignore_ascii_case("UNC")) {
        3
    } else {
        1
    };
    path.len() >= root.len()
        && path.iter().zip(&root).enumerate().all(|(i, (p, r))| {
            if i <= prefix {
                p.eq_ignore_ascii_case(r)
            } else {
                p == r
            }
        })
}

/// Canonical form of `path` (every link resolved), as shown and stored: on Windows without the
/// verbatim prefix `std::fs::canonicalize` adds, when the plain form names the same file.
pub fn canonicalize(path: &Path) -> std::io::Result<PathBuf> {
    let canonical = std::fs::canonicalize(path)?;
    #[cfg(windows)]
    if let Some(plain) = canonical.to_str().and_then(simplify_verbatim) {
        return Ok(PathBuf::from(plain));
    }
    Ok(canonical)
}

/// True when the canonical `path` is the canonical folder `root` or inside it, whatever form
/// each has on Windows (plain or verbatim, see [`windows_within`]).
pub fn is_within(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    if let (Some(p), Some(r)) = (path.to_str(), root.to_str()) {
        return windows_within(p, r);
    }
    path.starts_with(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_of_windows_paths() {
        use WinPathKind as K;
        for (text, kind) in [
            (r"C:\captures\a.pcap", K::Disk),
            ("c:/captures", K::Disk),
            (r"\\server\share\captures", K::Unc),
            ("//server/share/x", K::Unc),
            (r"\\?\C:\captures", K::VerbatimDisk),
            (r"\\?\UNC\server\share\x", K::VerbatimUnc),
            (r"\\?\unc\server\share\x", K::VerbatimUnc),
            (r"\\?\Volume{0b1c}\x", K::VerbatimVolume),
            (r"\\?\volume{0b1c}\", K::VerbatimVolume),
            (r"\\?\Volume{0b1c}", K::Device),
            (r"\\?\pipe\x", K::Device),
            (r"\\?\COM1", K::Device),
            (r"\\?\NUL", K::Device),
            (r"\\?\PhysicalDrive0", K::Device),
            (r"\\?\CONIN$", K::Device),
            (r"\\?\C:", K::Device),
            (r"\\?\GLOBALROOT\Device\x", K::Device),
            (r"\\.\pipe\capture", K::Device),
            (r"\\.\COM1", K::Device),
            ("//./pipe/x", K::Device),
            (r"\??\C:\x", K::Device),
            (r"\\?/x", K::Device),
            (r"\captures", K::Other),
            ("captures", K::Other),
            ("/home/me/captures", K::Other),
            ("C:", K::Other),
            ("", K::Other),
            (r"\\", K::Other),
        ] {
            assert_eq!(windows_kind(text), kind, "{text}");
        }
        assert!(is_device_path(r"\\.\pipe\x"));
        assert!(!is_device_path(r"\\server\share"));
    }

    #[test]
    fn reserved_names_are_devices_on_windows_only() {
        for name in ["COM1.pcap", "nul", "Con.txt", "LPT1 .pcapng", "AUX."] {
            assert!(reserved_name(name), "{name}");
            assert_eq!(opens_as_device(std::ffi::OsStr::new(name)), cfg!(windows));
        }
        for name in ["COM10.pcap", "console.pcap", "a.con", "capture.pcap"] {
            assert!(!reserved_name(name), "{name}");
            assert!(!opens_as_device(std::ffi::OsStr::new(name)));
        }
    }

    #[test]
    fn reserved_names_of_plain_paths_are_devices() {
        for text in [
            r"C:\caps\COM1.pcap",
            r"C:\caps\NUL.txt",
            r"c:\caps\nul",
            r"C:\caps\con\a.pcap",
            r"C:\caps\AUX.",
            r"C:\caps\PRN .pcap",
            r"C:\caps\lpt9 ",
            r"C:\caps\COM¹",
            "C:/caps/CONOUT$",
            r"\\srv\share\NUL",
        ] {
            assert!(is_device_path(text), "{text}");
        }
        for text in [
            r"C:\caps\CONSOLE.pcap",
            r"C:\caps\COM10",
            r"C:\caps\nullable",
            r"C:\caps\a.con",
            // A verbatim path names the file itself: a file may be called `CON`.
            r"\\?\C:\caps\CON",
            r"\\?\UNC\srv\share\NUL.txt",
            // Not a Windows path: any name.
            "/captures/CON",
            "/captures/nul.pcap",
        ] {
            assert!(!is_device_path(text), "{text}");
        }
    }

    #[test]
    fn verbatim_prefixes_are_removed_when_the_plain_form_is_the_same_file() {
        for (verbatim, plain) in [
            (r"\\?\C:\captures\a.pcap", Some(r"C:\captures\a.pcap")),
            (r"\\?\C:\", Some(r"C:\")),
            (r"\\?\UNC\server\share\caps", Some(r"\\server\share\caps")),
            (r"\\?\UNC\server\share", Some(r"\\server\share\")),
            (r"\\?\unc\server\share\x", Some(r"\\server\share\x")),
            // Read differently without the prefix: kept verbatim.
            (r"\\?\C:\caps\CON", None),
            (r"\\?\C:\caps\nul.txt", None),
            (r"\\?\C:\caps\COM1.pcap", None),
            (r"\\?\C:\caps\LPT9", None),
            (r"\\?\C:\caps\trailing.", None),
            (r"\\?\C:\caps\space ", None),
            (r"\\?\C:\caps\..\x", None),
            (r"\\?\C:\caps\.\x", None),
            (r"\\?\C:\caps\\x", None),
            (r"\\?\C:\a:b", None),
            (r"\\?\UNC\server", None),
            (r"\\?\UNC\server\CON\x", None),
            (r"\\?\Volume{0b1c}\x", None),
            (r"C:\already\plain", None),
            (r"\\server\share", None),
        ] {
            assert_eq!(simplify_verbatim(verbatim).as_deref(), plain, "{verbatim}");
        }
        // Not reserved: a longer stem, a word that only starts like a device.
        assert!(simplify_verbatim(r"\\?\C:\CONSOLE\COM10\nullable").is_some());
        // Too long for a plain path.
        let long = format!(r"\\?\C:\{}", "a".repeat(300));
        assert_eq!(simplify_verbatim(&long), None);
    }

    #[test]
    fn plain_and_verbatim_forms_compare_equal() {
        assert_eq!(to_verbatim(r"C:\x"), r"\\?\C:\x");
        assert_eq!(to_verbatim("c:/x/y"), r"\\?\c:\x\y");
        assert_eq!(to_verbatim(r"\\srv\share\x"), r"\\?\UNC\srv\share\x");
        assert_eq!(to_verbatim(r"\\?\C:\x"), r"\\?\C:\x");
        assert_eq!(to_verbatim(r"\\.\pipe\x"), r"\\.\pipe\x");
        for (path, root, inside) in [
            (r"C:\caps\a.pcap", r"C:\caps", true),
            (r"\\?\C:\caps\a.pcap", r"C:\caps", true),
            (r"C:\caps\a.pcap", r"\\?\C:\caps\", true),
            (r"c:\caps\a.pcap", r"C:\caps", true),
            (r"C:\CAPS\a.pcap", r"C:\caps", false),
            (r"\\SRV\Share\caps\a", r"\\srv\share\caps", true),
            (r"\\?\unc\srv\share\caps\a", r"\\srv\share\caps", true),
            (r"\\srv\share\Caps\a", r"\\srv\share\caps", false),
            (r"C:\caps", r"C:\caps", true),
            (r"C:\capsule\a.pcap", r"C:\caps", false),
            (r"D:\caps\a.pcap", r"C:\caps", false),
            (r"\\srv\share\caps\a", r"\\?\UNC\srv\share\caps", true),
            (r"\\?\UNC\srv\share\caps\a", r"\\srv\share\caps", true),
            (r"\\srv\other\caps\a", r"\\srv\share\caps", false),
            (r"\\other\share\caps\a", r"\\srv\share\caps", false),
            (r"\\?\UNC\srv\share\caps\CON", r"\\srv\share\caps", true),
            (r"\\.\pipe\caps", r"\\srv\share", false),
            (r"C:\caps", r"C:\caps\sub", false),
        ] {
            assert_eq!(windows_within(path, root), inside, "{path} in {root}");
        }
    }

    #[test]
    fn canonical_paths_and_containment_on_this_platform() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = canonicalize(tmp.path()).unwrap();
        std::fs::write(dir.join("a.pcap"), b"").unwrap();
        let file = canonicalize(&dir.join("a.pcap")).unwrap();
        assert!(is_within(&file, &dir));
        assert!(!is_within(&dir, &file));
        #[cfg(windows)]
        assert!(!dir.to_string_lossy().starts_with(r"\\?\"));
    }
}
