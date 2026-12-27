//! Images of the Network graph (ADR-068): the UI draws the graph as shown (PNG or SVG, built by the
//! application from the laid-out graph, never from content of the capture rendered as is) and the
//! server writes it in the exports folder under a name of its own, where Settings > Exported files
//! lists it (ADR-047). The desktop opens the folder, the web build downloads the file.
//!
//! | Method | Path | Body | Response |
//! |---|---|---|---|
//! | POST | `/sessions/{id}/exports/graph?format=png\|svg` | the image | [`SavedGraphImage`] (201) |
//!
//! Refused by a read-only server (403). The body is bounded ([`MAX_IMAGE_BYTES`], 413 above) and
//! checked: a PNG starts with its signature; an SVG is UTF-8, starts with the root element the UI
//! writes and holds only the elements and attributes the UI writes (no script, event handler,
//! link, style, embedded document or declaration: an allow list). The file is
//! written to `<name>.part`, synced, then renamed; a `.part` left by a crash is removed at the next
//! start.

use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as UrlPath, Query, State};
use axum::http::StatusCode;
use axum::routing::post;
use netsift_api_core::session::{info, parse_id};
use netsift_api_core::{ApiError, blocking};
use netsift_store::SessionId;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::ServerState;
use crate::exports::{exports_dir, part_path, remove_own_file};

/// Largest image accepted (a 2x PNG of a 1920 px wide graph is a few MiB).
pub(crate) const MAX_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// Root element of the SVG the UI writes (`ui/src/views/network/graphImage.ts`).
const SVG_ROOT: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\"";
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
/// Suffixes of the partial files of this module, removed at start.
/// Largest side of a PNG image, in pixels (the UI draws at most a 1920 px wide graph at scale 2).
const MAX_PNG_SIDE: u32 = 16_384;
/// The only namespace of a graph image, declared on its root only.
const SVG_NAMESPACE: &str = "http://www.w3.org/2000/svg";
/// Character references allowed in an attribute value: the five XML ones, never a numeric
/// reference that could spell `url(` or `javascript:` past the check.
const SVG_ENTITIES: [&str; 5] = ["&quot;", "&amp;", "&lt;", "&gt;", "&apos;"];

pub(crate) fn routes() -> Router<Arc<ServerState>> {
    Router::new().route(
        "/sessions/{id}/exports/graph",
        // One more byte than the bound: a body of exactly the bound is accepted, a larger one is
        // refused by the check below (413) whatever the transfer encoding.
        post(save).layer(DefaultBodyLimit::max(MAX_IMAGE_BYTES + 1)),
    )
}

/// Image format of `POST /sessions/{id}/exports/graph`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, TS)]
#[ts(export)]
#[serde(rename_all = "snake_case")]
pub enum GraphImageFormat {
    Png,
    Svg,
}

impl GraphImageFormat {
    const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Svg => "svg",
        }
    }
}

#[derive(Debug, Deserialize)]
struct SaveQuery {
    format: GraphImageFormat,
}

/// Answer of `POST /sessions/{id}/exports/graph`: the file written in the exports folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SavedGraphImage {
    /// Name chosen by the server: `netsift-<session>-graph-<random>.png|svg`.
    pub file_name: String,
    /// Absolute path of the exports folder (desktop: opened with the opener plugin).
    pub folder: String,
    /// Size in bytes.
    pub size: u64,
}

/// Checks that `body` is an image of `format` as the UI writes it.
pub(crate) fn check_image(format: GraphImageFormat, body: &[u8]) -> Result<(), ApiError> {
    let invalid = |what: &str| Err(ApiError::BadRequest(format!("not a graph image: {what}")));
    if body.is_empty() {
        return invalid("empty");
    }
    match format {
        GraphImageFormat::Png => {
            if !body.starts_with(PNG_SIGNATURE) {
                return invalid("no PNG signature");
            }
            if let Some(found) = bad_png_header(body) {
                return invalid(found);
            }
        }
        GraphImageFormat::Svg => {
            let Ok(text) = std::str::from_utf8(body) else {
                return invalid("not UTF-8");
            };
            if !text.starts_with(SVG_ROOT) {
                return invalid("unexpected SVG root");
            }
            if let Some(found) = forbidden_svg_content(text) {
                return invalid(found);
            }
        }
    }
    Ok(())
}

/// What is wrong with the header chunk of a PNG (signature already checked), if anything: the
/// first chunk is `IHDR`, 13 bytes long, with sides from 1 to `MAX_PNG_SIDE` pixels.
fn bad_png_header(png: &[u8]) -> Option<&'static str> {
    let be = |at: usize| {
        png.get(at..at + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_be_bytes)
    };
    if be(8) != Some(13) || png.get(12..16) != Some(b"IHDR".as_slice()) {
        return Some("no PNG header chunk");
    }
    let (Some(width), Some(height)) = (be(16), be(20)) else {
        return Some("no PNG header chunk");
    };
    if !(1..=MAX_PNG_SIDE).contains(&width) || !(1..=MAX_PNG_SIDE).contains(&height) {
        return Some("PNG dimensions out of bounds");
    }
    None
}

/// Elements the UI writes. Anything else (script, embedded document, external image, reference,
/// style sheet, declaration, comment) refuses the image.
const SVG_ELEMENTS: &[&str] = &[
    "svg", "g", "rect", "line", "circle", "text", "title", "desc",
];
/// Attributes the UI writes: no event handler, no link, no style (`url()`).
const SVG_ATTRIBUTES: &[&str] = &[
    "xmlns",
    "width",
    "height",
    "viewBox",
    "role",
    "aria-label",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "cx",
    "cy",
    "r",
    "fill",
    "stroke",
    "stroke-width",
    "stroke-linejoin",
    "stroke-linecap",
    "font-family",
    "font-size",
    "font-weight",
    "paint-order",
    "text-anchor",
];

/// First construct of `svg` the UI never writes, if any. Text of the capture (labels) is escaped
/// by the UI, so every `<` opens a tag; tags are checked against the lists above, attribute values
/// must be quoted and hold no `url(` or `javascript:`.
fn forbidden_svg_content(svg: &str) -> Option<&'static str> {
    let mut rest = svg;
    let mut root = true;
    while let Some(start) = rest.find('<') {
        let after = rest.get(start + 1..).unwrap_or_default();
        let Some(end) = after.find('>') else {
            return Some("unclosed tag");
        };
        if let Err(what) = check_tag(after.get(..end).unwrap_or_default(), root) {
            return Some(what);
        }
        root = false;
        rest = after.get(end + 1..).unwrap_or_default();
    }
    None
}

/// Checks one tag (between `<` and `>`); `root` for the first one, the only one with `xmlns`.
fn check_tag(tag: &str, root: bool) -> Result<(), &'static str> {
    if let Some(name) = tag.strip_prefix('/') {
        return if SVG_ELEMENTS.contains(&name.trim()) {
            Ok(())
        } else {
            Err("unexpected element")
        };
    }
    let tag = tag.strip_suffix('/').unwrap_or(tag);
    let name_end = tag
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(tag.len());
    if !SVG_ELEMENTS.contains(&tag.get(..name_end).unwrap_or_default()) {
        return Err("unexpected element");
    }
    let mut attrs = tag.get(name_end..).unwrap_or_default().trim_start();
    while !attrs.is_empty() {
        let Some(eq) = attrs.find('=') else {
            return Err("malformed attribute");
        };
        let name = attrs.get(..eq).unwrap_or_default().trim();
        if !SVG_ATTRIBUTES.contains(&name) {
            return Err("unexpected attribute");
        }
        let Some(value) = attrs
            .get(eq + 1..)
            .unwrap_or_default()
            .trim_start()
            .strip_prefix('"')
        else {
            return Err("unquoted attribute");
        };
        let Some(close) = value.find('"') else {
            return Err("malformed attribute");
        };
        let text = value.get(..close).unwrap_or_default();
        if name == "xmlns" && (!root || text != SVG_NAMESPACE) {
            return Err("unexpected namespace");
        }
        if text.match_indices('&').any(|(at, _)| {
            !SVG_ENTITIES
                .iter()
                .any(|e| text.get(at..).is_some_and(|t| t.starts_with(e)))
        }) {
            return Err("unexpected character reference");
        }
        let lower = text.to_ascii_lowercase();
        if lower.contains("url(") || lower.contains("javascript:") {
            return Err("external reference");
        }
        attrs = value.get(close + 1..).unwrap_or_default().trim_start();
    }
    Ok(())
}

/// File name chosen by the server, only `[a-z0-9-]` before the extension.
fn file_name(session: &SessionId, format: GraphImageFormat) -> String {
    let session = session.as_str().get(..8).unwrap_or_default().to_lowercase();
    let random = SessionId::generate().to_string();
    let random = random
        .get(random.len().saturating_sub(8)..)
        .unwrap_or_default()
        .to_lowercase();
    format!("netsift-{session}-graph-{random}.{}", format.extension())
}

async fn save(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
    Query(query): Query<SaveQuery>,
    body: Bytes,
) -> Result<(StatusCode, Json<SavedGraphImage>), ApiError> {
    if state.config.read_only {
        return Err(ApiError::ReadOnly);
    }
    let id = parse_id(&id)?;
    crate::reanalyze::refuse_while_reanalyzed(&state, &id)?;
    if body.len() > MAX_IMAGE_BYTES {
        return Err(ApiError::Feature {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            kind: "graph-image-too-large",
            title: "The image is too large",
        });
    }
    check_image(query.format, &body)?;
    blocking(&state, move |s| {
        info(s, &id)?;
        let dir = exports_dir(s);
        std::fs::create_dir_all(&dir).map_err(|e| {
            tracing::error!("cannot create the exports folder: {e}");
            ApiError::Internal
        })?;
        let name = file_name(&id, query.format);
        let dest = dir.join(&name);
        write_atomically(&dest, &body).map_err(|e| {
            tracing::error!("cannot write a graph image: {e}");
            ApiError::Internal
        })?;
        tracing::info!(file = %name, "graph image exported");
        Ok((
            StatusCode::CREATED,
            Json(SavedGraphImage {
                file_name: name,
                folder: dir.to_string_lossy().into_owned(),
                size: u64::try_from(body.len()).unwrap_or(u64::MAX),
            }),
        ))
    })
    .await
}

/// Writes `<dest>.part`, syncs it and renames it to `dest` (a new name: never replaces a file).
fn write_atomically(dest: &Path, contents: &[u8]) -> std::io::Result<()> {
    let part = part_path(dest);
    let result = (|| {
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&part)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        if dest.exists() {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        }
        std::fs::rename(&part, dest)
    })();
    if result.is_err() {
        remove_own_file(&part);
    }
    result
}

/// True for the exact name of a partial image of `write_atomically`:
/// `netsift-<8 of [0-9a-z]>-graph-<8 of [0-9a-z]>.(png|svg).part` (ADR-047: nothing else is removed).
fn is_partial_image(name: &str) -> bool {
    let id = |part: &str| {
        part.len() == 8
            && part
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
    };
    let Some(stem) = name
        .strip_suffix(".png.part")
        .or_else(|| name.strip_suffix(".svg.part"))
    else {
        return false;
    };
    let Some(rest) = stem.strip_prefix("netsift-") else {
        return false;
    };
    rest.split_once("-graph-")
        .is_some_and(|(session, random)| id(session) && id(random))
}

/// Removes the partial images left in the exports folder by an interrupted run.
pub(crate) fn remove_orphans(data_dir: &Path) {
    let dir = data_dir.join(crate::exports::EXPORTS_DIR);
    let Ok(listing) = std::fs::read_dir(&dir) else {
        return;
    };
    let removed = listing
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| e.file_name().to_str().is_some_and(is_partial_image))
        .filter(|e| std::fs::remove_file(e.path()).is_ok())
        .count();
    if removed > 0 {
        tracing::info!(removed, "interrupted graph images removed");
    }
}

#[cfg(test)]
mod tests;
