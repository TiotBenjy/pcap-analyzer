//! What is derived from a finished message: MIME type by content, text preview, extracted
//! object. [`inspect_message`] is the extension point of the analyzer (see the module
//! documentation of `http`).

use netsift_flow::{FlowId, FlowKey};

use super::types::{
    BASE_PREVIEW_BYTES, BodyState, HttpBody, HttpConfig, HttpHeader, MAX_PREVIEW_RATIO, media_type,
};
use crate::analyzer::RecordSink;
use crate::record::WebRecord;
pub use netsift_analyze_core::sniff::sniff_mime;

/// Direction of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Request,
    Response,
}

/// A finished message, as seen by [`inspect_message`].
#[derive(Debug, Clone, Copy)]
pub struct MessageView<'a> {
    pub flow: FlowId,
    /// Connection (`client` sent the requests).
    pub key: &'a FlowKey,
    pub role: Role,
    /// Packet time and frame of the first byte of the message.
    pub ts_ns: i64,
    pub frame: u64,
    /// Request method and target (requests only).
    pub method: Option<&'a str>,
    pub target: Option<&'a str>,
    /// Status code (responses only).
    pub status: Option<u16>,
    pub headers: &'a [HttpHeader],
    pub state: BodyState,
    /// Decoded body bytes kept in memory: the whole body when `body_complete`, otherwise a
    /// prefix (possibly empty: retention budget exhausted, or nothing decoded).
    pub body: &'a [u8],
    /// `body` holds the whole decoded body.
    pub body_complete: bool,
}

impl MessageView<'_> {
    /// Value of the first header named `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

/// Extension point, called once per finished message: fills the derived figures of `body`
/// (sniffed MIME type, preview, object). When [`HttpConfig::store_bodies`] is on, the bodies
/// selected by [`super::objects::selected`] are offered to the sink as objects
/// ([`RecordSink::put_object`], task P3.6). Credentials found in the message are emitted next to
/// it by `auth::inspect` (P3.7), which keeps per-connection state.
pub fn inspect_message(
    view: &MessageView<'_>,
    body: &mut HttpBody,
    received: u64,
    config: &HttpConfig,
    out: &mut dyn RecordSink<WebRecord>,
) {
    if view.body.is_empty() {
        return;
    }
    let decoded = view.state != BodyState::NotDecoded;
    body.mime_magic = decoded.then(|| sniff_mime(view.body)).flatten();
    if decoded {
        // The secrets of the preview are masked before it is stored (P7.1, ADR-057; the
        // credentials read the body itself), then the masked text is cut back to the limit:
        // masking (`"x"` -> `"<masked>"`) never grows a preview beyond its limit or its budget.
        let content_type = view.header("content-type");
        let limit = preview_limit(config, received);
        body.preview = preview(content_type, body.mime_magic, view.body, limit)
            .map(|p| match super::redact::mask_preview(content_type, &p) {
                std::borrow::Cow::Borrowed(_) => p,
                std::borrow::Cow::Owned(masked) => cut(masked, limit),
            })
            .map(|p| within_budget(p, config));
    }
    // Objects (P3.6, ADR-039): only the bodies selected by `objects::selected` reach the disk
    // (images and documents by content, in responses); request bodies may hold passwords.
    if super::objects::selected(view, body.mime_magic, config) {
        body.blob = out.put_object(view.body);
    }
}

/// Largest preview of a body of which `received` bytes of content were received (neither the
/// bytes lost in gaps nor the chunked framing): [`HttpConfig::preview_bytes`], at most
/// [`MAX_PREVIEW_RATIO`] times what was received, never below [`BASE_PREVIEW_BYTES`].
fn preview_limit(config: &HttpConfig, received: u64) -> usize {
    let by_ratio =
        usize::try_from(received.saturating_mul(MAX_PREVIEW_RATIO)).unwrap_or(usize::MAX);
    config.preview_bytes.min(by_ratio.max(BASE_PREVIEW_BYTES))
}

/// `preview`, its bytes beyond [`BASE_PREVIEW_BYTES`] taken from the import budget, cut there
/// (on a character boundary) when the budget is spent.
fn within_budget(preview: String, config: &HttpConfig) -> String {
    let extra = preview.len().saturating_sub(BASE_PREVIEW_BYTES);
    if extra > 0 && !config.preview_budget.take(extra as u64) {
        return cut(preview, BASE_PREVIEW_BYTES);
    }
    preview
}

/// `text` cut to at most `max` bytes, on a character boundary. A cut only removes text: inside
/// a `<masked>` mark it reveals nothing.
fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let at = (0..=max)
            .rev()
            .find(|i| text.is_char_boundary(*i))
            .unwrap_or(0);
        text.truncate(at);
    }
    text
}

/// True for media types whose content is text.
fn is_textual(media: &str) -> bool {
    media.starts_with("text/")
        || media.ends_with("+json")
        || media.ends_with("+xml")
        || matches!(
            media,
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/ecmascript"
                | "application/x-www-form-urlencoded"
                | "application/graphql"
        )
}

/// Start of a textual body, at most `limit` bytes cut on a character boundary. A body is
/// textual when its `Content-Type` (or sniffed type) says so, or, without type, when its
/// start is valid UTF-8 without control characters.
pub fn preview(
    content_type: Option<&str>,
    sniffed: Option<&str>,
    data: &[u8],
    limit: usize,
) -> Option<String> {
    if data.is_empty() || limit == 0 {
        return None;
    }
    let declared = content_type.and_then(media_type);
    let textual = match (declared.as_deref(), sniffed) {
        (_, Some(s)) if s.starts_with("image/") && s != "image/svg+xml" => false,
        (Some(m), _) => is_textual(m) || sniffed.is_some_and(is_textual),
        (None, Some(s)) => is_textual(s),
        (None, None) => looks_like_text(data.get(..data.len().min(limit)).unwrap_or_default()),
    };
    if !textual {
        return None;
    }
    let cut = data.get(..data.len().min(limit)).unwrap_or_default();
    let valid = match std::str::from_utf8(cut) {
        Ok(s) => s,
        // A character cut at the end is dropped; invalid bytes elsewhere are replaced.
        Err(e) if e.error_len().is_none() => {
            std::str::from_utf8(cut.get(..e.valid_up_to()).unwrap_or_default()).unwrap_or_default()
        }
        Err(_) => return Some(String::from_utf8_lossy(cut).into_owned()),
    };
    Some(valid.to_owned())
}

fn looks_like_text(data: &[u8]) -> bool {
    let valid = match std::str::from_utf8(data) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    };
    valid
        && data
            .iter()
            .all(|&b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previews_text_only() {
        assert_eq!(
            preview(Some("text/html; charset=utf-8"), None, b"<p>hi</p>", 100).as_deref(),
            Some("<p>hi</p>")
        );
        assert_eq!(
            preview(Some("image/png"), Some("image/png"), b"\x89PNG", 100),
            None
        );
        assert_eq!(
            preview(None, None, b"user=a&pass=b", 100).as_deref(),
            Some("user=a&pass=b")
        );
        assert_eq!(preview(None, None, b"\x00\x01binary", 100), None);
        // Cut on a character boundary.
        let text = "aé".repeat(10);
        let p = preview(Some("text/plain"), None, text.as_bytes(), 5).unwrap();
        assert_eq!(p, "aéa");
        assert!(preview(Some("text/plain"), None, b"", 4).is_none());
    }
}
