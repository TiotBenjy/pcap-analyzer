//! Secrets in URIs, headers and form bodies masked before a transaction is stored (P7.1,
//! ADR-057).
//!
//! The masking itself is shared with the other groups ([`netsift_analyze_core::credential::uri`]):
//! password of the authority, sensitive parameters of the path (`;name=value`), of the query and of
//! the fragment. Here it applies to the request target, to the URI headers (`Referer`,
//! `Location`, `Content-Location`), to any other header whose value holds a URI or a query
//! (`?`, `#`, `//` or `sip:`: `Refresh`, `Link`, `X-Original-URL`, `Destination`...), cookies and
//! authorization headers excepted, and to the previews of the bodies (P7.5): a form (by its
//! `application/x-www-form-urlencoded` type, or by its shape when sent without type or as
//! `text/plain`) has the values of its sensitive parameters masked, a JSON text (by a JSON media
//! type, or by its shape likewise) the values of its sensitive keys at any depth
//! ([`netsift_analyze_core::credential::json`]), in requests and responses alike (an OAuth token
//! response keeps its `access_token` name, not its value).
//!
//! Credentials are read from the message before this masking ([`super::auth::inspect`]): a
//! password sent in a query or a form still reaches the Credentials tab, masked by default in
//! the UI.

use std::borrow::Cow;

pub use netsift_analyze_core::credential::json::{looks_like_json, mask_json};
pub use netsift_analyze_core::credential::uri::{
    MASK, is_sensitive_param, looks_like_form, mask_header_uri, mask_params, mask_uri,
};

use super::HttpHeader;

/// Headers whose value is a URI, always masked like the request target.
const URI_HEADERS: &[&str] = &["referer", "location", "content-location"];

/// Headers never read as a URI: their values are stored as they are and masked by the UI
/// (`docs/specs/http.md`).
const OPAQUE_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
];

/// Masks the URIs of the headers in place: those of [`URI_HEADERS`], and of any other header,
/// [`OPAQUE_HEADERS`] excepted, whose value holds `?`, `#`, `//` or `sip:`.
pub fn mask_headers(headers: &mut [HttpHeader]) {
    for h in headers {
        let uri_header = URI_HEADERS.iter().any(|n| h.name.eq_ignore_ascii_case(n));
        let opaque = OPAQUE_HEADERS
            .iter()
            .any(|n| h.name.eq_ignore_ascii_case(n));
        let holds_uri = h.value.contains(['?', '#'])
            || h.value.contains("//")
            || h.value.to_ascii_lowercase().contains("sip:");
        if (uri_header || (!opaque && holds_uri))
            && let Cow::Owned(masked) = mask_header_uri(&h.value)
        {
            h.value = masked;
        }
    }
}

/// The preview of a body whose `Content-Type` is `content_type`, its secrets masked (see the
/// module), borrowed when nothing changes.
pub fn mask_preview<'a>(content_type: Option<&str>, preview: &'a str) -> Cow<'a, str> {
    let media = content_type.and_then(super::media_type);
    let untyped = media.as_deref().is_none_or(|m| m == "text/plain");
    if is_form(content_type) || (untyped && looks_like_form(preview)) {
        return mask_params(preview);
    }
    if media.as_deref().is_some_and(is_json_media) || (untyped && looks_like_json(preview)) {
        return mask_json(preview);
    }
    Cow::Borrowed(preview)
}

/// True for a JSON media type (`application/json`, `application/problem+json`...).
pub fn is_json_media(media: &str) -> bool {
    media == "application/json" || media.ends_with("+json") || media == "text/json"
}

/// True for an `application/x-www-form-urlencoded` `Content-Type`.
pub fn is_form(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|ct| {
        ct.split(';').next().is_some_and(|m| {
            m.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> HttpHeader {
        HttpHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        }
    }

    #[test]
    fn uri_headers_are_masked() {
        let mut headers = vec![
            header("Referer", "http://h.test/login?pwd=s3cret"),
            header("Location", "http://u:pw@h.test/"),
            header("X-Other", "/a?pwd=s3cret"),
            header("Refresh", "0; url=/cb?token=abc"),
            header("Link", "<https://h.test/next?access_token=abc>; rel=next"),
            header("X-Original-URL", "/admin?api_key=abc"),
            header("Destination", "http://u:pw@h.test/dav/b"),
            header("Content-Type", "text/html; charset=utf-8"),
            header("Cookie", "a=1; session=abc?def"),
            header("Authorization", "Basic Ym9iOnB3"),
        ];
        mask_headers(&mut headers);
        let values: Vec<&str> = headers.iter().map(|h| h.value.as_str()).collect();
        assert_eq!(
            values,
            [
                "http://h.test/login?pwd=<masked>",
                "http://u:<masked>@h.test/",
                "/a?pwd=<masked>",
                "0; url=/cb?token=<masked>",
                "<https://h.test/next?access_token=<masked>>; rel=next",
                "/admin?api_key=<masked>",
                "http://u:<masked>@h.test/dav/b",
                "text/html; charset=utf-8",
                "a=1; session=abc?def",
                "Basic Ym9iOnB3",
            ]
        );
    }

    #[test]
    fn previews_are_masked_by_type_and_by_shape() {
        let json = r#"{"username":"carol","password":"pw-1","nested":{"api_key":"k"}}"#;
        let masked =
            r#"{"username":"carol","password":"<masked>","nested":{"api_key":"<masked>"}}"#;
        for ct in [
            Some("application/json; charset=utf-8"),
            Some("application/vnd.api+json"),
            None,
            Some("text/plain"),
        ] {
            assert_eq!(mask_preview(ct, json), masked, "{ct:?}");
        }
        // Declared as something else: left as it is (an HTML page quoting JSON).
        assert_eq!(mask_preview(Some("text/html"), json), json);
        let form = "user=carol&password=pw-1";
        for ct in [
            Some("application/x-www-form-urlencoded"),
            None,
            Some("text/plain"),
        ] {
            assert_eq!(
                mask_preview(ct, form),
                "user=carol&password=<masked>",
                "{ct:?}"
            );
        }
        assert_eq!(mask_preview(Some("text/csv"), form), form);
        assert_eq!(
            mask_preview(None, "plain text, password=x"),
            "plain text, password=x"
        );
        let oauth = "access_token=gho_abc&scope=repo&token_type=bearer";
        assert_eq!(
            mask_preview(Some("application/x-www-form-urlencoded"), oauth),
            "access_token=<masked>&scope=repo&token_type=<masked>"
        );
    }

    #[test]
    fn forms_are_recognized() {
        assert!(is_form(Some(
            "application/x-www-form-urlencoded; charset=UTF-8"
        )));
        assert!(!is_form(Some("application/json")));
        assert!(!is_form(None));
    }
}
