//! Secrets in URIs, headers and form bodies masked before a transaction is stored (P7.1,
//! ADR-057).
//!
//! The masking itself is shared with the other groups ([`netsift_analyze_core::credential::uri`]):
//! password of the authority, sensitive parameters of the path (`;name=value`), of the query and of
//! the fragment. Here it applies to the request target, to the URI headers (`Referer`,
//! `Location`, `Content-Location`), to any other header whose value holds a URI or a query
//! (`?`, `#`, `//` or `sip:`: `Refresh`, `Link`, `X-Original-URL`, `Destination`...), cookies and
//! authorization headers excepted, and to the preview of an `application/x-www-form-urlencoded`
//! request body.
//!
//! Credentials are read from the message before this masking ([`super::auth::inspect`]): a
//! password sent in a query or a form still reaches the Credentials tab, masked by default in
//! the UI.

use std::borrow::Cow;

pub use netsift_analyze_core::credential::uri::{
    MASK, is_sensitive_param, mask_header_uri, mask_params, mask_uri,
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
    fn forms_are_recognized() {
        assert!(is_form(Some(
            "application/x-www-form-urlencoded; charset=UTF-8"
        )));
        assert!(!is_form(Some("application/json")));
        assert!(!is_form(None));
    }
}
