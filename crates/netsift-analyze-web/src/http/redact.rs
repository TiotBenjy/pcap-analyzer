//! Secrets in URIs, headers and form bodies masked before a transaction is stored (P7.1,
//! ADR-057).
//!
//! The masking itself is shared with the other groups ([`netsift_analyze_core::credential::uri`]):
//! password of the authority, sensitive parameters of the path (`;name=value`), of the query and of
//! the fragment. Here it applies to the request target, to the URI headers (`Referer`,
//! `Location`, `Content-Location`), to any other header whose value holds a URI or a query
//! (`?`, `#`, `//` or `sip:`: `Refresh`, `Link`, `X-Original-URL`, `Destination`...), cookies and
//! authorization headers excepted, and to the previews of the bodies (P7.5), in requests and
//! responses alike, by [`body_shape`] (the same reading as the credentials of the bodies):
//! - a JSON text (by its shape, whatever its type, or by a JSON media type) has the values of its
//!   sensitive keys masked at any depth ([`netsift_analyze_core::credential::json`]: an OAuth
//!   token response keeps its `access_token` name, not its value);
//! - a form (by its `application/x-www-form-urlencoded` type or by its shape, whatever its type)
//!   the values of its sensitive parameters;
//! - XML, SOAP and GraphQL (by their media types, or an untyped body that starts with `<`) the
//!   text of the elements, the attributes and the quoted arguments named like a secret;
//! - a body without type or `text/plain` the same, and the values of its loose `name=value`
//!   pairs named like a secret, up to `&` or the end of the line
//!   ([`netsift_analyze_core::credential::markup`]).
//!
//! Credentials are read from the message before this masking ([`super::auth::inspect`]): a
//! password sent in a query or a form still reaches the Credentials tab, masked by default in
//! the UI.

use std::borrow::Cow;

pub use netsift_analyze_core::credential::json::{looks_like_json, mask_json};
pub use netsift_analyze_core::credential::markup::{mask_loose_pairs, mask_markup};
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

/// How the text of a body is read for its secrets (masking and credentials).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyShape {
    Json,
    Form,
    Markup,
    /// JavaScript (`text/javascript`...) that does not start like JSON: a JSONP callback, an
    /// anti-XSSI prefix (`)]}'`), an object literal.
    Script,
    /// Untyped or `text/plain`, neither JSON nor a strict form.
    Loose,
    Other,
}

/// The shape of `text`, a body whose `Content-Type` is `content_type`: GraphQL by its type, then
/// JSON by its start or by its type (a JSON text sent as a form is JSON), then a form by its type or its shape,
/// whatever the declared type.
pub fn body_shape(content_type: Option<&str>, text: &str) -> BodyShape {
    let media = content_type.and_then(super::media_type);
    let untyped = media.as_deref().is_none_or(|m| m == "text/plain");
    if media.as_deref() == Some("application/graphql") {
        // A GraphQL document may start with `{` (shorthand query).
        BodyShape::Markup
    } else if looks_like_json(text) || media.as_deref().is_some_and(is_json_media) {
        BodyShape::Json
    } else if is_form(content_type) || looks_like_form(text) {
        BodyShape::Form
    } else if media.as_deref().is_some_and(is_script_media) {
        BodyShape::Script
    } else if media.as_deref().is_some_and(is_markup_media)
        || (untyped && text.trim_start().starts_with('<'))
    {
        BodyShape::Markup
    } else if untyped {
        BodyShape::Loose
    } else {
        BodyShape::Other
    }
}

/// The preview of a body whose `Content-Type` is `content_type`, its secrets masked (see the
/// module), borrowed when nothing changes.
pub fn mask_preview<'a>(content_type: Option<&str>, preview: &'a str) -> Cow<'a, str> {
    match body_shape(content_type, preview) {
        // JSON, then the quoted names it may still hold (a GraphQL query in a JSON string).
        BodyShape::Json | BodyShape::Script => then(mask_json(preview), mask_markup),
        BodyShape::Form => mask_params(preview),
        BodyShape::Markup => mask_markup(preview),
        BodyShape::Loose => then(then(mask_json(preview), mask_markup), mask_loose_pairs),
        BodyShape::Other => Cow::Borrowed(preview),
    }
}

/// `first`, then `next` applied to it, borrowed when neither changes anything.
fn then(first: Cow<'_, str>, next: fn(&str) -> Cow<'_, str>) -> Cow<'_, str> {
    match first {
        Cow::Borrowed(text) => next(text),
        Cow::Owned(text) => Cow::Owned(next(&text).into_owned()),
    }
}

/// True for JavaScript media types.
pub fn is_script_media(media: &str) -> bool {
    matches!(
        media,
        "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
    )
}

/// True for XML (`application/xml`, `text/xml`, `+xml`: SOAP...) and GraphQL media types.
pub fn is_markup_media(media: &str) -> bool {
    matches!(
        media,
        "application/xml" | "text/xml" | "application/graphql"
    ) || media.ends_with("+xml")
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
        // JSON by its shape, whatever the declared type (a token response sent as a script or a
        // page, JSON posted as a form or with a vendor type).
        for ct in [
            Some("text/html"),
            Some("text/javascript"),
            Some("application/x-www-form-urlencoded"),
            Some("application/x-amz-json-1.1"),
        ] {
            assert_eq!(mask_preview(ct, json), masked, "{ct:?}");
        }
        // A byte order mark never hides the JSON after it.
        let bom = format!("\u{feff}{json}");
        for ct in [Some("application/json"), Some("text/plain"), None] {
            assert_eq!(
                mask_preview(ct, &bom),
                format!("\u{feff}{masked}"),
                "{ct:?}"
            );
        }
        // Anti-XSSI prefixes and JSONP callbacks: scripts and free text.
        let token = r#"{"access_token":"S","token_type":"Bearer"}"#;
        let hidden = r#"{"access_token":"<masked>","token_type":"Bearer"}"#;
        for ct in [
            Some("text/javascript"),
            Some("application/javascript"),
            Some("text/plain"),
            None,
        ] {
            for (before, after) in [(")]}',\n", ""), ("cb(", ");")] {
                assert_eq!(
                    mask_preview(ct, &format!("{before}{token}{after}")),
                    format!("{before}{hidden}{after}"),
                    "{ct:?} {before}"
                );
            }
        }
        // A script object literal, quoted keys included.
        assert_eq!(
            mask_preview(
                Some("application/javascript"),
                "var c = {'password':'S', user: 'u'};"
            ),
            "var c = {'password':'<masked>', user: 'u'};"
        );
        // A GraphQL query sent in JSON.
        assert_eq!(
            mask_preview(
                Some("application/json"),
                r#"{"query":"mutation { login(password: \"S\") { token } }"}"#
            ),
            r#"{"query":"mutation { login(password: \"<masked>\") { token } }"}"#
        );
        // A page that does not start like JSON is left as it is.
        let page = r#"<p>{"password":"shown"}</p>"#;
        assert_eq!(mask_preview(Some("text/html"), page), page);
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
        // A form by its shape, whatever the declared type.
        assert_eq!(
            mask_preview(Some("text/csv"), form),
            "user=carol&password=<masked>"
        );
        assert_eq!(
            mask_preview(None, "plain text, password=x y\r\nnext"),
            "plain text, password=<masked>\r\nnext"
        );
        let oauth = "access_token=gho_abc&scope=repo&token_type=bearer";
        assert_eq!(
            mask_preview(Some("application/x-www-form-urlencoded"), oauth),
            "access_token=<masked>&scope=repo&token_type=bearer"
        );
        let soap = "<Login><Password>p</Password></Login>";
        for ct in [Some("text/xml"), Some("application/soap+xml"), None] {
            assert_eq!(
                mask_preview(ct, soap),
                "<Login><Password><masked></Password></Login>",
                "{ct:?}"
            );
        }
        assert_eq!(
            mask_preview(Some("application/graphql"), r#"{ login(password: "g") }"#),
            r#"{ login(password: "<masked>") }"#
        );
        // HTML is not markup to mask: an input named password has no value of its own.
        let html = r#"<input name="password"><password>x</password>"#;
        assert_eq!(mask_preview(Some("text/html"), html), html);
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
