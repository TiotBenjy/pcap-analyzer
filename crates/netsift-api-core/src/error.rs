//! `application/problem+json` errors (RFC 9457).

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

/// API error rendered as a problem document. Messages are short and never contain secrets.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("authentication required")]
    Unauthorized,
    #[error("resource not found")]
    NotFound,
    #[error("method not allowed")]
    MethodNotAllowed,
    #[error("server is read-only")]
    ReadOnly,
    #[error("forbidden: {0}")]
    Forbidden(&'static str),
    #[error("invalid request: {0}")]
    BadRequest(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("too many imports running")]
    TooManyImports,
    #[error("session created by a newer version")]
    SessionTooNew,
    #[error("session upgrade failed")]
    SessionUpgradeFailed,
    #[error("session upgrade needed")]
    SessionUpgradeNeeded,
    #[error("session busy")]
    SessionBusy,
    #[error("GeoIP download failed")]
    GeoipDownloadFailed,
    #[error("invalid GeoIP database")]
    GeoipInvalid,
    #[error("GeoIP database too large")]
    GeoipTooLarge,
    #[error("GeoIP update already running")]
    GeoipUpdateRunning,
    #[error("too many exports running")]
    TooManyExports,
    /// Detail: the file name of the chunk (never its full path).
    #[error("export source missing: {0}")]
    ExportSourceMissing(String),
    #[error("export source modified: {0}")]
    ExportSourceModified(String),
    /// Append of chunks refused before the session is touched (ADR-040): problem type
    /// `urn:netsift:problem:append-<code>`; detail: the file name concerned, when one is.
    #[error("append refused: {code}")]
    AppendRefused {
        code: &'static str,
        detail: Option<String>,
    },
    /// Re-analysis refused (ADR-069): problem type `urn:netsift:problem:reanalyze-<code>`
    /// (`not-finished`, `busy`, `watching`, `no-chunk`).
    #[error("re-analysis refused: {code}")]
    ReanalyzeRefused { code: &'static str },
    /// Re-analysis refused because chunks of the session are missing or modified (ADR-069):
    /// problem type `urn:netsift:problem:reanalyze-sources`, with the members `chunks` (the first
    /// ones) and `total`.
    #[error("re-analysis refused: {total} source file(s) missing or modified")]
    ReanalyzeSources {
        chunks: Vec<crate::contract::ReanalyzeSource>,
        total: u32,
    },
    /// Problem of an online feature (ADR-025), without a variant of its own: problem type
    /// `urn:netsift:problem:<kind>`, fixed title. See `OutboundError::into_problem`.
    #[error("{title}")]
    Feature {
        status: StatusCode,
        kind: &'static str,
        title: &'static str,
    },
    #[error("internal error")]
    Internal,
}

#[derive(Serialize)]
struct Problem<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    title: &'a str,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    /// `reanalyze-sources`: the chunks missing or modified, and their total.
    #[serde(skip_serializing_if = "Option::is_none")]
    chunks: Option<&'a [crate::contract::ReanalyzeSource]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<u32>,
}

impl ApiError {
    fn parts(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Authentication required",
            ),
            Self::NotFound => (StatusCode::NOT_FOUND, "not-found", "Resource not found"),
            Self::MethodNotAllowed => (
                StatusCode::METHOD_NOT_ALLOWED,
                "method-not-allowed",
                "Method not allowed",
            ),
            Self::ReadOnly => (StatusCode::FORBIDDEN, "read-only", "Server is read-only"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden", "Forbidden"),
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad-request", "Invalid request"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "conflict", "Conflict"),
            Self::TooManyImports => (
                StatusCode::CONFLICT,
                "too-many-imports",
                "Too many imports running; wait for one to end",
            ),
            Self::SessionTooNew => (
                StatusCode::CONFLICT,
                "session-too-new",
                "The session was created by a newer version of NetSift",
            ),
            Self::SessionUpgradeFailed => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "session-upgrade-failed",
                "The session could not be upgraded to this version of NetSift",
            ),
            Self::SessionUpgradeNeeded => (
                StatusCode::CONFLICT,
                "session-upgrade-needed",
                "The session must be upgraded to this version of NetSift, which a read-only server does not do",
            ),
            Self::SessionBusy => (
                StatusCode::SERVICE_UNAVAILABLE,
                "session-busy",
                "The session is being upgraded by another request; try again",
            ),
            Self::GeoipDownloadFailed => (
                StatusCode::BAD_GATEWAY,
                "geoip-download-failed",
                "The GeoIP database could not be downloaded",
            ),
            Self::GeoipInvalid => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "geoip-invalid",
                "The file is not a usable country database",
            ),
            Self::GeoipTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "geoip-too-large",
                "The GeoIP database is larger than allowed",
            ),
            Self::GeoipUpdateRunning => (
                StatusCode::CONFLICT,
                "geoip-update-running",
                "A GeoIP update is already running",
            ),
            Self::TooManyExports => (
                StatusCode::CONFLICT,
                "too-many-exports",
                "Too many exports running; wait for one to end",
            ),
            Self::ExportSourceMissing(_) => (
                StatusCode::CONFLICT,
                "export-source-missing",
                "A capture file of the session is missing or unreadable",
            ),
            Self::ExportSourceModified(_) => (
                StatusCode::CONFLICT,
                "export-source-modified",
                "A capture file of the session changed since the import",
            ),
            Self::AppendRefused { code, .. } => append_parts(code),
            Self::ReanalyzeRefused { code } => reanalyze_parts(code),
            Self::ReanalyzeSources { .. } => (
                StatusCode::CONFLICT,
                "reanalyze-sources",
                "Capture files of the session are missing or changed since they were read",
            ),
            Self::Feature {
                status,
                kind,
                title,
            } => (*status, kind, title),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "Internal error",
            ),
        }
    }
}

/// Status, kind and title of a refused append, by refusal code (`netsift_engine::AppendRefusal`).
fn append_parts(code: &str) -> (StatusCode, &'static str, &'static str) {
    let (kind, title) = match code {
        "not-appendable" => (
            "append-not-appendable",
            "Only a ready or incomplete session takes new chunks",
        ),
        "nothing-new" => (
            "append-nothing-new",
            "Every chunk of this input is already in the session",
        ),
        "modified" => (
            "append-modified",
            "A chunk of the session changed since it was read",
        ),
        "earlier" => ("append-earlier", "A chunk starts before the session"),
        "overlap" => (
            "append-overlap",
            "A chunk starts before the end of the session",
        ),
        "linktype" => (
            "append-linktype",
            "The link types of the chunks do not match those of the session",
        ),
        _ => (
            "append-refused",
            "The chunks cannot be appended to the session",
        ),
    };
    (StatusCode::CONFLICT, kind, title)
}

/// Status, kind and title of a refused re-analysis, by refusal code.
fn reanalyze_parts(code: &str) -> (StatusCode, &'static str, &'static str) {
    let (kind, title) = match code {
        "not-finished" => (
            "reanalyze-not-finished",
            "Only a ready or incomplete session can be re-analyzed",
        ),
        "busy" => (
            "reanalyze-busy",
            "An import, an append or a re-analysis of this session is running",
        ),
        "watching" => (
            "reanalyze-watching",
            "A folder is watched for this session; stop the watch first",
        ),
        "no-chunk" => ("reanalyze-no-chunk", "The session read no capture file"),
        _ => ("reanalyze-refused", "The session cannot be re-analyzed"),
    };
    (StatusCode::CONFLICT, kind, title)
}

impl ApiError {
    /// Problem type URI (`urn:netsift:problem:<kind>`) and detail, as sent in the response.
    pub fn problem(&self) -> (String, Option<String>) {
        let (_, kind, _) = self.parts();
        let detail = match self {
            Self::BadRequest(d)
            | Self::Conflict(d)
            | Self::ExportSourceMissing(d)
            | Self::ExportSourceModified(d) => Some(d.clone()),
            Self::Forbidden(d) => Some((*d).to_owned()),
            Self::AppendRefused { detail, .. } => detail.clone(),
            _ => None,
        };
        (format!("urn:netsift:problem:{kind}"), detail)
    }

    /// Title of the problem (fixed text of its type).
    pub fn title(&self) -> &'static str {
        self.parts().2
    }

    /// HTTP status of the problem.
    pub fn status(&self) -> u16 {
        self.parts().0.as_u16()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, _, title) = self.parts();
        let (kind, detail) = self.problem();
        let (chunks, total) = match &self {
            Self::ReanalyzeSources { chunks, total } => (Some(chunks.as_slice()), Some(*total)),
            _ => (None, None),
        };
        let body = Problem {
            kind: &kind,
            title,
            status: status.as_u16(),
            detail,
            chunks,
            total,
        };
        let mut res = (status, Json(body)).into_response();
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/problem+json"),
        );
        if matches!(self, Self::SessionBusy) {
            res.headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
        }
        if matches!(self, Self::Unauthorized) {
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer"),
            );
        }
        res
    }
}

impl From<netsift_store_core::StoreError> for ApiError {
    fn from(e: netsift_store_core::StoreError) -> Self {
        let (error, log) = Self::of_store(e);
        if let Some(line) = log {
            tracing::error!("{line}");
        }
        error
    }
}

impl ApiError {
    /// The API error of a store error, and, for a failure of the server, the line to log (store
    /// errors carry paths and SQL details: logged, never returned). `From` logs it at once; a
    /// caller that meets the same error again and again (the sessions list) logs it its own way.
    pub fn of_store(e: netsift_store_core::StoreError) -> (Self, Option<String>) {
        use netsift_store_core::StoreError as E;
        let error = match e {
            E::SessionNotFound(_) | E::InvalidSessionId | E::SessionFilesMissing { .. } => {
                Self::NotFound
            }
            E::InvalidCursor => Self::BadRequest("invalid pagination cursor".to_owned()),
            E::InvalidValue { field, reason } => Self::BadRequest(format!("{field}: {reason}")),
            E::SchemaTooNew { .. } => Self::SessionTooNew,
            // Only reachable for sessions that are not upgraded on opening (importing, failed).
            E::SchemaOutdated { .. } => Self::Conflict(
                "the session was created by an older version and is not upgraded in this state"
                    .to_owned(),
            ),
            E::UpgradeNeeded => Self::SessionUpgradeNeeded,
            E::SessionBusy => Self::SessionBusy,
            // The client is gone (time range build abandoned): nobody reads the answer.
            E::Cancelled => Self::Conflict("the request was cancelled".to_owned()),
            E::UpgradeFailed(source) => {
                return (
                    Self::SessionUpgradeFailed,
                    Some(format!("session upgrade failed: {source}")),
                );
            }
            other => return (Self::Internal, Some(format!("store error: {other}"))),
        };
        (error, None)
    }
}

pub async fn not_found() -> ApiError {
    ApiError::NotFound
}

pub async fn method_not_allowed() -> ApiError {
    ApiError::MethodNotAllowed
}
