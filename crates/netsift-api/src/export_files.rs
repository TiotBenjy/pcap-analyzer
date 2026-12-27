//! Files of the exports folder (ADR-047): Save PCAP exports and reports written by the jobs of
//! `exports` and `reports`, and images of the Network graph (`graph_images`, ADR-068), listed,
//! downloaded and deleted from the UI.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/export-files` | [`ExportFileList`], newest first |
//! | GET | `/export-files/{name}` | the file, attachment, streamed |
//! | DELETE | `/export-files/{name}` | 204 |
//!
//! Only the files NetSift names itself are seen: a name `netsift-` then `[a-z0-9-]`, extension
//! `.pcapng`, `.html`, `.pdf`, `.png` or `.svg`, at most [`MAX_NAME_LEN`] bytes (no separator, no `..`, nothing
//! the client chooses can reach another folder), a regular file directly in `<data_dir>/exports/`
//! (a link is never followed: neither listed nor opened nor removed). Other files of the folder are
//! left alone. A file that a running job is writing cannot be deleted (409). Deleting is refused by
//! a read-only server, like every mutation.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::{ApiError, blocking};
use serde::Serialize;
use ts_rs::TS;

use crate::ServerState;
use crate::exports::{attachment, exports_dir, stream};

/// Longest file name accepted (the server's names are about 50 bytes).
pub(crate) const MAX_NAME_LEN: usize = 128;
/// Files listed at most, newest first.
pub(crate) const MAX_LISTED: usize = 1000;
/// Folder entries read at most by a listing (a folder filled by something else stays bounded).
const MAX_SCANNED: usize = 100_000;
/// Start of every name the server gives.
const PREFIX: &str = "netsift-";

pub(crate) fn routes() -> Router<Arc<ServerState>> {
    Router::new()
        .route("/export-files", get(list))
        .route("/export-files/{name}", get(download).delete(remove))
}

/// What a file of the exports folder holds, from its extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
#[serde(rename_all = "snake_case")]
pub enum ExportFileKind {
    /// Save PCAP export (`.pcapng`).
    Pcap,
    /// HTML report.
    ReportHtml,
    /// PDF report.
    ReportPdf,
    /// PNG image of the Network graph.
    GraphPng,
    /// SVG image of the Network graph.
    GraphSvg,
}

/// A file of the exports folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct ExportFile {
    /// File name (no folder).
    pub name: String,
    pub kind: ExportFileKind,
    /// Size in bytes.
    pub size: u64,
    /// Last modification, microseconds since the epoch (unknown on some file systems).
    pub modified_at_us: Option<i64>,
}

/// `GET /export-files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct ExportFileList {
    /// Absolute path of the exports folder (desktop: opened with the opener plugin).
    pub folder: String,
    /// Newest first, at most 1000.
    pub files: Vec<ExportFile>,
    /// Files of the folder that NetSift lists, `files` included.
    pub total: u64,
}

/// Kind of a file name the server could have given; `None` for any other name.
pub(crate) fn kind_of(name: &str) -> Option<ExportFileKind> {
    if name.len() > MAX_NAME_LEN {
        return None;
    }
    let (stem, ext) = name.rsplit_once('.')?;
    let kind = match ext {
        "pcapng" => ExportFileKind::Pcap,
        "html" => ExportFileKind::ReportHtml,
        "pdf" => ExportFileKind::ReportPdf,
        "png" => ExportFileKind::GraphPng,
        "svg" => ExportFileKind::GraphSvg,
        _ => return None,
    };
    let rest = stem.strip_prefix(PREFIX)?;
    let valid = !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    valid.then_some(kind)
}

/// Path of a file of the folder, checked: valid name, regular file (not followed if a link).
fn checked_path(dir: &Path, name: &str) -> Result<PathBuf, ApiError> {
    if kind_of(name).is_none() {
        return Err(ApiError::BadRequest("invalid export file name".to_owned()));
    }
    let path = dir.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_file() => Ok(path),
        Ok(_) => Err(ApiError::NotFound),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(ApiError::NotFound),
        Err(e) => {
            tracing::warn!("cannot read an export file: {e}");
            Err(ApiError::NotFound)
        }
    }
}

fn micros(time: std::time::SystemTime) -> Option<i64> {
    let d = time.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(d.as_micros()).ok()
}

/// Files of `dir` that the server could have written, newest first (then by name).
pub(crate) fn scan(dir: &Path) -> (Vec<ExportFile>, u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (Vec::new(), 0);
    };
    let mut files: Vec<ExportFile> = entries
        .take(MAX_SCANNED)
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let kind = kind_of(&name)?;
            // `DirEntry::file_type` does not follow links.
            if !entry.file_type().ok()?.is_file() {
                return None;
            }
            let meta = entry.metadata().ok()?;
            Some(ExportFile {
                name,
                kind,
                size: meta.len(),
                modified_at_us: meta.modified().ok().and_then(micros),
            })
        })
        .collect();
    files.sort_by(|a, b| {
        b.modified_at_us
            .cmp(&a.modified_at_us)
            .then_with(|| a.name.cmp(&b.name))
    });
    let total = u64::try_from(files.len()).unwrap_or(u64::MAX);
    files.truncate(MAX_LISTED);
    (files, total)
}

async fn list(State(state): State<Arc<ServerState>>) -> Result<Json<ExportFileList>, ApiError> {
    blocking(&state, |s| {
        let dir = exports_dir(s);
        let (files, total) = scan(&dir);
        Ok(Json(ExportFileList {
            folder: dir.to_string_lossy().into_owned(),
            files,
            total,
        }))
    })
    .await
}

/// The file as an attachment (web mode: files of earlier runs, whose jobs are gone).
async fn download(
    State(state): State<Arc<ServerState>>,
    UrlPath(name): UrlPath<String>,
) -> Result<Response, ApiError> {
    let checked = name.clone();
    let (file, len) = blocking(&state, move |s| open_checked(&exports_dir(s), &checked)).await?;
    Ok(attachment(
        stream(tokio::fs::File::from_std(file)),
        len,
        &name,
    ))
}

/// Opens a file of the folder for reading, and checks that the file opened is the regular file
/// that was checked (a link put in its place meanwhile is refused, Unix).
fn open_checked(dir: &Path, name: &str) -> Result<(std::fs::File, u64), ApiError> {
    let path = checked_path(dir, name)?;
    let checked = std::fs::symlink_metadata(&path).map_err(|_| ApiError::NotFound)?;
    let file = open_no_follow(&path).map_err(|_| ApiError::NotFound)?;
    let opened = file.metadata().map_err(|_| ApiError::NotFound)?;
    if !opened.is_file() || !same_file(&checked, &opened) {
        return Err(ApiError::NotFound);
    }
    Ok((file, opened.len()))
}

/// Opens a file for reading. On Unix a link put in its place is told apart by `same_file`; on
/// Windows the link itself is opened (`FILE_FLAG_OPEN_REPARSE_POINT`), which is not a regular file.
#[cfg(not(windows))]
fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    /// `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h): open a reparse point, not its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Without inode numbers in stable `std`: the file opened without following a reparse point is a
/// regular file, as the one checked (`open_no_follow`).
#[cfg(not(unix))]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.file_type().is_file() && b.file_type().is_file() && a.len() == b.len()
}

/// Deletes a file of the folder, unless a running job is writing it.
async fn remove(
    State(state): State<Arc<ServerState>>,
    UrlPath(name): UrlPath<String>,
) -> Result<StatusCode, ApiError> {
    if state.config.read_only {
        return Err(ApiError::ReadOnly);
    }
    if kind_of(&name).is_none() {
        return Err(ApiError::BadRequest("invalid export file name".to_owned()));
    }
    let busy = state.exports.running_files().contains(&name)
        || state.reports.running_files().contains(&name);
    if busy {
        return Err(ApiError::Feature {
            status: StatusCode::CONFLICT,
            kind: "export-file-busy",
            title: "The file is being written",
        });
    }
    blocking(&state, move |s| {
        let path = checked_path(&exports_dir(s), &name)?;
        // `remove_file` on a link would remove the link itself; `checked_path` already
        // refused one.
        match std::fs::remove_file(&path) {
            Ok(()) => {
                tracing::info!(file = %name, "export file deleted");
                Ok(StatusCode::NO_CONTENT)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Err(ApiError::NotFound),
            // Windows: the file is open in another application.
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                tracing::warn!("cannot delete an export file: {e}");
                Err(ApiError::Feature {
                    status: StatusCode::CONFLICT,
                    kind: "export-file-locked",
                    title: "The file cannot be deleted",
                })
            }
            Err(e) => {
                tracing::error!("cannot delete an export file: {e}");
                Err(ApiError::Internal)
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests;
