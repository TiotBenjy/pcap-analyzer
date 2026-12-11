//! Settings kept by the server in `<data_dir>/settings.json`, so that the desktop app and the
//! dev web mode behave the same: the online checks run at startup are decided here, before any
//! page is loaded (ADR-025). Display preferences (theme, language) stay in the webview storage.
//!
//! - Safe defaults: every online setting is off until the user enables it.
//! - A missing file means the defaults; an unreadable, oversized or invalid file means the
//!   defaults too, with a warning in the logs (never its contents), and is replaced by the next
//!   change. The fields of a valid JSON object are read one by one: a malformed online setting
//!   (not a boolean) keeps its default without touching the other one, and a malformed dismissed
//!   notice (wrong type, missing field, invalid id or key) is dropped alone and never resets the
//!   online settings.
//! - Writes are atomic: temporary file of a unique name created exclusively (never an existing
//!   file, never through a link), `fsync`, rename. The file is only written by the routes below,
//!   one change at a time.
//!
//! Routes: `GET /settings`, `PUT /settings` (fields omitted are left unchanged) and
//! `PUT /settings/notices/{id}` (notice dismissed until its key changes; the least recently
//! dismissed is forgotten past [`MAX_DISMISSED`]). Refused in read-only
//! mode like every mutating route.

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{Path as UrlPath, State};
use axum::routing::{get, put};
use axum::{Json, Router};
use netsift_api_core::extract::ApiJson;
use netsift_api_core::{ApiError, blocking};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::OnlineState;

/// Name of the settings file in the data directory.
pub(crate) const FILE_NAME: &str = "settings.json";
/// Larger files are not read (the real file is well under 1 KiB).
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// Dismissed notices kept at most: past it, the least recently dismissed is forgotten.
pub(crate) const MAX_DISMISSED: usize = 32;
const MAX_ID_LEN: usize = 64;
const MAX_KEY_LEN: usize = 64;

/// Settings of the server (`GET /settings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct Settings {
    pub online: OnlineSettings,
    /// Notices hidden by the user, least recently dismissed first, one entry per notice id.
    pub dismissed_notices: Vec<DismissedNotice>,
}

/// A notice hidden until its key changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DismissedNotice {
    /// Id of the notice (`NoticeProvider.id` in the UI).
    pub id: String,
    /// Key it was hidden for, for example the month of a database or a version number. The
    /// notice shows again once its key changes.
    pub key: String,
}

/// Network requests made at startup, each off until the user enables it (ADR-025).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct OnlineSettings {
    /// Ask DB-IP whether a newer country database is published.
    pub geoip_check: bool,
    /// Ask GitHub whether a newer release of NetSift is published.
    pub update_check: bool,
}

/// Body of `PUT /settings`: fields omitted are left unchanged.
#[derive(Debug, Clone, Default, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct SettingsUpdate {
    #[serde(default)]
    #[ts(optional)]
    pub online: Option<OnlineSettingsUpdate>,
}

/// Online settings to change; fields omitted are left unchanged.
#[derive(Debug, Clone, Copy, Default, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct OnlineSettingsUpdate {
    #[serde(default)]
    #[ts(optional)]
    pub geoip_check: Option<bool>,
    #[serde(default)]
    #[ts(optional)]
    pub update_check: Option<bool>,
}

/// Body of `PUT /settings/notices/{id}`.
#[derive(Debug, Clone, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct NoticeDismissal {
    /// Key the notice is hidden for: 1 to 64 characters among letters, digits and `.` `_` `-`
    /// `+` `:`.
    pub key: String,
}

pub(crate) fn routes() -> Router<Arc<OnlineState>> {
    Router::new()
        .route("/settings", get(get_settings).put(put_settings))
        .route("/settings/notices/{id}", put(dismiss_notice))
}

/// Settings loaded at startup and changed through the routes.
pub(crate) struct SettingsStore {
    path: PathBuf,
    current: Mutex<Settings>,
}

impl SettingsStore {
    /// Reads `<data_dir>/settings.json` (blocking, small file). Never fails: defaults instead.
    pub(crate) fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(FILE_NAME);
        let current = read_file(&path);
        Self {
            path,
            current: Mutex::new(current),
        }
    }

    /// Current settings.
    pub(crate) fn get(&self) -> Settings {
        lock(&self.current).clone()
    }

    /// Applies `change`, writes the file, then makes the result current (blocking). A failed
    /// write leaves both the file and the current settings unchanged.
    fn update(
        &self,
        change: impl FnOnce(&mut Settings) -> Result<(), ApiError>,
    ) -> Result<Settings, ApiError> {
        let mut current = lock(&self.current);
        let mut next = current.clone();
        change(&mut next)?;
        if next != *current {
            write_file(&self.path, &next).map_err(|e| {
                tracing::error!("cannot write the settings: {e}");
                ApiError::Internal
            })?;
            *current = next;
        }
        Ok(current.clone())
    }
}

impl SettingsStore {
    /// Hides the notice `id` until its key differs from `key` (blocking). `id` and `key` must be
    /// valid (checked by the route; constants of the server otherwise).
    pub(crate) fn dismiss(&self, id: String, key: String) -> Result<Settings, ApiError> {
        self.update(|settings| {
            let list = &mut settings.dismissed_notices;
            list.retain(|n| n.id != id);
            list.push(DismissedNotice { id, key });
            // Least recently dismissed first: forget the oldest ones.
            let excess = list.len().saturating_sub(MAX_DISMISSED);
            list.drain(..excess);
            Ok(())
        })
    }
}

/// `GET /settings`.
async fn get_settings(State(state): State<Arc<OnlineState>>) -> Json<Settings> {
    Json(state.settings.get())
}

/// `PUT /settings`: changes the fields present in the body.
async fn put_settings(
    State(state): State<Arc<OnlineState>>,
    ApiJson(update): ApiJson<SettingsUpdate>,
) -> Result<Json<Settings>, ApiError> {
    let settings = blocking(&state, move |s| {
        s.settings.update(|settings| {
            if let Some(online) = update.online {
                if let Some(v) = online.geoip_check {
                    settings.online.geoip_check = v;
                }
                if let Some(v) = online.update_check {
                    settings.online.update_check = v;
                }
            }
            Ok(())
        })
    })
    .await?;
    tracing::info!(online = ?settings.online, "settings changed");
    Ok(Json(settings))
}

/// `PUT /settings/notices/{id}`: hides the notice `id` until its key differs from `key`.
async fn dismiss_notice(
    State(state): State<Arc<OnlineState>>,
    UrlPath(id): UrlPath<String>,
    ApiJson(body): ApiJson<NoticeDismissal>,
) -> Result<Json<Settings>, ApiError> {
    if !valid_id(&id) {
        return Err(ApiError::BadRequest("invalid notice id".to_owned()));
    }
    if !valid_key(&body.key) {
        return Err(ApiError::BadRequest("invalid notice key".to_owned()));
    }
    let settings = blocking(&state, move |s| s.settings.dismiss(id, body.key)).await?;
    Ok(Json(settings))
}

/// Notice ids: lowercase letters, digits and `-` `_` `.`, starting with a letter or a digit.
fn valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    id.len() <= MAX_ID_LEN
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c))
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+:".contains(c))
}

/// Settings of the file, or the defaults (with a warning unless the file is missing).
fn read_file(path: &Path) -> Settings {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Settings::default(),
        Err(e) => {
            tracing::warn!("cannot read the settings, defaults used: {e}");
            return Settings::default();
        }
    };
    let mut bytes = Vec::new();
    if let Err(e) = file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes) {
        tracing::warn!("cannot read the settings, defaults used: {e}");
        return Settings::default();
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        tracing::warn!("settings file too large, defaults used");
        return Settings::default();
    }
    match serde_json::from_slice::<FileSettings>(&bytes) {
        Ok(file) => sanitize(file.into_settings()),
        Err(e) => {
            // Position only: the message of serde_json may quote the contents.
            tracing::warn!(
                line = e.line(),
                column = e.column(),
                "invalid settings file, defaults used"
            );
            Settings::default()
        }
    }
}

/// Settings as read from the file: every field is read on its own (each online setting, each
/// dismissed notice), so that a malformed one only loses itself.
#[derive(Deserialize, Default)]
#[serde(default)]
struct FileSettings {
    online: serde_json::Value,
    dismissed_notices: serde_json::Value,
}

/// The online settings of the file, field by field: a field that is not a boolean keeps its
/// default (off), with a warning; a section that is not an object counts as absent.
fn read_online(value: &serde_json::Value) -> OnlineSettings {
    let mut online = OnlineSettings::default();
    let map = match value {
        serde_json::Value::Object(map) => map,
        serde_json::Value::Null => return online,
        _ => {
            tracing::warn!("malformed online settings, defaults used");
            return online;
        }
    };
    let mut dropped = 0_usize;
    for (key, slot) in [
        ("geoip_check", &mut online.geoip_check),
        ("update_check", &mut online.update_check),
    ] {
        match map.get(key) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Bool(v)) => *slot = *v,
            Some(_) => dropped += 1,
        }
    }
    if dropped > 0 {
        tracing::warn!(dropped, "malformed online settings left to their default");
    }
    online
}

impl FileSettings {
    /// The settings with the well-formed fields: online settings one by one, dismissed notices
    /// one by one (a list that is not an array counts as empty), with a warning for the others.
    fn into_settings(self) -> Settings {
        let (entries, mut dropped) = match self.dismissed_notices {
            serde_json::Value::Array(entries) => (entries, 0_usize),
            serde_json::Value::Null => (Vec::new(), 0),
            _ => (Vec::new(), 1),
        };
        let total = entries.len();
        let dismissed_notices: Vec<DismissedNotice> = entries
            .into_iter()
            .filter_map(|entry| serde_json::from_value(entry).ok())
            .collect();
        dropped += total - dismissed_notices.len();
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "malformed dismissed notices dropped from the settings"
            );
        }
        Settings {
            online: read_online(&self.online),
            dismissed_notices,
        }
    }
}

/// Drops the invalid dismissed notices, the repeated ids (the last one wins) and the oldest
/// ones beyond [`MAX_DISMISSED`].
fn sanitize(mut settings: Settings) -> Settings {
    let before = settings.dismissed_notices.len();
    let mut seen = HashSet::new();
    let mut kept: Vec<DismissedNotice> = std::mem::take(&mut settings.dismissed_notices)
        .into_iter()
        .rev()
        .filter(|n| valid_id(&n.id) && valid_key(&n.key) && seen.insert(n.id.clone()))
        .take(MAX_DISMISSED)
        .collect();
    kept.reverse();
    settings.dismissed_notices = kept;
    let dropped = before - settings.dismissed_notices.len();
    if dropped > 0 {
        tracing::warn!(
            dropped,
            "invalid dismissed notices dropped from the settings"
        );
    }
    settings
}

/// Writes started by this process, for unique temporary names.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// `settings.json.<pid>-<n>.tmp` in `dir`, unique within this process.
fn temp_path(dir: &Path) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{FILE_NAME}.{}-{n}.tmp", std::process::id()))
}

/// Writes `settings` to `path` atomically: temporary file next to it, created exclusively
/// (`O_CREAT | O_EXCL`: never an existing file, never through a symbolic link), `fsync`,
/// rename. Only a temporary file created here is ever removed.
fn write_file(path: &Path, settings: &Settings) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut bytes = serde_json::to_vec_pretty(settings).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    let temp = temp_path(dir);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
