//! Quit decision (window close, Cmd+Q), raising the window for a second launch, the wait of a
//! launch for a previous instance still stopping, and the texts of the native dialogs (startup
//! failure, damaged catalog, quit during an import). Kept free of Tauri types so the logic is
//! tested without a window.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, SystemTime};

/// Language of the native dialogs. The UI reports its own (`set_ui_language`); before that,
/// the locale of the environment decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    En,
    Fr,
}

impl Language {
    /// `"en"` / `"fr"` (the UI languages), else `None`.
    pub fn parse(code: &str) -> Option<Self> {
        match code {
            "en" => Some(Self::En),
            "fr" => Some(Self::Fr),
            _ => None,
        }
    }

    /// From POSIX locale variables, in priority order (`LC_ALL`, `LC_MESSAGES`, `LANG`): the
    /// first non-empty one decides. English when none is set (Windows) or not French.
    pub fn from_locale_vars(vars: &[Option<String>]) -> Self {
        let first = vars.iter().flatten().find(|v| !v.is_empty());
        match first {
            Some(v) if v.to_ascii_lowercase().starts_with("fr") => Self::Fr,
            _ => Self::En,
        }
    }

    pub fn from_env() -> Self {
        Self::from_locale_vars(&[
            std::env::var("LC_ALL").ok(),
            std::env::var("LC_MESSAGES").ok(),
            std::env::var("LANG").ok(),
        ])
    }
}

/// Current dialog language, shared between the IPC thread and the event loop.
#[derive(Debug)]
pub struct LanguageCell(AtomicU8);

impl LanguageCell {
    pub fn new(lang: Language) -> Self {
        Self(AtomicU8::new(lang as u8))
    }

    pub fn get(&self) -> Language {
        if self.0.load(Ordering::Relaxed) == Language::Fr as u8 {
            Language::Fr
        } else {
            Language::En
        }
    }

    pub fn set(&self, lang: Language) {
        self.0.store(lang as u8, Ordering::Relaxed);
    }
}

/// Texts of the native dialogs.
#[derive(Debug)]
pub struct Texts {
    pub startup_title: &'static str,
    pub startup_intro: &'static str,
    pub repair_title: &'static str,
    pub repair_body: &'static str,
    pub repair_rebuild: &'static str,
    pub repair_quit: &'static str,
    pub close_title: &'static str,
    pub close_body: &'static str,
    pub close_quit: &'static str,
    pub close_keep: &'static str,
}

const EN: Texts = Texts {
    startup_title: "NetSift cannot start",
    startup_intro: "The local analysis service could not be started.",
    repair_title: "Session list damaged",
    repair_body: "The list of sessions (catalog.db) cannot be read. NetSift can keep it aside under another name and rebuild the list from the session folders. No session is deleted; sessions you renamed get back their default name.",
    repair_rebuild: "Rebuild the list",
    repair_quit: "Quit",
    close_title: "Work in progress",
    close_body: "An import, a re-analysis, a folder watch, a PCAP export or a report is running. If you quit now, it stops: an interrupted import keeps its session as incomplete, a re-analysis leaves its session unchanged, a folder watch is not restarted at the next launch, and an export or a report is cancelled without leaving a file.",
    close_quit: "Quit",
    close_keep: "Keep running",
};

const FR: Texts = Texts {
    startup_title: "NetSift ne peut pas démarrer",
    startup_intro: "Le service d'analyse local n'a pas pu démarrer.",
    repair_title: "Liste des sessions endommagée",
    repair_body: "La liste des sessions (catalog.db) est illisible. NetSift peut la mettre de côté sous un autre nom et reconstruire la liste à partir des dossiers des sessions. Aucune session n'est supprimée ; les sessions renommées reprennent leur nom par défaut.",
    repair_rebuild: "Reconstruire la liste",
    repair_quit: "Quitter",
    close_title: "Travail en cours",
    close_body: "Un import, une réanalyse, une surveillance de dossier, un export PCAP ou un rapport est en cours. Si vous quittez maintenant, il s'arrête : un import interrompu laisse sa session incomplète, une réanalyse laisse sa session inchangée, une surveillance n'est pas relancée au prochain démarrage, et un export ou un rapport est annulé sans laisser de fichier.",
    close_quit: "Quitter",
    close_keep: "Continuer",
};

pub fn texts(lang: Language) -> &'static Texts {
    match lang {
        Language::En => &EN,
        Language::Fr => &FR,
    }
}

/// Body of the startup failure dialog: the intro, then the error chain.
pub fn startup_message(lang: Language, error: &anyhow::Error) -> String {
    format!("{}\n\n{error:#}", texts(lang).startup_intro)
}

/// What to do with a quit request: closing the window or an application exit request
/// (Cmd+Q on macOS, which bypasses the window close event).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseDecision {
    /// Let the application quit (nothing running, or the user already confirmed).
    Close,
    /// Prevent it and ask for confirmation.
    Ask,
    /// Prevent it: a confirmation dialog is already open.
    Wait,
}

/// Quit confirmation state, shared by the window close and the exit request paths.
#[derive(Debug, Default)]
pub struct CloseGate {
    confirmed: AtomicBool,
    asking: AtomicBool,
}

impl CloseGate {
    /// `running`: imports, folder watches, exports and reports running now.
    pub fn request(&self, running: usize) -> CloseDecision {
        if running == 0 || self.confirmed.load(Ordering::Acquire) {
            return CloseDecision::Close;
        }
        if self.asking.swap(true, Ordering::AcqRel) {
            CloseDecision::Wait
        } else {
            CloseDecision::Ask
        }
    }

    /// Answer of the confirmation dialog.
    pub fn answer(&self, quit: bool) {
        if quit {
            self.confirmed.store(true, Ordering::Release);
        }
        self.asking.store(false, Ordering::Release);
    }
}

/// File of the data folder that says an instance is stopping (its API may run for up to
/// `STOP_LIMIT`): written, empty, as soon as the instance is to quit, removed once the API stopped.
pub const STOPPING_MARKER: &str = "desktop-stopping";

/// Marks the data folder as used by an instance that is stopping (best effort; again when
/// already marked: the age of the mark is that of the last request).
pub fn mark_stopping(data_dir: &Path) {
    let _ = std::fs::write(data_dir.join(STOPPING_MARKER), b"");
}

/// Removes the mark of [`mark_stopping`].
pub fn unmark_stopping(data_dir: &Path) {
    let _ = std::fs::remove_file(data_dir.join(STOPPING_MARKER));
}

/// What [`wait_for_previous_exit`] saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviousExit {
    /// No instance stopping.
    None,
    /// An instance was stopping; it ended within the wait.
    Ended,
    /// The mark is older than `stale`: left by an instance that did not end cleanly (removed).
    Stale,
    /// Still stopping after `limit`.
    TimedOut,
}

/// A second launch while the first instance stops its API (up to `STOP_LIMIT`) would find it
/// running, bring a window that no longer exists to the front and quit, showing nothing: it waits
/// for the end of the previous instance first, at most `limit`, checking every `poll`. A mark
/// older than `stale` is ignored and removed.
pub fn wait_for_previous_exit(
    data_dir: &Path,
    limit: Duration,
    stale: Duration,
    poll: Duration,
) -> PreviousExit {
    let marker = data_dir.join(STOPPING_MARKER);
    let age = |m: &Path| {
        std::fs::metadata(m).ok().map(|meta| {
            meta.modified()
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
        })
    };
    match age(&marker) {
        None => return PreviousExit::None,
        Some(Some(age)) if age >= stale => {
            let _ = std::fs::remove_file(&marker);
            return PreviousExit::Stale;
        }
        Some(_) => {}
    }
    let start = std::time::Instant::now();
    while start.elapsed() < limit {
        std::thread::sleep(poll);
        if age(&marker).is_none() {
            return PreviousExit::Ended;
        }
    }
    PreviousExit::TimedOut
}

/// The window operations used to bring the running instance to the front.
pub trait Foreground {
    type Error: std::fmt::Display;
    fn unminimize(&self) -> Result<(), Self::Error>;
    fn show(&self) -> Result<(), Self::Error>;
    fn set_focus(&self) -> Result<(), Self::Error>;
}

/// A second launch brings the window of the running instance to the front: restore it if
/// minimized, show it if hidden, then focus it. Each step is attempted even if a previous one
/// failed (a window manager may refuse the focus but still restore the window).
pub fn bring_to_front<W: Foreground>(window: &W) {
    let results = [
        ("unminimize", window.unminimize()),
        ("show", window.show()),
        ("focus", window.set_focus()),
    ];
    for (step, result) in results {
        if let Err(e) = result {
            tracing::warn!(step, error = %e, "cannot bring the window to the front");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::unnecessary_wraps)] // shorthand for the `Option` arguments below
    fn s(v: &str) -> Option<String> {
        Some(v.to_owned())
    }

    #[test]
    fn language_from_locale_variables() {
        assert_eq!(
            Language::from_locale_vars(&[None, None, None]),
            Language::En
        );
        assert_eq!(
            Language::from_locale_vars(&[None, None, s("fr_FR.UTF-8")]),
            Language::Fr
        );
        assert_eq!(
            Language::from_locale_vars(&[s("C"), None, s("fr_FR.UTF-8")]),
            Language::En
        );
        assert_eq!(
            Language::from_locale_vars(&[s(""), s("fr_CA"), s("en_US")]),
            Language::Fr
        );
        assert_eq!(
            Language::from_locale_vars(&[None, None, s("de_DE")]),
            Language::En
        );
        assert_eq!(Language::parse("fr"), Some(Language::Fr));
        assert_eq!(Language::parse("en"), Some(Language::En));
        assert_eq!(Language::parse("de"), None);
        assert_eq!(Language::parse("FR"), None);
    }

    #[test]
    fn language_cell_round_trips() {
        let cell = LanguageCell::new(Language::En);
        assert_eq!(cell.get(), Language::En);
        cell.set(Language::Fr);
        assert_eq!(cell.get(), Language::Fr);
    }

    #[test]
    fn texts_exist_in_both_languages() {
        for lang in [Language::En, Language::Fr] {
            let t = texts(lang);
            for text in [
                t.startup_title,
                t.startup_intro,
                t.repair_title,
                t.repair_body,
                t.repair_rebuild,
                t.repair_quit,
                t.close_title,
                t.close_body,
                t.close_quit,
                t.close_keep,
            ] {
                assert_ne!(text.trim(), "");
            }
        }
        assert_ne!(
            texts(Language::En).close_body,
            texts(Language::Fr).close_body
        );
    }

    #[test]
    fn startup_message_carries_the_error_chain() {
        let err = anyhow::anyhow!("permission denied").context("cannot create the data folder /x");
        let message = startup_message(Language::En, &err);
        assert!(message.starts_with(texts(Language::En).startup_intro));
        assert!(
            message.contains("cannot create the data folder /x: permission denied"),
            "{message}"
        );
    }

    #[test]
    fn closing_without_import_is_immediate() {
        let gate = CloseGate::default();
        assert_eq!(gate.request(0), CloseDecision::Close);
    }

    #[test]
    fn closing_during_an_import_asks_once() {
        let gate = CloseGate::default();
        assert_eq!(gate.request(1), CloseDecision::Ask);
        // Clicking the close button again while the dialog is open.
        assert_eq!(gate.request(1), CloseDecision::Wait);
        // "Keep importing": the next request asks again.
        gate.answer(false);
        assert_eq!(gate.request(2), CloseDecision::Ask);
        // "Quit": the window closes, even if the import is still running.
        gate.answer(true);
        assert_eq!(gate.request(1), CloseDecision::Close);
    }

    #[test]
    fn window_close_and_exit_request_share_one_dialog() {
        let gate = CloseGate::default();
        // Close button: the dialog opens.
        assert_eq!(gate.request(1), CloseDecision::Ask);
        // Cmd+Q while it is open: no second dialog.
        assert_eq!(gate.request(1), CloseDecision::Wait);
        // "Quit" calls `exit(0)`, whose exit request must pass.
        gate.answer(true);
        assert_eq!(gate.request(1), CloseDecision::Close);
    }

    /// Records the calls; fails the steps listed in `failing`.
    struct FakeWindow {
        calls: std::cell::RefCell<Vec<&'static str>>,
        failing: &'static [&'static str],
    }

    impl FakeWindow {
        fn step(&self, name: &'static str) -> Result<(), String> {
            self.calls.borrow_mut().push(name);
            if self.failing.contains(&name) {
                Err(format!("{name} refused"))
            } else {
                Ok(())
            }
        }
    }

    impl Foreground for FakeWindow {
        type Error = String;
        fn unminimize(&self) -> Result<(), String> {
            self.step("unminimize")
        }
        fn show(&self) -> Result<(), String> {
            self.step("show")
        }
        fn set_focus(&self) -> Result<(), String> {
            self.step("set_focus")
        }
    }

    #[test]
    fn second_launch_restores_shows_and_focuses_the_window() {
        let window = FakeWindow {
            calls: std::cell::RefCell::default(),
            failing: &[],
        };
        bring_to_front(&window);
        assert_eq!(*window.calls.borrow(), ["unminimize", "show", "set_focus"]);
    }

    #[test]
    fn second_launch_keeps_going_after_a_refused_step() {
        let window = FakeWindow {
            calls: std::cell::RefCell::default(),
            failing: &["unminimize", "show"],
        };
        bring_to_front(&window);
        assert_eq!(*window.calls.borrow(), ["unminimize", "show", "set_focus"]);
    }

    #[test]
    fn a_launch_waits_for_a_previous_instance_that_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let (limit, stale, poll) = (
            Duration::from_secs(5),
            Duration::from_secs(60),
            Duration::from_millis(5),
        );
        assert_eq!(
            wait_for_previous_exit(tmp.path(), limit, stale, poll),
            PreviousExit::None
        );
        // The previous instance stops a little later.
        mark_stopping(tmp.path());
        let dir = tmp.path().to_path_buf();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            unmark_stopping(&dir);
        });
        assert_eq!(
            wait_for_previous_exit(tmp.path(), limit, stale, poll),
            PreviousExit::Ended
        );
        stopper.join().unwrap();
        // Never removed: the wait is bounded.
        mark_stopping(tmp.path());
        assert_eq!(
            wait_for_previous_exit(tmp.path(), Duration::from_millis(30), stale, poll),
            PreviousExit::TimedOut
        );
        // Left by an instance killed while stopping: ignored and removed.
        let marker = tmp.path().join(STOPPING_MARKER);
        std::fs::File::options()
            .write(true)
            .open(&marker)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(120))
            .unwrap();
        assert_eq!(
            wait_for_previous_exit(tmp.path(), limit, stale, poll),
            PreviousExit::Stale
        );
        assert!(!marker.exists());
    }

    #[test]
    fn import_ending_while_asking_lets_the_window_close() {
        let gate = CloseGate::default();
        assert_eq!(gate.request(1), CloseDecision::Ask);
        assert_eq!(gate.request(0), CloseDecision::Close);
    }
}
