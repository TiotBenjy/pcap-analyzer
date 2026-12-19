//! `netsift watch`: watch a folder of chunks while a capture tool writes it, and append its new
//! closed chunks to a session (P5.14, ADR-041). Without `--session`, the closed chunks of the
//! folder are first imported into a new session (the newest file is left to the watch).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Args;
use netsift_engine::watch::{
    DEFAULT_POLL, MAX_SETTLE, Watch, WatchClock, WatchObserver, WatchSettings, WatchStatus,
    folder_files,
};
use netsift_engine::{AppendReport, CancelToken, EngineError, IngestOptions, ingest_files};
use netsift_store::{Catalog, SessionId};

use crate::ingest::{human_bytes, write_report};

/// Exit code of a watch that stopped on an error (folder gone, refused chunk...).
pub const EXIT_WATCH_ERROR: u8 = 1;

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// Folder written by the capture tool (dumpcap `-b`, tcpdump `-C` / `-G`).
    pub folder: PathBuf,
    /// Data directory (catalog and sessions); created if needed.
    #[arg(long)]
    pub out: PathBuf,
    /// Session to append to (ready or incomplete); default: a new session of the closed chunks.
    #[arg(long, value_name = "SESSION")]
    pub session: Option<String>,
    /// Name of the new session (default: chunk set label).
    #[arg(long, conflicts_with = "session")]
    pub name: Option<String>,
    /// Minimal delay between two appends, in seconds (each append runs the end-of-import steps
    /// again over the whole session).
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(5..=86_400))]
    pub interval: u32,
    /// Seconds a closed file must keep the same size and modification time before it is read.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=3_600))]
    pub settle: u32,
    /// Number of flow shards (default: cores - 2, at least 1).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=256))]
    pub shards: Option<u16>,
}

impl WatchArgs {
    fn settings(&self) -> WatchSettings {
        let interval = Duration::from_secs(u64::from(self.interval));
        WatchSettings {
            interval,
            poll: DEFAULT_POLL.min(interval),
            settle: Duration::from_secs(u64::from(self.settle)).min(MAX_SETTLE),
            ..WatchSettings::default()
        }
    }

    fn options(&self) -> IngestOptions {
        IngestOptions {
            name: self.name.clone(),
            shards: self.shards.map(usize::from),
            ..IngestOptions::default()
        }
    }
}

/// One line per append on `err`.
struct Printer<'a> {
    err: &'a mut dyn Write,
    pending: usize,
}

impl WatchObserver for Printer<'_> {
    fn status(&mut self, status: &WatchStatus) {
        if status.appending {
            self.pending = status.pending;
        }
    }

    fn appended(&mut self, result: &Result<AppendReport, EngineError>) {
        // Output is best effort: a closed stderr must not stop the watch.
        let _ = match result {
            Ok(r) => writeln!(
                self.err,
                "appended {} chunk(s): {} packets, {}, session {}",
                r.report.chunks_read,
                r.report.packets,
                human_bytes(r.report.bytes_read),
                r.report.state.as_str()
            ),
            Err(e) => writeln!(self.err, "append of {} file(s): {e}", self.pending),
        };
    }
}

/// Runs the watch until `stop` (Ctrl-C: also cancels the append that runs, which leaves the
/// session incomplete) or an error. The summary goes to `out`.
pub fn run(
    args: &WatchArgs,
    stop: &CancelToken,
    clock: &dyn WatchClock,
    err: &mut dyn Write,
    out: &mut dyn Write,
) -> Result<ExitCode> {
    std::fs::create_dir_all(&args.out)
        .with_context(|| format!("cannot create data directory {}", args.out.display()))?;
    let catalog = Catalog::open(&args.out)
        .with_context(|| format!("cannot open the catalog in {}", args.out.display()))?;
    let options = args.options();
    let session: SessionId = if let Some(id) = &args.session {
        id.parse()
            .with_context(|| format!("invalid session id {id}"))?
    } else {
        match import_closed(args, &catalog, &options, stop, out)? {
            Some(id) => id,
            None => return Ok(ExitCode::from(crate::ingest::EXIT_INCOMPLETE)),
        }
    };
    if catalog.get(&session)?.is_none() {
        bail!("no session {session} in {}", args.out.display());
    }
    let _ = writeln!(
        err,
        "watching {} for session {session} (Ctrl-C to stop)",
        args.folder.display()
    );
    let outcome = Watch {
        catalog: &catalog,
        session: &session,
        folder: &args.folder,
        options: &options,
        settings: args.settings(),
        clock,
        stop,
        cancel: stop,
        // Ctrl-C stops the watch; finishing is offered by the API and the UI.
        finish: &CancelToken::new(),
    }
    .run(&mut Printer { err, pending: 0 });
    let status = &outcome.status;
    writeln!(out, "{:<11} {session}", "watched")?;
    writeln!(out, "{:<11} {}", "appends", status.appends)?;
    writeln!(out, "{:<11} {}", "chunks", status.chunks_added)?;
    if let Some(open) = &status.open_file {
        writeln!(out, "{:<11} {open} (not read: newest file)", "open file")?;
    }
    if let Some(info) = catalog.get(&session)? {
        writeln!(out, "{:<11} {}", "state", info.state.as_str())?;
    }
    Ok(match outcome.error {
        None => ExitCode::SUCCESS,
        Some(e) => {
            writeln!(out, "{:<11} {e}", "stopped")?;
            ExitCode::from(EXIT_WATCH_ERROR)
        }
    })
}

/// Imports the closed chunks of the folder into a new session; `None` when cancelled.
fn import_closed(
    args: &WatchArgs,
    catalog: &Catalog,
    options: &IngestOptions,
    stop: &CancelToken,
    out: &mut dyn Write,
) -> Result<Option<SessionId>> {
    let files = folder_files(
        &args.folder,
        WatchSettings::default().max_files,
        Duration::from_secs(1),
    )
    .with_context(|| format!("cannot watch {}", args.folder.display()))?;
    if files.closed.is_empty() {
        bail!(
            "no closed chunk in {} yet: the newest file is left to the watch",
            args.folder.display()
        );
    }
    let report = ingest_files(
        catalog,
        &args.folder,
        &files.closed_paths(),
        options,
        stop,
        &mut |_| {},
    )?;
    write_report(out, &report, &args.out)?;
    Ok((!stop.is_cancelled()).then_some(report.session))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsift_engine::watch::SystemClock;

    /// Clock whose second sleep stops the watch: two passes (a file is read once unchanged
    /// since the previous listing).
    struct StopAfterTwoPasses(CancelToken, std::sync::atomic::AtomicU32);

    impl WatchClock for StopAfterTwoPasses {
        fn now(&self) -> Duration {
            Duration::ZERO
        }
        fn utc_ns(&self) -> i64 {
            SystemClock::default().utc_ns()
        }
        fn sleep(&self, _duration: Duration, _wake: &dyn Fn() -> bool) {
            if self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 1 {
                self.0.cancel();
            }
        }
    }

    fn parse(args: &[&str]) -> WatchArgs {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: WatchArgs,
        }
        Cli::try_parse_from(args).unwrap().args
    }

    #[test]
    fn watch_imports_the_closed_chunks_then_appends_new_ones() {
        use netsift_fixtures::scenarios::{Kind, generate};
        use netsift_fixtures::{Naming, SplitBy, SplitOptions, split_to_dir};

        let tmp = tempfile::TempDir::new().unwrap();
        let packets = generate(Kind::Demo, 4, 1);
        let n = packets.len();
        let opts = SplitOptions::new(SplitBy::At(vec![n / 4, n / 2, 3 * n / 4]), Naming::Dumpcap);
        let (_, files) = split_to_dir(&tmp.path().join("all"), &packets, &opts).unwrap();
        let caps = tmp.path().join("caps");
        std::fs::create_dir_all(&caps).unwrap();
        let place = |i: usize, at: u64| {
            let path = caps.join(files[i].file_name().unwrap());
            std::fs::copy(&files[i], &path).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + at))
                .unwrap();
        };
        place(0, 0);
        place(1, 1);
        place(2, 2);
        let data = tmp.path().join("data");
        let base = [
            "netsift",
            caps.to_str().unwrap(),
            "--out",
            data.to_str().unwrap(),
        ];

        // A new session of the closed chunks (0 and 1), then one pass with nothing new.
        let stop = CancelToken::new();
        let mut out = Vec::new();
        let code = run(
            &parse(&base),
            &stop,
            &StopAfterTwoPasses(stop.clone(), std::sync::atomic::AtomicU32::new(0)),
            &mut Vec::new(),
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("chunks      2 read, 2 listed"), "{out}");
        assert!(out.contains("appends     0"), "{out}");
        assert!(out.contains("(not read: newest file)"), "{out}");
        let catalog = Catalog::open(&data).unwrap();
        let id = catalog.list().unwrap()[0].id.to_string();

        // Chunk 3 appears: chunk 2 is closed and appended to the session.
        place(3, 3);
        let mut argv = base.to_vec();
        argv.extend(["--session", &id, "--interval", "5"]);
        let stop = CancelToken::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(
            &parse(&argv),
            &stop,
            &StopAfterTwoPasses(stop.clone(), std::sync::atomic::AtomicU32::new(0)),
            &mut err,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let (out, err) = (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        );
        assert!(out.contains("appends     1"), "{out}");
        assert!(out.contains("state       ready"), "{out}");
        assert!(err.contains("appended 1 chunk(s)"), "{err}");
        assert_eq!(catalog.list().unwrap().len(), 1);

        // A folder that disappears stops the watch with an error; an unknown session is refused.
        let stop = CancelToken::new();
        let mut gone = argv.clone();
        let missing = tmp.path().join("missing");
        gone[1] = missing.to_str().unwrap();
        let mut out = Vec::new();
        let code = run(
            &parse(&gone),
            &stop,
            &StopAfterTwoPasses(stop.clone(), std::sync::atomic::AtomicU32::new(0)),
            &mut Vec::new(),
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(EXIT_WATCH_ERROR));
        assert!(String::from_utf8(out).unwrap().contains("stopped"));
        let mut unknown = base.to_vec();
        let other = SessionId::generate().to_string();
        unknown.extend(["--session", &other]);
        assert!(
            run(
                &parse(&unknown),
                &CancelToken::new(),
                &SystemClock::default(),
                &mut Vec::new(),
                &mut Vec::new()
            )
            .is_err()
        );
    }
}
