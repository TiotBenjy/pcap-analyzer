//! `netsift-fixtures`: writes synthetic captures (single file or chunk set) to a directory.

use std::io::Write as _;
use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};

use netsift_fixtures::mix::{MixGen, MixOptions};
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::scenarios::Kind;
use netsift_fixtures::split::{ChunkSink, Naming, SplitBy, SplitOptions};
use netsift_fixtures::time::NS_PER_SEC;
use netsift_fixtures::writer::{Compress, Encoding, Interface};

#[derive(Debug, Parser)]
#[command(name = "netsift-fixtures", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a synthetic capture, optionally split into chunks.
    Gen(GenArgs),
    /// Generate a large mixed-traffic chunk set (benchmarks, docs/PERFORMANCE.md).
    Big(BigArgs),
}

#[derive(Debug, clap::Args)]
struct BigArgs {
    /// Output directory (created if needed).
    #[arg(long)]
    out: PathBuf,
    /// Frame bytes to generate (k/M/G suffixes, powers of 1000).
    #[arg(long, default_value = "5G", value_parser = parse_bytes)]
    size: u64,
    /// Chunk size (dumpcap naming), same suffixes.
    #[arg(long, default_value = "500M", value_parser = parse_bytes)]
    chunk: u64,
    /// Time covered by the capture, in hours.
    #[arg(long, default_value_t = 168)]
    hours: u32,
    /// Hours between the default start time and the first packet: a later capture of the same
    /// network (appended to a session of the default set, `./x.sh bench append`).
    #[arg(long, default_value_t = 0)]
    start_hours: u32,
    /// Prefix of the chunk names.
    #[arg(long, default_value = "mix")]
    prefix: String,
    /// LAN workstations.
    #[arg(long, default_value_t = 1_000)]
    lan_hosts: u32,
    /// Public servers.
    #[arg(long, default_value_t = 200_000)]
    public_hosts: u32,
    /// Generator seed.
    #[arg(long, default_value_t = netsift_fixtures::scenario::DEFAULT_SEED)]
    seed: u64,
}

#[derive(Debug, clap::Args)]
struct GenArgs {
    /// Output directory (created if needed).
    #[arg(long)]
    out: PathBuf,
    /// Scenario: demo, dns, http, tls, nbns, smb, snmp, ftp.
    #[arg(long, default_value = "demo", value_parser = parse_kind)]
    scenario: Kind,
    /// Number of rounds of the scenario, one second apart.
    #[arg(long, default_value_t = 1)]
    repeat: usize,
    /// Split criterion: `size=BYTES` (k/M/G suffixes, powers of 1000), `duration=SECONDS`,
    /// `packets=N`. Without it a single file is written.
    #[arg(long, value_parser = parse_split)]
    split: Option<SplitBy>,
    /// Chunk naming convention.
    #[arg(long, value_enum, default_value_t = NamingArg::Dumpcap)]
    naming: NamingArg,
    /// Container format.
    #[arg(long, value_enum, default_value_t = FormatArg::Pcapng)]
    format: FormatArg,
    /// Gzip-compress every file (same as `--compress gz`).
    #[arg(long, conflicts_with = "compress")]
    gzip: bool,
    /// Compress every file: gz, zst or lz4 (LZ4 frame format).
    #[arg(long, value_enum)]
    compress: Option<CompressArg>,
    /// File name prefix.
    #[arg(long, default_value = "capture")]
    prefix: String,
    /// First chunk number (dumpcap: 1, editcap: 0 by default).
    #[arg(long)]
    start_number: Option<u64>,
    /// Generator seed (ports, sequence numbers, ids).
    #[arg(long, default_value_t = netsift_fixtures::scenario::DEFAULT_SEED)]
    seed: u64,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum NamingArg {
    Dumpcap,
    Nametimenum,
    Editcap,
    Tcpdump,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CompressArg {
    Gz,
    Zst,
    Lz4,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Pcap,
    PcapNs,
    Pcapng,
}

fn parse_kind(s: &str) -> Result<Kind, String> {
    Kind::from_name(s).ok_or_else(|| {
        let names: Vec<&str> = Kind::ALL.iter().map(|k| k.name()).collect();
        format!(
            "unknown scenario `{s}` (expected one of: {})",
            names.join(", ")
        )
    })
}

fn parse_bytes(value: &str) -> Result<u64, String> {
    let (digits, factor) = match value.chars().last() {
        Some('k' | 'K') => (&value[..value.len() - 1], 1_000),
        Some('M') => (&value[..value.len() - 1], 1_000_000),
        Some('G') => (&value[..value.len() - 1], 1_000_000_000),
        _ => (value, 1),
    };
    let n: u64 = digits.parse().map_err(|e| format!("invalid size: {e}"))?;
    Ok(n.saturating_mul(factor).max(1))
}

fn parse_split(s: &str) -> Result<SplitBy, String> {
    let (key, value) = s
        .split_once('=')
        .ok_or_else(|| "expected size=N, duration=S or packets=N".to_owned())?;
    match key {
        "size" => parse_bytes(value).map(SplitBy::Size),
        "duration" => {
            let secs: f64 = value
                .parse()
                .map_err(|e| format!("invalid duration: {e}"))?;
            if !(secs > 0.0 && secs < 1e9) {
                return Err("duration must be positive".to_owned());
            }
            #[allow(clippy::cast_possible_truncation)]
            let ns = (secs * 1e9).round() as i64;
            Ok(SplitBy::Duration(ns.max(1)))
        }
        "packets" => {
            let n: usize = value.parse().map_err(|e| format!("invalid count: {e}"))?;
            if n == 0 {
                return Err("packet count must be positive".to_owned());
            }
            Ok(SplitBy::Packets(n))
        }
        other => Err(format!("unknown split criterion `{other}`")),
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Gen(args) => gen_capture(&args),
        Command::Big(args) => gen_big(&args),
    }
}

fn gen_big(args: &BigArgs) -> Result<()> {
    let opts = SplitOptions::new(SplitBy::Size(args.chunk), Naming::Dumpcap)
        .with_prefix(&args.prefix)
        .with_encoding(Encoding::pcapng());
    let mut sink = ChunkSink::new(&args.out, &opts, &[Interface::ethernet()])
        .with_context(|| format!("cannot create {}", args.out.display()))?;
    let mut generator = MixGen::new(MixOptions {
        seed: args.seed,
        start_ns: netsift_fixtures::scenario::DEFAULT_START_NS
            + i64::from(args.start_hours) * 3_600 * NS_PER_SEC,
        span_ns: i64::from(args.hours.max(1)) * 3_600 * NS_PER_SEC,
        target_bytes: args.size,
        lan_hosts: args.lan_hosts.max(1),
        public_hosts: args.public_hosts.max(1),
        ..MixOptions::default()
    });
    let mut packets = 0u64;
    while let Some(window) = generator.next_window() {
        for p in &window {
            sink.push(p)?;
        }
        packets += window.len() as u64;
    }
    let paths = sink.finish()?;
    writeln!(
        std::io::stdout().lock(),
        "{packets} packets, {} frame bytes, {} file(s) in {}",
        generator.produced_bytes(),
        paths.len(),
        args.out.display()
    )?;
    Ok(())
}

fn gen_capture(args: &GenArgs) -> Result<()> {
    if args.repeat == 0 {
        bail!("--repeat must be at least 1");
    }
    let mut encoding = match args.format {
        FormatArg::Pcap => Encoding::pcap(),
        FormatArg::PcapNs => Encoding::pcap_ns(),
        FormatArg::Pcapng => Encoding::pcapng(),
    };
    encoding.compress = match (args.compress, args.gzip) {
        (Some(CompressArg::Gz), _) | (None, true) => Compress::Gzip,
        (Some(CompressArg::Zst), _) => Compress::Zstd,
        (Some(CompressArg::Lz4), _) => Compress::Lz4,
        (None, false) => Compress::None,
    };
    let naming = match args.naming {
        NamingArg::Dumpcap => Naming::Dumpcap,
        NamingArg::Nametimenum => Naming::DumpcapNameTimeNum,
        NamingArg::Editcap => Naming::Editcap,
        NamingArg::Tcpdump => Naming::TcpdumpC,
    };
    // Without --split, everything goes into one file named `<prefix>.<ext>`.
    let (by, naming) = match &args.split {
        Some(by) => (by.clone(), naming),
        None => (SplitBy::Size(u64::MAX), Naming::TcpdumpC),
    };
    let mut opts = SplitOptions::new(by, naming)
        .with_prefix(args.prefix.clone())
        .with_encoding(encoding);
    opts.start_number = args.start_number;

    // Rounds are generated one at a time and streamed to disk: memory stays bounded.
    let mut sink = ChunkSink::new(&args.out, &opts, &[Interface::ethernet()])
        .with_context(|| format!("cannot create {}", args.out.display()))?;
    let mut sc = Scenario::new().with_seed(args.seed);
    let mut packets = 0u64;
    let mut bytes = 0u64;
    for round in 0..args.repeat {
        if round > 0 {
            sc.advance(NS_PER_SEC);
        }
        args.scenario.append_to(&mut sc);
        // The scenario keeps its clock, ports and generator state; written packets are dropped.
        for p in sc.take_packets() {
            sink.push(&p)?;
            packets += 1;
            bytes += p.data.len() as u64;
        }
    }
    let paths = sink.finish()?;

    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "{packets} packets, {bytes} frame bytes, {} file(s) in {}",
        paths.len(),
        args.out.display()
    )?;
    for path in &paths {
        if let Some(name) = path.file_name() {
            writeln!(stdout, "  {}", name.to_string_lossy())?;
        }
    }
    Ok(())
}
