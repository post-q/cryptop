//! Command line: capture (default), `-l/--log`, `-c/--capture-if`,
//! `-i/--interval`, `-h/--help`.

use std::path::PathBuf;

use clap::Parser;

/// TLS visibility from Zeek, aggregated by domain.
///
/// Without `-l`, cryptop captures live with its built-in Zeek sensor
/// (requires the `embedded-zeek` build feature and CAP_NET_RAW); with `-l` it
/// tails a Zeek JSON ssl.log exactly as before.
#[derive(Parser)]
#[command(name = "cryptop", version)]
pub struct Cli {
    /// Zeek JSON log to read instead of live capture
    #[arg(short = 'l', long = "log")]
    pub log: Option<PathBuf>,

    /// Network interface to capture on (default: first non-loopback)
    #[arg(short = 'c', long = "capture-if")]
    pub capture_if: Option<String>,

    /// Seconds between refreshes, a whole number of 1 or more
    #[arg(short = 'i', long = "interval", default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
    pub interval: u64,

    /// PQ audit report mode: counters instead of the domain table,
    /// persisted as Parquet chunks. Storage happens only in this mode.
    #[arg(long = "report")]
    pub report: bool,

    /// Directory for report-mode Parquet chunks (only meaningful
    /// with --report)
    #[arg(short = 'd', long = "dir")]
    pub dir: Option<PathBuf>,
}
