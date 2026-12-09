//! Command line: `-l/--log`, `-i/--interval`, `-h/--help`.

use std::path::PathBuf;

use clap::Parser;

/// TLS visibility from a Zeek JSON ssl.log, aggregated by domain.
#[derive(Parser)]
#[command(name = "cryptop", version)]
pub struct Cli {
    /// Zeek JSON log to read
    #[arg(short = 'l', long = "log", default_value = "ssl.log")]
    pub log: PathBuf,

    /// Seconds between refreshes, a whole number of 1 or more
    #[arg(short = 'i', long = "interval", default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
    pub interval: u64,
}
