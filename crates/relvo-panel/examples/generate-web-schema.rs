#![forbid(unsafe_code)]
//! Development input for the console's generated TypeScript definitions.
use std::path::PathBuf;

use clap::Parser;

#[derive(Parser)]
struct Args {
    /// Temporary schema file consumed by openapi-typescript.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let json = relvo_panel::openapi::export_json()?;
    std::fs::write(args.output, format!("{json}\n"))?;
    Ok(())
}
