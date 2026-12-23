#![forbid(unsafe_code)]

mod config;
mod runtime;
mod service;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use relvo_cli::memory::MemoryProfile;
use tokio::runtime::Builder;
use tracing_subscriber::EnvFilter;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(
    name = "relvo",
    version,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    after_help = "Additional roles: relvo panel [ARGS], relvo agent [ARGS]. Use --help after the role for details."
)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    /// TOML rules with at most one `[[rules.hops]]` entry per rule.
    ///
    /// For a coordinated route, set `plan_id` (nonzero UUID) and `remaining`
    /// (1 to 3 segments including this one) together in `[[rules.hops]]`.
    /// Use authenticated TLS or WSS with TCP or with UDP and `udp_mux = true`.
    /// Omit both fields for an ordinary single hop.
    #[arg(long, value_name = "FILE", required = true)]
    config: Option<PathBuf>,
    #[arg(long)]
    low_memory: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Manage the standalone service using /etc/relvo/rules.toml.
    #[command(subcommand)]
    Service(service::Action),
}

/// Installs the global tracing subscriber before any other startup step so
/// library logging is not silently discarded. The filter comes from the
/// `RUST_LOG` environment variable and falls back to `info` when it is unset
/// or invalid. Logs go to stderr, keeping stdout free of diagnostics.
fn init_tracing() -> anyhow::Result<()> {
    let mut filter_invalid = false;
    let filter = if let Ok(filter) = EnvFilter::try_from_default_env() {
        filter
    } else {
        filter_invalid = true;
        EnvFilter::new("info")
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init()
        .map_err(|_| anyhow::anyhow!("tracing subscriber is already initialized"))?;
    if filter_invalid {
        tracing::warn!("invalid log filter in environment; falling back to info level");
    }
    Ok(())
}

fn main() -> anyhow::Result<ExitCode> {
    let mut command_line: Vec<OsString> = std::env::args_os().collect();
    let basename = command_line
        .first()
        .and_then(|arg| Path::new(arg).file_name())
        .and_then(|arg| arg.to_str());
    let role = match basename {
        Some("relvo-panel") => Some("panel"),
        Some("relvo-agent") => Some("agent"),
        _ => match command_line.get(1).and_then(|arg| arg.to_str()) {
            Some("panel") => {
                command_line.remove(1);
                Some("panel")
            }
            Some("agent") => {
                command_line.remove(1);
                Some("agent")
            }
            _ => None,
        },
    };
    match role {
        Some("panel") => {
            relvo_panel::entry::run(command_line)?;
            return Ok(ExitCode::SUCCESS);
        }
        Some("agent") => {
            let decoded = command_line
                .into_iter()
                .skip(1)
                .map(OsString::into_string)
                .collect::<Result<Vec<_>, _>>();
            return Ok(if let Ok(values) = decoded {
                relvo_agent::entry::run(&values)
            } else {
                eprintln!("error: invalid non-UTF-8 Agent arguments");
                ExitCode::from(2)
            });
        }
        _ => {}
    }
    run_cli(command_line)?;
    Ok(ExitCode::SUCCESS)
}

fn run_cli(command_line: Vec<OsString>) -> anyhow::Result<()> {
    let args = Args::parse_from(command_line);
    if let Some(Command::Service(action)) = args.command {
        return service::run(action);
    }
    let config = args
        .config
        .ok_or_else(|| anyhow::anyhow!("--config is required"))?;
    init_tracing()?;
    relvo_sys_io::ignore_sigpipe()?;
    let nofile = relvo_sys_io::raise_nofile_limit(u64::MAX)?;
    tracing::info!(
        soft_limit = nofile.soft,
        hard_limit = nofile.hard,
        "effective file descriptor limits"
    );
    let profile = relvo_sys_io::memory::activate(args.low_memory);
    let mut builder = match profile {
        MemoryProfile::Low => Builder::new_current_thread(),
        MemoryProfile::Standard => Builder::new_multi_thread(),
    };
    let runtime = builder.enable_all().build()?;
    runtime.block_on(runtime::run(&config, profile))
}
