//! Native Panel command entry, shared by legacy and unified executables.
use crate::cli::LocalCommand;
use clap::{Parser, Subcommand};
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "relvo-panel", version, about = "Relvo community panel")]
struct Args {
    /// TOML configuration file (defaults when omitted).
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check a stopped database copy and expose only temporary loopback HTTPS health.
    CheckStartup,
    /// Export both embedded native Agents to an empty private directory.
    ExportAgents {
        #[arg(long)]
        output: PathBuf,
    },
    /// Run the panel HTTP(S) server (default).
    Serve {
        /// Init-token file for first-run bootstrap (parent reads
        /// the token; it is never taken from argv).
        #[arg(long, value_name = "FILE")]
        init_token_file: Option<PathBuf>,
        /// Override `admin_email` for first-run bootstrap.
        #[arg(long)]
        bootstrap_admin_email: Option<String>,
    },
    #[command(flatten)]
    Local(LocalCommand),
}

#[tokio::main]
pub async fn run(args: Vec<OsString>) -> anyhow::Result<()> {
    #[expect(deprecated, reason = "Relvo selects the ring provider for musl builds")]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args = Args::parse_from(args);

    let (init_token_file, bootstrap_email_override) = match args.command {
        Some(Command::ExportAgents { output }) => return crate::embedded_agents::export(&output),
        Some(Command::CheckStartup) => {
            return crate::serve::startup::run(args.config.as_deref()).await;
        }
        Some(Command::Local(command)) => return command.run().map_err(anyhow::Error::from_boxed),
        Some(Command::Serve {
            init_token_file,
            bootstrap_admin_email,
        }) => (init_token_file, bootstrap_admin_email),
        None => (None, None),
    };

    crate::serve::run_serve(
        args.config.as_deref(),
        init_token_file,
        bootstrap_email_override,
    )
    .await
}
