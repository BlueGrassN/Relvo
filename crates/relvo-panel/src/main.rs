#![forbid(unsafe_code)]
//! The `relvo-panel` community binary assembles panel-core services
//! behind a secret base path.
//!
//! Subcommands: `serve` (default), `check-startup`, `service`
//! (`install|uninstall|status|logs|restart`, `--purge` only with
//! `uninstall`) via `PanelServiceManager` over production seams;
//! init detection mirrors the agent (`service::detect_init_system`).

// The panel modules live in the `relvo_panel` library target
// (`src/lib.rs`), including the serve path (`serve` module);
// this binary is a thin CLI shell over it.
// `#[cfg(test)] mod router_tests` stays here because it also
// exercises the shared `serve_bounded` drain helper (now in
// `relvo_panel::serve`, re-imported below for tests);
// its `crate::` paths resolve through the root imports below.

#[cfg(test)]
mod router_tests;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use relvo_panel::cli::LocalCommand;

// `router_tests` resolves `crate::<module>` through these root
// imports (child modules see ancestors' private imports), as it
// did before the serve path moved into the library. Gated on
// `cfg(test)` so the non-test binary stays warning-free.
#[cfg(test)]
use relvo_panel::serve::serve_bounded;
#[cfg(test)]
use relvo_panel::{acme, assemble, assets, pkg_cache, router, server};

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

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
async fn main() -> anyhow::Result<()> {
    #[expect(deprecated, reason = "Relvo selects the ring provider for musl builds")]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args = Args::parse();

    let (init_token_file, bootstrap_email_override) = match args.command {
        Some(Command::CheckStartup) => {
            return relvo_panel::serve::startup::run(args.config.as_deref()).await;
        }
        Some(Command::Local(command)) => return command.run().map_err(anyhow::Error::from_boxed),
        Some(Command::Serve {
            init_token_file,
            bootstrap_admin_email,
        }) => (init_token_file, bootstrap_admin_email),
        None => (None, None),
    };

    relvo_panel::serve::run_serve(
        args.config.as_deref(),
        init_token_file,
        bootstrap_email_override,
    )
    .await
}
