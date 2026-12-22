#![forbid(unsafe_code)]
//! `relvo-agent` command-line dispatch.
//!
//! Hand-parsed argv (no clap derivation here: the three special
//! modes have exact positional tails and strict exit codes):
//! - `--self-test --config <file>` — staged-binary preflight run
//!   by the updater (10s budget in `updater::selftest`). Exit 0 iff
//!   the binary initializes logging AND the TOML config loads+
//!   validates (`AgentConfig::load`). `--self-test` WITHOUT
//!   `--config` always fails (exit 1): a vacuous pass would let a
//!   broken staged binary swap in. Depth is deliberately shallow:
//!   it does NOT construct `AgentRuntime` (that opens the WAL and
//!   needs transports/DNS seams); the preflight must stay
//!   side-effect-light and fast.
//! - `--version` / `-V` — prints `relvo-agent <CARGO_PKG_VERSION>`;
//!   this exact format is the watchdog health probe input.
//! - `--relvo-watchdog <task_id> <ack_path> <backup_path>
//!   <current_path> <target_version> <swap_time_unix> <config_path>` — watchdog
//!   mode (see `updater::watchdog` module doc for the format).
//!   Runs the watchdog-self-ack loop (version probe + stability
//!   window ⇒ atomic ack + `.bak` removal; timeout ⇒ rollback +
//!   service restart hook). Exit 0 healthy, 1 rolled back,
//!   2 usage error.
//! - `service <install|uninstall|status|logs|restart> [--purge]` —
//!   native service lifecycle via `ServiceManager` with production
//!   seams; `--purge` is valid only for `uninstall`. Source binary
//!   for `install` is `current_exe()`. Exit 0 ok, 1 manager/init
//!   error (message to stderr), 2 usage error.
//! - `--help` / `-h` — usage to stdout, exit 0.
//! - `--config <file>` — the default mode loads the agent
//!   config, loads or enrolls the identity, builds transports, and runs the
//!   supervisor data plane until SIGINT/SIGTERM. Exit 0 on graceful
//!   shutdown, 1 on assembly/runtime failure, 2 usage error (also
//!   for a bare invocation: `--config` is required — there is no
//!   default config path, and the runpath must never exit 0 doing
//!   nothing). Any other argv ⇒ usage to stderr, exit 2.

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use relvo_agent::config::AgentConfig;
use relvo_agent::service::cli::{ServiceCmd, run_service_mode, run_watchdog_mode};

const USAGE: &str = "\
Usage: relvo-agent [--self-test [--config <file>] | --version | --help |
       --config <file> | enroll --config <file> --token-stdin |
       --relvo-watchdog <task_id> <ack_path> <backup_path> <current_path> \
<target_version> <swap_time_unix> <config_path> |
       service <install|uninstall|status|logs|restart> [--purge] |
       service upgrade --config <file> --task <task.pb> --package <binary>]

Modes:
  --config <file>        default runpath (supervisor data plane)
  --low-memory           reduce buffers and worker count (automatic at <= 256 MiB)
  enroll ...             enroll a fresh identity using a token read from stdin
  --self-test            staged-binary preflight; exit 0 iff healthy
  source-log <node-id>   show the local short-lived source log (opt-in, Linux)
  --version              print `relvo-agent <version>`
  --relvo-watchdog ...   watchdog health/rollback loop (updater-internal)
  service ...            native service lifecycle (root for mutating ops)
  service upgrade ...    local signed upgrade of the running agent service (root)
  service authorize-upgrade --config <file> --task <task.pb>  approve one signed push as root
  --help                 this text
";

/// Default runpath argv (`--config <file>`; absence is a usage
/// error at dispatch — there is no default config path in
/// `config.rs`, and silently exiting 0 would strand the service).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Mode {
    Run(Option<PathBuf>),
    LowMemory(PathBuf),
    Enroll(PathBuf),
    SelfTest(Option<PathBuf>),
    Version,
    Help,
    Watchdog(Vec<String>),
    Service(ServiceCmd),
}

/// Strict hand-parse of the documented argv shapes. `Err(())` ⇒
/// usage error (caller prints [`USAGE`] to stderr, exit 2).
fn parse_args(args: &[String]) -> Result<Mode, ()> {
    match args {
        [] => Ok(Mode::Run(None)),
        [flag, tail @ ..] | [tail @ .., flag] if flag == "--low-memory" => {
            if !matches!(tail.len(), 1 | 2) || tail.iter().any(|v| v == "--low-memory") {
                return Err(());
            }
            match parse_args(tail)? {
                Mode::Run(Some(path)) => Ok(Mode::LowMemory(path)),
                _ => Err(()),
            }
        }
        [mode, config, path, token]
            if mode == "enroll"
                && config == "--config"
                && !path.is_empty()
                && token == "--token-stdin" =>
        {
            Ok(Mode::Enroll(path.into()))
        }
        [first, value] if first == "--config" && !value.is_empty() => {
            Ok(Mode::Run(Some(PathBuf::from(value))))
        }
        [only] if only == "--version" || only == "-V" => Ok(Mode::Version),
        [only] if only == "--help" || only == "-h" => Ok(Mode::Help),
        [only] if only.starts_with("--config=") => match only.strip_prefix("--config=") {
            Some(value) if !value.is_empty() => Ok(Mode::Run(Some(PathBuf::from(value)))),
            _ => Err(()),
        },
        [first, rest @ ..] if first == "--self-test" => match rest {
            [] => Ok(Mode::SelfTest(None)),
            [flag, value] if flag == "--config" && !value.is_empty() => {
                Ok(Mode::SelfTest(Some(PathBuf::from(value))))
            }
            [flag] => match flag.strip_prefix("--config=") {
                Some(value) if !value.is_empty() => Ok(Mode::SelfTest(Some(PathBuf::from(value)))),
                _ => Err(()),
            },
            _ => Err(()),
        },
        [first, tail @ ..] if first == "--relvo-watchdog" && tail.len() == 7 => {
            Ok(Mode::Watchdog(tail.to_vec()))
        }
        [first, rest @ ..] if first == "service" => {
            ServiceCmd::parse(rest).map(Mode::Service).ok_or(())
        }
        _ => Err(()),
    }
}

fn main() -> ExitCode {
    #[expect(deprecated, reason = "Relvo selects the ring provider for musl builds")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = relvo_sys_io::ignore_sigpipe();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = relvo_agent::source_audit::command(&args) {
        return status;
    }
    match parse_args(&args) {
        Err(()) => {
            eprint!("error: invalid arguments\n{USAGE}");
            ExitCode::from(2)
        }
        Ok(Mode::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Mode::Version) => {
            println!("relvo-agent {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Mode::SelfTest(config)) => {
            if run_self_test(config.as_deref()) {
                ExitCode::SUCCESS
            } else {
                eprintln!("error: self-test failed");
                ExitCode::from(1)
            }
        }
        Ok(Mode::Run(config)) => run_mode(config, false),
        Ok(Mode::LowMemory(path)) => run_mode(Some(path), true),
        Ok(Mode::Enroll(config)) => relvo_agent::enroll_cli::run(&config),
        Ok(Mode::Watchdog(tail)) => run_watchdog_mode(&tail),
        Ok(Mode::Service(cmd)) => run_service_mode(cmd),
    }
}

/// The default mode assembles and runs the data plane via
/// [`relvo_agent::supervisor::run`]. `--config` is required (no
/// default-path resolution exists in `config.rs`); absence is a
/// usage error (exit 2), never a silent success.
fn run_mode(config: Option<PathBuf>, force_low: bool) -> ExitCode {
    use tracing_subscriber::layer::SubscriberExt as _;
    let Some(config_path) = config else {
        eprint!("error: --config <file> is required for the default runpath\n{USAGE}");
        return ExitCode::from(2);
    };
    let (filter, warning) = relvo_agent::logging::supervisor_filter();

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false);
    let subscriber = tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .with(relvo_agent::diag::ring::global_layer());
    if let Err(error) = tracing::subscriber::set_global_default(subscriber) {
        eprintln!("error: could not initialize supervisor logging: {error}");
        return ExitCode::from(1);
    }
    if let Some(message) = warning {
        tracing::warn!("{message}");
    }
    match relvo_sys_io::raise_nofile_limit(u64::MAX) {
        Ok(status) => tracing::info!(
            soft_limit = status.soft,
            hard_limit = status.hard,
            "effective file descriptor limits"
        ),
        Err(error) => {
            eprintln!("error: could not raise file descriptor limit: {error}");
            return ExitCode::from(1);
        }
    }
    let runtime = match relvo_sys_io::memory::runtime(force_low) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: could not build tokio runtime: {error}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(assemble_and_run(&config_path)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

/// Load config → identity (persisted, else enroll with the token
/// file `<state_dir>/enroll_token.txt`) → transport registry +
/// tunnel factory from the identity → supervisor run.
async fn assemble_and_run(config_path: &Path) -> Result<(), String> {
    use std::sync::Arc;

    let (mut agent_config, base) =
        AgentConfig::load(config_path).map_err(|error| error.startup_message().to_owned())?;
    // Resolve relative identity paths against the config directory
    // once, here; the supervisor contract takes absolute state dirs.
    let state_dir = agent_config.identity.state_dir_path(&base);
    agent_config.identity.state_dir.clone_from(&state_dir);

    let identity = match relvo_agent::enroll::load_identity(&agent_config, &base) {
        Ok(identity) => Arc::new(identity),
        Err(load_error) => {
            if agent_config.enroll.is_none() {
                return Err(format!(
                    "no enrolled identity in state dir and no enroll config: {load_error}"
                ));
            }
            let token_path = state_dir.join("enroll_token.txt");
            let token_text = relvo_agent::config::read_limited_text(
                &token_path,
                relvo_agent::config::MAX_TOKEN_BYTES,
            )
            .map_err(|_| {
                "enroll token file unreadable (expected <state_dir>/enroll_token.txt)".to_owned()
            })?;
            let token = token_text.trim().to_owned();
            if token.is_empty() {
                return Err("enroll token file is empty".to_owned());
            }
            let enrolled = relvo_agent::enroll::enroll(
                &agent_config,
                &base,
                relvo_crypto::Zeroizing::new(token),
            )
            .await
            .map_err(|error| format!("enrollment failed: {error}"))?;
            Arc::new(enrolled)
        }
    };

    let panel_key_hex = agent_config
        .panel_public_key_hex
        .clone()
        .ok_or_else(|| "panel_public_key_hex is required in agent config".to_owned())?;
    let panel_key_array = relvo_agent::proxy_dial::parse_spki_pin(&panel_key_hex)
        .map_err(|_| "invalid panel_public_key_hex".to_owned())?;
    let panel_key = relvo_crypto::ed25519::VerifyingKey::from_bytes(&panel_key_array)
        .map_err(|_| "invalid panel_public_key_hex".to_owned())?;

    // ONE shared CRL verifier for every policy: the tunnel
    // factory below, the supervisor's control dialer, the runtime,
    // and the wire-CRL apply target all observe this exact `Arc`,
    // so a wire-applied revocation is visible to every mint.
    let crl_verifier = Arc::new(relvo_crypto::crl::CrlVerifier::new(panel_key));
    let policy = identity.peer_policy(Arc::clone(&crl_verifier));
    // A long-lived listener and a cached dialer must both observe renewals,
    // even if no snapshot changes or control reconnects occur for weeks.
    let tls = identity
        .tunnel_tls(&policy)
        .map_err(|error| error.to_string())?;
    let wss = relvo_transport::wss::WssTransportModule::new(tls.clone(), "/")
        .map_err(|error| error.to_string())?;
    let tunnel_factory: relvo_agent::runtime::TunnelFactory = Arc::new(move || {
        let mut registry = relvo_transport::registry::TransportRegistry::new();
        registry.register_private(tls.clone(), wss.clone());
        Some((registry, relvo_core::dns::DnsResolver::deferred_system()))
    });
    let tunnel_factory =
        agent_config
            .websockets
            .install(&base, &identity, &policy, tunnel_factory)?;
    let transports = match tunnel_factory() {
        Some((registry, _dns)) => Arc::new(registry),
        None => {
            return Err("could not build transport registry from enrolled identity".to_owned());
        }
    };
    let pipes = Arc::new(relvo_sys_io::memory::agent_pipes());
    let cfg = relvo_agent::supervisor::SupervisorConfig {
        agent_config,
        identity,
        transports,
        pipes,
        tunnel_factory,
        config_path: Some(config_path.to_path_buf()),
        known_extensions: Vec::new(),
        selector_factory: None,
        crl_verifier,
    };
    relvo_agent::supervisor::run(cfg)
        .await
        .map_err(|error| error.to_string())
}

/// `--self-test` body (see module doc for the honest depth): init
/// logging, validate `--config` TOML when given. Never touches the
/// WAL/transports/network.
fn run_self_test(config: Option<&Path>) -> bool {
    // No `--config` = FAIL: a staged binary must prove it can load
    // the real agent config, never pass vacuously.
    let Some(path) = config else {
        return false;
    };
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
    AgentConfig::load(path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::{Mode, ServiceCmd, parse_args, run_self_test};

    #[test]
    fn self_test_without_config_fails() {
        assert!(
            !run_self_test(None),
            "--self-test without --config must fail"
        );
        assert!(
            !run_self_test(Some(std::path::Path::new("/nonexistent-relvo-agent.toml"))),
            "unloadable config must fail"
        );
    }
    fn v(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_documented_shapes() {
        assert_eq!(parse_args(&[]).unwrap(), Mode::Run(None));
        for args in [
            v(&["--low-memory", "--config", "agent.toml"]),
            v(&["--config=agent.toml", "--low-memory"]),
        ] {
            assert_eq!(parse_args(&args), Ok(Mode::LowMemory("agent.toml".into())));
        }
        assert!(parse_args(&v(&["--low-memory", "--version"])).is_err());
        assert_eq!(
            parse_args(&v(&["enroll", "--config", "agent.toml", "--token-stdin"])).unwrap(),
            Mode::Enroll("agent.toml".into())
        );
        assert!(parse_args(&v(&["enroll", "--enroll-token", "secret"])).is_err());
        assert_eq!(
            parse_args(&v(&["--config", "a.toml"])).unwrap(),
            Mode::Run(Some("a.toml".into()))
        );
        assert_eq!(
            parse_args(&v(&["--config=a.toml"])).unwrap(),
            Mode::Run(Some("a.toml".into()))
        );
        assert_eq!(parse_args(&v(&["--version"])).unwrap(), Mode::Version);
        assert_eq!(parse_args(&v(&["-V"])).unwrap(), Mode::Version);
        assert_eq!(parse_args(&v(&["--help"])).unwrap(), Mode::Help);
        assert_eq!(
            parse_args(&v(&["--self-test"])).unwrap(),
            Mode::SelfTest(None)
        );
        assert_eq!(
            parse_args(&v(&["--self-test", "--config", "a.toml"])).unwrap(),
            Mode::SelfTest(Some("a.toml".into()))
        );
        assert_eq!(
            parse_args(&v(&["--self-test", "--config=a.toml"])).unwrap(),
            Mode::SelfTest(Some("a.toml".into()))
        );
        let tail = v(&["t", "ack", "bak", "cur", "0.2.0", "1700000000"]);
        let mut watchdog = v(&["--relvo-watchdog"]);
        watchdog.extend(tail);
        assert!(parse_args(&watchdog).is_err());
        watchdog.push("/tmp/agent.toml".into());
        assert_eq!(
            parse_args(&watchdog).unwrap(),
            Mode::Watchdog(watchdog[1..].to_vec())
        );
        assert_eq!(
            parse_args(&v(&["service", "install"])).unwrap(),
            Mode::Service(ServiceCmd::Install)
        );
        assert_eq!(
            parse_args(&v(&["service", "uninstall", "--purge"])).unwrap(),
            Mode::Service(ServiceCmd::Uninstall { purge: true })
        );
    }

    #[test]
    fn parse_rejects_bad_argv() {
        for bad in [
            v(&["--bogus"]),
            v(&["--self-test", "--config"]),
            v(&["--self-test", "extra"]),
            v(&["--relvo-watchdog", "only", "three", "args"]),
            v(&["--relvo-watchdog", "a", "b", "c", "d", "e", "f", "g", "h"]),
            v(&["service"]),
            v(&["service", "explode"]),
            v(&["service", "install", "--purge"]),
            v(&["service", "status", "--purge"]),
            v(&["--version", "extra"]),
            v(&["--config"]),
            v(&["--config="]),
        ] {
            assert!(parse_args(&bad).is_err(), "{bad:?}");
        }
    }
}
