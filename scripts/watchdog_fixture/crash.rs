#![forbid(unsafe_code)]
//! This signed fixture fails only on real service startup. The watchdog and
//! its restart hook are the production entry point linked from relvo-agent.
use relvo_agent::service::cli::{ServiceCmd, run_service_mode};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [mode, rest @ ..] if mode == "service" => match ServiceCmd::parse(rest) {
            Some(command @ ServiceCmd::WatchUpgrade(_)) => run_service_mode(command),
            _ => ExitCode::from(2),
        },
        [mode] if mode == "--version" => {
            println!("relvo-agent 99.0.0");
            ExitCode::SUCCESS
        }
        [mode, option, path] if mode == "--self-test" && option == "--config" => {
            if relvo_agent::config::AgentConfig::load(std::path::Path::new(path)).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        [mode, _] if mode == "--config" => panic!("intentional E2E service startup failure"),
        _ => ExitCode::from(2),
    }
}
