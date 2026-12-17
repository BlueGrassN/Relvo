#![forbid(unsafe_code)]
//! Tiny signed test update compiled only by scripts/test-watchdog-live.py.
use std::{env, path::Path};

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [flag, option, config]
            if flag == "--self-test" && option == "--config" && Path::new(config).is_file() => {}
        [flag] if flag == "--version" && env::var_os("RELVO_FIXTURE_SERVICE_ONLY").is_some() => {
            println!("relvo-agent 99.0.0");
        }
        _ => panic!("intentional test upgrade startup failure"),
    }
}
