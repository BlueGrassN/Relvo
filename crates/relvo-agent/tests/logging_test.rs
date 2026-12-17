//! Run the supervisor entry point without changing the test process environment.

use std::ffi::OsStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::process::Command;

#[test]
fn supervisor_warns_only_for_invalid_log_filters() {
    for (filter, warnings) in [
        (None, 0),
        (Some(OsStr::new("warn,relvo_agent=info")), 0),
        (Some(OsStr::new("relvo_agent=private-invalid-value")), 1),
        #[cfg(unix)]
        (Some(OsStr::from_bytes(b"private-invalid-value\xff")), 1),
    ] {
        let dir =
            std::env::temp_dir().join(format!("relvo-agent-logging-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let config = dir.join("agent.toml");
        std::fs::write(&config, "[identity]\nstate_dir = \"state\"\n").unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_relvo-agent"));
        command.arg("--config").arg(&config).env_remove("RUST_LOG");
        if let Some(value) = filter {
            command.env("RUST_LOG", value);
        }
        let output = command.output().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("no enrolled identity"), "{stderr}");
        assert_eq!(
            stderr.matches("falling back to info level").count(),
            warnings,
            "{stderr}"
        );
        assert!(!stderr.contains("private-invalid-value"), "{stderr}");
        assert!(!stderr.contains('\x1b'), "{stderr}");
    }
}
