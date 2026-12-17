//! Only exercise help and previews in child processes. The executable's
//! service tests use an injected supervisor and a temporary filesystem.
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_relvo");

#[test]
fn binary_advertises_service_to_the_deploy_probe() {
    let output = Command::new(BIN).arg("--help").output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.lines()
            .any(|line| line.split_whitespace().next() == Some("service"))
    );
    assert!(text.contains("--config"));
    assert!(text.contains("--low-memory"));
}

#[test]
fn service_help_enumerates_actions_and_the_uninstall_only_purge_flag() {
    let output = Command::new(BIN)
        .args(["service", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for action in ["install", "status", "restart", "logs", "uninstall"] {
        assert!(
            text.lines()
                .any(|line| line.split_whitespace().next() == Some(action))
        );
        let output = Command::new(BIN)
            .args(["service", action, "--help"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        assert_eq!(help.contains("--purge"), action == "uninstall");
    }
}

#[cfg(unix)]
#[test]
fn cli_uninstall_dry_run_distinguishes_registered_service_from_binary_only_install() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/uninstall.sh");
    for init in ["systemd", "openrc-init", "procd"] {
        for purge in [false, true] {
            // Supply a deterministic PID 1 name to the real script without
            // changing the host or introducing a production override.
            let mut cmd = Command::new("sh");
            cmd.env("TEST_INIT", init)
                .args([
                    "-c",
                    r#"cat() {
                    if [ "$1" = /proc/1/comm ]; then printf '%s\n' "$TEST_INIT"
                    else command cat "$@"
                    fi
                }
                . "$0""#,
                ])
                .arg(&script)
                .args(["--dry-run", "--component", "cli"]);
            if purge {
                cmd.arg("--purge");
            }
            let output = cmd.output().unwrap();
            assert!(output.status.success());
            let preview = String::from_utf8(output.stdout).unwrap();
            assert!(preview.contains("if a CLI unit exists"));
            assert!(preview.contains("would remove binary /usr/local/bin/relvo"));
            assert_eq!(preview.contains("service uninstall --purge"), purge);
            assert_eq!(preview.contains("/etc/relvo/rules.toml"), purge);
            assert_eq!(
                preview.contains("/var/lib/relvo/relvo"),
                purge && init != "procd"
            );
            assert_eq!(
                preview.contains("/etc/relvo/relvo"),
                purge && init == "procd"
            );
            assert!(!preview.contains("relvo-agent"));
            assert!(!preview.contains("relvo-panel"));
        }
    }
}
