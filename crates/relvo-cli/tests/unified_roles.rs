#![cfg(unix)]
//! Check the user-facing multi-role entry points and old installed names.
use std::path::Path;
use std::process::Command;

fn output(path: &Path, args: &[&str]) -> String {
    let result = Command::new(path).args(args).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn unified_roles_preserve_versions_help_and_exit_codes() {
    let exe = Path::new(env!("CARGO_BIN_EXE_relvo"));
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        output(exe, &["--version"]).trim(),
        format!("relvo {version}")
    );
    assert_eq!(
        output(exe, &["panel", "--version"]).trim(),
        format!("relvo-panel {version}")
    );
    assert_eq!(
        output(exe, &["agent", "--version"]).trim(),
        format!("relvo-agent {version}")
    );
    assert!(output(exe, &["--help"]).contains("relvo panel"));
    assert!(output(exe, &["panel", "--help"]).contains("service"));
    assert!(output(exe, &["agent", "--help"]).contains("enroll"));
    for (args, code) in [
        (&["agent", "--self-test"][..], 1),
        (&["agent", "--invalid"][..], 2),
    ] {
        assert_eq!(
            Command::new(exe).args(args).status().unwrap().code(),
            Some(code)
        );
    }
}

#[test]
fn legacy_installed_role_names_dispatch_without_extra_arguments() {
    let exe = Path::new(env!("CARGO_BIN_EXE_relvo"));
    let dir = std::env::temp_dir().join(format!("relvo-role-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());
    for role in ["relvo-agent", "relvo-panel"] {
        let alias = dir.join(role);
        std::os::unix::fs::symlink(exe, &alias).unwrap();
        assert_eq!(
            output(&alias, &["--version"]).trim(),
            format!("{role} {}", env!("CARGO_PKG_VERSION"))
        );
    }
}
