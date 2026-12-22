use super::*;
use clap::Parser;
use relvo_agent::service::CommandOutput;
use std::path::PathBuf;
use std::sync::Mutex;
use uuid::Uuid;

const RULES: &str = "local_node = '00000000-0000-0000-0000-000000000001'
[[rules]]
id = '00000000-0000-0000-0000-000000000002'
listen = '127.0.0.1:0'
protocol = 'tcp'
target_host = 'fixture.invalid'
target_port = 443
";

#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<Vec<String>>>,
    exit_code: i32,
}

impl CommandRunner for Recorder {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, ServiceError> {
        self.calls
            .lock()
            .map_err(|_| ServiceError::CommandFailed)?
            .push(argv.to_vec());
        Ok(CommandOutput {
            code: Some(self.exit_code),
            stdout: "recent log\n".into(),
        })
    }
}

struct User(u32);

impl PrivilegeProbe for User {
    fn euid(&self) -> u32 {
        self.0
    }
}

struct Fixture {
    root: PathBuf,
    manager: ServiceManager<Recorder, User, SelectedInit>,
    source: PathBuf,
}

impl Fixture {
    fn new(init: InitSystem) -> Result<Self> {
        let root = std::env::temp_dir().join(format!("relvo-standalone-{}", Uuid::new_v4()));
        fs::create_dir(&root)?;
        let paths = service_paths(&root, init);
        let source = root.join("bin");
        fs::write(&source, b"sample executable")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&source, fs::Permissions::from_mode(0o755))?;
        }
        fs::create_dir_all(&paths.etc_dir)?;
        fs::write(paths.etc_dir.join("rules.toml"), RULES)?;
        Ok(Self {
            root,
            manager: ServiceManager::new(Recorder::default(), User(0), SelectedInit(init), paths),
            source,
        })
    }

    fn run(&self, action: Action) -> Result<String> {
        let mut output = Vec::new();
        execute(&self.manager, action, &self.source, &mut output)?;
        Ok(String::from_utf8(output)?)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.root) {
            eprintln!("test fixture cleanup failed: {error}");
        }
    }
}

#[test]
fn all_service_actions_parse_without_a_foreground_config() {
    for command in ["install", "status", "restart", "logs", "uninstall"] {
        assert!(crate::Args::try_parse_from(["relvo", "service", command]).is_ok());
        let purge = crate::Args::try_parse_from(["relvo", "service", command, "--purge"]);
        assert_eq!(purge.is_ok(), command == "uninstall");
        assert!(
            crate::Args::try_parse_from(["relvo", "--low-memory", "service", command]).is_err()
        );
        assert!(
            crate::Args::try_parse_from(["relvo", "--config", "a", "service", command]).is_err()
        );
    }
}

#[test]
fn install_rejects_nonlocal_paths_and_unauthenticated_stages() -> Result<()> {
    let fixture = Fixture::new(InitSystem::Systemd)?;
    let path = fixture.manager.paths.etc_dir.join("rules.toml");
    let raw = RULES.replace("[[rules]]", "[trust]\nraw = true\n[[rules]]");
    let hop = "[[rules.hops]]\nnode_id = '00000000-0000-0000-0000-000000000000'\nscheme = 'raw'\nendpoint = '127.0.0.1:9443'\n";
    let stage = format!("plan_id = '{}'\nremaining = 2\n", Uuid::new_v4());
    for invalid in [
        format!("{raw}{hop}{hop}"),
        format!("{raw}{hop}{stage}"),
        format!("{raw}{hop}remaining = 1\n"),
        format!("{RULES}{hop}"),
    ] {
        fs::write(&path, invalid)?;
        assert!(fixture.run(Action::Install).is_err());
        assert!(
            !fixture
                .manager
                .paths
                .binary_path(&spec(InitSystem::Systemd))
                .exists()
        );
    }
    fs::write(&path, format!("{raw}{hop}"))?;
    fixture.run(Action::Install)?;
    Ok(())
}

#[test]
fn lifecycle_preserves_other_components_on_every_init() -> Result<()> {
    for init in [InitSystem::Systemd, InitSystem::OpenRc, InitSystem::Procd] {
        let fixture = Fixture::new(init)?;
        let paths = &fixture.manager.paths;
        let spec = spec(init);
        let unit = paths.unit_path(&spec, init);
        let other_unit = paths.unit_path(&ServiceSpec::agent(), init);
        fs::create_dir_all(&paths.unit_dir)?;
        let siblings = [
            other_unit,
            paths.etc_dir.join("relvo.other"),
            paths.etc_dir.join("agent.toml"),
            paths.etc_dir.join("relvo-panel.toml"),
            paths.state_dir.join("relvo-panel/db.sqlite"),
        ];
        for path in &siblings {
            fs::create_dir_all(path.parent().context("parent")?)?;
            fs::write(path, b"untouched")?;
        }
        fixture.run(Action::Install)?;
        fixture.run(Action::Install)?;
        let unit_text = fs::read_to_string(&unit)?;
        assert!(unit_text.contains("/usr/local/bin/relvo"));
        assert!(unit_text.contains("--config /etc/relvo/rules.toml"));
        let cwd = match init {
            InitSystem::Procd => "/etc/relvo/relvo",
            _ => "/var/lib/relvo/relvo",
        };
        assert!(unit_text.contains(cwd));
        assert!(fixture.root.join(cwd.trim_start_matches('/')).is_dir());
        if init == InitSystem::OpenRc {
            assert!(unit_text.contains("command_args=\"--config /etc/relvo/rules.toml\""));
            fs::create_dir_all(&paths.log_dir)?;
            fs::write(paths.log_path(&spec), "recent log\n")?;
        }
        assert_eq!(fixture.run(Action::Status)?, "active\n");
        fixture.run(Action::Restart)?;
        assert_eq!(fixture.run(Action::Logs)?, "recent log\n");
        fixture.run(Action::Uninstall { purge: false })?;
        assert!(!unit.exists());
        assert_eq!(fs::read_to_string(paths.etc_dir.join("rules.toml"))?, RULES);
        assert_eq!(fs::read(paths.binary_path(&spec))?, b"sample executable");
        assert!(paths.spec_state_dir(&spec).exists());
        fixture.run(Action::Install)?;
        fixture.run(Action::Uninstall { purge: true })?;
        fixture.run(Action::Uninstall { purge: true })?;
        assert!(!unit.exists());
        assert!(!paths.spec_state_dir(&spec).exists());
        assert!(!paths.binary_path(&spec).exists());
        assert!(!paths.etc_dir.join("rules.toml").exists());
        for path in siblings {
            assert_eq!(fs::read(path)?, b"untouched");
        }
        let calls = fixture
            .manager
            .runner
            .calls
            .lock()
            .map_err(|_| ServiceError::CommandFailed)?;
        for command in ["restart", "stop", "start"] {
            let command = match (init, command) {
                (InitSystem::Systemd, "start") => "enable",
                (InitSystem::Systemd, "stop") => "disable",
                _ => command,
            };
            assert!(calls.iter().any(|argv| {
                argv.iter().any(|a| a == command)
                    && argv
                        .iter()
                        .any(|a| a == "relvo" || a.ends_with("/init.d/relvo"))
            }));
        }
    }
    Ok(())
}

#[test]
fn invalid_config_and_foreign_units_never_start_a_service() -> Result<()> {
    let fixture = Fixture::new(InitSystem::Systemd)?;
    let paths = &fixture.manager.paths;
    let config = paths.etc_dir.join("rules.toml");
    fs::remove_file(&config)?;
    assert!(fixture.run(Action::Install).is_err());
    fs::write(&config, "bad input")?;
    assert!(fixture.run(Action::Install).is_err());
    fs::write(config, RULES)?;
    let unit = paths.unit_path(&spec(InitSystem::Systemd), InitSystem::Systemd);
    fs::create_dir_all(&paths.unit_dir)?;
    assert!(fixture.run(Action::Restart).is_err());
    fs::write(&unit, b"operator unit")?;
    assert!(fixture.run(Action::Restart).is_err());
    assert!(fixture.run(Action::Install).is_err());
    assert!(fixture.run(Action::Uninstall { purge: true }).is_err());
    assert_eq!(fs::read(unit)?, b"operator unit");
    assert!(!paths.binary_path(&spec(InitSystem::Systemd)).exists());
    assert!(
        fixture
            .manager
            .runner
            .calls
            .lock()
            .map_err(|_| ServiceError::CommandFailed)?
            .is_empty()
    );
    Ok(())
}

#[test]
fn no_purge_or_success_on_permission_or_supervisor_failure() -> Result<()> {
    let mut fixture = Fixture::new(InitSystem::Systemd)?;
    fixture.run(Action::Install)?;
    fixture.manager.privilege = User(1000);
    assert!(fixture.run(Action::Install).is_err());
    assert!(fixture.run(Action::Restart).is_err());
    assert!(fixture.run(Action::Uninstall { purge: true }).is_err());
    fixture.manager.privilege = User(0);
    fixture.manager.runner.exit_code = 1;
    assert!(fixture.run(Action::Logs).is_err());
    assert!(fixture.run(Action::Restart).is_err());
    assert!(fixture.run(Action::Uninstall { purge: true }).is_err());
    let paths = &fixture.manager.paths;
    assert!(
        paths
            .unit_path(&spec(InitSystem::Systemd), InitSystem::Systemd)
            .exists()
    );
    assert!(paths.binary_path(&spec(InitSystem::Systemd)).exists());
    assert!(paths.etc_dir.join("rules.toml").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn purge_rejects_symlinked_rules_and_state() -> Result<()> {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new(InitSystem::Systemd)?;
    fixture.run(Action::Install)?;
    let paths = &fixture.manager.paths;
    let state = paths.spec_state_dir(&spec(InitSystem::Systemd));
    let panel = paths.state_dir.join("relvo-panel");
    fs::create_dir(&panel)?;
    fs::write(panel.join("db"), b"keep")?;
    fs::remove_dir(&state)?;
    symlink(&panel, &state)?;
    assert!(fixture.run(Action::Uninstall { purge: true }).is_err());
    fs::remove_file(&state)?;
    let rules = paths.etc_dir.join("rules.toml");
    fs::remove_file(&rules)?;
    symlink(panel.join("db"), rules)?;
    assert!(fixture.run(Action::Uninstall { purge: true }).is_err());
    assert_eq!(fs::read(panel.join("db"))?, b"keep");
    assert!(
        paths
            .unit_path(&spec(InitSystem::Systemd), InitSystem::Systemd)
            .exists()
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn procd_uses_persistent_cli_state_with_volatile_var() -> Result<()> {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new(InitSystem::Procd)?;
    let paths = &fixture.manager.paths;
    let volatile = fixture.root.join("tmp");
    fs::create_dir(&volatile)?;
    symlink("tmp", fixture.root.join("var"))?;
    let siblings = [
        paths.etc_dir.join("agent.toml"),
        paths.etc_dir.join("relvo-panel.toml"),
        paths.etc_dir.join("relvo-agent/identity"),
        paths.etc_dir.join("relvo-panel/database"),
    ];
    for path in &siblings {
        fs::create_dir_all(path.parent().context("parent")?)?;
        fs::write(path, b"keep")?;
    }
    fixture.run(Action::Install)?;
    let unit = paths.unit_dir.join("relvo");
    assert!(fs::read_to_string(&unit)?.contains("\"$NAME\" \"/etc/relvo/relvo\" \"$PROG\""));
    let state = paths.etc_dir.join("relvo");
    fs::write(state.join("checkpoint"), b"saved")?;
    // Simulate a reboot with an empty volatile filesystem.
    fs::remove_dir(&volatile)?;
    fs::create_dir(&volatile)?;
    fixture.run(Action::Restart)?;
    fixture.run(Action::Uninstall { purge: false })?;
    assert_eq!(fs::read(state.join("checkpoint"))?, b"saved");
    fixture.run(Action::Install)?;
    let unrelated = volatile.join("lib/relvo/relvo");
    fs::create_dir_all(&unrelated)?;
    fs::write(unrelated.join("operator"), b"keep")?;
    fixture.run(Action::Uninstall { purge: true })?;
    assert!(!state.exists());
    assert!(!unit.exists());
    assert!(!paths.etc_dir.join("rules.toml").exists());
    assert_eq!(fs::read(unrelated.join("operator"))?, b"keep");
    for path in siblings {
        assert_eq!(fs::read(path)?, b"keep");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn procd_rejects_linked_state_and_foreign_units_before_mutation() -> Result<()> {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new(InitSystem::Procd)?;
    let paths = &fixture.manager.paths;
    let state = paths.etc_dir.join("relvo");
    let panel = paths.etc_dir.join("relvo-panel");
    let unit = paths.unit_dir.join("relvo");
    fs::create_dir(&panel)?;
    fs::write(panel.join("db"), b"keep")?;
    symlink(&panel, &state)?;
    assert!(fixture.run(Action::Install).is_err());
    assert!(fixture.run(Action::Uninstall { purge: true }).is_err());
    fs::remove_file(&state)?;
    fs::create_dir_all(&paths.unit_dir)?;
    fs::write(&unit, b"operator-managed")?;
    assert!(fixture.run(Action::Install).is_err());
    assert!(fixture.run(Action::Uninstall { purge: true }).is_err());
    assert_eq!(fs::read(unit)?, b"operator-managed");
    assert_eq!(fs::read(panel.join("db"))?, b"keep");
    assert_eq!(fs::read_to_string(paths.etc_dir.join("rules.toml"))?, RULES);
    assert!(
        fixture
            .manager
            .runner
            .calls
            .lock()
            .map_err(|_| ServiceError::CommandFailed)?
            .is_empty()
    );
    Ok(())
}
