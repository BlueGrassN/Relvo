#![cfg(test)]
//! Verify the exact supervisor commands without touching installed units.
use super::*;
use std::sync::Mutex;

struct Host(InitSystem, u32);

impl PrivilegeProbe for Host {
    fn euid(&self) -> u32 {
        self.1
    }
}
impl InitProbe for Host {
    fn detect(&self) -> Option<InitSystem> {
        Some(self.0)
    }
}

struct Commands {
    responses: Vec<Result<i32, ServiceError>>,
    calls: Mutex<Vec<String>>,
}

impl CommandRunner for Commands {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, ServiceError> {
        let mut calls = self.calls.lock().unwrap();
        calls.push(argv.join(" "));
        let code = self.responses[calls.len() - 1].clone()?;
        Ok(CommandOutput {
            code: (code >= 0).then_some(code),
            stdout: String::new(),
        })
    }
}

fn fixture(
    init: InitSystem,
    uid: u32,
    responses: Vec<Result<i32, ServiceError>>,
) -> ServiceManager<Commands, Host, Host> {
    let runner = Commands {
        responses,
        calls: Mutex::default(),
    };
    ServiceManager::new(
        runner,
        Host(init, uid),
        Host(init, uid),
        PathSet::for_init(Path::new("/"), init),
    )
}

fn instance() -> ServiceSpec {
    ServiceSpec {
        name: "relvo-agent-east".into(),
        ..ServiceSpec::agent()
    }
}

const RESTART: &str = "systemctl restart relvo-agent-east";
const CLEAR: &str = "systemctl reset-failed relvo-agent-east";

#[test]
fn only_a_rejected_rollback_restart_resets_the_target_instance() {
    let mgr = fixture(InitSystem::Systemd, 0, vec![Ok(1), Ok(0), Ok(0)]);
    mgr.restart_restored(&instance()).unwrap();
    assert_eq!(
        mgr.runner.calls.into_inner().unwrap(),
        [RESTART, CLEAR, RESTART]
    );

    let mgr = fixture(InitSystem::Systemd, 0, vec![Ok(0)]);
    mgr.restart_restored(&instance()).unwrap();
    assert_eq!(mgr.runner.calls.into_inner().unwrap(), [RESTART]);

    let mgr = fixture(InitSystem::Systemd, 0, vec![Ok(1)]);
    assert_eq!(mgr.restart(&instance()), Err(ServiceError::CommandFailed));
    assert_eq!(mgr.runner.calls.into_inner().unwrap(), [RESTART]);
}

#[test]
fn reset_and_retry_errors_propagate_without_further_commands() {
    for codes in [vec![Ok(1), Ok(1)], vec![Ok(1), Ok(0), Ok(1)]] {
        let n = codes.len();
        let mgr = fixture(InitSystem::Systemd, 0, codes);
        assert_eq!(
            mgr.restart_restored(&instance()),
            Err(ServiceError::CommandFailed)
        );
        assert_eq!(
            mgr.runner.calls.into_inner().unwrap(),
            [RESTART, CLEAR, RESTART][..n]
        );
    }
    // A killed client did not report whether systemd accepted its request.
    let mgr = fixture(InitSystem::Systemd, 0, vec![Ok(-1)]);
    assert_eq!(
        mgr.restart_restored(&instance()),
        Err(ServiceError::CommandFailed)
    );
    assert_eq!(mgr.runner.calls.into_inner().unwrap(), [RESTART]);

    for err in [ServiceError::Timeout, ServiceError::CommandSpawn] {
        let mgr = fixture(InitSystem::Systemd, 0, vec![Err(err.clone())]);
        assert_eq!(mgr.restart_restored(&instance()), Err(err));
        assert_eq!(mgr.runner.calls.into_inner().unwrap(), [RESTART]);
    }
}

#[test]
fn recovery_obeys_root_name_and_init_checks() {
    let mgr = fixture(InitSystem::Systemd, 1000, vec![]);
    assert_eq!(
        mgr.restart_restored(&instance()),
        Err(ServiceError::NotRoot)
    );
    let mgr = fixture(InitSystem::Systemd, 0, vec![]);
    let mut invalid = instance();
    invalid.name = "--all".into();
    assert_eq!(
        mgr.restart_restored(&invalid),
        Err(ServiceError::InvalidSpecName)
    );
    for init in [InitSystem::OpenRc, InitSystem::Procd] {
        let mgr = fixture(init, 0, vec![Ok(1)]);
        assert_eq!(
            mgr.restart_restored(&instance()),
            Err(ServiceError::CommandFailed)
        );
        let calls = mgr.runner.calls.into_inner().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(!calls[0].contains("systemctl"));
    }
}
