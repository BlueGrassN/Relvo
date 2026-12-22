#![cfg(test)]
//! Only exercise the injected command seam, never install into the host FHS.
use super::*;
use std::sync::Mutex;

struct Probe;
impl PrivilegeProbe for Probe {
    fn euid(&self) -> u32 {
        0
    }
}
impl InitProbe for Probe {
    fn detect(&self) -> Option<InitSystem> {
        Some(InitSystem::OpenRc)
    }
}

#[derive(Default)]
struct Alpine(Mutex<Vec<String>>);

impl CommandRunner for Alpine {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, ServiceError> {
        self.0.lock().unwrap().push(argv.join(" "));
        let code = match argv[0].as_str() {
            "id" => 1,
            "useradd" => return Err(ServiceError::Io(std::io::ErrorKind::NotFound)),
            "addgroup" | "adduser" => 0,
            _ => panic!("unexpected external command"),
        };
        Ok(CommandOutput {
            code: Some(code),
            stdout: String::new(),
        })
    }
}

#[test]
fn fhs_agent_maps_missing_shadow_binary_to_busybox_and_excludes_procd() {
    let paths = PathSet::for_init(Path::new("/"), InitSystem::OpenRc);
    let manager = ServiceManager::new(Alpine::default(), Probe, Probe, paths);
    let mut spec = ServiceSpec::agent();
    manager
        .ensure_service_user(&spec, InitSystem::Procd)
        .unwrap();
    manager
        .ensure_service_user(&spec, InitSystem::OpenRc)
        .unwrap();
    spec.user = "--invalid".into();
    assert_eq!(
        manager.ensure_service_user(&spec, InitSystem::OpenRc),
        Err(ServiceError::InvalidSpecName)
    );
    assert_eq!(
        manager.runner.0.into_inner().unwrap(),
        [
            "id relvo-agent",
            "useradd --help",
            "adduser --help",
            "addgroup -S relvo-agent",
            "adduser -S -D -H -s /sbin/nologin -G relvo-agent relvo-agent",
        ]
    );
}
