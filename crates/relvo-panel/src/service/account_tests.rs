#![cfg(test)]
//! The runner is fully simulated. Nothing touches real users or services.
use super::*;
use std::sync::Mutex;

struct Root;
impl PanelPrivilegeProbe for Root {
    fn euid(&self) -> u32 {
        0
    }
}

#[derive(Default)]
struct Alpine(Mutex<Vec<String>>);

impl PanelCommandRunner for Alpine {
    fn run(&self, argv: &[String]) -> Result<(Option<i32>, String), PanelServiceError> {
        self.0.lock().unwrap().push(argv.join(" "));
        let code = match argv[0].as_str() {
            "id" => 1,
            "useradd" => return Err(PanelServiceError::Io(std::io::ErrorKind::NotFound)),
            "addgroup" | "adduser" => 0,
            _ => panic!("unexpected external command"),
        };
        Ok((Some(code), String::new()))
    }
}

#[test]
fn fhs_panel_maps_missing_shadow_binary_to_busybox_and_excludes_procd() {
    let paths = PanelPathSet::for_init(Path::new("/"), InitSystem::OpenRc);
    let mut manager = PanelServiceManager::new(Alpine::default(), Root, paths, InitSystem::Procd);
    let mut spec = PanelServiceSpec::default();
    manager.ensure_service_user(&spec).unwrap();
    manager.init = InitSystem::OpenRc;
    manager.ensure_service_user(&spec).unwrap();
    spec.group = "--invalid".into();
    assert_eq!(
        manager.ensure_service_user(&spec),
        Err(PanelServiceError::InvalidSpecName)
    );
    assert_eq!(
        manager.runner.0.into_inner().unwrap(),
        [
            "id relvo-panel",
            "useradd --help",
            "adduser --help",
            "addgroup -S relvo-panel",
            "adduser -S -D -H -s /sbin/nologin -G relvo-panel relvo-panel",
        ]
    );
}
