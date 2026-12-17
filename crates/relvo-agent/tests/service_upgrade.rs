#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

use relvo_agent::{
    service::{
        cli::ServiceCmd,
        render::{InitSystem, ServiceSpec, render_systemd},
    },
    updater::{WatchdogPaths, watchdog_argv},
};
use std::path::Path;

#[test]
fn watchdog_fixture_matches_native_unit() {
    let template = include_str!("../../../scripts/watchdog_fixture/agent.service");
    let rendered = render_systemd(&ServiceSpec::agent());
    assert_eq!(template[template.find("[Unit]").unwrap()..], rendered);
    assert!(
        rendered.contains("ExecStart=/usr/local/bin/relvo-agent --config /etc/relvo/agent.toml\n")
    );
    assert!(rendered.contains("KillMode=control-group\n"));
    assert!(rendered.contains("ProtectSystem=strict\n"));
    assert!(rendered.contains("ReadWritePaths=/var/lib/relvo/relvo-agent\n"));
}

#[test]
fn local_upgrade_requires_all_three_absolute_paths_and_no_extra_arguments() {
    let args = "upgrade --config /etc/relvo/agent.toml --task /srv/task.pb --package /srv/agent";
    let parse = |value: &str| {
        ServiceCmd::parse(
            &value
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
    };
    assert!(matches!(parse(args), Some(ServiceCmd::Upgrade { .. })));
    for bad in [
        args.replace("/srv/task.pb", "task.pb"),
        args.replace("/srv/agent", "agent"),
        args.replace("--config", "--unit"),
        args.replace("/etc/", "etc/"),
        format!("{args} --force"),
        args.replace(" --task /srv/task.pb", ""),
    ] {
        assert_eq!(parse(&bad), None);
    }
}

#[test]
fn managed_watchdog_binds_the_service_state_separately_from_administrator_ack() {
    let mut paths = WatchdogPaths::for_task(
        Path::new("/srv/admin"),
        "task-1",
        "1.2.3",
        Path::new("/usr/local/bin/relvo-agent"),
        Path::new("/etc/relvo/agent.toml"),
    );
    assert_eq!(
        watchdog_argv(InitSystem::Systemd, &paths)[4],
        "--relvo-watchdog"
    );
    paths.service_state = Some("/var/lib/relvo/relvo-agent".into());
    let argv = watchdog_argv(InitSystem::Systemd, &paths);
    assert_eq!(
        &argv[4..9],
        [
            "service",
            "watch-upgrade",
            "/var/lib/relvo/relvo-agent",
            "task-1",
            "/srv/admin/healthy_ack.task-1"
        ]
    );
    assert!(matches!(
        ServiceCmd::parse(&argv[5..]),
        Some(ServiceCmd::WatchUpgrade(_))
    ));
    assert_eq!(ServiceCmd::parse(&argv[5..argv.len() - 1]), None);
}

#[test]
fn openwrt_service_uses_the_persistent_directory() {
    use relvo_agent::service::{PathSet, render::render_procd};
    let paths = PathSet::for_init(Path::new("/"), InitSystem::Procd);
    let spec = ServiceSpec::agent();
    let state = paths.spec_state_dir(&spec);
    assert_eq!(state, Path::new("/etc/relvo/relvo-agent"));
    let cwd = format!("procd_set_param cwd \"{}\"", state.display());
    assert!(render_procd(&spec).contains(&cwd));
}
