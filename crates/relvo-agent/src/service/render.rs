//! Pure init-unit renderers for `systemd`, `OpenRC`, and `procd`.
//!
//! No IO here: given a [`ServiceSpec`] these return the exact unit
//! bytes. The panel crate duplicates this shape for `relvo-panel`
//! (`crates/relvo-panel/src/service.rs`, doc cross-reference there);
//! keep the two renderers byte-identical modulo name/binary/port.

/// Which init system owns the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitSystem {
    Systemd,
    OpenRc,
    Procd,
}

/// Everything a renderer needs. `listen_port` below 1024 adds the
/// `CAP_NET_BIND_SERVICE` capability (systemd only; OpenRC/procd run
/// as their init's user semantics documented in `super`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub binary_path: String,
    pub description: String,
    pub user: String,
    pub group: String,
    pub state_dir: String,
    pub listen_port: Option<u16>,
    /// Agent TOML config passed as `--config <path>` on the command
    /// line (production runpath requires it; see `main.rs`).
    pub config_path: Option<String>,
}

impl ServiceSpec {
    /// Agent service: `/usr/local/bin/relvo-agent`, non-root sandbox.
    #[must_use]
    pub fn agent() -> Self {
        Self {
            name: "relvo-agent".into(),
            binary_path: "/usr/local/bin/relvo-agent".into(),
            description: "Relvo agent".into(),
            user: "relvo-agent".into(),
            group: "relvo-agent".into(),
            state_dir: "/var/lib/relvo".into(),
            listen_port: None,
            config_path: Some("/etc/relvo/agent.toml".into()),
        }
    }

    fn needs_bind_capability(&self) -> bool {
        self.listen_port.is_some_and(|p| p < 1024)
    }
}

/// Per-service state dir (`{state}/{name}`): deploy parity puts
/// state in the tree `uninstall --purge` removes, not the
/// shared `/var/lib/relvo` root.
fn service_state(spec: &ServiceSpec) -> String {
    format!("{}/{}", spec.state_dir.trim_end_matches('/'), spec.name)
}

/// `--config <path>` suffix for argv-style command lines (leading
/// space included); empty when the spec carries no config path.
fn config_suffix(spec: &ServiceSpec) -> String {
    match &spec.config_path {
        Some(path) if !path.is_empty() => format!(" --config {path}"),
        _ => String::new(),
    }
}

/// `OpenRC` passes program arguments using `command_args`.
fn config_args(spec: &ServiceSpec) -> String {
    match &spec.config_path {
        Some(path) if !path.is_empty() => format!("--config {path}"),
        _ => String::new(),
    }
}

/// systemd unit (`.service`) content. `KillMode=control-group` is
/// explicit: stopping the service kills only this unit's cgroup;
/// the updater watchdog lives in its own `relvo-watchdog-<task>`
/// scope unit and is NOT stopped by `systemctl stop <name>` (by
/// design, ≤30s; stop the scope explicitly if needed).
/// `CAP_NET_BIND_SERVICE` (Ambient + Bounding) is unconditional
/// (deploy parity): agent rule ports are operator-chosen and
/// may be < 1024, which the renderer cannot know.
#[must_use]
pub fn render_systemd(spec: &ServiceSpec) -> String {
    let state = service_state(spec);
    format!(
        "[Unit]\nDescription={description}\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nType=simple\nExecStart={binary}{config_suffix}\nUser={user}\nGroup={group}\n\
WorkingDirectory={state}\nRestart=on-failure\nRestartSec=2s\nKillMode=control-group\n\
CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n\
ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nNoNewPrivileges=yes\n\
LimitNOFILE=1048576\nReadWritePaths={state}\n\n\
[Install]\nWantedBy=multi-user.target\n",
        description = spec.description,
        binary = spec.binary_path,
        config_suffix = config_suffix(spec),
        user = spec.user,
        group = spec.group,
        state = state,
    )
}

/// `OpenRC` init script content (`#!/sbin/openrc-run`).
#[must_use]
pub fn render_openrc(spec: &ServiceSpec) -> String {
    let cap_lines = if spec.needs_bind_capability() {
        "capabilities=\"CAP_NET_BIND_SERVICE\"\n"
    } else {
        ""
    };
    // `OpenRC` opens logs as the unprivileged service user. Ensure the
    // file exists before dropping privileges, including after rotation.
    format!(
        "#!/sbin/openrc-run\numask 077\nname=\"{name}\"\ndescription=\"{description}\"\n\
command=\"{binary}\"\ncommand_user=\"{user}:{group}\"\n\
pidfile=\"/run/{name}.pid\"\ndirectory=\"{state}\"\ncommand_background=true\noutput_log=\"/var/log/{name}.log\"\nerror_log=\"/var/log/{name}.log\"\n{cap}command_args=\"{command_args}\"\nstart_pre() {{\n\tcheckpath -f -m 0600 -o \"$command_user\" \"$output_log\"\n}}\n",
        name = spec.name,
        description = spec.description,
        binary = spec.binary_path,
        user = spec.user,
        group = spec.group,
        state = service_state(spec),
        cap = cap_lines,
        command_args = config_args(spec),
    )
}

/// `procd` ignores `cwd` on stock `OpenWrt`. Use positional arguments for
/// the working directory and command. `exec` keeps the supervised PID.
/// NOTE: procd/OpenWrt runs services as root by convention — `user`,
/// `group`, and the bind capability are intentionally not emitted
/// (documented root exception); stdout/stderr go to syslog.
#[must_use]
pub fn render_procd(spec: &ServiceSpec) -> String {
    let _ = spec.needs_bind_capability();
    format!(
        "#!/bin/sh /etc/rc.common\nSTART=95\nSTOP=10\nUSE_PROCD=1\n\
PROG=\"{binary}\"\nNAME=\"{name}\"\n\nstart_service() {{\n\
\tprocd_open_instance\n\tprocd_set_param command /bin/sh -c 'cd \"$1\" && shift && exec \"$@\"' \"$NAME\" \"{state}\" \"$PROG\"{config_suffix}\n\
\tprocd_set_param respawn 3600 5 0\n\tprocd_set_param stdout 1\n\tprocd_set_param stderr 1\n\
\tprocd_close_instance\n}}\n",
        binary = spec.binary_path,
        config_suffix = config_suffix(spec),
        name = spec.name,
        state = if spec.state_dir.trim_end_matches('/') == "/var/lib/relvo" {
            format!("/etc/relvo/{}", spec.name)
        } else {
            service_state(spec)
        },
    )
}

/// Render for the detected init system.
#[must_use]
pub fn render(spec: &ServiceSpec, init: InitSystem) -> String {
    match init {
        InitSystem::Systemd => render_systemd(spec),
        InitSystem::OpenRc => render_openrc(spec),
        InitSystem::Procd => render_procd(spec),
    }
}

/// Supervisor argv sequences (pure data; execution goes through the
/// `CommandRunner` in `super`, never a shell string).
#[must_use]
pub fn install_argv(spec_name: &str, init: InitSystem) -> Vec<Vec<String>> {
    match init {
        InitSystem::Systemd => vec![
            vec!["systemctl".into(), "daemon-reload".into()],
            vec![
                "systemctl".into(),
                "enable".into(),
                "--now".into(),
                spec_name.into(),
            ],
        ],
        InitSystem::OpenRc => vec![
            vec![
                "rc-update".into(),
                "add".into(),
                spec_name.into(),
                "default".into(),
            ],
            vec!["rc-service".into(), spec_name.into(), "start".into()],
        ],
        InitSystem::Procd => vec![
            vec![format!("/etc/init.d/{spec_name}"), "enable".into()],
            vec![format!("/etc/init.d/{spec_name}"), "start".into()],
        ],
    }
}

/// Uninstall argv (stop/disable side; unit-file removal is fs).
#[must_use]
pub fn uninstall_argv(spec_name: &str, init: InitSystem) -> Vec<Vec<String>> {
    match init {
        InitSystem::Systemd => vec![vec![
            "systemctl".into(),
            "disable".into(),
            "--now".into(),
            spec_name.into(),
        ]],
        InitSystem::OpenRc => vec![
            vec!["rc-service".into(), spec_name.into(), "stop".into()],
            vec![
                "rc-update".into(),
                "del".into(),
                spec_name.into(),
                "default".into(),
            ],
        ],
        InitSystem::Procd => vec![
            vec![format!("/etc/init.d/{spec_name}"), "stop".into()],
            vec![format!("/etc/init.d/{spec_name}"), "disable".into()],
        ],
    }
}

/// Status argv.
#[must_use]
pub fn status_argv(spec_name: &str, init: InitSystem) -> Vec<String> {
    match init {
        InitSystem::Systemd => vec!["systemctl".into(), "is-active".into(), spec_name.into()],
        InitSystem::OpenRc => vec!["rc-service".into(), spec_name.into(), "status".into()],
        InitSystem::Procd => vec![format!("/etc/init.d/{spec_name}"), "status".into()],
    }
}

/// Restart argv.
#[must_use]
pub fn restart_argv(spec_name: &str, init: InitSystem) -> Vec<String> {
    match init {
        InitSystem::Systemd => vec!["systemctl".into(), "restart".into(), spec_name.into()],
        InitSystem::OpenRc => vec!["rc-service".into(), spec_name.into(), "restart".into()],
        InitSystem::Procd => vec![format!("/etc/init.d/{spec_name}"), "restart".into()],
    }
}

/// Logs argv: `systemd` `journalctl`; `procd` `logread` (`procd` stdout/
/// stderr go to syslog — supervisor-native source); `OpenRC` reads the
/// rendered `output_log` file, so `None` here.
#[must_use]
pub fn logs_argv(spec_name: &str, init: InitSystem) -> Option<Vec<String>> {
    match init {
        InitSystem::Systemd => Some(vec![
            "journalctl".into(),
            "-u".into(),
            spec_name.into(),
            "--no-pager".into(),
            "-n".into(),
            "200".into(),
        ]),
        InitSystem::Procd => Some(vec!["logread".into(), "-e".into(), spec_name.into()]),
        InitSystem::OpenRc => None,
    }
}
