use super::{PanelServiceSpec, service_config, service_state};

/// `procd` ignores `cwd` on stock `OpenWrt`. Enter the state directory before
/// opening relative databases. `exec` keeps the PID tracked by the supervisor.
#[must_use]
pub fn render_procd(spec: &PanelServiceSpec) -> String {
    format!(
        "#!/bin/sh /etc/rc.common\nSTART=95\nSTOP=10\nUSE_PROCD=1\n\
PROG=\"{binary}\"\nNAME=\"{name}\"\n\nstart_service() {{\n\
\tprocd_open_instance\n\tprocd_set_param command /bin/sh -c 'cd \"$1\" && shift && exec \"$@\"' \"$NAME\" \"{state}\" \"$PROG\" \"--config\" \"{config}\"\n\
\tprocd_set_param respawn 3600 5 0\n\tprocd_set_param stdout 1\n\tprocd_set_param stderr 1\n\
\tprocd_close_instance\n}}\n",
        binary = spec.binary_path,
        config = service_config(spec),
        name = spec.name,
        state = if spec.state_dir.trim_end_matches('/') == "/var/lib/relvo" {
            format!("/etc/relvo/{}", spec.name)
        } else {
            service_state(spec)
        },
    )
}
