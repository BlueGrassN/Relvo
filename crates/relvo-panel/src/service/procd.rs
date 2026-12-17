use super::{PANEL_CONFIG_PATH, PanelServiceSpec, service_state};

/// `OpenWrt` `procd` init script (root by procd convention; user/group dropped, stdout/stderr to syslog).
#[must_use]
pub fn render_procd(spec: &PanelServiceSpec) -> String {
    format!(
        "#!/bin/sh /etc/rc.common\nSTART=95\nSTOP=10\nUSE_PROCD=1\n\
PROG=\"{binary}\"\nNAME=\"{name}\"\n\nstart_service() {{\n\
\tprocd_open_instance\n\tprocd_set_param command \"$PROG\" \"--config\" \"{config}\"\n\
\tprocd_set_param respawn 3600 5 0\n\tprocd_set_param cwd \"{state}\"\n\tprocd_set_param stdout 1\n\tprocd_set_param stderr 1\n\
\tprocd_close_instance\n}}\n",
        binary = spec.binary_path,
        config = PANEL_CONFIG_PATH,
        name = spec.name,
        state = if spec.state_dir.trim_end_matches('/') == "/var/lib/relvo" {
            format!("/etc/relvo/{}", spec.name)
        } else {
            service_state(spec)
        },
    )
}
