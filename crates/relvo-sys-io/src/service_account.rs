//! Service identity provisioning for native Linux installs.
//! The caller checks privileges and account names, and runs argv without a shell.

/// Match the installer on systems using shadow tools or `BusyBox`. An existing
/// account is never modified. Only a missing executable permits changing tools.
pub fn ensure<E: Clone + Eq>(
    user: &str,
    group: &str,
    missing: &E,
    failed: E,
    mut run: impl FnMut(&[String]) -> Result<Option<i32>, E>,
) -> Result<(), E> {
    // Preserve permission and spawn errors. A process terminated by a signal
    // has no exit code and must not be treated as an unavailable command.
    let mut invoke = |argv: &[&str]| {
        let args: Vec<_> = argv.iter().copied().map(String::from).collect();
        match run(&args) {
            Ok(Some(code)) => Ok(Some(code)),
            Ok(None) => Err(failed.clone()),
            Err(e) if &e == missing => Ok(None),
            Err(e) => Err(e),
        }
    };
    match invoke(&["id", user])? {
        Some(0) => return Ok(()),
        Some(1) => {}
        _ => return Err(failed),
    }

    if invoke(&["useradd", "--help"])?.is_some() {
        // Both installers tolerate an existing group. Explicit -g / -G
        // requires that the chosen group actually exists on creation.
        let mut group_args = vec!["-g", group];
        if invoke(&["groupadd", "-r", group])?.is_none() && user == group {
            group_args = vec!["-U"];
        }
        for mut argv in [
            vec![
                "useradd",
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
            ],
            vec!["useradd", "-r", "-M", "-s", "/sbin/nologin"],
        ] {
            argv.extend_from_slice(&group_args);
            argv.push(user);
            if invoke(&argv)? == Some(0) {
                return Ok(());
            }
        }
    } else if invoke(&["adduser", "--help"])?.is_some() {
        invoke(&["addgroup", "-S", group])?;
        if invoke(&[
            "adduser",
            "-S",
            "-D",
            "-H",
            "-s",
            "/sbin/nologin",
            "-G",
            group,
            user,
        ])? == Some(0)
        {
            return Ok(());
        }
    }
    Err(failed)
}

#[cfg(test)]
mod tests;
