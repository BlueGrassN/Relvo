//! Refuse a wrong-unit upgrade before creating a backup or restarting anything.
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path};

use super::InitSystem;
use crate::service::control;

pub(super) fn verify(
    name: &str,
    binary: &Path,
    config: &Path,
    init: InitSystem,
) -> Result<u32, &'static str> {
    let pid =
        control::main_pid(name, init).map_err(|_| "the matching managed agent is not running")?;
    let mismatch = "running managed agent does not match this executable and --config path";
    let installed = fs::metadata(binary).map_err(|_| mismatch)?;
    for path in ["/proc/self/exe".to_owned(), format!("/proc/{pid}/exe")] {
        let live = fs::metadata(path).map_err(|_| mismatch)?;
        if (live.dev(), live.ino()) != (installed.dev(), installed.ino()) {
            return Err(mismatch);
        }
    }
    let mut bytes = Vec::new();
    fs::File::open(format!("/proc/{pid}/cmdline"))
        .and_then(|file| file.take(16385).read_to_end(&mut bytes))
        .map_err(|_| mismatch)?;
    if bytes.len() > 16384
        || bytes != format!("{}\0--config\0{}\0", binary.display(), config.display()).as_bytes()
    {
        return Err(mismatch);
    }
    Ok(pid)
}
