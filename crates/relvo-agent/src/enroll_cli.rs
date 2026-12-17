//! Provision a fresh identity as the service user, without forwarding the
//! operator's token through argv, the generated config, or a token file.
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::config::{AgentConfig, MAX_TOKEN_BYTES};
use relvo_crypto::Zeroizing;

fn token_from(input: impl Read) -> Result<Zeroizing<String>, &'static str> {
    let mut token = Zeroizing::new(String::new());
    input
        .take(MAX_TOKEN_BYTES + 1)
        .read_to_string(&mut token)
        .map_err(|_| "invalid token input")?;
    if token.len() as u64 > MAX_TOKEN_BYTES {
        return Err("invalid token input");
    }
    while token.ends_with(['\r', '\n']) {
        token.pop();
    }
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("invalid token input");
    }
    Ok(token)
}

struct JoinLock(PathBuf);
impl Drop for JoinLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn provision(config_path: &Path, input: impl Read) -> Result<(), &'static str> {
    let (config, base) = AgentConfig::load(config_path).map_err(|error| error.startup_message())?;
    if config.enroll.is_none()
        || config
            .panel_public_key_hex
            .as_deref()
            .and_then(|hex| relvo_crypto::ed25519::public_key_from_hex(hex).ok())
            .is_none()
    {
        return Err("enrollment requires an HTTPS origin and panel verification key in the config");
    }
    let token = token_from(input)?;
    let id = &config.identity;
    let state = id.state_dir_path(&base);
    fs::create_dir_all(&state).map_err(|_| "cannot create the agent state directory")?;
    let path = state.join(".enrolling");
    let lock = OpenOptions::new().write(true).create_new(true).open(&path)
        .map_err(|_| "cannot lock enrollment: check state ownership and whether another enrollment is active")?;
    let _cleanup = JoinLock(path);
    let _lock = lock;
    // Refuse partial identities too; never consume a new token to silently
    // replace a key (including a dangling symlink).
    for file in [
        id.key_path(&base),
        id.cert_path(&base),
        id.ca_path(&base),
        id.node_id_path(&base),
        id.endpoints_path(&base),
    ] {
        match fs::symlink_metadata(&file) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Ok(_) => return Err("agent identity already exists; refusing to overwrite it"),
            Err(_) => return Err("cannot inspect the agent identity"),
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot initialize enrollment")?;
    rt.block_on(crate::enroll::enroll(&config, &base, token)).map_err(|_| "panel enrollment failed; check panel/agent configuration before issuing a fresh token")?;
    Ok(())
}

/// Enroll a new local identity once, taking the token exclusively from stdin.
pub fn run(path: &Path) -> ExitCode {
    match provision(path, std::io::stdin().lock()) {
        Ok(()) => {
            println!("agent identity enrolled");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_is_bounded_and_one_credential_only() {
        assert_eq!(token_from(&b"abc123\r\n"[..]).unwrap().as_str(), "abc123");
        for bad in [b"".as_slice(), b"a\nb", b"two words"] {
            assert!(token_from(bad).is_err());
        }
        let oversize = usize::try_from(MAX_TOKEN_BYTES + 1).unwrap();
        assert!(token_from(vec![b'a'; oversize].as_slice()).is_err());
    }

    #[test]
    fn existing_state_cannot_be_reenrolled() {
        let temp = std::env::temp_dir().join(format!("relvo-enroll-cli-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&temp).unwrap();
        let cfg = temp.join("agent.toml");
        let key = relvo_crypto::ed25519::generate_keypair().unwrap();
        let public = relvo_crypto::ed25519::public_key_to_hex(&key.verifying_key());
        fs::write(&cfg, format!("panel_public_key_hex = \"{public}\"\n[enroll]\nbase_url = \"https://localhost\"\n[identity]\nstate_dir = \"state\"\n")).unwrap();
        let state = temp.join("state");
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("node_id.txt"), "existing").unwrap();
        assert_eq!(
            provision(&cfg, &b"sample"[..]),
            Err("agent identity already exists; refusing to overwrite it")
        );
        assert!(!state.join(".enrolling").exists());
        assert_eq!(fs::read(state.join("node_id.txt")).unwrap(), b"existing");
        fs::remove_dir_all(temp).unwrap();
    }
}
