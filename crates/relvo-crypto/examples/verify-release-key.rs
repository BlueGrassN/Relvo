//! Run on the build host. Never execute cross-compiled release artifacts.
use relvo_crypto::upgrade_signing::{embedded_release_pubkey, parse_release_pubkey};
use std::{env, error::Error, fs, path::PathBuf};

fn verify_key(raw: &str, embedded: Option<&str>) -> Result<(), Box<dyn Error>> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("expected RELVO_RELEASE_PUBKEY as 64 lowercase hex characters".into());
    }
    if Some(raw) != embedded {
        return Err("compiled release verifier does not match the build input".into());
    }
    parse_release_pubkey(embedded)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let key = env::var("RELVO_RELEASE_PUBKEY")?;
    verify_key(&key, embedded_release_pubkey().as_deref())?;
    let mut args = env::args_os().skip(1);
    let dir = PathBuf::from(args.next().ok_or("expected a release directory")?);
    if args.next().is_some() {
        return Err("expected one release directory".into());
    }
    for binary in ["relvo", "relvo-agent", "relvo-panel"] {
        let data = fs::read(dir.join(binary))?;
        if !data.windows(key.len()).any(|chunk| chunk == key.as_bytes()) {
            return Err(format!("{binary} is missing the release verification key").into());
        }
        println!("{binary} contains the configured release verification key");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_missing_invalid_or_mismatched_input() {
        let key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        verify_key(key, Some(key)).unwrap();
        assert!(verify_key(key, None).is_err());
        assert!(verify_key(key, Some("different")).is_err());
        for bad in [String::new(), key.to_uppercase(), "0".repeat(64)] {
            assert!(verify_key(&bad, Some(&bad)).is_err());
        }
    }
}
