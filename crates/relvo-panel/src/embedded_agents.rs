//! Release carrier suffix (RVPKG02): host ELF, amd64 Agent, arm64 Agent,
//! then an 88-byte footer: magic, two little-endian u64 lengths, two SHA-256s.
//! The release packager validates each ELF and the enclosing archive digest.
//! Runtime reads the executing inode and fails closed for a malformed suffix.
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context, ensure};
use relvo_panel_core::services::auth::sha256::{hex_encode, sha256};

const MAGIC: &[u8; 8] = b"RVPKG02\0";
const FOOTER: u64 = 88;
const LIMIT: u64 = 256 * 1024 * 1024;
const NAMES: [&str; 2] = ["relvo-agent-linux-amd64", "relvo-agent-linux-arm64"];
const MACHINES: [u8; 2] = [62, 183];

struct Agent {
    bytes: Vec<u8>,
    digest: String,
}

static AGENTS: OnceLock<Result<Option<[Agent; 2]>, String>> = OnceLock::new();

fn read_bundle(mut file: impl Read + Seek) -> anyhow::Result<Option<[Agent; 2]>> {
    let size = file.seek(SeekFrom::End(0))?;
    if size < FOOTER {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(size - FOOTER))?;
    let mut footer = [0u8; 88];
    file.read_exact(&mut footer)?;
    if &footer[..8] != MAGIC {
        return Ok(None);
    }
    ensure!(size <= LIMIT, "embedded release exceeds size limit");
    let lengths = [
        u64::from_le_bytes(footer[8..16].try_into()?),
        u64::from_le_bytes(footer[16..24].try_into()?),
    ];
    ensure!(
        lengths.iter().all(|n| (64..=LIMIT).contains(n)),
        "invalid embedded Agent length"
    );
    let host_len = size
        .checked_sub(FOOTER + lengths[0] + lengths[1])
        .context("invalid embedded release offsets")?;
    ensure!(host_len >= 64, "invalid embedded host length");
    file.seek(SeekFrom::Start(host_len))?;
    let mut agents = Vec::with_capacity(2);
    for (i, length) in lengths.into_iter().enumerate() {
        let mut bytes = vec![0u8; usize::try_from(length)?];
        file.read_exact(&mut bytes)?;
        let expected = &footer[24 + i * 32..56 + i * 32];
        ensure!(sha256(&bytes) == expected, "embedded Agent digest mismatch");
        ensure!(
            &bytes[..7] == b"\x7fELF\x02\x01\x01"
                && matches!(bytes[16], 2 | 3)
                && bytes[17] == 0
                && bytes[18] == MACHINES[i]
                && bytes[19] == 0,
            "embedded Agent architecture mismatch"
        );
        agents.push(Agent {
            bytes,
            digest: hex_encode(expected),
        });
    }
    Ok(Some(
        agents
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Agent set"))?,
    ))
}

fn agents() -> anyhow::Result<Option<&'static [Agent; 2]>> {
    AGENTS
        .get_or_init(|| {
            #[cfg(target_os = "linux")]
            let file = File::open("/proc/self/exe");
            #[cfg(not(target_os = "linux"))]
            let file = std::env::current_exe().and_then(File::open);
            file.map_err(anyhow::Error::from)
                .and_then(read_bundle)
                .map_err(|err| err.to_string())
        })
        .as_ref()
        .map(Option::as_ref)
        .map_err(|err| anyhow::anyhow!("{err}"))
}

/// Validate the embedded set once before server startup. Developer/legacy Panel
/// binaries without the suffix continue to use the configured package cache.
pub fn validate() -> anyhow::Result<()> {
    agents().map(|_| ())
}

/// Return an authenticated cache fallback only for the fixed Agent names.
pub fn artifact(name: &str) -> anyhow::Result<Option<Vec<u8>>> {
    let (base, digest) = name
        .strip_suffix(".sha256")
        .map_or((name, false), |base| (base, true));
    let Some(index) = NAMES.iter().position(|known| *known == base) else {
        return Ok(None);
    };
    Ok(agents()?.map(|agents| {
        if digest {
            format!("{}\n", agents[index].digest).into_bytes()
        } else {
            agents[index].bytes.clone()
        }
    }))
}

/// Export to an existing empty private staging directory (installer use only).
/// No existing files are opened for writing; callers remove staging on failure.
pub fn export(dir: &Path) -> anyhow::Result<()> {
    let agents = agents()?.context("executable does not contain a release Agent set")?;
    ensure!(
        dir.is_dir()
            && !dir.symlink_metadata()?.file_type().is_symlink()
            && dir.read_dir()?.next().is_none(),
        "expected an empty regular output directory"
    );
    for (name, agent) in NAMES.into_iter().zip(agents) {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(name))?
            .write_all(&agent.bytes)?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(format!("{name}.sha256")))?
            .write_all(format!("{}\n", agent.digest).as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn fixture() -> Vec<u8> {
        let mut host = vec![0; 64];
        let mut payloads = [vec![0; 64], vec![0; 64]];
        for (payload, machine) in payloads.iter_mut().zip(MACHINES) {
            payload[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            payload[16] = 2;
            payload[18] = machine;
            host.extend_from_slice(payload);
        }
        host.extend_from_slice(MAGIC);
        for payload in &payloads {
            host.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        }
        for payload in &payloads {
            host.extend_from_slice(&sha256(payload));
        }
        host
    }

    #[test]
    fn verifies_both_architectures_and_digests() {
        let agents = read_bundle(Cursor::new(fixture())).unwrap().unwrap();
        for (agent, machine) in agents.iter().zip(MACHINES) {
            assert_eq!(agent.bytes[18], machine);
            assert_eq!(agent.digest, hex_encode(&sha256(&agent.bytes)));
        }
        assert!(read_bundle(Cursor::new(vec![0; 100])).unwrap().is_none());
    }

    #[test]
    fn rejects_corrupt_payload_and_out_of_range_lengths() {
        let mut broken = fixture();
        broken[64] ^= 1;
        assert!(read_bundle(Cursor::new(broken)).is_err());
        let mut broken = fixture();
        let offset = broken.len() - 80;
        broken[offset..offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(read_bundle(Cursor::new(broken)).is_err());
    }
}
