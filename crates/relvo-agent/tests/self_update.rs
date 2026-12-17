//! E2E-26 watchdog self-update rollback (M3), with real
//! subprocess stub binaries (shell scripts in a temp dir):
//!
//! - (a) a tampered signature is rejected before any download
//!   and the live binary is byte-identical afterwards;
//! - (b) a validly signed package whose staged binary fails
//!   `--self-test` is rejected pre-swap by the real
//!   `CommandSelfTestRunner`;
//! - (c) a validly signed package that passes `--self-test`
//!   but crashes on start (`--version` fails) is swapped in,
//!   and the production watchdog logic
//!   (`run_watchdog_self_ack` + real `probe_binary_version`,
//!   driven here on a thread with a short injected timeout)
//!   rolls `.bak` back over the live binary; the restored
//!   binary then runs `--version` successfully.
//!
//! Signing uses the real `relvo-crypto` upgrade-signing API
//! with a test release keypair. Package delivery uses an
//! in-memory fetcher (the download seam); everything after
//! the fetch — hash check, self-test subprocess, atomic
//! rename, watchdog rollback — is production code paths.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use relvo_agent::proxy_dial::base64_encode;
use relvo_agent::updater::download::{FetchFuture, PackageFetcher};
use relvo_agent::updater::selftest::CommandSelfTestRunner;
use relvo_agent::updater::watchdog::{RestartHook, WatchdogPaths, WatchdogSpawner};
#[cfg(unix)]
use relvo_agent::updater::watchdog::{
    WatchdogOutcome, probe_binary_version, run_watchdog_self_ack,
};
use relvo_agent::updater::{
    CreateRemoveWriteProbe, Updater, UpdaterConfig, UpdaterError, canonical_signing_payload,
    runtime_arch, runtime_os,
};
use relvo_crypto::Zeroizing;
use relvo_proto::v1::UpgradeTask;
use sha2::{Digest, Sha256};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const NOW: i64 = 1_700_000_000;
const TRUSTED: &str = "https://panel.example:443";
const OLD_VERSION: &str = "1.0.0";
const NEW_VERSION: &str = "2.0.0";

const OLD_STUB: &[u8] = b"#!/bin/sh\n\
case \"$1\" in\n\
--version) echo \"relvo-agent 1.0.0\" ;;\n\
--self-test) [ \"$2\" = \"--config\" ] && [ -n \"$3\" ] || exit 1; exit 0 ;;\n\
esac\nexit 0\n";
const CRASHING_STUB: &[u8] = b"#!/bin/sh\n\
case \"$1\" in\n\
--self-test) [ \"$2\" = \"--config\" ] && [ -n \"$3\" ] || exit 1; exit 0 ;;\n\
esac\nexit 1\n";
#[cfg(unix)]
const SELFTEST_FAIL_STUB: &[u8] = b"#!/bin/sh\n\
case \"$1\" in\n\
--version) echo \"relvo-agent 2.0.0\" ;;\n\
--self-test) exit 1 ;;\n\
esac\nexit 0\n";
/// Version OK, but the `--self-test --config` health probe fails:
/// watchdog must roll back even though `--version` matches.
#[cfg(unix)]
const HEALTH_FAIL_STUB: &[u8] = b"#!/bin/sh\n\
case \"$1\" in\n\
--version) echo \"relvo-agent 2.0.0\" ;;\n\
--self-test) exit 1 ;;\n\
esac\nexit 0\n";

fn tempdir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "relvo-self-update-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn sha_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn write_executable(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write stub");
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod stub");
}

fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ---------- seams ----------

#[derive(Clone)]
struct MemFetcher {
    calls: Arc<AtomicU64>,
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl PackageFetcher for MemFetcher {
    fn fetch<'a>(
        &'a self,
        _url: &'a str,
        _panel_token: Option<Zeroizing<String>>,
        _max: u64,
        _trusted: &'a [String],
    ) -> FetchFuture<'a> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let bytes = self.bytes.lock().expect("fetcher lock").clone();
        Box::pin(async move { Ok(bytes) })
    }
}

#[derive(Clone, Default)]
struct CountingRestart {
    calls: Arc<AtomicU64>,
}

impl RestartHook for CountingRestart {
    fn restart(&self) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// Spawner that must never be reached on rejection paths.
#[derive(Clone, Default)]
struct RecordingSpawner {
    spawns: Arc<AtomicU64>,
}

impl WatchdogSpawner for RecordingSpawner {
    fn spawn_watchdog(&self, _paths: &WatchdogPaths) -> Result<u32, String> {
        self.spawns.fetch_add(1, Ordering::Relaxed);
        Ok(4242)
    }
}

/// Spawner that runs the production watchdog self-ack loop on
/// a thread (short injected timeout/poll), mirroring the
/// detached watchdog process the production spawner creates.
#[cfg(unix)]
#[derive(Clone)]
struct ThreadWatchdogSpawner {
    handle: Arc<Mutex<Option<std::thread::JoinHandle<WatchdogOutcome>>>>,
    restart: CountingRestart,
}

#[cfg(unix)]
impl WatchdogSpawner for ThreadWatchdogSpawner {
    fn spawn_watchdog(&self, paths: &WatchdogPaths) -> Result<u32, String> {
        let paths = paths.clone();
        let restart = self.restart.clone();
        let handle = std::thread::spawn(move || {
            run_watchdog_self_ack(
                &paths,
                Duration::from_secs(2),
                Duration::from_millis(50),
                Duration::from_millis(200),
                &restart,
                &probe_binary_version,
            )
        });
        *self.handle.lock().expect("handle lock") = Some(handle);
        Ok(4242)
    }
}

// ---------- fixture ----------

struct Fixture {
    dir: PathBuf,
    current: PathBuf,
    state_dir: PathBuf,
    release_pubkey: String,
    signing_key: relvo_crypto::ed25519::SigningKey,
}

impl Fixture {
    fn new(old_stub: &[u8]) -> Fixture {
        let dir = tempdir("fx");
        let current = dir.join("relvo-agent");
        write_executable(&current, old_stub);
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).expect("state dir");
        let signing_key = relvo_crypto::ed25519::generate_keypair().expect("release keypair");
        let release_pubkey = relvo_crypto::ed25519::public_key_to_hex(&signing_key.verifying_key());
        Fixture {
            dir,
            current,
            state_dir,
            release_pubkey,
            signing_key,
        }
    }

    fn config(&self) -> UpdaterConfig {
        UpdaterConfig {
            node_id: "node-e2e26".into(),
            current_version: OLD_VERSION.into(),
            release_pubkey: Some(self.release_pubkey.clone()),
            trusted_origins: vec![TRUSTED.into()],
            current_binary: self.current.clone(),
            state_dir: self.state_dir.clone(),
            config_path: Some(self.dir.join("agent.toml")),
            healthy_ack_timeout: Duration::from_secs(6),
            ack_poll_interval: Duration::from_millis(50),
        }
    }
    fn signed_task(&self, payload: &[u8], task_id: &str) -> UpgradeTask {
        let mut task = UpgradeTask {
            task_id: task_id.into(),
            target_version: NEW_VERSION.into(),
            package_url: "https://panel.example/pkg/relvo-agent.new".into(),
            sha256_hex: sha_hex(payload),
            ed25519_sig_b64: String::new(),
            requires_panel_token: false,
            issued_at_unix: NOW - 100,
            expires_at_unix: NOW + 3600,
            target_os: runtime_os().into(),
            target_arch: runtime_arch().into(),
            package_size_bytes: payload.len() as u64,
        };
        let sig = relvo_crypto::ed25519::sign(&self.signing_key, &canonical_signing_payload(&task));
        task.ed25519_sig_b64 = base64_encode(&sig);
        task
    }

    fn cleanup(self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn updater_with<W: WatchdogSpawner>(
    fx: &Fixture,
    watchdog: W,
    package: &[u8],
) -> (
    Updater<MemFetcher, CommandSelfTestRunner, W, CountingRestart, CreateRemoveWriteProbe>,
    Arc<AtomicU64>,
) {
    let calls = Arc::new(AtomicU64::new(0));
    let fetcher = MemFetcher {
        calls: calls.clone(),
        bytes: Arc::new(Mutex::new(package.to_vec())),
    };
    let updater = Updater {
        config: fx.config(),
        fetcher,
        self_test: CommandSelfTestRunner {
            timeout: Duration::from_secs(5),
        },
        watchdog,
        restart_hook: CountingRestart::default(),
        write_probe: CreateRemoveWriteProbe,
        sink: Arc::new(|_| {}),
        token_provider: Arc::new(|| None),
        now_unix: Arc::new(|| NOW),
        commit_rename: Arc::new(|from, to| fs::rename(from, to)),
    };
    (updater, calls)
}

#[tokio::test]
async fn e2e26_tampered_signature_rejected_current_unchanged() {
    let fx = Fixture::new(OLD_STUB);
    let before = fs::read(&fx.current).expect("read current");
    let spawner = RecordingSpawner::default();
    let (updater, fetch_calls) = updater_with(&fx, spawner.clone(), CRASHING_STUB);
    let mut task = fx.signed_task(CRASHING_STUB, "task-tampered");
    // Tamper `.sig`: flip the first base64 char (top 6 bits of
    // signature byte 0) to a different value, keeping the
    // encoding shape intact.
    let mut sig = task.ed25519_sig_b64.clone().into_bytes();
    sig[0] = if sig[0] == b'A' { b'B' } else { b'A' };
    task.ed25519_sig_b64 = String::from_utf8(sig).expect("sig utf8");

    let err = updater
        .run(&task)
        .await
        .expect_err("tampered sig must fail");
    assert!(
        matches!(err, UpdaterError::Signature),
        "expected Signature rejection, got {err:?}"
    );
    assert_eq!(
        fetch_calls.load(Ordering::Relaxed),
        0,
        "no download on bad sig"
    );
    assert_eq!(
        spawner.spawns.load(Ordering::Relaxed),
        0,
        "no watchdog spawn"
    );
    assert_eq!(fs::read(&fx.current).expect("read current"), before);
    assert_eq!(dir_entries(&fx.dir), ["relvo-agent", "state"]);
    fx.cleanup();
}

// The remaining tests execute /bin/sh stubs as real programs.
#[cfg(unix)]
#[tokio::test]
async fn e2e26_self_test_failure_rejected_pre_swap() {
    let fx = Fixture::new(OLD_STUB);
    let before = fs::read(&fx.current).expect("read current");
    let spawner = RecordingSpawner::default();
    let (updater, _calls) = updater_with(&fx, spawner.clone(), SELFTEST_FAIL_STUB);
    let task = fx.signed_task(SELFTEST_FAIL_STUB, "task-selftest");
    assert_eq!(
        probe_binary_version(&fx.current).as_deref(),
        Some(OLD_VERSION)
    );

    let err = updater
        .run(&task)
        .await
        .expect_err("self-test failure must fail");
    assert!(
        matches!(err, UpdaterError::SelfTest(_)),
        "expected SelfTest rejection, got {err:?}"
    );
    assert_eq!(spawner.spawns.load(Ordering::Relaxed), 0);
    assert_eq!(fs::read(&fx.current).expect("read current"), before);
    assert_eq!(dir_entries(&fx.dir), ["relvo-agent", "state"]);
    fx.cleanup();
}

#[cfg(unix)]
#[tokio::test]
async fn e2e26_crashing_new_binary_rolled_back_to_bak() {
    let fx = Fixture::new(OLD_STUB);
    let restart = CountingRestart::default();
    let spawner = ThreadWatchdogSpawner {
        handle: Arc::new(Mutex::new(None)),
        restart: restart.clone(),
    };
    let (mut updater, _calls) = updater_with(&fx, spawner.clone(), CRASHING_STUB);
    // The updater's own restart hook shares the watchdog's
    // counter so the combined restart count is observable.
    updater.restart_hook = restart.clone();
    let task = fx.signed_task(CRASHING_STUB, "task-crash");
    assert_eq!(
        probe_binary_version(&fx.current).as_deref(),
        Some(OLD_VERSION)
    );

    // The updater now gates `Succeeded` on the watchdog ack: the
    // crashing binary never earns one, so `run` returns
    // `WatchdogHealth` after the rollback completes (watchdog
    // thread at ~2s, updater ack deadline at 6s).
    let err = updater.run(&task).await.expect_err("health gate must fail");
    assert!(matches!(err, UpdaterError::WatchdogHealth), "{err:?}");
    let backup = fx.dir.join("relvo-agent.bak");
    assert!(!backup.exists(), ".bak consumed by rollback rename");

    // Watchdog (2s injected timeout) must roll .bak back well
    // inside a 30s polling deadline (never a fixed sleep).
    let deadline = Instant::now() + Duration::from_secs(30);
    let rolled_back = loop {
        if fs::read(&fx.current).is_ok_and(|b| b == OLD_STUB) {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(rolled_back, "watchdog did not restore .bak within 30s");

    let handle = spawner
        .handle
        .lock()
        .expect("handle lock")
        .take()
        .expect("watchdog thread spawned");
    let outcome = tokio::task::spawn_blocking(move || handle.join())
        .await
        .expect("join watchdog")
        .expect("watchdog thread panicked");
    assert_eq!(outcome, WatchdogOutcome::RolledBack);
    assert!(!backup.exists(), ".bak consumed by rollback rename");
    assert_eq!(
        dir_entries(&fx.state_dir),
        vec!["upgrade-seen.txt".to_owned()],
        "rollback clears the ack; only the replay ledger remains: {:?}",
        dir_entries(&fx.state_dir)
    );
    // Restored binary runs again, and both the updater restart
    // and the watchdog rollback restart fired.
    assert_eq!(
        probe_binary_version(&fx.current).as_deref(),
        Some(OLD_VERSION)
    );
    assert!(
        restart.calls.load(Ordering::Relaxed) >= 2,
        "updater + rollback restarts, got {}",
        restart.calls.load(Ordering::Relaxed)
    );
    fx.cleanup();
}

#[cfg(unix)]
#[test]
fn watchdog_health_probe_requires_self_test_config() {
    let dir = tempdir("health");
    let config = dir.join("agent.toml");
    fs::write(&config, b"[identity]\nstate_dir='state'\n").unwrap();
    // Version matches but `--self-test --config` fails -> unhealthy.
    let bad = dir.join("bad-bin");
    write_executable(&bad, HEALTH_FAIL_STUB);
    assert_eq!(probe_binary_version(&bad).as_deref(), Some(NEW_VERSION));
    assert_eq!(
        relvo_agent::updater::probe_binary_health(&bad, &config),
        None,
        "self-test failure must fail the health probe"
    );
    // Old stub passes --version 1.0.0 and --self-test --config.
    let good = dir.join("good-bin");
    write_executable(&good, OLD_STUB);
    assert_eq!(
        relvo_agent::updater::probe_binary_health(&good, &config).as_deref(),
        Some(OLD_VERSION)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn watchdog_self_ack_rolls_back_when_health_probe_fails() {
    let dir = tempdir("health-rollback");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let config = dir.join("agent.toml");
    fs::write(&config, b"[identity]\nstate_dir='state'\n").unwrap();
    let current = dir.join("relvo-agent");
    write_executable(&current, HEALTH_FAIL_STUB);
    let backup = dir.join("relvo-agent.bak");
    fs::write(&backup, OLD_STUB).unwrap();
    let paths = WatchdogPaths::for_task(&state_dir, "task-health", NEW_VERSION, &current, &config);
    let restart = CountingRestart::default();
    let probe = |binary: &Path| relvo_agent::updater::probe_binary_health(binary, &config);
    let outcome = run_watchdog_self_ack(
        &paths,
        Duration::from_millis(600),
        Duration::from_millis(20),
        Duration::from_millis(50),
        &restart,
        &probe,
    );
    assert_eq!(outcome, WatchdogOutcome::RolledBack);
    assert_eq!(
        fs::read(&current).unwrap(),
        OLD_STUB,
        "rollback restores .bak when health probe fails despite --version match"
    );
    assert!(restart.calls.load(Ordering::Relaxed) >= 1);
    let _ = fs::remove_dir_all(&dir);
}
