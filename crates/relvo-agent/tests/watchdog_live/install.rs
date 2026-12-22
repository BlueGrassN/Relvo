//! Use the normal signed updater through atomic swap and first restart.
//! Only package delivery, session creation and service control are local seams.
use std::{
    env,
    fmt::Write as _,
    fs,
    io::Read,
    path::Path,
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use super::{CONFIG, CURRENT, TASK, run_agent, target_version, validate_fixture};
use relvo_agent::{
    proxy_dial::base64_encode,
    updater::{
        CreateRemoveWriteProbe, Updater, UpdaterConfig, canonical_signing_payload,
        download::{FetchFuture, PackageFetcher},
        runtime_arch, runtime_os,
        selftest::CommandSelfTestRunner,
        watchdog::{
            ACK_POLL_INTERVAL, HEALTHY_ACK_TIMEOUT, RestartHook, WatchdogPaths, WatchdogSpawner,
        },
    },
};
use relvo_crypto::{Zeroizing, ed25519};
use relvo_proto::v1::UpgradeTask;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

const ORIGIN: &str = "https://watchdog.example.test:443";

struct LocalPackage(Vec<u8>);
impl PackageFetcher for LocalPackage {
    fn fetch<'a>(
        &'a self,
        _: &'a str,
        _: Option<Zeroizing<String>>,
        limit: u64,
        _: &'a [String],
    ) -> FetchFuture<'a> {
        assert!((self.0.len() as u64) <= limit);
        Box::pin(async { Ok(self.0.clone()) })
    }
}

pub(super) fn wait_file(path: &str) {
    let deadline = Instant::now() + Duration::from_secs(6);
    while !Path::new(path).is_file() {
        assert!(Instant::now() < deadline, "fixture handshake timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct IndependentSession;
impl WatchdogSpawner for IndependentSession {
    fn spawn_watchdog(&self, paths: &WatchdogPaths) -> Result<u32, String> {
        assert_eq!(paths.current_path, Path::new(CURRENT));
        assert_eq!(paths.task_id, TASK);
        assert!(paths.backup_path.is_file());
        if let Ok(launcher) = env::var("RELVO_FIXTURE_LAUNCH") {
            use relvo_agent::{service::render::InitSystem, updater::SelfReexecSpawner};
            let init = match launcher.as_str() {
                "systemd" => InitSystem::Systemd,
                "openrc" => InitSystem::OpenRc,
                "procd" => InitSystem::Procd,
                _ => panic!("unknown launcher"),
            };
            let pid = SelfReexecSpawner::new(init)
                .requiring_snapshot(true)
                .spawn_watchdog(paths)?;
            fs::write("ready", pid.to_string()).unwrap();
            return Ok(pid);
        }
        let mut child = Command::new("setsid")
            .arg(env::current_exe().unwrap())
            .args(["--ignored", "--exact", "watchdog_child"])
            .spawn()
            .unwrap();
        wait_file("ready");
        assert!(child.try_wait().unwrap().is_none());
        Ok(child.id())
    }
}

struct StartCandidate(Arc<Notify>);
impl RestartHook for StartCandidate {
    fn restart(&self) -> Result<(), String> {
        fs::write("swapped", b"1").unwrap();
        wait_file("stopped");
        if env::var_os("RELVO_FIXTURE_NATIVE").is_some() {
            #[expect(
                clippy::zombie_processes,
                reason = "the isolated PID 1 runner adopts and waits for this service after the installer exits"
            )]
            let child = run_agent().spawn().unwrap();
            fs::write("candidate.pid", child.id().to_string()).unwrap();
        } else {
            let exit = run_agent().status().unwrap();
            assert_eq!(exit.code(), Some(101), "candidate must panic at startup");
        }
        self.0.notify_one();
        Ok(())
    }
}

#[tokio::test]
#[ignore = "scripts/test-watchdog-live.py starts the signed installation"]
async fn signed_install() {
    validate_fixture();
    let now = i64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()).unwrap();
    let mut bytes = Vec::new();
    let max = 256 * 1024 * 1024;
    fs::File::open("candidate")
        .unwrap()
        .take(max + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() as u64 <= max);

    let mut sha256_hex = String::with_capacity(64);
    for byte in Sha256::digest(&bytes) {
        write!(sha256_hex, "{byte:02x}").unwrap();
    }
    let key = ed25519::generate_keypair().unwrap();
    let mut task = UpgradeTask {
        task_id: TASK.into(),
        target_version: target_version().into(),
        package_url: format!("{ORIGIN}/agent"),
        sha256_hex,
        ed25519_sig_b64: String::new(),
        requires_panel_token: false,
        issued_at_unix: now - 1,
        expires_at_unix: now + 300,
        target_os: runtime_os().into(),
        target_arch: runtime_arch().into(),
        package_size_bytes: bytes.len() as u64,
    };
    let sig = ed25519::sign(&key, &canonical_signing_payload(&task));
    task.ed25519_sig_b64 = base64_encode(&sig);
    let stopped = Arc::new(Notify::new());
    let updater = Updater {
        config: UpdaterConfig {
            node_id: "test-ingress".into(),
            current_version: env!("CARGO_PKG_VERSION").into(),
            release_pubkey: Some(ed25519::public_key_to_hex(&key.verifying_key())),
            trusted_origins: vec![ORIGIN.into()],
            current_binary: CURRENT.into(),
            state_dir: "state".into(),
            config_path: Some(CONFIG.into()),
            healthy_ack_timeout: HEALTHY_ACK_TIMEOUT,
            ack_poll_interval: ACK_POLL_INTERVAL,
        },
        fetcher: LocalPackage(bytes),
        self_test: CommandSelfTestRunner::default(),
        watchdog: IndependentSession,
        restart_hook: StartCandidate(stopped.clone()),
        write_probe: CreateRemoveWriteProbe,
        sink: Arc::new(|_| {}),
        token_provider: Arc::new(|| None),
        now_unix: Arc::new(move || now),
        commit_rename: Arc::new(|from, to| fs::rename(from, to)),
    };
    // Model the old updater disappearing at restart. No parent process
    // remains to roll back, write an ack or rescue the watchdog.
    tokio::select! {
        outcome = updater.run(&task) => panic!("installation ended before restart: {outcome:?}"),
        () = stopped.notified() => {}
    }
}
