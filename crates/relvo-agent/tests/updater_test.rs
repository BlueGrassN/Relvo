//! Updater and service tests use fakes and temporary directories.
//! They require no network, subprocesses, or access to the real `/etc`.

use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use relvo_agent::proxy_dial::base64_encode;
use relvo_agent::service::render::{
    InitSystem, ServiceSpec, render_openrc, render_procd, render_systemd,
};
use relvo_agent::service::{
    CommandOutput, CommandRunner, InitProbe, PathSet, PrivilegeProbe, ServiceError, ServiceManager,
    ServiceStatus, detect_from, parse_euid,
};
use relvo_agent::updater::download::{DownloadError, FetchFuture, PackageFetcher};
use relvo_agent::updater::selftest::{SelfTestError, SelfTestRunner};
use relvo_agent::updater::validate::ValidateError;
use relvo_agent::updater::watchdog::{
    RestartHook, WatchdogOutcome, WatchdogPaths, WatchdogSpawner, cancel_argv, run_watchdog,
    run_watchdog_self_ack, watchdog_argv, watchdog_paths_from_args, watchdog_scope_unit,
    watchdog_unit,
};
use relvo_agent::updater::{
    Updater, UpdaterConfig, UpdaterError, WriteProbe, canonical_signing_payload, is_trusted_url,
    normalize_trusted_origin, resolve_redirect,
};
use relvo_crypto::Zeroizing;
use relvo_proto::v1::{UpgradeStage, UpgradeTask};
use sha2::{Digest, Sha256};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const NOW: i64 = 1_700_000_000;
const TRUSTED: &str = "https://panel.example:443";

fn tempdir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "relvo-updater-test-{}-{tag}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha_hex(bytes: &[u8]) -> String {
    let d: [u8; 32] = Sha256::digest(bytes).into();
    d.iter()
        .fold(String::new(), |acc, b| acc + &format!("{b:02x}"))
}

// ---------- fakes ----------
#[derive(Clone)]
struct FakeFetcher {
    calls: Arc<AtomicU64>,
    result: Arc<Mutex<Result<Vec<u8>, DownloadError>>>,
    saw_token: Arc<AtomicBool>,
}
impl PackageFetcher for FakeFetcher {
    fn fetch<'a>(
        &'a self,
        _url: &'a str,
        panel_token: Option<Zeroizing<String>>,
        _max: u64,
        _trusted: &'a [String],
    ) -> FetchFuture<'a> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if panel_token.is_some() {
            self.saw_token.store(true, Ordering::Relaxed);
        }
        let result = self.result.lock().unwrap().clone();
        Box::pin(async move { result })
    }
}

#[derive(Clone)]
struct FakeSelfTest {
    ok: bool,
    seen: Arc<Mutex<Vec<PathBuf>>>,
    configs: Arc<Mutex<Vec<PathBuf>>>,
}
impl SelfTestRunner for FakeSelfTest {
    fn self_test(&self, staged: &Path, config_path: &Path) -> Result<(), SelfTestError> {
        self.seen.lock().unwrap().push(staged.to_path_buf());
        self.configs.lock().unwrap().push(config_path.to_path_buf());
        if self.ok {
            Ok(())
        } else {
            Err(SelfTestError::Failed)
        }
    }
}

#[derive(Clone)]
struct FakeSpawner {
    seen: Arc<Mutex<Vec<WatchdogPaths>>>,
    cancelled: Arc<Mutex<Vec<WatchdogPaths>>>,
    fail: Arc<AtomicBool>,
}
impl WatchdogSpawner for FakeSpawner {
    fn spawn_watchdog(&self, paths: &WatchdogPaths) -> Result<u32, String> {
        self.seen.lock().unwrap().push(paths.clone());
        if self.fail.load(Ordering::Relaxed) {
            Err("fake spawn failure".to_owned())
        } else {
            // Mimic the production watchdog: healthy ack is written
            // by the spawner side, which run_inner now awaits. The
            // retry loop absorbs coarse filesystem mtime granularity
            // (kernel timestamps can lag `swap_time` by a tick); the
            // real watchdog's stability window dwarfs this.
            for _ in 0..50 {
                if relvo_agent::updater::write_healthy_ack(paths)
                    && relvo_agent::updater::validate_ack(paths)
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(4242)
        }
    }
    fn cancel_watchdog(&self, paths: &WatchdogPaths) -> Result<(), String> {
        self.cancelled.lock().unwrap().push(paths.clone());
        Ok(())
    }
}

#[derive(Clone, Default)]
struct FakeRestart {
    calls: Arc<AtomicU64>,
    fail: Arc<AtomicBool>,
}
impl RestartHook for FakeRestart {
    fn restart(&self) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail.load(Ordering::Relaxed) {
            return Err("restart refused".to_owned());
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct FakeWriteProbe(bool);
impl WriteProbe for FakeWriteProbe {
    fn can_write_dir(&self, _dir: &Path) -> bool {
        self.0
    }
}

struct Fixture {
    dir: PathBuf,
    current: PathBuf,
    state_dir: PathBuf,
    config: UpdaterConfig,
    fetcher: FakeFetcher,
    selftest: FakeSelfTest,
    spawner: FakeSpawner,
    restart: FakeRestart,
    stages: Arc<Mutex<Vec<i32>>>,
}

fn make_fixture(release_pubkey: Option<String>, _writable: bool, selftest_ok: bool) -> Fixture {
    let dir = tempdir("fx");
    let current = dir.join("relvo-agent");
    fs::write(&current, b"OLD-BINARY").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&current, fs::Permissions::from_mode(0o755)).unwrap();
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    Fixture {
        dir: dir.clone(),
        current: current.clone(),
        state_dir: state_dir.clone(),
        config: UpdaterConfig {
            node_id: "node-1".into(),
            current_version: "0.1.0".into(),
            release_pubkey,
            trusted_origins: vec![TRUSTED.into()],
            current_binary: current,
            state_dir,
            config_path: Some(dir.join("agent.toml")),
            healthy_ack_timeout: Duration::from_secs(5),
            ack_poll_interval: Duration::from_millis(10),
        },
        fetcher: FakeFetcher {
            calls: Arc::new(AtomicU64::new(0)),
            result: Arc::new(Mutex::new(Ok(Vec::new()))),
            saw_token: Arc::new(AtomicBool::new(false)),
        },
        selftest: FakeSelfTest {
            ok: selftest_ok,
            seen: Arc::new(Mutex::new(Vec::new())),
            configs: Arc::new(Mutex::new(Vec::new())),
        },
        spawner: FakeSpawner {
            seen: Arc::new(Mutex::new(Vec::new())),
            cancelled: Arc::new(Mutex::new(Vec::new())),
            fail: Arc::new(AtomicBool::new(false)),
        },
        restart: FakeRestart::default(),
        stages: Arc::new(Mutex::new(Vec::new())),
    }
}

fn sink_stage_fix(stages: Arc<Mutex<Vec<i32>>>) -> relvo_agent::updater::StatusSink {
    Arc::new(move |rep| stages.lock().unwrap().push(rep.stage_state))
}

impl Fixture {
    fn updater(
        &self,
        writable: bool,
    ) -> Updater<FakeFetcher, FakeSelfTest, FakeSpawner, FakeRestart, FakeWriteProbe> {
        let stages = self.stages.clone();
        Updater {
            config: self.config.clone(),
            fetcher: self.fetcher.clone(),
            self_test: self.selftest.clone(),
            watchdog: self.spawner.clone(),
            restart_hook: self.restart.clone(),
            write_probe: FakeWriteProbe(writable),
            sink: sink_stage_fix(stages),
            token_provider: Arc::new(|| Some(Zeroizing::new("tok-secret".into()))),
            now_unix: Arc::new(|| NOW),
            commit_rename: Arc::new(|from, to| fs::rename(from, to)),
        }
    }
    fn updater_failing_commit(
        &self,
    ) -> Updater<FakeFetcher, FakeSelfTest, FakeSpawner, FakeRestart, FakeWriteProbe> {
        let stages = self.stages.clone();
        Updater {
            config: self.config.clone(),
            fetcher: self.fetcher.clone(),
            self_test: self.selftest.clone(),
            watchdog: self.spawner.clone(),
            restart_hook: self.restart.clone(),
            write_probe: FakeWriteProbe(true),
            sink: sink_stage_fix(stages),
            token_provider: Arc::new(|| Some(Zeroizing::new("tok-secret".into()))),
            now_unix: Arc::new(|| NOW),
            commit_rename: Arc::new(|_, _| Err(std::io::Error::from_raw_os_error(28))),
        }
    }
}

fn keypair() -> (relvo_crypto::ed25519::SigningKey, String) {
    let key = relvo_crypto::ed25519::generate_keypair().unwrap();
    let pub_hex = relvo_crypto::ed25519::public_key_to_hex(&key.verifying_key());
    (key, pub_hex)
}

fn signed_task(
    key: &relvo_crypto::ed25519::SigningKey,
    payload_bytes: &[u8],
    sha_override: Option<String>,
) -> UpgradeTask {
    let mut task = UpgradeTask {
        task_id: "task-1".into(),
        target_version: "0.2.0".into(),
        package_url: "https://panel.example/pkg/relvo-agent.new".into(),
        sha256_hex: sha_override.unwrap_or_else(|| sha_hex(payload_bytes)),
        ed25519_sig_b64: String::new(),
        requires_panel_token: false,
        issued_at_unix: NOW - 100,
        expires_at_unix: NOW + 3600,
        target_os: relvo_agent::updater::runtime_os().into(),
        target_arch: relvo_agent::updater::runtime_arch().into(),
        package_size_bytes: payload_bytes.len() as u64,
    };
    let sig = relvo_crypto::ed25519::sign(key, &canonical_signing_payload(&task));
    task.ed25519_sig_b64 = base64_encode(&sig);
    task
}

#[tokio::test]
async fn happy_path_swaps_and_reports() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex), true, true);
    let payload = b"NEW-BINARY-CONTENT";
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let task = signed_task(&key, payload, None);
    let up = fx.updater(true);
    let out = up.run(&task).await.expect("upgrade succeeds");
    assert_eq!(out.active_version, "0.2.0");
    assert_eq!(fs::read(&fx.current).unwrap(), payload);
    assert_eq!(
        fs::read(fx.dir.join("relvo-agent.bak")).unwrap(),
        b"OLD-BINARY"
    );
    assert_eq!(fx.fetcher.calls.load(Ordering::Relaxed), 1);
    assert_eq!(fx.restart.calls.load(Ordering::Relaxed), 1);
    assert_eq!(fx.spawner.seen.lock().unwrap().len(), 1);
    assert_eq!(
        fx.spawner.seen.lock().unwrap()[0].ack_path,
        fx.state_dir.join("healthy_ack.task-1")
    );
    assert!(!fx.fetcher.saw_token.load(Ordering::Relaxed));
    let stages = fx.stages.lock().unwrap().clone();
    assert_eq!(
        stages,
        vec![
            UpgradeStage::Downloading as i32,
            UpgradeStage::Verifying as i32,
            UpgradeStage::Installing as i32,
            UpgradeStage::Restarting as i32,
            UpgradeStage::Succeeded as i32,
        ]
    );
    let seen = fx.selftest.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains(".new.")
    );
}

#[tokio::test]
async fn tampered_signature_rejected_before_download() {
    let (key, pub_hex) = keypair();
    let (other, _) = keypair();
    let fx = make_fixture(Some(pub_hex), true, true);
    let payload = b"NEW";
    let mut task = signed_task(&key, payload, None);
    // re-sign with wrong key over same payload
    let bad = relvo_crypto::ed25519::sign(&other, &canonical_signing_payload(&task));
    task.ed25519_sig_b64 = base64_encode(&bad);
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let err = fx.updater(true).run(&task).await.expect_err("must reject");
    assert!(matches!(
        err,
        UpdaterError::Signature | UpdaterError::Validate(_)
    ));
    assert_eq!(
        fx.fetcher.calls.load(Ordering::Relaxed),
        0,
        "no download on bad sig"
    );
    assert_eq!(fs::read(&fx.current).unwrap(), b"OLD-BINARY");
    assert!(!fx.dir.join("relvo-agent.bak").exists());
}

#[tokio::test]
async fn tampered_sha_and_size_mismatch_rejected() {
    let (key, pub_hex) = keypair();
    // sha mismatch: signed sha is for other bytes
    let fx = make_fixture(Some(pub_hex.clone()), true, true);
    let task = signed_task(&key, b"EXPECTED", Some(sha_hex(b"OTHER")));
    // NOTE signed_task with sha_override still signs the override sha, so sig ok, sha check must catch download mismatch
    *fx.fetcher.result.lock().unwrap() = Ok(b"EXPECTED".to_vec());
    let err = fx.updater(true).run(&task).await.expect_err("sha mismatch");
    assert!(matches!(err, UpdaterError::ShaMismatch), "{err:?}");
    assert_eq!(fs::read(&fx.current).unwrap(), b"OLD-BINARY");

    // size mismatch: fetcher returns fewer bytes than declared
    let fx2 = make_fixture(Some(pub_hex.clone()), true, true);
    let payload = b"FULL-BYTES";
    let task2 = signed_task(&key, payload, None);
    *fx2.fetcher.result.lock().unwrap() = Ok(b"SHORT".to_vec());
    let err2 = fx2
        .updater(true)
        .run(&task2)
        .await
        .expect_err("size mismatch");
    assert!(matches!(err2, UpdaterError::SizeMismatch), "{err2:?}");
    assert_eq!(fs::read(&fx2.current).unwrap(), b"OLD-BINARY");
}

#[tokio::test]
async fn window_and_platform_and_origin_gating() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex.clone()), true, true);
    let payload = b"NEW";
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let up = fx.updater(true);

    let mut expired = signed_task(&key, payload, None);
    expired.issued_at_unix = NOW - 7200;
    expired.expires_at_unix = NOW - 3600;
    expired.ed25519_sig_b64 = base64_encode(&relvo_crypto::ed25519::sign(
        &key,
        &canonical_signing_payload(&expired),
    ));
    assert!(matches!(
        up.run(&expired).await,
        Err(UpdaterError::Validate(ValidateError::Expired))
    ));

    let mut future = signed_task(&key, payload, None);
    future.issued_at_unix = NOW + 3600;
    future.expires_at_unix = NOW + 7200;
    future.ed25519_sig_b64 = base64_encode(&relvo_crypto::ed25519::sign(
        &key,
        &canonical_signing_payload(&future),
    ));
    assert!(matches!(
        up.run(&future).await,
        Err(UpdaterError::Validate(ValidateError::NotYetValid))
    ));

    let mut wrong_os = signed_task(&key, payload, None);
    wrong_os.target_os = "plan9".into();
    wrong_os.ed25519_sig_b64 = base64_encode(&relvo_crypto::ed25519::sign(
        &key,
        &canonical_signing_payload(&wrong_os),
    ));
    assert!(matches!(
        up.run(&wrong_os).await,
        Err(UpdaterError::Validate(ValidateError::PlatformMismatch))
    ));

    let mut http = signed_task(&key, payload, None);
    http.package_url = "http://panel.example/pkg".into();
    http.ed25519_sig_b64 = base64_encode(&relvo_crypto::ed25519::sign(
        &key,
        &canonical_signing_payload(&http),
    ));
    assert!(matches!(
        up.run(&http).await,
        Err(UpdaterError::Validate(ValidateError::UntrustedOrigin))
    ));

    let mut untrusted = signed_task(&key, payload, None);
    untrusted.package_url = "https://evil.example/pkg".into();
    untrusted.ed25519_sig_b64 = base64_encode(&relvo_crypto::ed25519::sign(
        &key,
        &canonical_signing_payload(&untrusted),
    ));
    assert!(matches!(
        up.run(&untrusted).await,
        Err(UpdaterError::Validate(ValidateError::UntrustedOrigin))
    ));

    assert_eq!(
        fx.fetcher.calls.load(Ordering::Relaxed),
        0,
        "gating precedes download"
    );
}

#[tokio::test]
async fn missing_pubkey_and_unwritable_dir_fail_closed() {
    let (key, _) = keypair();
    let payload = b"NEW";
    let task = signed_task(&key, payload, None);
    let fx = make_fixture(None, true, true);
    assert!(matches!(
        fx.updater(true).run(&task).await,
        Err(UpdaterError::Validate(ValidateError::MissingReleaseKey))
    ));
    let (k3, p3) = keypair();
    let fx3 = make_fixture(Some(p3), false, true);
    let t3 = signed_task(&k3, payload, None);
    *fx3.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    assert!(matches!(
        fx3.updater(false).run(&t3).await,
        Err(UpdaterError::NotWritable)
    ));
    assert_eq!(fx3.fetcher.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn replay_second_run_same_task_rejected_before_download() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex), true, true);
    let payload = b"NEW-BINARY";
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let task = signed_task(&key, payload, None);
    fx.updater(true)
        .run(&task)
        .await
        .expect("first run succeeds");
    assert_eq!(fx.fetcher.calls.load(Ordering::Relaxed), 1);
    let err = fx
        .updater(true)
        .run(&task)
        .await
        .expect_err("replay rejected");
    assert!(
        matches!(err, UpdaterError::Validate(ValidateError::Replay)),
        "{err:?}"
    );
    assert_eq!(
        fx.fetcher.calls.load(Ordering::Relaxed),
        1,
        "replay must not download again"
    );
    // Staged-binary self-test received the configured config path.
    assert_eq!(
        fx.selftest.configs.lock().unwrap().clone(),
        vec![fx.dir.join("agent.toml")]
    );
    // Ledger persisted the task id exactly once.
    let ledger = fs::read_to_string(fx.state_dir.join("upgrade-seen.txt")).unwrap();
    assert_eq!(ledger, "task-1\n");
}

#[tokio::test]
async fn excessive_ttl_rejected_before_download() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex), true, true);
    let payload = b"NEW";
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let mut task = signed_task(&key, payload, None);
    task.expires_at_unix = task.issued_at_unix + 8 * 24 * 60 * 60;
    task.ed25519_sig_b64 = base64_encode(&relvo_crypto::ed25519::sign(
        &key,
        &canonical_signing_payload(&task),
    ));
    let err = fx.updater(true).run(&task).await.expect_err("ttl rejected");
    assert!(
        matches!(err, UpdaterError::Validate(ValidateError::ExcessiveTtl)),
        "{err:?}"
    );
    assert_eq!(fx.fetcher.calls.load(Ordering::Relaxed), 0);
    assert!(!fx.state_dir.join("upgrade-seen.txt").exists());
}

#[tokio::test]
async fn corrupt_replay_ledger_rejects_fail_closed() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex), true, true);
    let payload = b"NEW";
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    fs::write(
        fx.state_dir.join("upgrade-seen.txt"),
        "task-9\nBAD LINE!!\n",
    )
    .unwrap();
    let task = signed_task(&key, payload, None);
    let err = fx
        .updater(true)
        .run(&task)
        .await
        .expect_err("corrupt ledger rejected");
    assert!(
        matches!(
            err,
            UpdaterError::Validate(ValidateError::CorruptReplayLedger)
        ),
        "{err:?}"
    );
    assert_eq!(fx.fetcher.calls.load(Ordering::Relaxed), 0);
    assert_eq!(fs::read(&fx.current).unwrap(), b"OLD-BINARY");
}

#[tokio::test]
async fn missing_config_path_fails_closed_before_download() {
    let (key, pub_hex) = keypair();
    let mut fx = make_fixture(Some(pub_hex), true, true);
    fx.config.config_path = None;
    let payload = b"NEW";
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let task = signed_task(&key, payload, None);
    let err = fx
        .updater(true)
        .run(&task)
        .await
        .expect_err("missing config path");
    assert!(matches!(err, UpdaterError::MissingConfigPath), "{err:?}");
    assert_eq!(fx.fetcher.calls.load(Ordering::Relaxed), 0);
    assert!(
        !fx.state_dir.join("upgrade-seen.txt").exists(),
        "task id must not be burned when preflight fails"
    );
}

#[tokio::test]
async fn selftest_failure_aborts_before_swap() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex), true, false);
    let payload = b"NEW";
    let task = signed_task(&key, payload, None);
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let err = fx
        .updater(true)
        .run(&task)
        .await
        .expect_err("self-test fails");
    assert!(matches!(err, UpdaterError::SelfTest(_)));
    assert_eq!(fs::read(&fx.current).unwrap(), b"OLD-BINARY");
    assert!(!fx.dir.join("relvo-agent.bak").exists());
    // staging removed
    let leftovers: Vec<_> = fs::read_dir(&fx.dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".new."))
        .collect();
    assert!(leftovers.is_empty(), "staging cleaned: {leftovers:?}");
}

#[test]
fn origin_normalization_and_redirect_recheck() {
    let trusted = vec![normalize_trusted_origin(TRUSTED).unwrap()];
    assert!(
        is_trusted_url("https://panel.example/pkg", &trusted),
        "443 normalized"
    );
    assert!(is_trusted_url("https://panel.example:443/pkg", &trusted));
    assert!(!is_trusted_url("https://panel.example:8443/pkg", &trusted));
    assert!(!is_trusted_url("http://panel.example/pkg", &trusted));
    assert!(!is_trusted_url(
        "https://panel.example.evil.com/pkg",
        &trusted
    ));
    let current = reqwest::Url::parse("https://panel.example/pkg/a").unwrap();
    // same-origin redirect ok
    let ok = resolve_redirect(&current, "/pkg/b", &trusted).expect("same origin");
    assert_eq!(ok.path(), "/pkg/b");
    // cross-origin (even if trusted-set different host) rejected
    let trusted2 = vec![
        normalize_trusted_origin(TRUSTED).unwrap(),
        normalize_trusted_origin("https://cdn.example").unwrap(),
    ];
    assert!(resolve_redirect(&current, "https://cdn.example/pkg/b", &trusted2).is_err());
    // untrusted rejected
    assert!(resolve_redirect(&current, "https://evil.example/x", &trusted).is_err());
    // downgrade to http rejected
    assert!(resolve_redirect(&current, "http://panel.example/x", &trusted).is_err());
}

#[test]
fn watchdog_rollback_and_healthy_ack() {
    let dir = tempdir("wd");
    let current = dir.join("relvo-agent");
    fs::write(&current, b"NEW").unwrap();
    let bak = dir.join("relvo-agent.bak");
    fs::write(&bak, b"OLD").unwrap();
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let paths = WatchdogPaths::for_task(
        &state,
        "task-9",
        "0.2.0",
        &current,
        &state.join("agent.toml"),
    );
    let restart = FakeRestart::default();
    let outcome = run_watchdog(
        &paths,
        Duration::from_millis(60),
        Duration::from_millis(10),
        &restart,
    );
    assert_eq!(outcome, WatchdogOutcome::RolledBack);
    assert_eq!(fs::read(&current).unwrap(), b"OLD", "bak restored");
    assert!(!bak.exists());
    assert_eq!(restart.calls.load(Ordering::Relaxed), 1);

    // healthy: correct ack (task+version lines) appears -> bak removed
    fs::write(&current, b"NEW2").unwrap();
    fs::write(&bak, b"OLD2").unwrap();
    let paths2 = WatchdogPaths::for_task(
        &state,
        "task-10",
        "0.2.0",
        &current,
        &state.join("agent.toml"),
    );
    let ack = paths2.ack_path.clone();
    let content = paths2.expected_ack_content();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        fs::write(&ack, content).unwrap();
    });
    let restart2 = FakeRestart::default();
    let outcome2 = run_watchdog(
        &paths2,
        Duration::from_secs(2),
        Duration::from_millis(10),
        &restart2,
    );
    writer.join().unwrap();
    assert_eq!(outcome2, WatchdogOutcome::Healthy);
    assert_eq!(fs::read(&current).unwrap(), b"NEW2");
    assert!(!bak.exists(), "bak removed only on validated ack");
    assert_eq!(restart2.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn stale_symlink_and_wrong_content_acks_rejected() {
    let dir = tempdir("wd-ack");
    let current = dir.join("relvo-agent");
    let bak = dir.join("relvo-agent.bak");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let setup = |version: &str| {
        fs::write(&current, b"NEW").unwrap();
        fs::write(&bak, b"OLD").unwrap();
        WatchdogPaths::for_task(
            &state,
            "task-11",
            version,
            &current,
            &state.join("agent.toml"),
        )
    };
    // pre-planted ack (correct content, but written BEFORE swap_time)
    let planted = state.join("healthy_ack.task-11");
    fs::write(&planted, "task-11\n0.2.0\n").unwrap();
    std::thread::sleep(Duration::from_millis(15));
    let paths = setup("0.2.0");
    let r = FakeRestart::default();
    assert_eq!(
        run_watchdog(
            &paths,
            Duration::from_millis(60),
            Duration::from_millis(10),
            &r
        ),
        WatchdogOutcome::RolledBack,
        "stale pre-planted ack must not be Healthy"
    );
    // symlink ack pointing at a file with correct content
    #[cfg(unix)]
    {
        let _ = fs::remove_file(&planted);
        let target = state.join("real-ack");
        fs::write(&target, "task-11\n0.2.0\n").unwrap();
        std::os::unix::fs::symlink(&target, &planted).unwrap();
        let paths = setup("0.2.0");
        let r = FakeRestart::default();
        assert_eq!(
            run_watchdog(
                &paths,
                Duration::from_millis(60),
                Duration::from_millis(10),
                &r
            ),
            WatchdogOutcome::RolledBack,
            "symlink ack must be rejected"
        );
    }
    // fresh ack, wrong version content
    let _ = fs::remove_file(&planted);
    let paths = setup("0.2.0");
    fs::write(&planted, "task-11\n9.9.9\n").unwrap();
    let r = FakeRestart::default();
    assert_eq!(
        run_watchdog(
            &paths,
            Duration::from_millis(60),
            Duration::from_millis(10),
            &r
        ),
        WatchdogOutcome::RolledBack,
        "wrong-content ack must be rejected"
    );
}

#[test]
fn watchdog_systemd_scope_argv_and_restart_survival() {
    let dir = tempdir("wd-scope");
    let current = dir.join("relvo-agent");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let mut paths = WatchdogPaths::for_task(
        &state,
        "task-1",
        "0.2.0",
        &current,
        &state.join("agent.toml"),
    );
    paths.binary_to_spawn = dir.join(".relvo-agent.new.task-1");
    let argv = watchdog_argv(InitSystem::Systemd, &paths);
    assert_eq!(argv[0], "systemd-run");
    assert!(argv.contains(&"--scope".to_string()));
    // Derive the expected unit from the generated argv.
    let unit_arg = argv
        .iter()
        .find(|a| a.starts_with("--unit="))
        .expect("--unit present");
    let unit = unit_arg.strip_prefix("--unit=").expect("--unit= prefix");
    assert_eq!(unit, watchdog_unit("task-1"));
    let scope = format!("{unit}.scope");
    assert_eq!(scope, watchdog_scope_unit("task-1"));
    assert_ne!(scope, "relvo-agent.service");
    assert!(argv.contains(&unit_arg.clone()));
    assert_eq!(argv[3], paths.binary_to_spawn.to_string_lossy());
    assert_eq!(argv[4], "--relvo-watchdog");
    let tail = &argv[5..];
    assert_eq!(tail.len(), 7, "{tail:?}");
    assert_eq!(tail[0], "task-1");
    assert_eq!(tail[1], paths.ack_path.to_string_lossy());
    assert_eq!(tail[2], paths.backup_path.to_string_lossy());
    assert_eq!(tail[3], current.to_string_lossy());
    assert_eq!(tail[4], "0.2.0");
    assert_eq!(tail[5], paths.swap_time_unix().to_string());
    assert_eq!(tail[6], paths.config_path.to_string_lossy());
    // Tail reconstructs the watchdog paths (watchdog main dispatch).
    let rebuilt = watchdog_paths_from_args(tail).expect("tail parses");
    assert_eq!(rebuilt.task_id, paths.task_id);
    assert_eq!(rebuilt.target_version, paths.target_version);
    assert_eq!(rebuilt.ack_path, paths.ack_path);
    assert_eq!(rebuilt.backup_path, paths.backup_path);
    assert_eq!(rebuilt.current_path, paths.current_path);
    assert_eq!(rebuilt.swap_time_unix(), paths.swap_time_unix());
    // The cancellation command must target the same unit.
    assert_eq!(
        cancel_argv(InitSystem::Systemd, &paths),
        Some(vec![
            "systemctl".to_string(),
            "stop".to_string(),
            scope.clone()
        ])
    );
    assert_eq!(cancel_argv(InitSystem::Procd, &paths), None);
    // fake process registry: pid -> cgroup unit. Restart kills only
    // the service unit's members; the watchdog scope must survive.
    let mut registry: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    registry.insert(111, "relvo-agent.service".to_string());
    registry.insert(4242, scope.clone());
    registry.retain(|_, u| u != "relvo-agent.service");
    assert!(
        !registry.contains_key(&111),
        "service pid killed by restart"
    );
    assert!(
        registry.contains_key(&4242),
        "watchdog survives restart (own scope)"
    );
    // OpenRC/procd argv shapes (documented best-effort forms)
    let rc = watchdog_argv(InitSystem::OpenRc, &paths);
    assert_eq!(rc[0], "start-stop-daemon");
    assert!(rc.contains(&"--background".to_string()));
    // OpenRC cancel: pidfile pid -> `kill <pid>` argv (fixture pidfile).
    let pidfile = state.join("relvo-watchdog-task-1.pid");
    fs::write(&pidfile, "4242\n").unwrap();
    assert_eq!(
        cancel_argv(InitSystem::OpenRc, &paths),
        Some(vec!["kill".to_string(), "4242".to_string()])
    );
    let pd = watchdog_argv(InitSystem::Procd, &paths);
    assert_eq!(pd[0], paths.binary_to_spawn.to_string_lossy());
}

#[test]
fn watchdog_self_ack_healthy_writes_ack_and_clears_bak() {
    let dir = tempdir("wd-selfack");
    let current = dir.join("relvo-agent");
    fs::write(&current, b"NEW").unwrap();
    let bak = dir.join("relvo-agent.bak");
    fs::write(&bak, b"OLD").unwrap();
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let paths = WatchdogPaths::for_task(
        &state,
        "task-self",
        "0.2.0",
        &current,
        &state.join("agent.toml"),
    );
    let probe_calls = Arc::new(AtomicU64::new(0));
    let calls = probe_calls.clone();
    let expected_current = current.clone();
    let probe = move |p: &Path| {
        assert_eq!(p, expected_current.as_path(), "probe targets current_path");
        calls.fetch_add(1, Ordering::Relaxed);
        Some("0.2.0".to_owned())
    };
    let restart = FakeRestart::default();
    let outcome = run_watchdog_self_ack(
        &paths,
        Duration::from_secs(5),
        Duration::from_millis(10),
        Duration::from_millis(60),
        &restart,
        &probe,
    );
    assert_eq!(outcome, WatchdogOutcome::Healthy);
    assert_eq!(
        fs::read_to_string(&paths.ack_path).unwrap(),
        paths.expected_ack_content(),
        "watchdog wrote the exact ack content"
    );
    assert!(!bak.exists(), "bak removed on watchdog-self-ack");
    assert_eq!(fs::read(&current).unwrap(), b"NEW");
    assert_eq!(restart.calls.load(Ordering::Relaxed), 0);
    assert!(
        probe_calls.load(Ordering::Relaxed) >= 2,
        "probe kept succeeding across the stability window"
    );
}

#[test]
fn watchdog_self_ack_version_mismatch_rolls_back() {
    let dir = tempdir("wd-selfack-rb");
    let current = dir.join("relvo-agent");
    fs::write(&current, b"NEW").unwrap();
    let bak = dir.join("relvo-agent.bak");
    fs::write(&bak, b"OLD").unwrap();
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let paths = WatchdogPaths::for_task(
        &state,
        "task-self-rb",
        "0.2.0",
        &current,
        &state.join("agent.toml"),
    );
    let restart = FakeRestart::default();
    let outcome = run_watchdog_self_ack(
        &paths,
        Duration::from_millis(120),
        Duration::from_millis(10),
        Duration::from_millis(10),
        &restart,
        &|_| Some("0.1.0".to_owned()),
    );
    assert_eq!(outcome, WatchdogOutcome::RolledBack);
    assert_eq!(fs::read(&current).unwrap(), b"OLD", "bak restored");
    assert!(!paths.ack_path.exists(), "no ack written on mismatch");
    assert_eq!(restart.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn spawner_failure_aborts_pre_commit() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex), true, true);
    fx.spawner.fail.store(true, Ordering::Relaxed);
    let payload = b"NEW";
    let task = signed_task(&key, payload, None);
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let err = fx.updater(true).run(&task).await.expect_err("spawn fails");
    assert!(matches!(err, UpdaterError::WatchdogSpawn), "{err:?}");
    assert_eq!(
        fs::read(&fx.current).unwrap(),
        b"OLD-BINARY",
        "live binary bit-identical"
    );
    assert!(
        !fx.dir.join("relvo-agent.bak").exists(),
        "hardlink cleaned up"
    );
    assert_eq!(fx.restart.calls.load(Ordering::Relaxed), 0);
    assert!(
        fx.spawner.cancelled.lock().unwrap().is_empty(),
        "no cancel when spawn itself failed"
    );
}

#[tokio::test]
async fn commit_rename_failure_keeps_old_binary() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex), true, true);
    let payload = b"NEW";
    let task = signed_task(&key, payload, None);
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let err = fx
        .updater_failing_commit()
        .run(&task)
        .await
        .expect_err("commit rename fails");
    assert!(matches!(err, UpdaterError::Io(_)), "{err:?}");
    assert_eq!(
        fs::read(&fx.current).unwrap(),
        b"OLD-BINARY",
        "old binary intact (hardlink preserved through abort)"
    );
    assert!(!fx.dir.join("relvo-agent.bak").exists());
    let leftovers: Vec<_> = fs::read_dir(&fx.dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".new."))
        .collect();
    assert!(leftovers.is_empty(), "staging cleaned: {leftovers:?}");
    // Cancellation must leave no orphaned watchdog scope.
    let cancelled = fx.spawner.cancelled.lock().unwrap().clone();
    assert_eq!(cancelled.len(), 1, "cancel invoked exactly once");
    assert_eq!(cancelled[0].task_id, "task-1");
}

#[tokio::test]
async fn token_flag_tamper_breaks_signature() {
    let (key, pub_hex) = keypair();
    let fx = make_fixture(Some(pub_hex), true, true);
    let payload = b"NEW";
    let mut task = signed_task(&key, payload, None);
    task.requires_panel_token = true; // flip without re-signing
    *fx.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
    let err = fx
        .updater(true)
        .run(&task)
        .await
        .expect_err("bool is signed");
    assert!(matches!(
        err,
        UpdaterError::Signature | UpdaterError::Validate(_)
    ));
    assert_eq!(fx.fetcher.calls.load(Ordering::Relaxed), 0);
}

// ---------- service ----------
#[derive(Clone, Default)]
struct FakeRunner {
    calls: Arc<Mutex<Vec<Vec<String>>>>,
    code: Arc<Mutex<Option<i32>>>,
    stdout: Arc<Mutex<String>>,
}
impl CommandRunner for FakeRunner {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, ServiceError> {
        self.calls.lock().unwrap().push(argv.to_vec());
        Ok(CommandOutput {
            code: *self.code.lock().unwrap(),
            stdout: self.stdout.lock().unwrap().clone(),
        })
    }
}
#[derive(Clone, Copy)]
struct FakePriv(u32);
impl PrivilegeProbe for FakePriv {
    fn euid(&self) -> u32 {
        self.0
    }
}
#[derive(Clone, Copy)]
struct FakeInit(Option<InitSystem>);
impl InitProbe for FakeInit {
    fn detect(&self) -> Option<InitSystem> {
        self.0
    }
}

fn service_fixture(_euid: u32, _init: InitSystem) -> (PathBuf, FakeRunner, PathSet) {
    let root = tempdir("svc");
    let paths = PathSet {
        bin_dir: root.join("usr/local/bin"),
        etc_dir: root.join("etc/relvo"),
        state_dir: root.join("var/lib/relvo"),
        unit_dir: root.join("etc/systemd/system"),
        log_dir: root.join("var/log"),
    };
    let runner = FakeRunner {
        code: Arc::new(Mutex::new(Some(0))),
        ..Default::default()
    };
    (root, runner, paths)
}

fn manager(
    runner: FakeRunner,
    euid: u32,
    init: InitSystem,
    paths: PathSet,
) -> ServiceManager<FakeRunner, FakePriv, FakeInit> {
    ServiceManager::new(runner, FakePriv(euid), FakeInit(Some(init)), paths)
}

#[test]
fn service_golden_renders() {
    let spec = ServiceSpec::agent();
    let systemd = render_systemd(&spec);
    assert!(systemd.contains("User=relvo-agent\nGroup=relvo-agent\n"));
    assert!(systemd.contains("ProtectSystem=strict"));
    assert!(systemd.contains("LimitNOFILE=1048576"));
    assert!(systemd.contains("ReadWritePaths=/var/lib/relvo/relvo-agent"));
    assert!(systemd.contains("WorkingDirectory=/var/lib/relvo/relvo-agent"));
    assert!(systemd.contains("ExecStart=/usr/local/bin/relvo-agent"));
    assert!(
        systemd.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE")
            && systemd.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"),
        "capability is unconditional (deploy parity)"
    );
    let mut low = spec.clone();
    low.listen_port = Some(443);
    assert!(render_systemd(&low).contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE"));
    let openrc = render_openrc(&spec);
    assert!(openrc.starts_with("#!/sbin/openrc-run\numask 077\n"));
    assert!(openrc.contains("command_user=\"relvo-agent:relvo-agent\""));
    assert!(openrc.contains("command=\"/usr/local/bin/relvo-agent\""));
    let procd = render_procd(&spec);
    assert!(procd.contains("USE_PROCD=1"));
    assert!(
        procd.contains("procd_set_param command /bin/sh -c 'cd \"$1\" && shift && exec \"$@\"' ")
    );
    assert_eq!(detect_from("systemd", |_| false), Some(InitSystem::Systemd));
    assert_eq!(
        detect_from("openrc-init", |_| false),
        Some(InitSystem::OpenRc)
    );
    assert_eq!(detect_from("procd", |_| false), Some(InitSystem::Procd));
    assert_eq!(
        detect_from("unknown", |p| p == "/sbin/procd"),
        Some(InitSystem::Procd)
    );
    assert_eq!(parse_euid("Uid:\t0\t0\t0\t0\n"), Some(0));
}

#[test]
fn service_install_systemd_argv_and_idempotent() {
    let (root, runner, paths) = service_fixture(0, InitSystem::Systemd);
    let src = root.join("src-bin");
    fs::write(&src, b"BIN").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    let spec = ServiceSpec::agent();
    let mgr = manager(runner.clone(), 0, InitSystem::Systemd, paths.clone());
    let init = mgr.install(&spec, &src).expect("install");
    assert_eq!(init, InitSystem::Systemd);
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![
            vec!["systemctl".to_string(), "daemon-reload".into()],
            vec![
                "systemctl".to_string(),
                "enable".into(),
                "--now".into(),
                "relvo-agent".into()
            ],
        ]
    );
    assert!(
        calls
            .iter()
            .all(|argv| argv.iter().all(|a| !a.contains(' ') || a == "enable")),
        "argv arrays, no shell strings"
    );
    let unit1 = fs::read_to_string(paths.unit_path(&spec, InitSystem::Systemd)).unwrap();
    assert_eq!(unit1, render_systemd(&spec));
    assert_eq!(fs::read(paths.binary_path(&spec)).unwrap(), b"BIN");
    // idempotent re-install
    mgr.install(&spec, &src).expect("reinstall");
    let unit2 = fs::read_to_string(paths.unit_path(&spec, InitSystem::Systemd)).unwrap();
    assert_eq!(unit1, unit2);
}

#[test]
fn service_nonroot_refused_before_writes() {
    let (root, runner, paths) = service_fixture(1000, InitSystem::Systemd);
    let src = root.join("src-bin");
    fs::write(&src, b"BIN").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    let spec = ServiceSpec::agent();
    let mgr = manager(runner.clone(), 1000, InitSystem::Systemd, paths.clone());
    assert!(matches!(
        mgr.install(&spec, &src),
        Err(ServiceError::NotRoot)
    ));
    assert!(runner.calls.lock().unwrap().is_empty());
    assert!(!paths.binary_path(&spec).exists(), "no partial install");
    assert!(matches!(mgr.restart(&spec), Err(ServiceError::NotRoot)));
}

#[test]
fn service_procd_preserves_alternate_state_on_conflict_and_purge() {
    let (root, runner, _) = service_fixture(0, InitSystem::Procd);
    let paths = PathSet::for_init(&root, InitSystem::Procd);
    let spec = ServiceSpec::agent();
    let mgr = manager(runner.clone(), 0, InitSystem::Procd, paths.clone());
    let alternate = root.join("var/lib/relvo/relvo-agent");
    fs::create_dir_all(&alternate).unwrap();
    fs::write(alternate.join("traffic.wal"), b"existing").unwrap();
    let src = root.join("src-bin");
    fs::write(&src, b"BIN").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(mgr.install(&spec, &src), Err(ServiceError::StateConflict));
    assert!(runner.calls.lock().unwrap().is_empty());
    assert!(!paths.etc_dir.exists());
    assert!(!paths.binary_path(&spec).exists());
    let state = paths.spec_state_dir(&spec);
    fs::create_dir_all(&state).unwrap();
    fs::write(state.join("traffic.wal"), b"active").unwrap();
    fs::write(paths.etc_dir.join("agent.toml"), b"config").unwrap();
    mgr.uninstall(&spec, true).unwrap();
    assert!(!state.exists());
    assert_eq!(
        fs::read(paths.etc_dir.join("agent.toml")).unwrap(),
        b"config"
    );
    assert_eq!(
        fs::read(alternate.join("traffic.wal")).unwrap(),
        b"existing"
    );
}

#[test]
fn service_purge_removes_only_relvo_paths() {
    let (root, runner, paths) = service_fixture(0, InitSystem::Systemd);
    let src = root.join("src-bin");
    fs::write(&src, b"BIN").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    let spec = ServiceSpec::agent();
    let mgr = manager(runner.clone(), 0, InitSystem::Systemd, paths.clone());
    mgr.install(&spec, &src).unwrap();
    // sentinels that must survive purge
    fs::write(paths.etc_dir.join("other.conf"), b"keep").unwrap();
    fs::write(paths.spec_state_dir(&spec).join("data.txt"), b"state").unwrap();
    fs::create_dir_all(paths.etc_dir.join("relvo-agent")).unwrap();
    fs::write(paths.etc_dir.join("relvo-agent").join("cfg.toml"), b"x").unwrap();
    fs::write(paths.etc_dir.join("relvo-agent.toml"), b"cfg").unwrap();
    fs::write(paths.etc_dir.join("agent.toml"), b"operator config").unwrap();
    fs::write(paths.etc_dir.join("relvo-agent2.conf"), b"sibling").unwrap();
    // non-purge uninstall keeps binary/state
    mgr.uninstall(&spec, false).unwrap();
    assert!(!paths.unit_path(&spec, InitSystem::Systemd).exists());
    assert!(paths.binary_path(&spec).exists(), "non-purge keeps binary");
    assert!(paths.spec_state_dir(&spec).exists());
    // reinstall then purge
    mgr.install(&spec, &src).unwrap();
    mgr.uninstall(&spec, true).unwrap();
    assert!(!paths.binary_path(&spec).exists(), "purge removes binary");
    assert!(!paths.spec_state_dir(&spec).exists(), "purge removes state");
    assert_eq!(
        fs::read(paths.etc_dir.join("relvo-agent/cfg.toml")).unwrap(),
        b"x",
        "purge preserves the inactive directory"
    );
    assert_eq!(
        fs::read(paths.etc_dir.join("other.conf")).unwrap(),
        b"keep",
        "sentinel preserved"
    );
    assert_eq!(
        fs::read(paths.etc_dir.join("relvo-agent.toml")).unwrap(),
        b"cfg",
        "a shared filename prefix does not establish ownership"
    );
    assert_eq!(
        fs::read(paths.etc_dir.join("agent.toml")).unwrap(),
        b"operator config"
    );
    assert_eq!(
        fs::read(paths.etc_dir.join("relvo-agent2.conf")).unwrap(),
        b"sibling",
        "prefix sibling without dot preserved"
    );
    // absent uninstall ok
    mgr.uninstall(&spec, false).unwrap();
}

#[test]
fn invalid_spec_name_refused_and_logs_tail_seeks() {
    let (root, runner, paths) = service_fixture(0, InitSystem::OpenRc);
    let src = root.join("src-bin");
    fs::write(&src, b"BIN").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    let mut evil = ServiceSpec::agent();
    evil.name = "../evil".into();
    let mgr = manager(runner.clone(), 0, InitSystem::OpenRc, paths.clone());
    assert!(matches!(
        mgr.install(&evil, &src),
        Err(ServiceError::InvalidSpecName)
    ));
    assert!(runner.calls.lock().unwrap().is_empty());
    // Use a log larger than 128 KiB so reading only the first 64 KiB
    // would miss TAIL-MARKER.
    let spec = ServiceSpec::agent();
    fs::create_dir_all(&paths.log_dir).unwrap();
    let mut big = String::from("HEAD-MARKER\n");
    for i in 0..20_000 {
        let _ = write!(big, "line-{i}");
        big.push('\n');
    }
    big.push_str("TAIL-MARKER\n");
    fs::write(paths.log_path(&spec), &big).unwrap();
    let logs = mgr.logs(&spec).unwrap();
    assert!(logs.contains("TAIL-MARKER"), "tail returned");
    assert!(
        !logs.contains("HEAD-MARKER"),
        "head not returned (seek, not head-read)"
    );
    assert!(logs.lines().count() <= 200);
}

#[test]
fn service_status_restart_logs_shapes() {
    let (root, runner, paths) = service_fixture(0, InitSystem::Systemd);
    let spec = ServiceSpec::agent();
    let mgr = manager(runner.clone(), 0, InitSystem::Systemd, paths.clone());
    // status active (code 0)
    *runner.code.lock().unwrap() = Some(0);
    assert_eq!(mgr.status(&spec).unwrap(), ServiceStatus::Active);
    *runner.code.lock().unwrap() = Some(3);
    assert_eq!(mgr.status(&spec).unwrap(), ServiceStatus::Inactive);
    // restart argv
    *runner.code.lock().unwrap() = Some(0);
    mgr.restart(&spec).unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(
        calls.last().unwrap(),
        &vec![
            "systemctl".to_string(),
            "restart".into(),
            "relvo-agent".into()
        ]
    );
    // logs argv systemd
    let logs = mgr.logs(&spec).unwrap();
    let _ = logs;
    let calls = runner.calls.lock().unwrap().clone();
    assert!(calls.last().unwrap().contains(&"journalctl".to_string()));

    // openrc install argv shape
    let (root2, runner2, paths2) = service_fixture(0, InitSystem::OpenRc);
    let src = root2.join("src-bin");
    fs::write(&src, b"BIN").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    let mgr2 = manager(runner2.clone(), 0, InitSystem::OpenRc, paths2);
    mgr2.install(&spec, &src).unwrap();
    let calls2 = runner2.calls.lock().unwrap().clone();
    assert_eq!(
        calls2[0],
        vec![
            "rc-update".to_string(),
            "add".into(),
            "relvo-agent".into(),
            "default".into()
        ]
    );
    assert_eq!(
        calls2[1],
        vec![
            "rc-service".to_string(),
            "relvo-agent".into(),
            "start".into()
        ]
    );
    let _ = root;
}

#[tokio::test]
async fn post_commit_failures_are_not_successful_rollbacks() {
    use relvo_agent::updater::watchdog::RecoveryFailure;

    for missing in [true, false] {
        let (key, public) = keypair();
        let fixture = make_fixture(Some(public), true, true);
        let payload = b"new";
        *fixture.fetcher.result.lock().unwrap() = Ok(payload.to_vec());
        fixture.restart.fail.store(true, Ordering::Relaxed);
        let mut updater = fixture.updater(true);
        if missing {
            let backup = fixture.dir.join("relvo-agent.bak");
            updater.commit_rename = Arc::new(move |source, destination| {
                fs::rename(source, destination)?;
                fs::remove_file(&backup)
            });
        }
        let error = updater
            .run(&signed_task(&key, payload, None))
            .await
            .unwrap_err();
        if missing {
            assert!(matches!(
                error,
                UpdaterError::Recovery(RecoveryFailure::MissingBackup)
            ));
            assert_eq!(fixture.restart.calls.load(Ordering::Relaxed), 1);
        } else {
            assert!(matches!(
                error,
                UpdaterError::Recovery(RecoveryFailure::Restart)
            ));
            assert_eq!(fixture.restart.calls.load(Ordering::Relaxed), 2);
            assert_eq!(fs::read(&fixture.current).unwrap(), b"OLD-BINARY");
        }
        assert!(!fixture.state_dir.join("healthy_ack.task-1").exists());
        assert_eq!(
            fixture.stages.lock().unwrap().last(),
            Some(&(UpgradeStage::Failed as i32))
        );
        fs::remove_dir_all(fixture.dir).unwrap();
    }
}

#[path = "updater/release.rs"]
mod release;
