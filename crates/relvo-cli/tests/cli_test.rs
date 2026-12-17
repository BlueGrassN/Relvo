use std::fs;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener as PortLease};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use relvo_crypto::ca::{MtlsPeerPolicy, RootCa};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::{generate_keypair, private_key_to_pem, public_key_to_pem};
use relvo_transport::frame::{DEFAULT_HOP_TTL, FrameCmd, NextHopSpec, RvFrameHeader, read_header};
use relvo_transport::tls::TlsTransportModule;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

#[path = "cli/private_hop.rs"]
mod private_hop;
#[path = "cli/scale.rs"]
mod scale;
#[path = "cli/udp_mux.rs"]
mod udp_mux;

const BIN: &str = env!("CARGO_BIN_EXE_relvo");
const CONFIG_ARGS: &[&str] = &["--config", "config/rules.toml"];
const BIND: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(10);
const LOCAL: Uuid = Uuid::from_u128(1);
const RULE: Uuid = Uuid::from_u128(2);
const FIRST: Uuid = Uuid::from_u128(3);
const LAST: Uuid = Uuid::from_u128(4);
const DIRECT: &str = "93.184.216.34"; // Public IP literal: SSRF blocks 198.18.0.0/15 when LAN is disallowed.
const HOST: &str = "MiXeD.Final.invalid.";
const NEXT: &str = "next.invalid:8443";
const NEXT_VIA: &str = "next-via.invalid:9443";
const SNI: &str = "enrolled-peer.invalid";
const RAW: &str = "[trust]\nraw = true\n";
const PRIVATE: &str = "[trust.private]\nca = 'ca.pem'\ncertificate = 'leaf.pem'\n\
                       key_der = 'leaf.der'\npanel_key = 'panel.pem'\ncrl = 'crl.toml'\nwss_path = '/'\n";
const CDN: &str = "[trust.cdn]\nca = 'ca.pem'\nsigning_key = 'signer.pem'\n";
const REQUEST: &[u8] = b"cli request\0\xff";
const REPLY: &[u8] = b"peer reply\xff\0";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("relvo-cli-{}", Uuid::new_v4()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;

            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("config")).unwrap();
        Self(root)
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.0.join("config").join(name), data).unwrap();
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    // Only a diagnosed, nonzero exit before readiness is a configuration rejection.
    async fn startup(&self, args: &[&str]) -> Result<Child, String> {
        let mut child = Command::new(BIN)
            .current_dir(&self.0)
            .args(args)
            .env("TOKIO_WORKER_THREADS", "2")
            .env("LC_ALL", "C")
            .env("RUST_BACKTRACE", "0")
            .env("RUST_LIB_BACKTRACE", "0")
            .stdin(Stdio::null())
            .stdout(fs::File::create(self.0.join("stdout")).unwrap())
            .stderr(fs::File::create(self.0.join("stderr")).unwrap())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        timeout(WAIT, async {
            loop {
                let status = child.try_wait().unwrap();
                let stderr = self.log("stderr");
                assert!(!announces_ready(&self.log("stdout")), "ready on stdout");
                if let Some(status) = status {
                    assert!(
                        status.code().is_some_and(|code| code != 0),
                        "{status}: {stderr}"
                    );
                    assert!(
                        !stderr.trim().is_empty(),
                        "missing error diagnostic: {status}"
                    );
                    assert!(
                        !stderr.contains("panicked at") && !announces_ready(&stderr),
                        "{stderr}"
                    );
                    return Err(stderr);
                }
                if announces_ready(&stderr) {
                    return Ok(child);
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("startup timed out, stderr was {:?}", self.log("stderr")))
    }

    async fn serving<const N: usize>(
        &self,
        args: &[&str],
        build: impl Fn([SocketAddr; N]) -> String,
    ) -> (Child, [SocketAddr; N]) {
        let args = [CONFIG_ARGS, args].concat();
        retry_bind(async || {
            let leases: [_; N] = std::array::from_fn(|_| PortLease::bind(BIND).unwrap());
            let addrs = leases.each_ref().map(|s| s.local_addr().unwrap());
            self.write("rules.toml", build(addrs));
            drop(leases);
            let child = self.startup(&args).await?;
            assert_bound(&addrs);
            Ok((child, addrs))
        })
        .await
    }

    async fn accepted<const N: usize>(&self, build: impl Fn([SocketAddr; N]) -> String) -> String {
        let (mut child, _) = self.serving(&[], build).await;
        stop(&mut child).await;
        self.log("config/rules.toml")
    }

    async fn rejection(&self, case: &str, args: &[&str]) -> String {
        match self.startup(args).await {
            Err(diagnostic) => diagnostic,
            Ok(mut child) => {
                stop(&mut child).await;
                panic!("{case}: relvo announced readiness");
            }
        }
    }

    async fn rejects(&self, case: &str, input: &str) {
        self.write("rules.toml", input);
        let diagnostic = self.rejection(case, CONFIG_ARGS).await;
        assert!(!address_in_use(&diagnostic), "{case}: {diagnostic}");
    }

    async fn exchange_while_serving(&self, child: &mut Child, exchange: impl Future<Output = ()>) {
        tokio::select! {
            biased;
            status = child.wait() => panic!("relvo exited during exchange ({}): {}", status.unwrap(), self.log("stderr")),
            result = timeout(WAIT, exchange) => result.expect("exchange timed out"),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn announces_ready(log: &str) -> bool {
    log.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word.eq_ignore_ascii_case("ready"))
}

async fn stop(child: &mut Child) {
    assert!(child.try_wait().unwrap().is_none(), "relvo exited early");
    timeout(WAIT, child.kill()).await.unwrap().unwrap();
}

fn assert_bound(addrs: &[SocketAddr]) {
    for addr in addrs {
        let error = PortLease::bind(addr).expect_err("listener still free after readiness");
        assert_eq!(error.kind(), ErrorKind::AddrInUse, "{addr}: {error}");
    }
}

fn address_in_use(diagnostic: &str) -> bool {
    // Accept the terminal cause from the CLI's error chain. A generic bind error,
    // a timeout or a previously logged warning cannot justify retrying startup.
    let last = diagnostic.trim_end().lines().last().unwrap_or_default();
    let cause = last.trim().rsplit(": ").next().unwrap_or_default();
    let cause = cause.split(" (os error ").next().unwrap_or_default();
    [
        "address already in use",
        "address in use",
        "addrinuse",
        "eaddrinuse",
    ]
    .iter()
    .any(|reason| cause.eq_ignore_ascii_case(reason))
}

async fn retry_bind<T>(mut attempt: impl AsyncFnMut() -> Result<T, String>) -> T {
    const ATTEMPTS: usize = 4;
    for number in 1..=ATTEMPTS {
        match attempt().await {
            Ok(value) => return value,
            Err(cause) if number < ATTEMPTS && address_in_use(&cause) => (),
            Err(cause) => panic!("startup attempt {number}: {cause}"),
        }
    }
    unreachable!()
}

fn rule(id: Uuid, listen: SocketAddr, host: &str, port: u16) -> String {
    format!(
        "[[rules]]\nid = '{id}'\nlisten = '{listen}'\ntarget_host = '{host}'\n\
             target_port = {port}\nprotocol = 'tcp'\n"
    )
}

fn hop(node: Uuid, scheme: &str, endpoint: &str, via: &str) -> String {
    format!(
        "[[rules.hops]]\nnode_id = '{node}'\nscheme = '{scheme}'\n\
             endpoint = '{endpoint}'\nvia_endpoint = '{via}'\n"
    )
}

fn config(trust: &str, rules: &str) -> String {
    format!("local_node = '{LOCAL}'\n{trust}{rules}")
}

async fn stdout(command: &mut Command) -> String {
    let output = timeout(WAIT, command.kill_on_drop(true).output())
        .await
        .unwrap()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{command:?}: {stderr}");
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn version_reports_the_built_package_version() {
    let stdout = stdout(Command::new(BIN).arg("--version")).await;
    assert!(
        stdout.contains("relvo") && stdout.contains(env!("CARGO_PKG_VERSION")),
        "{stdout:?}"
    );
}

#[tokio::test]
async fn configuration_file_is_required() {
    let dir = Fixture::new();
    dir.accepted(|[listen]| config("", &rule(RULE, listen, DIRECT, 443)))
        .await;
    for args in [&[][..], &["--config"], &["--config", "missing.toml"]] {
        let diagnostic = dir.rejection("missing configuration", args).await;
        assert!(!address_in_use(&diagnostic), "{args:?}: {diagnostic}");
    }
}

#[tokio::test]
async fn rejects_malformed_toml_unknown_fields_and_invalid_protocol() {
    let dir = Fixture::new();
    let valid = dir
        .accepted(|[listen]| config("", &rule(RULE, listen, DIRECT, 443)))
        .await;
    for (case, invalid) in [
        ("malformed TOML", valid.replace("[[rules]]", "[[rules")),
        ("unknown root field", format!("typo = true\n{valid}")),
        ("unknown rule field", format!("{valid}typo = true\n")),
        ("unknown protocol", valid.replace("'tcp'", "'sctp'")),
        (
            "zero target port",
            valid.replace("target_port = 443", "target_port = 0"),
        ),
    ] {
        dir.rejects(case, &invalid).await;
    }
}

#[tokio::test]
async fn guard_peek_and_idle_timeout_options_are_accepted() {
    let dir = Fixture::new();
    let options = concat!(
        "guard = { max_concurrent = 8, max_concurrent_per_ip = 2 }\n",
        "idle_timeout_secs = 30\n",
        "peek = { block_bt = true, block_plain_http = true, allow_http_websocket = true, peek_for_sni = true }\n",
    );
    let valid = dir
        .accepted(|[listen]| config("", &(rule(RULE, listen, DIRECT, 443) + options)))
        .await;
    for (case, invalid) in [
        (
            "obsolete per IP key",
            valid.replace("max_concurrent_per_ip", "max_per_ip"),
        ),
        ("obsolete SNI key", valid.replace("peek_for_sni", "for_sni")),
        (
            "zero guard concurrency",
            valid.replace("max_concurrent = 8", "max_concurrent = 0"),
        ),
        (
            "zero per-IP concurrency",
            valid.replace("max_concurrent_per_ip = 2", "max_concurrent_per_ip = 0"),
        ),
        (
            "zero idle timeout",
            valid.replace("idle_timeout_secs = 30", "idle_timeout_secs = 0"),
        ),
        (
            "unknown guard field",
            valid.replace("guard = {", "guard = { bogus = 1,"),
        ),
        (
            "unknown peek field",
            valid.replace("peek = {", "peek = { bogus = true,"),
        ),
    ] {
        dir.rejects(case, &invalid).await;
    }
}

#[tokio::test]
async fn malformed_inline_trust_does_not_leak_input_in_process_diagnostics() {
    let dir = Fixture::new();
    let valid = dir
        .accepted(|[listen]| config("", &rule(RULE, listen, DIRECT, 443)))
        .await;
    let marker = "SENSITIVE-TEST-PATH";
    let input = format!("trust = {{ cdn = {{ signing_key = '{marker}', ! }} }}\n{valid}");
    dir.write("rules.toml", &input);
    let error = dir.rejection("malformed inline trust", CONFIG_ARGS).await;
    assert!(!address_in_use(&error));
    assert!(!error.contains(marker));
    assert!(!dir.log("stdout").contains(marker));
}

#[tokio::test]
async fn rejects_duplicate_rule_ids_on_distinct_listeners() {
    let dir = Fixture::new();
    let valid = dir
        .accepted(|[first, second]| direct_pair(first, second))
        .await;
    dir.rejects(
        "duplicate rule id",
        &valid.replace(&LAST.to_string(), &RULE.to_string()),
    )
    .await;
}

#[tokio::test]
async fn rejects_nil_node_and_rule_ids() {
    let dir = Fixture::new();
    let valid = dir
        .accepted(|[listen]| config("", &rule(RULE, listen, DIRECT, 443)))
        .await;
    for id in [RULE, LOCAL] {
        dir.rejects(
            "nil id",
            &valid.replace(&id.to_string(), &Uuid::nil().to_string()),
        )
        .await;
    }
    // A nil hop node is the explicit no-binding case for transports that
    // cannot authenticate a node (raw here); route validation accepts it
    // and the dial path then uses the plain factory connect. Rule and
    // local-node nil ids above remain rejected.
    dir.accepted(|[listen]| {
        first_hop(listen, RAW, "raw").replace(&FIRST.to_string(), &Uuid::nil().to_string())
    })
    .await;
}

#[tokio::test]
async fn direct_rules_reject_prohibited_numeric_targets_before_readiness() {
    let dir = Fixture::new();
    let valid = dir
        .accepted(|[listen]| config("", &rule(RULE, listen, DIRECT, 443)))
        .await;
    for denied in ["127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254"] {
        dir.rejects("blocked direct address", &valid.replace(DIRECT, denied))
            .await;
    }
    dir.rejects(
        "blocked direct port",
        &valid.replace("target_port = 443", "target_port = 25"),
    )
    .await;
}

#[tokio::test]
async fn static_path_limit_and_protocol_checks_run_before_readiness() {
    let dir = Fixture::new();
    // Raw legs carry the nil no-binding node (see hop_node convention):
    // repeated nil nodes are exempt from the distinct-node check.
    let hops = [Uuid::nil(), Uuid::nil(), Uuid::nil()]
        .map(|id| hop(id, "raw", NEXT, NEXT_VIA))
        .concat();
    let valid = dir
        .accepted(|[listen]| config(RAW, &(rule(RULE, listen, HOST, 443) + &hops)))
        .await;
    let long_label = format!("{}.invalid.", "x".repeat(64));
    dir.rejects("invalid DNS label", &valid.replace(HOST, &long_label))
        .await;
    let fourth = hop(Uuid::nil(), "raw", NEXT, NEXT_VIA);
    dir.rejects("fourth hop", &format!("{valid}{fourth}")).await;
    // UDP-with-hops is supported since the engine gained its
    // UdpTunnel plan (audit-coredata): the same config now serves.
    // (UDP lease + direct startup, mirroring check_udp_profile:
    // the TCP-centric `accepted` helper asserts TCP binds.)
    let mut child = retry_bind(async || {
        let lease = tokio::net::UdpSocket::bind(BIND).await.unwrap();
        let listen = lease.local_addr().unwrap();
        dir.write(
            "rules.toml",
            config(
                RAW,
                &(rule(RULE, listen, HOST, 443).replace("'tcp'", "'udp'") + &hops),
            ),
        );
        drop(lease);
        dir.startup(CONFIG_ARGS).await
    })
    .await;
    stop(&mut child).await;
}

#[tokio::test]
async fn rejects_unknown_or_unconfigured_first_hop_transports() {
    let dir = Fixture::new();
    provision_trust(&dir);
    for (trust, scheme) in [
        (RAW, "raw"),
        (PRIVATE, "tls"),
        (PRIVATE, "wss"),
        (CDN, "cdn_wss"),
    ] {
        let valid = dir
            .accepted(|[listen]| first_hop(listen, trust, scheme))
            .await;
        dir.rejects(scheme, &valid.replace(trust, "")).await;
    }
    // An unknown scheme must not pass this test merely because the CLI maps it
    // to a known transport whose credentials are unavailable.
    let all = format!("{RAW}{PRIVATE}{CDN}");
    let valid = dir
        .accepted(|[listen]| first_hop(listen, &all, "raw"))
        .await;
    dir.rejects(
        "unknown transport",
        &valid.replace("'raw'", "'unregistered'"),
    )
    .await;
}

#[tokio::test]
async fn rejects_missing_credential_files() {
    let dir = Fixture::new();
    provision_trust(&dir);
    for (trust, scheme, files) in [
        (
            PRIVATE,
            "tls",
            &["ca.pem", "leaf.pem", "leaf.der", "panel.pem", "crl.toml"][..],
        ),
        (CDN, "cdn_wss", &["ca.pem", "signer.pem"]),
    ] {
        let valid = dir
            .accepted(|[listen]| first_hop(listen, trust, scheme))
            .await;
        for &file in files {
            dir.rejects(file, &valid.replace(file, "missing.file"))
                .await;
        }
    }
}

fn first_hop(listen: SocketAddr, trust: &str, scheme: &str) -> String {
    // Nil convention: tls/wss bind the authenticated FIRST node; raw/cdn_wss
    // legs can never report a peer identity, so their node is nil.
    let node = if matches!(scheme, "tls" | "wss") {
        FIRST
    } else {
        Uuid::nil()
    };
    let rules =
        rule(RULE, listen, HOST, 443) + &hop(node, scheme, "peer.invalid:443", "127.0.0.1:443");
    config(trust, &rules)
}

fn direct_pair(first: SocketAddr, second: SocketAddr) -> String {
    config(
        "",
        &(rule(RULE, first, DIRECT, 443) + &rule(LAST, second, DIRECT, 443)),
    )
}

#[tokio::test]
async fn bind_failure_exits_before_announcing_readiness() {
    let dir = Fixture::new();
    retry_bind(async || {
        let held = PortLease::bind(BIND).unwrap();
        let free = PortLease::bind(BIND).unwrap();
        let first = free.local_addr().unwrap();
        let second = held.local_addr().unwrap();
        dir.write("rules.toml", direct_pair(first, second));
        drop(free);
        let cause = dir.rejection("second listener occupied", CONFIG_ARGS).await;
        assert!(address_in_use(&cause), "second listener occupied: {cause}");
        // A competing owner of the first port could also explain this rejection.
        if let Err(error) = PortLease::bind(first) {
            assert_eq!(error.kind(), ErrorKind::AddrInUse, "{first}: {error}");
            return Err(cause);
        }
        drop(held);
        let mut child = dir.startup(CONFIG_ARGS).await?;
        assert_bound(&[first, second]);
        stop(&mut child).await;
        Ok(())
    })
    .await;
}

async fn exchange(peer: &mut (impl AsyncRead + AsyncWrite + Unpin), client: &mut TcpStream) {
    let mut request = [0; REQUEST.len()];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(request, REQUEST);
    peer.write_all(REPLY).await.unwrap();
    peer.flush().await.unwrap();
    let mut reply = [0; REPLY.len()];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, REPLY);
}

async fn framed_exchange(
    peer: &mut (impl AsyncRead + AsyncWrite + Unpin),
    client: &mut TcpStream,
    host: &str,
    remaining_hops: Vec<NextHopSpec>,
) {
    let frame = read_header(peer).await.unwrap();
    assert_eq!(
        frame,
        RvFrameHeader {
            flags: 0,
            hop_ttl: DEFAULT_HOP_TTL,
            rule_id: RULE,
            cmd: FrameCmd::TcpConnect,
            remaining_hops,
            target: format!("{host}:443"),
            grant: None,
        }
    );
    exchange(peer, client).await;
}

async fn client_request(listen: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(listen).await.unwrap();
    client.write_all(REQUEST).await.unwrap();
    client
}

#[tokio::test]
async fn raw_first_hop_uses_via_and_preserves_final_domain_and_remaining_hop() {
    let peer = TcpListener::bind(BIND).await.unwrap();
    // Raw hops cannot authenticate a node identity; the nil expected node
    // is the explicit no-binding case (a non-nil node here must fail closed).
    let hops = hop(
        Uuid::nil(),
        "raw",
        "first.invalid:443",
        &peer.local_addr().unwrap().to_string(),
    ) + &hop(Uuid::nil(), "raw", NEXT, NEXT_VIA);
    let dir = Fixture::new();
    for host in [HOST, "1.2.3.4.0xFaCe."] {
        let (mut child, [listen]) = dir
            .serving(&[], |[listen]| {
                config(RAW, &(rule(RULE, listen, host, 443) + &hops))
            })
            .await;
        dir.exchange_while_serving(&mut child, async {
            let mut client = client_request(listen).await;
            let (mut stream, _) = peer.accept().await.unwrap();
            let next = NextHopSpec {
                next_node_id: Uuid::nil(),
                scheme_code: 1,
                endpoint: NEXT.into(),
                via_endpoint: Some(NEXT_VIA.into()),
            };
            framed_exchange(&mut stream, &mut client, host, vec![next]).await;
        })
        .await;
        stop(&mut child).await;
    }
}

fn private_peer(dir: &Fixture) -> TlsTransportModule {
    let now = SystemTime::now().into();
    let root = RootCa::generate("CLI test CA", now).unwrap();
    let panel = generate_keypair().unwrap();
    let snapshot = CrlSnapshot::sign(&panel, 1, now.timestamp(), &[]).unwrap();
    let verifier = Arc::new(CrlVerifier::new(panel.verifying_key()));
    verifier.update(&snapshot).unwrap();
    let client = generate_keypair().unwrap();
    let leaf = root
        .issue_node_for_key(*LOCAL.as_bytes(), &[], &[], now, &client.verifying_key())
        .unwrap();
    // RFC 8410 PKCS#8 PrivateKeyInfo containing the client's fresh Ed25519 seed.
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend_from_slice(client.as_bytes());
    dir.write("leaf.der", der);
    dir.write("leaf.pem", leaf.pem());
    dir.write("ca.pem", root.certificate_pem());
    dir.write(
        "panel.pem",
        public_key_to_pem(&panel.verifying_key()).unwrap(),
    );
    dir.write(
        "crl.toml",
        format!(
            "crl_version = {}\nissued_at = {}\nnext_update = {}\nrevoked_serials = []\nsignature = {:?}\n",
            snapshot.crl_version, snapshot.issued_at, snapshot.next_update, snapshot.signature
        ),
    );
    let server = root
        .issue_node(*FIRST.as_bytes(), &[SNI], &[], now)
        .unwrap();
    TlsTransportModule::new(
        &MtlsPeerPolicy::new(verifier),
        &root.certificate_pem(),
        &server,
    )
    .unwrap()
}

fn provision_trust(dir: &Fixture) {
    private_peer(dir);
    let signer = private_key_to_pem(&generate_keypair().unwrap()).unwrap();
    dir.write("signer.pem", signer.as_bytes());
}

#[tokio::test]
async fn rejects_invalid_private_identity_before_readiness() {
    let dir = Fixture::new();
    private_peer(&dir);
    let valid = dir
        .accepted(|[listen]| first_hop(listen, PRIVATE, "tls"))
        .await;
    dir.write("leaf.der", b"invalid PKCS#8");
    dir.rejects("invalid private identity", &valid).await;
}

#[cfg(target_os = "linux")]
fn require_loopback_namespace() {
    let expected = std::env::var_os("RELVO_TEST_NETNS").expect("namespace launcher required");
    assert_eq!(
        fs::read_link("/proc/self/ns/net").unwrap().as_os_str(),
        expected
    );
    let devices = fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(
        devices
            .lines()
            .skip(2)
            .map(|line| line.split_once(':').unwrap().0.trim())
            .collect::<Vec<_>>(),
        ["lo"]
    );
}

#[cfg(target_os = "linux")]
#[path = "cli/udp_profiles.rs"]
mod udp_profiles;

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires scripts/test-loopback-netns.sh cli"]
fn low_memory_direct_ipv4_exchanges_bytes_and_releases_listener_on_sigterm() {
    require_loopback_namespace();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let origin = TcpListener::bind(BIND).await.unwrap();
            let port = origin.local_addr().unwrap().port();
            let dir = Fixture::new();
            let (mut child, [listen]) = dir
                .serving(&["--low-memory"], |[listen]| {
                    config("", &rule(RULE, listen, DIRECT, port))
                })
                .await;
            dir.exchange_while_serving(&mut child, async {
                let mut client = client_request(listen).await;
                let (mut peer, _) = origin.accept().await.unwrap();
                exchange(&mut peer, &mut client).await;
                client.shutdown().await.unwrap();
            })
            .await;
            let pid = child.id().expect("owned relvo process").to_string();
            stdout(Command::new("kill").args(["-TERM", "--", &pid])).await;
            assert!(
                timeout(WAIT, child.wait())
                    .await
                    .unwrap()
                    .unwrap()
                    .success(),
                "SIGTERM was not handled gracefully"
            );
            assert!(!announces_ready(&dir.log("stdout")));
            TcpListener::bind(listen)
                .await
                .expect("relvo did not release its listener");
        });
}
