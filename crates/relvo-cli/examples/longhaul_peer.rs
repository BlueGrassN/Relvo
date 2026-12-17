#![forbid(unsafe_code)]
//! One disposable, authenticated egress for the Linux long-distance CLI test.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, ensure};
use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::{EgressPolicy, TunnelListener, TunnelPolicy, TunnelServerModule};
use relvo_core::{ListenerConfig, TargetEndpoint};
use relvo_crypto::ca::{MtlsPeerPolicy, RootCa};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::{generate_keypair, public_key_to_pem};
use relvo_proto::v1::{DnsPolicy, EgressRulePolicy, RouteLifecycleState};
use relvo_transport::frame::{DEFAULT_HOP_TTL, FrameCmd, RvFrameHeader};
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use uuid::Uuid;
use zeroize::Zeroizing;

const ENTRY: Uuid = Uuid::from_u128(1);
const EXIT: Uuid = Uuid::from_u128(2);
const RULE: Uuid = Uuid::from_u128(3);
const HOST: &str = "198.18.0.1";
const NAME: &str = "test-egress.invalid";

struct Local(EgressPolicy);

impl TunnelPolicy for Local {
    fn egress_on(
        &self,
        scheme: &str,
        peer: SocketAddr,
        node: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<&EgressPolicy> {
        (scheme == "tls"
            && peer.ip().is_loopback()
            && node == Some(ENTRY)
            && frame.cmd == FrameCmd::UdpStream
            && frame.flags == 0
            && frame.rule_id == RULE
            && frame.hop_ttl == DEFAULT_HOP_TTL - 1
            && frame.remaining_hops.is_empty()
            && frame.target == format!("{HOST}:{}", self.0.target.port))
        .then_some(&self.0)
    }
}

fn put(name: &str, data: impl AsRef<[u8]>) -> Result<()> {
    File::create_new(name)?.write_all(data.as_ref())?;
    Ok(())
}

fn registry() -> Result<TransportRegistry> {
    let now = SystemTime::now().into();
    let ca = RootCa::generate("Ephemeral test root", now)?;
    let panel = generate_keypair()?;
    let snapshot = CrlSnapshot::sign(&panel, 1, now.timestamp(), &[])?;
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    crl.update(&snapshot)?;
    let client = generate_keypair()?;
    let cert = ca.issue_node_for_key(ENTRY.into_bytes(), &[], &[], now, &client.verifying_key())?;
    // PKCS#8 Ed25519 PrivateKeyInfo, as in the relvo-cli trust tests.
    let mut der = Zeroizing::new(Vec::with_capacity(48));
    der.extend_from_slice(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20");
    der.extend_from_slice(client.as_bytes());
    put("leaf.der", &der)?;
    put("leaf.pem", cert.pem())?;
    put("ca.pem", ca.certificate_pem())?;
    put("panel.pem", public_key_to_pem(&panel.verifying_key())?)?;
    put(
        "crl.toml",
        format!(
            "crl_version = {}\nissued_at = {}\nnext_update = {}\nrevoked_serials = []\nsignature = {:?}\n",
            snapshot.crl_version, snapshot.issued_at, snapshot.next_update, snapshot.signature
        ),
    )?;
    let leaf = ca.issue_node(EXIT.into_bytes(), &[NAME], &[], now)?;
    let tls = TlsTransportModule::new(&MtlsPeerPolicy::new(crl), &ca.certificate_pem(), &leaf)?;
    let wss = WssTransportModule::new(tls.clone(), "/")?;
    let mut registry = TransportRegistry::new();
    registry.register_private(tls, wss);
    Ok(registry)
}

fn check_lab() -> Result<()> {
    let mut devices = String::new();
    File::open("/proc/net/dev")?
        .take(4097)
        .read_to_string(&mut devices)?;
    ensure!(devices.len() <= 4096);
    ensure!(
        devices
            .lines()
            .skip(2)
            .map(|s| s.split(':').next().unwrap_or("").trim())
            .eq(["lo"])
    );
    let dir = std::env::current_dir()?;
    ensure!(dir.parent() == Some(std::path::Path::new("/dev/shm")));
    ensure!(
        dir.file_name()
            .is_some_and(|p| p.to_string_lossy().starts_with("relvo-haul-"))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(dir.metadata()?.permissions().mode() & 0o777 == 0o700);
    }
    Ok(())
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    check_lab()?;
    let mut ports = std::env::args().skip(1);
    let target: u16 = ports.next().context("missing target")?.parse()?;
    let front: u16 = ports.next().context("missing ingress")?.parse()?;
    ensure!(ports.next().is_none() && front >= 1024 && target >= 1024 && target != front);
    let policy = Local(EgressPolicy {
        rule: EgressRulePolicy {
            rule_id: RULE.to_string(),
            lifecycle_state: RouteLifecycleState::Active.into(),
            ..Default::default()
        },
        target: TargetEndpoint {
            host: HOST.into(),
            port: target,
            weight: 1,
            dns_policy: DnsPolicy::Ipv4Only,
            allow_private_lan: true,
        },
        egress_bind_ip: None,
        proxy: None,
    });
    let server = TunnelServerModule::new(registry()?, DnsResolver::new()?, Arc::new(policy), None);
    let listener = server
        .listen(&ListenerConfig {
            scheme: "tls".into(),
            listen_addr: "127.0.0.1:0".parse()?,
            tls_server_name: Some(NAME.into()),
            pro_extensions: std::collections::HashMap::new(),
        })
        .await?;
    let TunnelListener::Transport(bound) = &listener else {
        anyhow::bail!("expected mTLS");
    };
    let endpoint = bound.local_addr()?;
    put(
        "rules.toml",
        format!(
            "local_node = '{ENTRY}'
[trust.private]
ca = 'ca.pem'
certificate = 'leaf.pem'
key_der = 'leaf.der'
panel_key = 'panel.pem'
crl = 'crl.toml'
wss_path = '/'
[[rules]]
id = '{RULE}'
listen = '127.0.0.1:{front}'
target_host = '{HOST}'
target_port = {target}
protocol = 'udp'
allow_private_lan = true
[[rules.hops]]
node_id = '{EXIT}'
scheme = 'tls'
endpoint = '{endpoint}'
server_name = '{NAME}'
"
        ),
    )?;
    put("port", endpoint.port().to_string())?;
    fs::rename("port", "ready")?;
    // The driver terminates the fixture at the end of its observation window.
    let mut sessions = tokio::task::JoinSet::new();
    let stop = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(stop);
    loop {
        tokio::select! {
            accepted = server.accept(&listener), if sessions.len() < 12 => {
                sessions.spawn(accepted?);
            }
            Some(result) = sessions.join_next() => result???,
            () = &mut stop => anyhow::bail!("test deadline expired"),
        }
    }
}
