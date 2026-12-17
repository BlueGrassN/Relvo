use std::{
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use relvo_control_identity_material::SERVICE_NAME;
use relvo_public_identity_wire::{InnerExporterMaterial, SUBPROTOCOL};
use rustls::{
    ClientConfig, ClientConnection, Connection, HandshakeKind, NoKeyLog, ProtocolVersion,
    ServerConfig, ServerConnection,
    client::Resumption,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::{ClientHello, NoServerSessionStorage, ResolvesServerCert},
    sign::{CertifiedKey, SingleCertAndKey},
    time_provider::TimeProvider,
    version::TLS13,
};
use zeroize::Zeroizing;

use crate::{
    material::{AgentPolicy, PanelPolicy},
    verify::{AgentVerifier, PanelVerifier, guard_node_flight},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    Config,
    Clock,
    Tls,
    Incomplete,
    Negotiation,
    Material,
    Export,
    Deadline,
    TransportLimit,
    Format,
    Order,
    Random,
    Proof,
    Trailing,
    UnauthenticatedClose,
}

#[derive(Clone, Debug)]
enum ClockSource {
    System,
    #[cfg(test)]
    Fixture(Arc<std::sync::atomic::AtomicI64>),
}

#[derive(Debug)]
enum ClockState {
    New,
    At(u64),
    Failed,
}

// Never use a remote or process-global clock override. Track every sample
// independently for this endpoint and this one connection, including samples
// taken by rustls itself. Failure and backwards movement are terminal.
#[derive(Debug)]
pub(super) struct Clock {
    source: ClockSource,
    state: Mutex<ClockState>,
}

impl Clock {
    fn new(source: ClockSource) -> Arc<Self> {
        Arc::new(Self {
            source,
            state: Mutex::new(ClockState::New),
        })
    }
}

impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        let mut state = self.state.lock().ok()?;
        let sample = match &self.source {
            ClockSource::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs()),
            #[cfg(test)]
            ClockSource::Fixture(source) => {
                u64::try_from(source.load(std::sync::atomic::Ordering::Acquire)).ok()
            }
        };
        let limit = i64::MAX.unsigned_abs();
        let Some(t) = sample.filter(|&t| {
            t <= limit
                && match *state {
                    ClockState::New => true,
                    ClockState::At(last) => t >= last,
                    ClockState::Failed => false,
                }
        }) else {
            *state = ClockState::Failed;
            return None;
        };
        *state = ClockState::At(t);
        Some(UnixTime::since_unix_epoch(Duration::from_secs(t)))
    }
}

// Exactly one X.509 leaf and its matching, ring-backed key. Borrow the
// fixture's PKCS#8 bytes; this adapter neither serializes nor logs them.
#[derive(Clone)]
struct Credential(Arc<CertifiedKey>);

impl Credential {
    fn new(leaf: CertificateDer<'static>, pkcs8: &[u8]) -> Result<Self, Failure> {
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8));
        let key =
            rustls::crypto::ring::sign::any_supported_type(&der).map_err(|_| Failure::Config)?;
        let cert = CertifiedKey::new(vec![leaf], key);
        cert.keys_match().map_err(|_| Failure::Config)?;
        Ok(Self(Arc::new(cert)))
    }

    fn leaf(&self) -> Result<CertificateDer<'static>, Failure> {
        let [one] = self.0.cert.as_slice() else {
            return Err(Failure::Config);
        };
        Ok(one.clone())
    }
}

struct ServiceResolver(Arc<CertifiedKey>);

impl fmt::Debug for ServiceResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixedServiceResolver")
    }
}

impl ResolvesServerCert for ServiceResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // Require the exact singleton offer, not merely one common ALPN.
        (hello.server_name() == Some(SERVICE_NAME) && hello.alpn()?.eq([SUBPROTOCOL.as_bytes()]))
            .then(|| Arc::clone(&self.0))
    }
}

#[derive(Clone, Copy)]
enum GroupPlan {
    Default,
    Retry,
}

fn providers(plan: GroupPlan) -> (Arc<CryptoProvider>, Arc<CryptoProvider>) {
    use rustls::crypto::ring::kx_group::{SECP256R1, X25519};

    #[expect(deprecated, reason = "Relvo uses the ring provider exclusively")]
    let mut agent = rustls::crypto::ring::default_provider();
    let mut panel = agent.clone();
    if matches!(plan, GroupPlan::Retry) {
        agent.kx_groups = vec![X25519, SECP256R1];
        panel.kx_groups = vec![SECP256R1];
    }
    (Arc::new(agent), Arc::new(panel))
}

struct Role<P> {
    policy: P,
    credential: Credential,
    clock: ClockSource,
}

struct Checks {
    agent: Arc<AgentVerifier>,
    panel: Arc<PanelVerifier>,
    agent_clock: Arc<Clock>,
    panel_clock: Arc<Clock>,
    deadline: Instant,
}

// Consumed when creating the one pair. No prevalidated config/verifier state
// or TLS session cache can be reused for another attempt.
struct Prepared {
    agent: ClientConfig,
    panel: ServerConfig,
    checks: Checks,
}

impl Prepared {
    fn new(
        agent: &Role<AgentPolicy>,
        panel: &Role<PanelPolicy>,
        plan: GroupPlan,
    ) -> Result<Self, Failure> {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(10))
            .ok_or(Failure::Deadline)?;
        let (cp, sp) = providers(plan);
        let checks = Checks {
            agent: Arc::new(
                AgentVerifier::new(agent.policy.clone(), agent.credential.leaf()?, cp.clone())
                    .map_err(|_| Failure::Config)?,
            ),
            panel: Arc::new(
                PanelVerifier::new(panel.policy.clone(), panel.credential.leaf()?, sp.clone())
                    .map_err(|_| Failure::Config)?,
            ),
            agent_clock: Clock::new(agent.clock.clone()),
            panel_clock: Clock::new(panel.clock.clone()),
            deadline,
        };
        let mut client = ClientConfig::builder_with_details(cp, checks.agent_clock.clone())
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| Failure::Config)?
            .dangerous()
            .with_custom_certificate_verifier(checks.agent.clone())
            .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(guard_node_flight(
                &agent.credential.0,
                checks.agent.clone(),
                checks.agent_clock.clone(),
            ))));
        client.alpn_protocols = vec![SUBPROTOCOL.as_bytes().to_vec()];
        client.resumption = Resumption::disabled();
        client.enable_early_data = false;
        client.enable_secret_extraction = false;
        client.key_log = Arc::new(NoKeyLog {});

        let mut server = ServerConfig::builder_with_details(sp, checks.panel_clock.clone())
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| Failure::Config)?
            .with_client_cert_verifier(checks.panel.clone())
            .with_cert_resolver(Arc::new(ServiceResolver(panel.credential.0.clone())));
        server.alpn_protocols = vec![SUBPROTOCOL.as_bytes().to_vec()];
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
        server.max_early_data_size = 0;
        server.send_half_rtt_data = false;
        server.enable_secret_extraction = false;
        server.key_log = Arc::new(NoKeyLog {});
        // rustls's default stateless ticketer is disabled. Fail closed if it
        // ever changes, independently of the zero ticket count/stateful store.
        if server.ticketer.enabled() {
            return Err(Failure::Config);
        }
        Ok(Self {
            agent: client,
            panel: server,
            checks,
        })
    }

    fn start(self) -> Result<Pair, Failure> {
        let name = ServerName::try_from(SERVICE_NAME).map_err(|_| Failure::Config)?;
        Ok(Pair {
            agent: ClientConnection::new(Arc::new(self.agent), name)
                .map_err(|_| Failure::Tls)?
                .into(),
            panel: ServerConnection::new(Arc::new(self.panel))
                .map_err(|_| Failure::Tls)?
                .into(),
            checks: self.checks,
        })
    }
}

struct Pair {
    agent: Connection,
    panel: Connection,
    checks: Checks,
}

fn full(connection: &Connection) -> bool {
    !connection.is_handshaking()
        && !connection.wants_write()
        && connection.protocol_version() == Some(ProtocolVersion::TLSv1_3)
        && matches!(
            connection.handshake_kind(),
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
        )
        && connection.alpn_protocol() == Some(SUBPROTOCOL.as_bytes())
}

// The fixture-facing observation has no fields at all: no certificate, raw
// binding, key, stream or identity verdict. Cross-connection comparison below
// is also internal and returns only one boolean.
struct FullTlsObservation;

impl Pair {
    fn within_budget(&self) -> Result<(), Failure> {
        memory::budget(self.checks.deadline)
    }

    fn into_full(self) -> Result<FullPair, Failure> {
        self.within_budget()?;
        if !full(&self.agent)
            || !full(&self.panel)
            || !self.checks.agent.checked_signature()
            || !self.checks.panel.checked_signature()
        {
            return Err(Failure::Incomplete);
        }
        if !matches!(&self.panel, Connection::Server(s) if s.server_name() == Some(SERVICE_NAME)) {
            return Err(Failure::Negotiation);
        }
        let Some([service]) = self.agent.peer_certificates() else {
            return Err(Failure::Material);
        };
        let Some([node]) = self.panel.peer_certificates() else {
            return Err(Failure::Material);
        };
        // Bind the peer certificates of both *completed* TLS endpoints to the
        // unique local certificates actually supplied to their resolvers.
        if self.checks.agent.frozen_inputs().1 != node
            || self.checks.panel.frozen_inputs().1 != service
        {
            return Err(Failure::Material);
        }
        let at = self
            .checks
            .agent_clock
            .current_time()
            .ok_or(Failure::Clock)?;
        self.checks
            .agent
            .check_actual(std::slice::from_ref(service), at)
            .map_err(|_| Failure::Material)?;
        let at = self
            .checks
            .panel_clock
            .current_time()
            .ok_or(Failure::Clock)?;
        self.checks
            .panel
            .check_actual(std::slice::from_ref(node), at)
            .map_err(|_| Failure::Material)?;
        let exporter = |c: &Connection| {
            c.export_keying_material(
                [0_u8; 32],
                InnerExporterMaterial::LABEL,
                Some(InnerExporterMaterial::CONTEXT),
            )
            .map(Zeroizing::new)
            .map_err(|_| Failure::Export)
        };
        let agent = exporter(&self.agent)?;
        let panel = exporter(&self.panel)?;
        if agent != panel {
            return Err(Failure::Export);
        }
        self.within_budget()?;
        Ok(FullPair {
            pair: self,
            agent_binding: agent,
            panel_binding: panel,
        })
    }
}

// Sealed hand-off for a later, typed four-record machine in this module.
// No outside caller gets a stream, key, raw exporter or authentication handle.
// The two endpoint objects retain their independently derived binding, clock,
// fixed local credential, local policy and the actual rustls peer certificate.
struct FullPair {
    pair: Pair,
    agent_binding: Zeroizing<[u8; 32]>,
    panel_binding: Zeroizing<[u8; 32]>,
}

impl FullPair {
    fn local_bindings_match(&self) -> Result<(), Failure> {
        self.pair.within_budget()?;
        if self.agent_binding != self.panel_binding {
            return Err(Failure::Export);
        }
        Ok(())
    }

    fn into_tls_observation(self) -> Result<FullTlsObservation, Failure> {
        self.local_bindings_match()?;
        Ok(FullTlsObservation)
    }

    fn compare_fresh(self, other: Self) -> Result<bool, Failure> {
        let fresh = self.agent_binding != other.agent_binding;
        self.into_tls_observation()?;
        other.into_tls_observation()?;
        Ok(fresh)
    }
}

mod memory;
mod proof;

#[cfg(test)]
#[path = "../tests/inner_tls/fixture.rs"]
mod fixture;
#[cfg(test)]
#[path = "../tests/inner_tls/cases.rs"]
mod tests;
