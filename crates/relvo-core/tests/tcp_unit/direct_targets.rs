//! Exercise the selector with an isolated UDP DNS server. The request and
//! response path uses the production post-DNS checks for every attempt.
use super::*;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, AAAA};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use relvo_core::tcp::{DIRECT_TARGETS, DirectTargets};
use std::sync::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

const MISSING: &str = "missing.example.org";
const BLOCKED: &str = "blocked.example.org";

#[derive(Default)]
struct Observer {
    signed: Vec<TargetEndpoint>,
    reports: Mutex<Vec<String>>,
    tamper: bool,
    suspend: bool,
    entered: Notify,
    resume: Notify,
}

#[async_trait]
impl TargetSelector for Observer {
    async fn select_route(
        &self,
        id: Uuid,
        ctx: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError> {
        assert_eq!(id, RULE_ID);
        let index = usize::from(ctx.pro_extensions[DIRECT_TARGETS][0]);
        let mut target = self.signed[index].clone();
        if self.tamper {
            target.allow_private_lan = true;
        }
        Ok(RouteDecision {
            target: Some(target),
            ..route("", 443)
        })
    }

    async fn report_outcome(&self, id: Uuid, endpoint: &str, ok: bool, _: Option<u32>) {
        assert_eq!(id, RULE_ID);
        assert!(!ok);
        self.reports.lock().unwrap().push(endpoint.to_owned());
        if self.suspend {
            self.entered.notify_one();
            self.resume.notified().await;
            self.reports.lock().unwrap().push("complete".into());
        }
    }
}

async fn dns(socket: UdpSocket) {
    let mut buf = [0; 1024];
    loop {
        let (size, peer) = socket.recv_from(&mut buf).await.unwrap();
        let request = Message::from_vec(&buf[..size]).unwrap();
        let query = &request.queries[0];
        let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
        reply.metadata.recursion_available = true;
        reply.add_query(query.clone());
        let name = query.name().to_ascii();
        match name.trim_end_matches('.') {
            MISSING => reply.metadata.response_code = ResponseCode::NXDomain,
            BLOCKED => {
                let ip = match query.query_type() {
                    RecordType::A => RData::A(A::new(127, 0, 0, 1)),
                    RecordType::AAAA => {
                        RData::AAAA(AAAA("::ffff:169.254.169.254".parse().unwrap()))
                    }
                    other => panic!("unexpected DNS request {other}"),
                };
                reply.add_answer(Record::from_rdata(query.name().clone(), 60, ip));
            }
            other => panic!("unexpected query to fallback {other}"),
        }
        socket
            .send_to(&reply.to_vec().unwrap(), peer)
            .await
            .unwrap();
    }
}

async fn fixture(
    first: &str,
    mut observer: Observer,
) -> (Arc<TcpModule>, Arc<Observer>, JoinHandle<()>) {
    let dns_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = dns_socket.local_addr().unwrap();
    let mut nameserver = NameServerConfig::udp(addr.ip());
    nameserver.connections[0].port = addr.port();
    let config = ResolverConfig::from_name_servers(vec![nameserver]);
    let builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    let responder = tokio::spawn(dns(dns_socket));
    let mut module = Arc::into_inner(ingress(
        TcpConfig::default(),
        route(first, 443),
        Arc::new(GuardModule::default()),
    ))
    .unwrap();
    module.dns = Arc::new(DnsResolver::from_builder(builder).unwrap());
    observer.signed = [(first, 443), (BLOCKED, 8443), ("unused.example.org", 9443)]
        .into_iter()
        .map(|(host, port)| TargetEndpoint {
            host: host.into(),
            port,
            dns_policy: DnsPolicy::System,
            weight: 1,
            allow_private_lan: false,
        })
        .collect();
    let observer = Arc::new(observer);
    module.config.direct_targets = Some(Arc::new(DirectTargets {
        endpoints: observer.signed.clone(),
        selector_input: Bytes::from_static(b"unused"),
    }));
    module.selector = observer.clone();
    (Arc::new(module), observer, responder)
}

#[tokio::test]
async fn lookup_failure_retries_but_blocked_dns_answer_stops_selection() {
    for first in [MISSING, BLOCKED] {
        let (module, observer, dns) = fixture(first, Observer::default()).await;
        let (_client, _cancel, task) = connect(module).await;
        assert!(matches!(
            finish(task).await,
            Err(CoreError::BlockedTarget(_))
        ));
        let mut expected = vec![format!("{first}:443")];
        if first == MISSING {
            expected.push(format!("{BLOCKED}:8443"));
        }
        assert_eq!(*observer.reports.lock().unwrap(), expected);
        dns.abort();
    }
}

#[tokio::test]
async fn altering_a_signed_lan_policy_cannot_authorize_a_target() {
    let (module, observer, dns) = fixture(
        MISSING,
        Observer {
            tamper: true,
            ..Default::default()
        },
    )
    .await;
    let (_client, _cancel, task) = connect(module).await;
    assert!(matches!(
        finish(task).await,
        Err(CoreError::PolicyDenied(_))
    ));
    assert_eq!(
        *observer.reports.lock().unwrap(),
        [format!("{MISSING}:443")]
    );
    dns.abort();
}

#[tokio::test]
async fn cancellation_finishes_a_pending_failure_report_exactly_once() {
    let (module, observer, dns) = fixture(
        MISSING,
        Observer {
            suspend: true,
            ..Default::default()
        },
    )
    .await;
    let (_client, cancel, task) = connect(module).await;
    timeout(WAIT, observer.entered.notified()).await.unwrap();
    cancel.cancel();
    observer.resume.notify_one();
    finish(task).await.unwrap();
    assert_eq!(
        *observer.reports.lock().unwrap(),
        [format!("{MISSING}:443"), "complete".to_owned()]
    );
    dns.abort();
}
