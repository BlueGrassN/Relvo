//! Backpressure between registration and the RV2 acknowledgement on a real return path.
use super::{
    super::{BIND, fixture},
    ACTIVE, Ingress, node,
};
use relvo_core::TargetEndpoint;
use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::{
    EgressPolicy, ShouldSendPp, TunnelPolicy, TunnelServerModule,
    admission::TunnelAdmissionControl, return_scheme,
};
use relvo_proto::v1::{DnsPolicy, EgressRulePolicy, OutboundProxyProto, RouteLifecycleState};
use relvo_transport::frame::{
    FLAG_PROXY_PROTO, FrameCmd, RvFrameHeader, proxy::Origin, write_header,
};
use relvo_transport::proxy_proto::{ProxyProtoMode, encode_ppv2};
use relvo_transport::reverse::{Connection, ReturnPeer, ReversePool};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio::time::{Instant, timeout};
use uuid::Uuid;

struct Exit {
    target: SocketAddr,
    action: EgressPolicy,
    pending: Notify,
}

impl TunnelPolicy for Exit {
    fn egress_on(
        &self,
        scheme: &str,
        _: SocketAddr,
        identity: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<&EgressPolicy> {
        if scheme != return_scheme("tls")
            || identity != Some(node(0))
            || frame.rule_id != ACTIVE
            || frame.target != self.target.to_string()
            || frame.cmd != FrameCmd::TcpConnect
            || frame.flags != FLAG_PROXY_PROTO
        {
            return None;
        }
        if frame.hop_ttl == 1 {
            self.pending.notify_one();
        }
        Some(&self.action)
    }
}

fn origin() -> SocketAddr {
    "192.0.2.8:32001".parse().unwrap()
}

impl Exit {
    fn new(target: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            target,
            action: EgressPolicy {
                rule: EgressRulePolicy {
                    rule_id: ACTIVE.to_string(),
                    lifecycle_state: RouteLifecycleState::Active.into(),
                    outbound_proxy_proto: OutboundProxyProto::V2.into(),
                    ..Default::default()
                },
                target: TargetEndpoint {
                    host: target.ip().to_string(),
                    port: target.port(),
                    weight: 1,
                    dns_policy: DnsPolicy::Ipv4Only,
                    allow_private_lan: true,
                },
                egress_bind_ip: None,
                proxy: Some(ShouldSendPp),
            },
            pending: Notify::new(),
        })
    }

    async fn request(&self, pool: &ReversePool) -> Connection {
        let key = ReturnPeer::new(node(1), "tls");
        let (mut io, session) = pool.take(key, ACTIVE).await;
        let header = RvFrameHeader {
            cmd: FrameCmd::TcpConnect,
            flags: FLAG_PROXY_PROTO,
            rule_id: ACTIVE,
            hop_ttl: 1,
            target: self.target.to_string(),
            plan: None,
            grant: None,
        };
        write_header(&mut io, &header).await.unwrap();
        Origin::new(origin(), ProxyProtoMode::V2Only)
            .unwrap()
            .write(&mut io)
            .await
            .unwrap();
        io.flush().await.unwrap();
        self.pending.notified().await;
        (io, session)
    }

    async fn admitted(&self, client: &mut Connection, listener: &TcpListener) -> TcpStream {
        let mut ack = [0; 3];
        client.0.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"RV2");
        let (mut target, _) = listener.accept().await.unwrap();
        let expected = encode_ppv2(origin(), self.target).unwrap();
        let mut received = vec![0; expected.len()];
        target.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        exchange(client, &mut target).await;
        target
    }
}

async fn exchange(client: &mut Connection, target: &mut TcpStream) {
    client.0.write_u8(17).await.unwrap();
    client.0.flush().await.unwrap();
    assert_eq!(target.read_u8().await.unwrap(), 17);
    target.write_u8(21).await.unwrap();
    assert_eq!(client.0.read_u8().await.unwrap(), 21);
}

async fn closed(mut client: Connection) {
    assert!(matches!(client.0.read(&mut [0]).await, Ok(0) | Err(_)));
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn return_queue_is_bounded_cancellable_and_recovers_without_leaking_capacity() {
    let ingress = Ingress::new(1).await;
    let origin = TcpListener::bind(BIND).await.unwrap();
    let policy = Exit::new((fixture(), origin.local_addr().unwrap().port()).into());
    let slots = Arc::new(Semaphore::new(1));
    let mut epoch = TunnelAdmissionControl::default();
    let _exit = TunnelServerModule::new(
        ingress.client,
        DnsResolver::new().unwrap(),
        policy.clone(),
        None,
    )
    .with_admission(epoch.stamp())
    .with_semaphore(slots.clone())
    .with_reverse_paths(
        ReversePool::default(),
        HashMap::new(),
        [(ReturnPeer::new(node(0), "tls"), (ACTIVE, ingress.endpoint))].into(),
    );
    let accept = async {
        loop {
            drop(ingress.server.accept(&ingress.listener).await.unwrap());
        }
    };
    let exercise = async {
        let mut busy = policy.request(&ingress.pool).await;
        let mut first = policy.admitted(&mut busy, &origin).await;
        assert_eq!(slots.available_permits(), 0);

        let queued = policy.request(&ingress.pool).await;
        let start = Instant::now();
        timeout(Duration::from_millis(9500), closed(queued))
            .await
            .expect("exit must retire a waiter before the 10s entry deadline");
        assert!(start.elapsed() >= Duration::from_secs(7));
        exchange(&mut busy, &mut first).await;

        let mut abandoned = policy.request(&ingress.pool).await;
        abandoned.0.shutdown().await.unwrap();
        timeout(Duration::from_secs(2), closed(abandoned))
            .await
            .expect("withdraw an abandoned waiter even when no permit is free");
        let mut resumed = policy.request(&ingress.pool).await;
        assert!(
            timeout(Duration::from_millis(80), resumed.0.read_u8())
                .await
                .is_err()
        );
        drop((busy, first));
        let mut second = policy.admitted(&mut resumed, &origin).await;

        let pending = policy.request(&ingress.pool).await;
        epoch.advance(|_| false);
        timeout(Duration::from_secs(2), closed(pending))
            .await
            .unwrap();
        exchange(&mut resumed, &mut second).await;
        assert_eq!(slots.available_permits(), 0);
        epoch.shutdown();
        closed(resumed).await;
        assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
        drop(slots.acquire().await.unwrap());
        assert_eq!(slots.available_permits(), 1);
        assert!(
            timeout(Duration::from_millis(100), origin.accept())
                .await
                .is_err()
        );
    };
    tokio::select! {
        () = accept => unreachable!(),
        result = timeout(Duration::from_secs(20), exercise) => result.unwrap(),
    }
}
