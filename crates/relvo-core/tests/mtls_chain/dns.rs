use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::rdata::{A, AAAA};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use relvo_core::dns::DnsResolver;
use tokio::net::UdpSocket;

use super::{BIND, HOST};

/// Ingress and all relays share a trap. Only the final node gets the answering server.
pub struct Dns {
    trap: UdpSocket,
    egress: UdpSocket,
}

impl Dns {
    pub async fn bind() -> Self {
        Self {
            trap: UdpSocket::bind(BIND).await.unwrap(),
            egress: UdpSocket::bind(BIND).await.unwrap(),
        }
    }

    pub fn resolver(&self, at_egress: bool) -> DnsResolver {
        let socket = if at_egress { &self.egress } else { &self.trap };
        let addr = socket.local_addr().unwrap();
        let mut ns = NameServerConfig::udp(addr.ip());
        ns.connections[0].port = addr.port();
        let config = ResolverConfig::from_name_servers(vec![ns]);
        DnsResolver::from_builder(TokioResolver::builder_with_config(
            config,
            TokioRuntimeProvider::default(),
        ))
        .unwrap()
    }

    pub async fn observe(&self, answer: Ipv4Addr, traffic: impl Future<Output = ()>) {
        let mut forbidden = [0; 1];
        let mut buffer = [0; 1024];
        let mut saw_a = false;
        tokio::pin!(traffic);
        loop {
            let (length, peer) = tokio::select! {
                biased;
                packet = self.trap.recv_from(&mut forbidden) =>
                    panic!("DNS query before the final hop: {packet:?}"),
                query = self.egress.recv_from(&mut buffer) => query.unwrap(),
                () = &mut traffic => break,
            };
            let request = Message::from_vec(&buffer[..length]).unwrap();
            let query = &request.queries[0];
            assert!(query.name().to_ascii().eq_ignore_ascii_case(HOST));
            let data = match query.query_type() {
                RecordType::A => {
                    saw_a = true;
                    RData::A(A(answer))
                }
                RecordType::AAAA => RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                other => panic!("unexpected DNS question {other}"),
            };
            let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
            reply.metadata.recursion_available = true;
            reply.add_query(query.clone());
            reply.add_answer(Record::from_rdata(query.name().clone(), 60, data));
            self.egress
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
        assert!(saw_a, "the final hop never queried the target address");
    }
}
