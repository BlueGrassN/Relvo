//! The sole UDP reader admits each new association once. Each channel owns
//! its own stream, monotonically increasing ids and reply demultiplexer.
use super::{
    Association, ConnPermit, Counter, Handler, Ingress, Losses, MAX_CLIENTS, Queued, Quota, record,
};
use crate::{RouteDecision, dispatcher::udp_tunnel::admit};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{Instant, interval, sleep_until},
};
use tokio_util::sync::CancellationToken;

const MAX_CHANNELS: usize = 128;
const PENDING: usize = 512;

pub(super) struct Binding {
    tx: mpsc::WeakSender<Routed>,
    quota: Arc<Quota>,
    idle: Duration,
}

pub(super) struct Open {
    pub(super) guard: Box<dyn ConnPermit>,
    pub(super) route: RouteDecision,
    pub(super) binding: Option<Arc<Binding>>,
}

pub(super) struct Routed {
    pub(super) peer: Association,
    pub(super) open: Option<Box<Open>>,
    pub(super) packet: Queued,
}

pub(super) enum Input {
    Socket(usize, SocketAddr),
    Routed(Routed),
}

pub(super) async fn receive(
    socket: &UdpSocket,
    lane: &mut Option<mpsc::Receiver<Routed>>,
    buf: &mut [u8],
) -> io::Result<Input> {
    if let Some(rx) = lane {
        return rx
            .recv()
            .await
            .map(Input::Routed)
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into());
    }
    let (size, peer) = super::receive(socket, buf).await?;
    Ok(Input::Socket(size, peer))
}

pub(super) struct Listener {
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    capacity: usize,
    default_idle: Duration,
    stop: CancellationToken,
    retire: CancellationToken,
    revision: u64,
    peers: HashMap<Association, Weak<Binding>>,
    streams: HashMap<(u64, u32), mpsc::Sender<Routed>>,
    tasks: JoinSet<()>,
    usage: Arc<Counter>,
    losses: Losses,
}

impl Listener {
    pub(super) fn new(
        socket: Arc<UdpSocket>,
        local: SocketAddr,
        capacity: usize,
        default_idle: Duration,
        stop: CancellationToken,
    ) -> Self {
        Self {
            socket,
            local,
            capacity: capacity.min(MAX_CLIENTS),
            default_idle,
            stop,
            retire: CancellationToken::new(),
            revision: 0,
            peers: HashMap::new(),
            streams: HashMap::new(),
            tasks: JoinSet::new(),
            usage: Arc::default(),
            losses: Losses::default(),
        }
    }

    /// A new publication within the same authenticated plan takes effect for
    /// new tuples only. A changed plan retires the entire set of channels.
    pub(super) async fn serve(
        mut self,
        published: &mut watch::Receiver<Arc<Handler>>,
        hard_stop: &CancellationToken,
        plan: [u8; 16],
        buf: &mut [u8],
    ) -> bool {
        let mut gc = interval(Duration::from_secs(1));
        let mut handler = published.borrow().clone();
        let mut drain = None;
        let restart = loop {
            tokio::select! {
                biased;
                ()=hard_stop.cancelled()=>return false,
                ()=self.stop.cancelled(),if drain.is_none()=>{
                    drain=Some(Instant::now()+crate::udp::DEFAULT_UDP_DRAIN_TIMEOUT);
                }
                ()=sleep_until(drain.unwrap_or_else(Instant::now)),if drain.is_some()=>break false,
                changed=published.changed(), if drain.is_none()=>{
                    if changed.is_err(){
                        self.stop.cancel();
                        continue;
                    }
                    let next=published.borrow_and_update().clone();
                    if next.tcp.selector.datagram_plan()!=Some(plan) || next.udp_proxy != handler.udp_proxy{break true;}
                    handler=next;
                    self.revision=self.revision.wrapping_add(1);
                }
                _=gc.tick()=>{
                    self.peers.retain(|_,binding|binding.strong_count()!=0);
                    self.streams.retain(|_,sender|!sender.is_closed());
                }
                result=self.tasks.join_next(), if !self.tasks.is_empty()=>{
                    if let Some(Err(err))=result {tracing::warn!(%err,"UDP channel stopped");}
                }
                result=super::receive(&self.socket,buf)=>{
                    let Ok((size,peer))=result else { break false; };
                    if !self.forward(&handler,peer,&buf[..size]).await{
                        self.losses.note(&handler,"UDP channel dropped datagram");
                    }
                }
            }
        };
        self.retire.cancel();
        while self.tasks.join_next().await.is_some() {}
        restart
    }

    async fn forward(&mut self, handler: &Arc<Handler>, peer: SocketAddr, data: &[u8]) -> bool {
        let Some((peer, data)) = Association::decode(handler, peer, data) else {
            return false;
        };
        if let Some(binding) = self.peers.get(&peer).and_then(Weak::upgrade) {
            let Some(sender) = binding.tx.upgrade() else {
                return false;
            };
            let Some(packet) = binding.quota.packet(data, binding.idle) else {
                return false;
            };
            return sender
                .try_send(Routed {
                    peer,
                    packet,
                    open: None,
                })
                .is_ok();
        }
        if self.stop.is_cancelled() || self.peers.len() >= self.capacity {
            return false;
        }
        let Ok(quota) = Quota::mux(peer.source().ip(), &self.usage) else {
            return false;
        };
        let Some((guard, route)) = admit(handler, peer, self.local, data).await else {
            return false;
        };
        let Ok(key) = handler.tcp.selector.datagram_lane(&route) else {
            return false;
        };
        if self.stop.is_cancelled() {
            return false;
        }
        let idle = handler.udp_idle_override.unwrap_or(self.default_idle);
        let Some(packet) = quota.first(data, idle) else {
            return false;
        };
        let Some(tx) = self.channel(handler, key) else {
            return false;
        };
        let binding = Arc::new(Binding {
            tx: tx.downgrade(),
            quota,
            idle,
        });
        self.peers.insert(peer, Arc::downgrade(&binding));
        let open = Box::new(Open {
            guard,
            route,
            binding: Some(binding),
        });
        tx.try_send(Routed {
            peer,
            open: Some(open),
            packet,
        })
        .is_ok()
    }

    fn channel(&mut self, handler: &Arc<Handler>, lane: u32) -> Option<mpsc::Sender<Routed>> {
        let key = (self.revision, lane);
        if let Some(sender) = self.streams.get(&key).filter(|s| !s.is_closed()) {
            return Some(sender.clone());
        }
        if self.tasks.len() >= MAX_CHANNELS {
            return None;
        }
        let (tx, rx) = mpsc::channel(PENDING);
        self.streams.insert(key, tx.clone());
        let handler = handler.clone();
        let socket = self.socket.clone();
        let stop = self.stop.clone();
        let retire = self.retire.clone();
        let (local, idle, capacity) = (self.local, self.default_idle, self.capacity);
        self.tasks.spawn(async move {
            let mut ingress = Ingress::new(&handler, &stop, &socket, local, idle, capacity);
            ingress.input = Some(rx);
            if let Err(error) = ingress.run(&mut [], retire.cancelled()).await {
                tracing::warn!(%error,"assigned UDP channel failed");
                record(&handler.log, "UDP channel failed");
            }
        });
        Some(tx)
    }
}
