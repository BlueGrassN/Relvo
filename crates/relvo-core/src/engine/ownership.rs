//! Validate staged keys before binding (especially UDP reuseport groups).
use super::{CancellationToken, HashMap, HashSet, ListenerKey, Protocol, RuleManager, Uuid, io};
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

type Group = (bool, u16, Protocol);

pub(super) struct Reservations {
    pub(super) wanted: HashSet<ListenerKey>,
    groups: HashMap<Group, IpAddr>,
}

fn group((addr, proto): ListenerKey) -> Group {
    (addr.is_ipv4(), addr.port(), proto)
}

impl Reservations {
    pub(super) fn new(manager: &RuleManager) -> Self {
        let mut groups = HashMap::new();
        for &key in manager
            .owners
            .keys()
            .filter(|key| key.1 == Protocol::Udp)
            .chain(manager.retiring.keys())
        {
            groups.insert(group(key), key.0.ip());
        }
        Self {
            wanted: HashSet::new(),
            groups,
        }
    }

    pub(super) fn check(
        &self,
        manager: &RuleManager,
        id: Uuid,
        keys: &[ListenerKey],
        force: bool,
        can_share: impl Fn(ListenerKey) -> bool,
    ) -> io::Result<()> {
        // Every key of one rule has one listen IP; expand_rule_ports emits distinct
        // port/protocol pairs. Include old UDP owners and asynchronously retiring groups.
        for &key in keys {
            let ip = key.0.ip();
            if (self.wanted.contains(&key) && !can_share(key))
                // The hub can temporarily omit an ingress while waiting for
                // its next hop. Only a verified, forced mux switch may inherit
                // this exact owner's draining direct socket.
                || manager.retiring.get(&key).is_some_and(|old| {
                    !(force && old.owner == id && old.direct.is_some()
                        && manager.signed_udp_mux.contains(&id))
                })
                || key.1 == Protocol::Udp
                    && manager.owners.get(&key).is_some_and(|owner| *owner != id)
                || self.groups.get(&group(key)).is_some_and(|&prior| {
                    prior != ip && (prior.is_unspecified() || ip.is_unspecified())
                })
            {
                return Err(io::ErrorKind::AddrInUse.into());
            }
        }
        Ok(())
    }

    pub(super) fn accept(&mut self, keys: &[ListenerKey]) {
        for &key in keys {
            self.wanted.insert(key);
            self.groups.insert(group(key), key.0.ip());
        }
    }
}

impl RuleManager {
    pub(crate) fn draining_udp(
        &self,
        key: ListenerKey,
    ) -> Option<std::sync::Arc<crate::dispatcher::Binding>> {
        self.retiring.get(&key)?.direct.as_ref()?.upgrade()
    }

    pub(super) async fn retire_removed(&mut self, wanted: &HashSet<ListenerKey>) {
        let mut tcp = Vec::new();
        for (key, owner) in self.owners.extract_if(|k, _| !wanted.contains(k)) {
            if let Some(listener) = self.listeners.remove(&key) {
                let stop = listener.stop_token();
                self.retiring.insert(
                    key,
                    super::Retiring {
                        owner,
                        stop,
                        direct: listener.draining_direct(),
                        task: listener.retire(),
                    },
                );
                if key.1 == Protocol::Tcp {
                    tcp.push(key);
                }
            }
        }
        // UDP groups drain on their original runtime, including groups awaiting their first poll.
        // Keep the handles in the reservation table even if the caller drops this apply mid-await.
        for key in tcp {
            if let Some(retired) = self.retiring.get_mut(&key) {
                let _ = (&mut retired.task).await;
            }
        }
        // A forced withdrawal can be followed by a new verified view in
        // the same poll. Let cancelled dispatchers release their sockets
        // before reporting completion. Graceful UDP drains keep their keys.
        // Bound the whole batch and leave unfinished handles reserved if
        // the wait expires or this publication is cancelled.
        let mut deadline = None;
        for retired in self.retiring.values_mut() {
            if retired
                .stop
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                let until =
                    *deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(3));
                if timeout_at(until, &mut retired.task).await.is_err() {
                    tracing::warn!("forced UDP listener shutdown exceeded its handover budget");
                    break;
                }
            }
        }
        self.retiring
            .retain(|_, retired| !retired.task.is_finished());
    }
}
