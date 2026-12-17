//! Validate staged keys before binding (especially UDP reuseport groups).
use super::{HashMap, HashSet, ListenerKey, Protocol, RuleManager, Uuid, io};
use std::net::IpAddr;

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
        can_share: impl Fn(ListenerKey) -> bool,
    ) -> io::Result<()> {
        // Every key of one rule has one listen IP; expand_rule_ports emits distinct
        // port/protocol pairs. Include old UDP owners and asynchronously retiring groups.
        for &key in keys {
            let ip = key.0.ip();
            if (self.wanted.contains(&key) && !can_share(key))
                || manager.retiring.contains_key(&key)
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
    pub(super) async fn retire_removed(&mut self, wanted: &HashSet<ListenerKey>) {
        let mut tcp = Vec::new();
        for (key, owner) in self.owners.extract_if(|k, _| !wanted.contains(k)) {
            if let Some(listener) = self.listeners.remove(&key) {
                self.retiring.insert(key, (owner, listener.retire()));
                if key.1 == Protocol::Tcp {
                    tcp.push(key);
                }
            }
        }
        // UDP groups drain on their original runtime, including groups awaiting their first poll.
        // Keep the handles in the reservation table even if the caller drops this apply mid-await.
        for key in tcp {
            if let Some((_, task)) = self.retiring.get_mut(&key) {
                let _ = task.await;
            }
        }
        self.retiring.retain(|_, (_, task)| !task.is_finished());
    }
}
