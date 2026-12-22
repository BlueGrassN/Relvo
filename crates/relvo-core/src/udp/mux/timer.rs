//! Idle deadlines for one authenticated stream. Renewing a mapping can
//! only push its expiry later. A removed mapping can leave an early alarm,
//! never a late one. Re-scan before closing anything on such an alarm.
use tokio::time::Instant;

#[derive(Default)]
pub(crate) struct IdleTimer {
    pending: Option<(u64, Instant)>,
}

#[derive(Clone, Copy)]
pub(crate) struct Alarm {
    pub(crate) at: Instant,
    pub(crate) close: Option<u64>,
    pub(crate) revocable: bool,
}

impl IdleTimer {
    // IDs increase for each OPEN, including a new source at the same IP.
    // Never cache revocable sessions. They keep the existing per-turn
    // cancellation checks and the independent 100 ms timer on idle links.
    pub(crate) fn next(
        &mut self,
        high: u64,
        clients: impl ExactSizeIterator<Item = (Instant, u64, bool)>,
    ) -> Option<Alarm> {
        if clients.len() == 0 {
            self.pending = None;
            return None;
        }
        if let Some((seen, at)) = self.pending
            && seen == high
            && at > Instant::now()
        {
            return Some(Alarm {
                at,
                close: None,
                revocable: false,
            });
        }
        let mut revocable = false;
        let (at, id) = clients
            .map(|(expires, id, cancellable)| {
                revocable |= cancellable;
                (expires, id)
            })
            .min()?;
        self.pending = (!revocable).then_some((high, at));
        Some(Alarm {
            at,
            close: Some(id),
            revocable,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn hot_stream_reuses_only_a_safe_deadline_without_visiting_peers() {
        let mut timer = IdleTimer::default();
        let at = Instant::now() + Duration::from_secs(60);
        let later = at + Duration::from_secs(10);
        let mut visited = 0;
        for turn in 0..1_024 {
            let alarm = timer
                .next(
                    128,
                    (1_u16..=128).map(|id| {
                        visited += 1;
                        (
                            if id == 7 && turn == 0 { at } else { later },
                            u64::from(id),
                            false,
                        )
                    }),
                )
                .unwrap();
            assert_eq!(alarm.at, at);
            assert_eq!(alarm.close, (turn == 0).then_some(7));
        }
        assert_eq!(visited, 128);
        assert!(timer.next(128, std::iter::empty()).is_none());
        assert_eq!(
            timer
                .next(128, [(later, 42, false)].into_iter())
                .unwrap()
                .close,
            Some(42)
        );
    }

    #[test]
    fn elapsed_alarm_must_recheck_surviving_and_renewed_ids() {
        let now = Instant::now();
        let mut timer = IdleTimer {
            pending: Some((8, now)),
        };
        let fresh = now + Duration::from_secs(10);
        let peers = [(fresh, 7, false), (now, 8, false)];
        let alarm = timer.next(8, peers.into_iter()).unwrap();
        assert_eq!(alarm.close, Some(8));
        let retained = timer.next(8, [(fresh, 7, false)].into_iter()).unwrap();
        assert_eq!(retained.at, fresh);
        assert_eq!(retained.close, Some(7));
    }

    #[test]
    fn new_mapping_and_revocation_bypass_the_idle_cache() {
        let mut timer = IdleTimer::default();
        let first = Instant::now() + Duration::from_secs(5);
        let second = first + Duration::from_secs(1);
        let mut clients = vec![(first, 7, false)];
        assert!(!timer.next(7, clients.iter().copied()).unwrap().revocable);
        clients.push((second, 8, true));
        let alarm = timer.next(8, clients.iter().copied()).unwrap();
        assert!(alarm.revocable);
        assert_eq!(alarm.close, Some(7));
        clients[1].0 = Instant::now();
        let cancelled = timer.next(8, clients.into_iter()).unwrap();
        assert_eq!(cancelled.close, Some(8));
    }
}
