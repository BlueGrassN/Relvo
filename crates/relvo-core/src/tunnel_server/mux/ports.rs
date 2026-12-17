//! Never resurrect a connected source port on the same authenticated
//! stream. Continuous churn can eventually cover the entire ephemeral
//! range. At that point revoke the stream instead of retrying indefinitely.
const DIALS_PER_TARGET: u8 = 8;
const COLLISION_LIMIT: u8 = DIALS_PER_TARGET * 3;

pub(super) struct History {
    seen: Vec<u64>,
    collisions: u8,
}

impl History {
    pub(super) const PROBES: u8 = DIALS_PER_TARGET;

    pub(super) fn new() -> Self {
        Self {
            seen: vec![0; 1024],
            collisions: 0,
        }
    }

    pub(super) fn admit(&mut self, port: u16) -> bool {
        if self.exhausted() {
            return false;
        }
        let port = usize::from(port);
        let mask = 1_u64 << (port % 64);
        let word = &mut self.seen[port / 64];
        if *word & mask != 0 {
            self.collisions += 1;
            return false;
        }
        *word |= mask;
        self.collisions = 0;
        true
    }

    pub(super) fn exhausted(&self) -> bool {
        self.collisions >= COLLISION_LIMIT
    }

    pub(super) fn collisions(&self) -> u8 {
        self.collisions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_collisions_do_not_evict_history_and_sustained_exhaustion_is_terminal() {
        let mut history = History::new();
        assert!(history.admit(21001));
        for _ in 1..COLLISION_LIMIT {
            assert!(!history.admit(21001));
        }
        assert!(!history.exhausted());
        assert!(history.admit(21002));
        assert_eq!(history.collisions(), 0);
        for index in 0..COLLISION_LIMIT {
            assert!(!history.admit(21001 + u16::from(index % 2)));
        }
        assert!(history.exhausted());
        // No port can be assigned on this connection again.
        assert!(!history.admit(33000));
        assert!(History::new().admit(33000));
    }
}
