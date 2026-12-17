use std::collections::VecDeque;

const MAX_ENTRIES: usize = 20;
const MAX_MESSAGE_BYTES: usize = 256;

/// The last 20 errors for one rule, in insertion order. Dropping the rule drops its log.
#[derive(Debug, Default)]
pub struct RuleErrorLog {
    entries: VecDeque<&'static str>,
}

impl RuleErrorLog {
    /// Records a static diagnostic label of up to 256 UTF-8 bytes, evicting the oldest
    /// entry when full. Use a credential-free literal for each failure, e.g. `"bind failed"`.
    pub fn record(&mut self, message: &'static str) {
        if self.entries.len() == MAX_ENTRIES {
            self.entries.pop_front();
        }
        let end = message.floor_char_boundary(MAX_MESSAGE_BYTES);
        self.entries.push_back(&message[..end]);
    }

    /// Iterates over the retained messages from oldest to newest.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &'static str> + '_ {
        self.entries.iter().copied()
    }
}
