//! Snapshot rates are byte counts per second in each direction.
use crate::v1::RateLimitSpec;

impl RateLimitSpec {
    pub fn set_byte_rates(&mut self, upload: u64, download: u64) {
        self.upload_bytes_per_sec = upload;
        self.download_bytes_per_sec = download;
    }

    #[must_use]
    pub fn byte_rates(&self) -> (u64, u64) {
        (self.upload_bytes_per_sec, self.download_bytes_per_sec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Message, canonical::canonical_rule, v1::RuleSpec};

    #[test]
    fn directional_rates_roundtrip_without_extensions() {
        for pair in [(0, 4), (4, 0), (4, u64::MAX), (10, 4), (7, 7), (0, 0)] {
            let mut spec = RateLimitSpec::default();
            spec.set_byte_rates(pair.0, pair.1);
            assert!(spec.pro_extensions.is_empty());
            let parsed = RateLimitSpec::decode(spec.encode_to_vec().as_slice()).unwrap();
            assert_eq!(parsed.byte_rates(), pair);
        }
    }

    #[test]
    fn each_direction_is_signed_independently() {
        let mut rule = RuleSpec::default();
        rule.rate_limit.get_or_insert_default().set_byte_rates(1, 2);
        let initial = canonical_rule(&rule);
        for (upload, download) in [(1, 3), (2, 2), (2, 1)] {
            rule.rate_limit
                .as_mut()
                .unwrap()
                .set_byte_rates(upload, download);
            assert_ne!(canonical_rule(&rule), initial);
        }
    }
}
