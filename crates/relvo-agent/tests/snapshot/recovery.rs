use super::*;
use relvo_agent::runtime::{AgentRuntime, LinkState, RuntimeConfig, RuntimeError};
use relvo_core::dns::DnsResolver;
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use std::sync::Arc;

impl Fixture {
    fn runtime(&self) -> Result<AgentRuntime, RuntimeError> {
        AgentRuntime::new(
            RuntimeConfig::new(self.rule, self.key.verifying_key(), self.root.clone()),
            Arc::new(TransportRegistry::new()),
            Arc::new(DnsResolver::new().unwrap()),
            Arc::new(PipePool::new(8, 65_536)),
            Arc::new(|_| {}),
            Arc::new(LinkState::new()),
        )
    }

    fn batch(&self) -> SignedDeltaBatch {
        let store = self.store();
        self.full(&store, 0);
        let PersistRequest::Delta(delta) = self.delta(&store, 1, 1) else {
            unreachable!()
        };
        delta
    }
}

fn frame(delta: &SignedDeltaBatch) -> Vec<u8> {
    let len = u32::try_from(delta.encoded_len() + 1).unwrap();
    let mut bytes = len.to_be_bytes().to_vec();
    bytes.push(2);
    delta.encode(&mut bytes).unwrap();
    let hash = Sha256::digest(&bytes[4..]);
    bytes.extend_from_slice(&hash[..16]);
    bytes
}

#[test]
fn zero_full_is_durable_before_first_delta_even_if_persist_calls_are_reordered() {
    let f = Fixture::new();
    let store = f.store();
    let delta = f.batch();
    assert!(matches!(
        store.apply_delta(&delta, NOW),
        Err(SnapshotStoreError::Apply(
            SnapshotApplyError::NeedFullSnapshot
        ))
    ));
    let full = f.full(&store, 0);
    let next = store.apply_delta(&delta, NOW).unwrap().persist;
    assert!(store.persist(&next).is_err());
    assert!(!f.path().exists());
    store.persist(&full).unwrap();
    f.expect_version(&f.store(), 0);
    let first = fs::read(f.path()).unwrap();
    assert_eq!(first[4], 1);
    store.persist(&next).unwrap();
    let mut chain = fs::read(f.path()).unwrap();
    assert_eq!(chain.split_off(first.len()), frame(&delta));
    assert_eq!(chain, first);
    for _ in 0..2 {
        f.expect_version(&f.store(), 1);
    }
}

#[test]
fn runtime_requires_a_full_snapshot_before_any_delta() {
    let f = Fixture::new();
    let original = frame(&f.batch());
    fs::write(f.path(), &original).unwrap();
    assert!(f.store().load_persisted().is_err());
    assert!(f.runtime().is_err());
    assert_eq!(fs::read(f.path()).unwrap(), original);
}

#[test]
fn persisted_base_lost_or_empty_cannot_be_recreated_by_a_delta() {
    let f = Fixture::new();
    let store = f.store();
    let first = f.full(&store, 0);
    store.persist(&first).unwrap();
    let next = f.delta(&store, 1, 1);
    fs::remove_file(f.path()).unwrap();
    assert!(store.persist(&next).is_err());
    assert!(!f.path().exists());
    fs::write(f.path(), []).unwrap();
    assert!(store.persist(&next).is_err());
    assert_eq!(fs::metadata(f.path()).unwrap().len(), 0);
}

#[test]
fn retry_after_an_incomplete_write_needs_a_signed_checkpoint() {
    let f = Fixture::new();
    let store = f.store();
    store.persist(&f.full(&store, 1)).unwrap();
    let delta = f.delta(&store, 2, 1);
    let mut torn = fs::read(f.path()).unwrap();
    torn.extend_from_slice(&[0, 0, 0, 50, 2, 3]);
    fs::write(f.path(), &torn).unwrap();
    assert!(matches!(
        store.persist(&delta),
        Err(SnapshotStoreError::Apply(
            SnapshotApplyError::NeedFullSnapshot
        ))
    ));
    assert_eq!(fs::read(f.path()).unwrap(), torn);
    store.persist(&f.full(&store, 2)).unwrap();
    store.persist(&delta).unwrap();
    f.expect_version(&f.store(), 2);
}
