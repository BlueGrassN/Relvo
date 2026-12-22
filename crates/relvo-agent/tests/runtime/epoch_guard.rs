//! An epoch change retires compiled entries, not locally configured providers.
use super::*;
use relvo_agent::flow::{FlowClient, RequestSender};

#[derive(Default)]
struct Deny(Mutex<Vec<Vec<u8>>>);

impl FlowClient for Deny {
    fn capability(&self) -> &'static str {
        "tests.guard"
    }

    fn connect(&self, _: Arc<RequestSender>) {}

    fn receive(&self, _: Uuid, _: &[u8]) {}

    fn policy(
        &self,
        id: Uuid,
        binding: &[u8],
    ) -> Result<Arc<dyn relvo_core::guard::FlowPolicy>, String> {
        assert_eq!(id.to_string(), RULE_A);
        self.0.lock().unwrap().push(binding.to_vec());
        Err("test admission denied".to_owned())
    }
}

#[tokio::test]
async fn same_guard_rechecks_current_binding_after_trust_epoch_change() {
    let dir = temp_dir("epoch-guard");
    let (signing, verifying) = panel();
    let provider = Arc::new(Deny::default());
    let mut config = RuntimeConfig::new(Uuid::parse_str(LOCAL).unwrap(), verifying, dir.clone());
    config.flow = Some(provider.clone());
    let mut h = test_runtime_with_config(signing, config);
    let port = u32::from(free_port().await);
    for (epoch, value) in [("first", 1), ("next", 2)] {
        let rule = RuleSpec {
            protocol: Protocol::Tcp.into(),
            listen_addr: "127.0.0.1".to_owned(),
            listen_port_start: port,
            listen_port_end: port,
            port_map_mode: PortMapMode::PortToPort.into(),
            guard: Some(GuardPolicy {
                pro_extensions: [(provider.capability().to_owned(), vec![value])].into(),
                ..Default::default()
            }),
            targets: vec![TargetSpec {
                host: "198.18.0.1".to_owned(),
                port: 25000,
                weight: 1,
                allow_private_lan: true,
                ..Default::default()
            }],
            ..minimal_rule(RULE_A, 1)
        };
        let mut snapshot = full_with_epoch(epoch, 1, vec![rule]);
        snapshot
            .required_extensions
            .push(provider.capability().to_owned());
        sign_full(&mut snapshot, &h.signing);
        let result = h
            .runtime
            .apply_full_snapshot(&snapshot, now_unix())
            .await
            .unwrap();
        assert_eq!(result.statuses.len(), 1);
        assert_eq!(result.statuses[0].sync_state, i32::from(SyncState::Failed));
    }
    assert_eq!(*provider.0.lock().unwrap(), [vec![1], vec![2]]);
    h.runtime.shutdown_and_flush().await.unwrap();
    drop(h);
    std::fs::remove_dir_all(dir).unwrap();
}
