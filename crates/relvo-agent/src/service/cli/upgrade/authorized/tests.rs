#![cfg(test)]

use super::{UnixStream, UpgradeTask, commitment, receive, version};
use tokio::io::AsyncWriteExt;

#[test]
fn service_versions_use_three_numeric_components() {
    assert!(version("1.10.0") > version("1.9.20"));
    for invalid in ["v1.0.0", "1.0", "0.01.0", "-1.2.3", "1.0.0-rc.1", "1.2.3.4"] {
        assert_eq!(version(invalid), None);
    }
}

#[tokio::test]
async fn administrator_accepts_only_the_approved_task_and_size() {
    let task = UpgradeTask {
        task_id: "approved".into(),
        package_size_bytes: 3,
        ..Default::default()
    };
    let other = UpgradeTask {
        task_id: "other".into(),
        ..task.clone()
    };
    for (given, body, accepted) in [
        (&task, &b"abc"[..], true),
        (&other, b"abc", false),
        (&task, b"abcd", false),
        (&task, b"ab", false),
    ] {
        let path = std::env::temp_dir().join(format!("upgrade-test-{}", uuid::Uuid::new_v4()));
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        sender.write_all(&commitment(given)).await.unwrap();
        sender.write_all(body).await.unwrap();
        sender.shutdown().await.unwrap();
        assert_eq!(receive(&mut receiver, &task, &path).await.is_ok(), accepted);
        if accepted {
            assert_eq!(std::fs::read(&path).unwrap(), b"abc");
        }
        if path.exists() {
            std::fs::remove_file(path).unwrap();
        }
    }
}
