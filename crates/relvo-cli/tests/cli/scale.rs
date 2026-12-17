use super::{CONFIG_ARGS, Fixture};

#[tokio::test]
async fn low_memory_flag_keeps_the_smaller_config_budget() {
    let dir = Fixture::new();
    dir.write("rules.toml", "#".repeat(1024 * 1024 + 1));
    let error = dir
        .rejection(
            "low-memory config",
            &[CONFIG_ARGS, &["--low-memory"]].concat(),
        )
        .await;
    assert!(error.contains("configuration exceeds 1 MiB"), "{error}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn serving_process_uses_the_inherited_hard_descriptor_limit() {
    use super::{DIRECT, RULE, config, rule, stop};

    fn limits(pid: u32) -> (String, String) {
        let report = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
        let mut fields = report
            .lines()
            .find_map(|line| line.strip_prefix("Max open files"))
            .unwrap()
            .split_ascii_whitespace();
        (fields.next().unwrap().into(), fields.next().unwrap().into())
    }
    let dir = Fixture::new();
    let parent = limits(std::process::id());
    let (mut child, _) = dir
        .serving(&[], |[listen]| config("", &rule(RULE, listen, DIRECT, 443)))
        .await;
    let (soft, hard) = limits(child.id().unwrap());
    stop(&mut child).await;
    assert_eq!(hard, parent.1);
    assert_eq!(soft, hard);
    assert_eq!(limits(std::process::id()), parent);
}
