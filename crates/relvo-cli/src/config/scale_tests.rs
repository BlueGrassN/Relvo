use std::fmt::Write as _;
use std::fs;

use anyhow::Context;

use super::{Config, MemoryProfile, RuleConfig, Uuid, decode, load};

fn load_file(text: &str, profile: MemoryProfile) -> anyhow::Result<Config> {
    let dir = std::env::temp_dir().join(format!("relvo-config-{}", Uuid::new_v4()));
    fs::create_dir(&dir)?;
    let file = dir.join("rules.toml");
    fs::write(&file, text)?;
    let result = load(&file, profile);
    fs::remove_dir_all(dir)?;
    result
}

#[test]
fn standard_profile_decodes_ten_thousand_distinct_rules() -> anyhow::Result<()> {
    let mut text = format!("local_node = '{}'\n", Uuid::new_v4());
    for port in 10_000_u16..20_000 {
        let id = Uuid::from_u128(u128::from(port));
        writeln!(
            text,
            "[[rules]]\nid = '{id}'\nlisten = '127.0.0.1:{port}'\n\
             target_host = 'example.org'\ntarget_port = 443\nprotocol = 'tcp'"
        )?;
    }
    assert!(text.len() > 1024 * 1024);
    let config = load_file(&text, MemoryProfile::Standard)?;
    assert_eq!(config.rules.len(), 10_000);
    for (row, port) in config.rules.into_iter().zip(10_000_u16..20_000) {
        let rule: RuleConfig = decode(row)?;
        assert_eq!(rule.id, Uuid::from_u128(u128::from(port)));
        assert_eq!(rule.listen.port(), port);
        assert_eq!(rule.listen_port_end, None);
        assert_eq!(rule.target_port.get(), 443);
    }
    Ok(())
}

#[test]
fn accepts_exact_limit_and_rejects_one_extra_byte_in_each_profile() -> anyhow::Result<()> {
    for (profile, mib) in [(MemoryProfile::Low, 1), (MemoryProfile::Standard, 4)] {
        let mut text = format!(
            "local_node = '{}'\n[[rules]]\nid = '{}'\nlisten = '127.0.0.1:0'\n\
             target_host = 'example.org'\ntarget_port = 443\nprotocol = 'tcp'\n#",
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        text.push_str(&"x".repeat(mib * 1024 * 1024 - text.len()));
        let config = load_file(&text, profile)?;
        assert_eq!(config.rules.len(), 1);
        // The suffix remains valid TOML, so a truncated read cannot pass this test.
        text.push('x');
        let error = load_file(&text, profile)
            .err()
            .context("oversized input accepted")?;
        assert_eq!(
            error.to_string(),
            format!("configuration exceeds {mib} MiB")
        );
    }
    Ok(())
}
