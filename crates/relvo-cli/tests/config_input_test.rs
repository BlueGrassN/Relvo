use relvo_cli::parse_operator_toml;
use serde::Deserialize;
use std::io::ErrorKind;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    enabled: bool,
}

#[test]
fn valid_toml_returns_the_typed_value() {
    let options = parse_operator_toml::<Options>("enabled = true").unwrap();
    assert!(options.enabled);
}

#[test]
fn syntax_and_schema_errors_do_not_retain_operator_input() {
    let marker = "SENSITIVE-TEST-LINE";
    for bad_line in [
        format!("enabled = {{ signing_key = '{marker}',"),
        format!("enabled = '{marker}'"),
        format!("{marker} = 42"),
    ] {
        let text = format!("# opérateur\n{bad_line}");
        let error = parse_operator_toml::<Options>(&text).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        let chain = anyhow::Error::new(error).context("loading configuration");
        assert!(chain.to_string().contains("loading configuration"));
        for cause in chain.chain() {
            assert!(!cause.to_string().contains(marker));
            assert!(!format!("{cause:?}").contains(marker));
        }
        assert!(format!("{chain:#}").contains("invalid configuration TOML"));
    }
}

#[test]
fn diagnostic_locates_invalid_syntax_without_quoting_the_line() {
    let error = parse_operator_toml::<Options>("# opérateur\n\nenabled = !").unwrap_err();
    assert_eq!(error.to_string(), "invalid configuration TOML at line 3");
}
