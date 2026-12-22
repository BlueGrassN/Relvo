#![forbid(unsafe_code)]

use std::io;

/// Decode operator-supplied TOML without retaining source text in the error chain.
/// The parser's message, including unknown keys and source excerpts, may contain credentials.
pub fn parse_operator_toml<T: serde::de::DeserializeOwned>(input: &str) -> io::Result<T> {
    toml::from_str(input).map_err(|error| {
        let line = error
            .span()
            .and_then(|span| input.get(..span.start))
            .map(|prefix| prefix.matches('\n').count() + 1);
        let message = line.map_or_else(
            || "invalid configuration TOML".to_owned(),
            |line| format!("invalid configuration TOML at line {line}"),
        );
        io::Error::new(io::ErrorKind::InvalidData, message)
    })
}

pub use relvo_sys_io::memory;
pub mod trust;
