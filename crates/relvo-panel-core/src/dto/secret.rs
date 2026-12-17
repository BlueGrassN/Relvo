//! Secret-bearing string wrapper for REST DTOs.
//!
//! Wraps `relvo_crypto::Zeroizing<String>` so secret material is zeroized
//! on drop. Manual `Serialize`/`Deserialize` impls are provided because
//! the workspace `zeroize` dependency does not enable its `serde`
//! feature; storage semantics are identical.
//!
//! `Debug` never reveals the secret: it renders `[REDACTED]`, following
//! the `ExternalCredential` pattern in `crate::traits`. Serializing a
//! `SecretString` *does* emit the plaintext — callers must only place it
//! in fields that are meant to cross the wire exactly once (one-time
//! enroll tokens) or mark the field `skip_serializing`.

use std::fmt;
use std::ops::Deref;

use relvo_crypto::Zeroizing;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use utoipa::ToSchema;

#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Borrow the secret plaintext. Callers must never log the result.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(Self::new(value))
    }
}

impl utoipa::PartialSchema for SecretString {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        <String as utoipa::PartialSchema>::schema()
    }
}

impl ToSchema for SecretString {}

impl Default for SecretString {
    fn default() -> Self {
        Self::new(String::new())
    }
}

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<Zeroizing<String>> for SecretString {
    fn from(value: Zeroizing<String>) -> Self {
        Self(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secret() {
        let secret = SecretString::new("super-secret-value");
        let rendered = format!("{secret:?}");
        assert!(!rendered.contains("super-secret-value"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn serde_round_trips_plaintext() {
        let secret = SecretString::new("tok-123");
        let json = serde_json::to_string(&secret).expect("serialize");
        assert_eq!(json, "\"tok-123\"");
        let back: SecretString = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.expose(), "tok-123");
    }
}
