use argon2::{
    ARGON2ID_IDENT, Argon2, MIN_SALT_LEN, Params, Version,
    password_hash::{Error, PasswordHasher, PasswordVerifier, phc::PasswordHash},
};

use crate::CryptoError;

/// Maximum accepted password length in bytes. Longer inputs are rejected with
/// an explicit error instead of being silently truncated or hashed unboundedly.
pub const MAX_PASSWORD_LEN: usize = 1024;
/// Minimum Argon2id cost floors applied to stored hashes: at least the OWASP
/// second-recommended profile also used by [`hash_password`] via the default
/// parameters (m=19456 KiB, t=2, p=1). Weaker stored hashes are rejected.
pub const MIN_M_COST: u32 = 19_456;
pub const MIN_T_COST: u32 = 2;
pub const MIN_P_COST: u32 = 1;

pub fn hash_password(password: &[u8]) -> Result<String, CryptoError> {
    check_password_len(password)?;
    Argon2::default()
        .hash_password(password)
        .map(|hash| hash.to_string())
        .map_err(password_error)
}

fn check_password_len(password: &[u8]) -> Result<(), CryptoError> {
    if password.len() > MAX_PASSWORD_LEN {
        return Err(password_error(format!(
            "password exceeds the maximum length of {MAX_PASSWORD_LEN} bytes"
        )));
    }
    Ok(())
}

/// Verify a stored Argon2id PHC string with the library's constant-time comparison.
///
/// Local policy limits verification to 64 MiB of memory, four passes and four lanes,
/// requires at least m=19456 KiB, t=2, p=1, accepts only Argon2 version 19 (`v=19`),
/// and rejects passwords longer than [`MAX_PASSWORD_LEN`] bytes.
pub fn verify_password(password: &[u8], encoded: &str) -> Result<bool, CryptoError> {
    check_password_len(password)?;
    let hash = validate_phc(encoded)?;
    match Argon2::default().verify_password(password, &hash) {
        Ok(()) => Ok(true),
        Err(Error::PasswordInvalid) => Ok(false),
        Err(error) => Err(password_error(error)),
    }
}

fn validate_phc(encoded: &str) -> Result<PasswordHash, CryptoError> {
    let hash = PasswordHash::new(encoded).map_err(password_error)?;
    if hash.algorithm != ARGON2ID_IDENT {
        return Err(password_error("expected an Argon2id PHC string"));
    }
    let version = hash
        .version
        .ok_or_else(|| password_error("missing Argon2 version"))?;
    if !matches!(
        Version::try_from(version).map_err(password_error)?,
        Version::V0x13
    ) {
        return Err(password_error(format!(
            "unsupported Argon2 version v={version}: only v=19 is accepted"
        )));
    }
    if hash
        .salt
        .as_ref()
        .is_none_or(|salt| salt.len() < MIN_SALT_LEN)
        || hash.hash.is_none()
    {
        return Err(password_error(
            "missing digest or missing/short Argon2 salt",
        ));
    }
    for (index, (name, _)) in hash.params.iter().enumerate() {
        if hash
            .params
            .iter()
            .take(index)
            .any(|(previous, _)| previous == name)
        {
            return Err(password_error(format!("duplicate Argon2 {name} parameter")));
        }
    }
    let params = Params::try_from(&hash).map_err(password_error)?;
    for (name, cost, floor, ceiling) in [
        ("m", params.m_cost(), MIN_M_COST, 64 * 1024),
        ("t", params.t_cost(), MIN_T_COST, 4),
        ("p", params.p_cost(), MIN_P_COST, 4),
    ] {
        if hash.params.get(name).is_none() {
            return Err(password_error(format!("missing Argon2 {name} parameter")));
        }
        if cost < floor {
            return Err(password_error(format!(
                "Argon2 {name}={cost} is below the minimum cost of {floor}"
            )));
        }
        if cost > ceiling {
            return Err(password_error(format!(
                "Argon2 {name} exceeds the local ceiling of {ceiling}"
            )));
        }
    }
    Ok(hash)
}

fn password_error(error: impl std::fmt::Display) -> CryptoError {
    CryptoError::PasswordHash(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::validate_phc;

    const SAMPLE: &str = "c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn phc_cost_ceilings_are_inclusive() {
        for (params, accepted) in [
            ("m=65536,t=4,p=4", true),
            ("m=65537,t=4,p=4", false),
            ("m=65536,t=5,p=4", false),
            ("m=65536,t=4,p=5", false),
        ] {
            let encoded = format!("$argon2id$v=19${params}${SAMPLE}");
            assert_eq!(validate_phc(&encoded).is_ok(), accepted, "{params}");
        }
    }

    fn check_optional_param(name: &str) {
        let single = format!("$argon2id$v=19$m=19456,t=2,p=1,{name}=YQ${SAMPLE}");
        assert!(validate_phc(&single).is_ok());
        let duplicate = format!("$argon2id$v=19$m=19456,t=2,p=1,{name}=YQ,{name}=Yg${SAMPLE}");
        assert!(validate_phc(&duplicate).is_err(), "{name}");
    }

    #[test]
    fn phc_rejects_duplicate_keyid() {
        check_optional_param("keyid");
    }

    #[test]
    fn phc_rejects_duplicate_data() {
        check_optional_param("data");
    }

    #[test]
    fn phc_rejects_malformed_fields() {
        for params in [
            "m=64,t=2",
            "m=x,t=2,p=1",
            "m=7,t=2,p=1",
            "m=64,t=0,p=1",
            "m=64,t=2,p=0",
            "m=64,t=2,p=1,p=1",
            "m=64,t=2,p=1,unknown=2",
        ] {
            let encoded = format!("$argon2id$v=19${params}${SAMPLE}");
            assert!(validate_phc(&encoded).is_err(), "{params}");
        }
        for (version, salt_and_hash) in [
            (16, SAMPLE),
            (19, "c29tZXNhbHQ"),
            (19, "YQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            (99, SAMPLE),
        ] {
            let encoded = format!("$argon2id$v={version}$m=19456,t=2,p=1${salt_and_hash}");
            assert!(validate_phc(&encoded).is_err(), "v={version}");
        }
    }

    #[test]
    fn phc_only_v19_and_cost_floors() {
        for params in ["m=19455,t=2,p=1", "m=19456,t=1,p=1", "m=19456,t=2,p=0"] {
            let encoded = format!("$argon2id$v=19${params}${SAMPLE}");
            assert!(validate_phc(&encoded).is_err(), "{params}");
        }
        let at_floor = format!("$argon2id$v=19$m=19456,t=2,p=1${SAMPLE}");
        assert!(validate_phc(&at_floor).is_ok());
        let legacy = format!("$argon2id$v=16$m=19456,t=2,p=1${SAMPLE}");
        let Err(error) = validate_phc(&legacy) else {
            panic!("legacy v16 must be rejected");
        };
        assert!(
            error.to_string().contains("only v=19"),
            "legacy v16 error must be explicit: {error}"
        );
    }
}
