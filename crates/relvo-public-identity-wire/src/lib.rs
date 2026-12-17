#![forbid(unsafe_code)]
//! Pure byte formats for public control identity. No I/O, keys, randomness,
//! authentication decisions or side effects. A parsed proof is still just bytes.
//! Nothing here verifies the clock, certificate/authority views, source of the
//! TLS channel binding, signatures, write closures or the peer's observations.

mod transcript;
mod wire;

pub use transcript::{InnerExporterMaterial, SigningInput, TranscriptBytes, TranscriptMaterial};
pub use wire::{FrameReader, MAX_BODY_LEN, decode_frame, encode_frame};

pub const SUBPROTOCOL: &str = "relvo.control.public.v1.identity";
pub const INNER_SERVICE_NAME: &str = "panel.control.relvo.invalid";

/// Structural errors only; these local reasons are not wire messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    Length,
    Truncated,
    NonCanonical,
    InvalidValue,
    WrongOrder,
    TimeDistance,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    AgentToPanel,
    PanelToAgent,
}

/// Unverified wire fields, including the fourth arm. Intentionally no Debug
/// implementation: challenges and signatures must not be logged.
#[derive(PartialEq, Eq)]
pub enum IdentityRecord {
    AgentHello {
        na: [u8; 32],
        ta: u64,
        node: [u8; 16],
    },
    PanelProof {
        np: [u8; 32],
        tp: u64,
        p: [u8; 64],
    },
    NodeProof {
        a: [u8; 64],
    },
    IdentityResult {
        r: [u8; 64],
    },
}

impl IdentityRecord {
    const fn ordinal(&self) -> u8 {
        match self {
            Self::AgentHello { .. } => 1,
            Self::PanelProof { .. } => 2,
            Self::NodeProof { .. } => 3,
            Self::IdentityResult { .. } => 4,
        }
    }

    fn check_fields(&self) -> Result<(), FormatError> {
        match self {
            Self::AgentHello { na, ta, node } => {
                if *node == [0; 16] {
                    return Err(FormatError::InvalidValue);
                }
                check_challenge(na, *ta)
            }
            Self::PanelProof { np, tp, .. } => check_challenge(np, *tp),
            Self::NodeProof { .. } | Self::IdentityResult { .. } => Ok(()),
        }
    }
}

fn check_seconds(value: u64) -> Result<(), FormatError> {
    if (1..=i64::MAX.unsigned_abs()).contains(&value) {
        Ok(())
    } else {
        Err(FormatError::InvalidValue)
    }
}

fn check_challenge(nonce: &[u8; 32], seconds: u64) -> Result<(), FormatError> {
    if *nonce == [0; 32] {
        return Err(FormatError::InvalidValue);
    }
    check_seconds(seconds)
}

/// Only compares two supplied integers. Obtaining a trusted local sample at
/// each required boundary, checking clock regressions and deadlines are not
/// operations this crate can perform.
pub fn check_challenge_distance(peer_seconds: u64, sample_seconds: u64) -> Result<(), FormatError> {
    check_seconds(peer_seconds)?;
    check_seconds(sample_seconds)?;
    if peer_seconds.abs_diff(sample_seconds) > 60 {
        return Err(FormatError::TimeDistance);
    }
    Ok(())
}

/// Syntactic order of an observed exchange in both directions, not an endpoint
/// handshake state machine. Observing a record never verifies a proof or grants
/// permission to emit another record. After any error discard the cursor.
pub struct WireOrder {
    next: u8,
    first_nonce: Option<[u8; 32]>,
}

impl Default for WireOrder {
    fn default() -> Self {
        Self {
            next: 1,
            first_nonce: None,
        }
    }
}

impl WireOrder {
    pub fn observe(
        &mut self,
        direction: Direction,
        record: &IdentityRecord,
    ) -> Result<(), FormatError> {
        // Poison first: a rejected observation cannot be retried on this cursor.
        let expected = std::mem::replace(&mut self.next, 0);
        let sender = match expected {
            1 | 3 => Direction::AgentToPanel,
            2 | 4 => Direction::PanelToAgent,
            _ => return Err(FormatError::Closed),
        };
        if direction != sender || record.ordinal() != expected {
            return Err(FormatError::WrongOrder);
        }
        record.check_fields()?;
        match record {
            IdentityRecord::AgentHello { na, .. } => self.first_nonce = Some(*na),
            IdentityRecord::PanelProof { np, .. } if self.first_nonce.as_ref() == Some(np) => {
                return Err(FormatError::InvalidValue);
            }
            _ => {}
        }
        self.next = expected + 1;
        Ok(())
    }

    /// End of the four records only; not a check of TLS close or a receipt.
    pub fn end_of_records(self) -> Result<(), FormatError> {
        match self.next {
            5 => Ok(()),
            0 => Err(FormatError::Closed),
            _ => Err(FormatError::Truncated),
        }
    }
}
