use crate::{FormatError, IdentityRecord};

/// Maximum protobuf body; the length prefix is not included.
pub const MAX_BODY_LEN: usize = 256;
const PREFIX_LEN: usize = 2;

fn body_length(header: [u8; 2]) -> Result<usize, FormatError> {
    let len = usize::from(u16::from_be_bytes(header));
    if (1..=MAX_BODY_LEN).contains(&len) {
        Ok(len)
    } else {
        Err(FormatError::Length)
    }
}

/// Encode exactly one framed record, including required fields. No generic
/// protobuf encoder is on the wire path.
pub fn encode_frame(record: &IdentityRecord) -> Result<Vec<u8>, FormatError> {
    record.check_fields()?;
    let mut bytes = Vec::with_capacity(PREFIX_LEN + MAX_BODY_LEN);
    bytes.extend_from_slice(&[0, 0, (record.ordinal() << 3) | 2, 0]);
    match record {
        IdentityRecord::AgentHello { na, ta, node } => {
            put_bytes(&mut bytes, 0x0a, na)?;
            put_time(&mut bytes, *ta);
            put_bytes(&mut bytes, 0x1a, node)?;
        }
        IdentityRecord::PanelProof { np, tp, p } => {
            put_bytes(&mut bytes, 0x0a, np)?;
            put_time(&mut bytes, *tp);
            put_bytes(&mut bytes, 0x1a, p)?;
        }
        IdentityRecord::NodeProof { a } => put_bytes(&mut bytes, 0x0a, a)?,
        IdentityRecord::IdentityResult { r } => put_bytes(&mut bytes, 0x0a, r)?,
    }
    // With these four fixed shapes even the largest valid nested message
    // (32-byte nonce, nine-byte time, 64-byte proof) fits a single length octet.
    let child_len = bytes.len() - 4;
    if child_len >= 128 {
        return Err(FormatError::Length);
    }
    bytes[3] = u8::try_from(child_len).map_err(|_| FormatError::Length)?;
    let body_len = u16::try_from(bytes.len() - PREFIX_LEN).map_err(|_| FormatError::Length)?;
    bytes[..PREFIX_LEN].copy_from_slice(&body_len.to_be_bytes());
    Ok(bytes)
}

fn put_bytes(out: &mut Vec<u8>, tag: u8, field: &[u8]) -> Result<(), FormatError> {
    let len = u8::try_from(field.len()).map_err(|_| FormatError::Length)?;
    out.extend_from_slice(&[tag, len]);
    out.extend_from_slice(field);
    Ok(())
}

fn put_time(out: &mut Vec<u8>, mut value: u64) {
    out.push(0x10);
    loop {
        let group = value.to_le_bytes()[0] & 0x7f;
        value >>= 7;
        if value == 0 {
            out.push(group);
            break;
        }
        out.push(group | 0x80);
    }
}

/// Decode exactly one frame. Extra bytes, including a second frame, are an
/// error here. Use `FrameReader` for an arbitrarily split or joined byte stream.
pub fn decode_frame(frame: &[u8]) -> Result<IdentityRecord, FormatError> {
    let (header, body) = frame
        .split_first_chunk::<PREFIX_LEN>()
        .ok_or(FormatError::Truncated)?;
    let expected = body_length(*header)?;
    match body.len().cmp(&expected) {
        std::cmp::Ordering::Less => Err(FormatError::Truncated),
        std::cmp::Ordering::Greater => Err(FormatError::NonCanonical),
        std::cmp::Ordering::Equal => decode_body(body),
    }
}

fn take(input: &mut &[u8]) -> Result<u8, FormatError> {
    let (first, rest) = input.split_first().ok_or(FormatError::Truncated)?;
    *input = rest;
    Ok(*first)
}

fn fixed<const N: usize>(input: &mut &[u8], tag: u8) -> Result<[u8; N], FormatError> {
    if take(input)? != tag || usize::from(take(input)?) != N {
        return Err(FormatError::NonCanonical);
    }
    let (field, rest) = input
        .split_first_chunk::<N>()
        .ok_or(FormatError::Truncated)?;
    *input = rest;
    Ok(*field)
}

fn take_time(input: &mut &[u8]) -> Result<u64, FormatError> {
    if take(input)? != 0x10 {
        return Err(FormatError::NonCanonical);
    }
    let mut value = 0;
    // Positive i64 seconds fit exactly nine seven-bit groups at most.
    for shift in (0..63).step_by(7) {
        let byte = take(input)?;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if byte == 0 && shift != 0 {
                return Err(FormatError::NonCanonical);
            }
            return Ok(value);
        }
    }
    Err(FormatError::InvalidValue)
}

fn decode_body(mut body: &[u8]) -> Result<IdentityRecord, FormatError> {
    let tag = take(&mut body)?;
    let len = take(&mut body)?;
    if len >= 128 || usize::from(len) != body.len() {
        return Err(FormatError::NonCanonical);
    }
    // Exact tags in exact order; single-octet byte-field lengths match the
    // required widths. No unknown-field skip, merge, default or second arm.
    let record = match tag {
        0x0a => IdentityRecord::AgentHello {
            na: fixed(&mut body, 0x0a)?,
            ta: take_time(&mut body)?,
            node: fixed(&mut body, 0x1a)?,
        },
        0x12 => IdentityRecord::PanelProof {
            np: fixed(&mut body, 0x0a)?,
            tp: take_time(&mut body)?,
            p: fixed(&mut body, 0x1a)?,
        },
        0x1a => IdentityRecord::NodeProof {
            a: fixed(&mut body, 0x0a)?,
        },
        0x22 => IdentityRecord::IdentityResult {
            r: fixed(&mut body, 0x0a)?,
        },
        _ => return Err(FormatError::NonCanonical),
    };
    if !body.is_empty() {
        return Err(FormatError::NonCanonical);
    }
    record.check_fields()?;
    Ok(record)
}

/// Incremental framing of one direction of TLS *plaintext*, not a TLS/WS
/// decoder. Permanent storage is fixed; no allocation depends on peer input.
/// A framing failure poisons this instance. Never log the buffered bytes.
pub struct FrameReader {
    frame: [u8; PREFIX_LEN + MAX_BODY_LEN],
    used: usize,
    failed: bool,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self {
            frame: [0; PREFIX_LEN + MAX_BODY_LEN],
            used: 0,
            failed: false,
        }
    }
}

impl FrameReader {
    /// Removes bytes only up to the next record, leaving any unconsumed suffix
    /// in `input`. Feed the suffix back on this reader; never drop it or infer a
    /// close from an empty chunk. An incomplete record returns no value.
    pub fn read_next(&mut self, input: &mut &[u8]) -> Result<Option<IdentityRecord>, FormatError> {
        if self.failed {
            return Err(FormatError::Closed);
        }
        let result = self.read_one(input);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn read_one(&mut self, input: &mut &[u8]) -> Result<Option<IdentityRecord>, FormatError> {
        if self.used < PREFIX_LEN && !self.fill(input, PREFIX_LEN) {
            return Ok(None);
        }
        let size = body_length([self.frame[0], self.frame[1]])?;
        let end = PREFIX_LEN + size;
        if !self.fill(input, end) {
            return Ok(None);
        }
        let record = decode_body(&self.frame[PREFIX_LEN..end])?;
        self.used = 0;
        Ok(Some(record))
    }

    fn fill(&mut self, input: &mut &[u8], end: usize) -> bool {
        let n = (end - self.used).min(input.len());
        let (part, rest) = input.split_at(n);
        self.frame[self.used..self.used + n].copy_from_slice(part);
        self.used += n;
        *input = rest;
        self.used == end
    }

    /// Check only that the plaintext stops at a record boundary. This also
    /// holds for an empty direction; neither TLS closure nor order is proven.
    pub fn end_of_bytes(self) -> Result<(), FormatError> {
        if self.failed {
            Err(FormatError::Closed)
        } else if self.used == 0 {
            Ok(())
        } else {
            Err(FormatError::Truncated)
        }
    }
}
