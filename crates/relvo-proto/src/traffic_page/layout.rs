//! Bound lengths and repeated fields before any nested protobuf allocations.
use super::{BLOCK_BYTES, MAX_TRAFFIC_ITEMS, ROW};

pub(super) fn valid_counts(bytes: u32, reports: u32, items: u32) -> bool {
    (1..=BLOCK_BYTES).contains(&(bytes as usize))
        && reports != 0
        && reports <= items
        && items as usize <= MAX_TRAFFIC_ITEMS
}

fn field<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    *input = input.strip_prefix(&[tag])?;
    let n = number(input)? as usize;
    let (part, tail) = input.split_at_checked(n)?;
    *input = tail;
    Some(part)
}

fn number(input: &mut &[u8]) -> Option<u32> {
    let before = input.len();
    let n = prost::encoding::decode_varint(input).ok()?;
    if before - input.len() != prost::encoding::encoded_len_varint(n) {
        return None;
    }
    u32::try_from(n).ok()
}

fn scalar(input: &mut &[u8], tag: u8) -> Option<u32> {
    *input = input.strip_prefix(&[tag])?;
    number(input)
}

pub(super) fn frame(mut input: &[u8]) -> Option<()> {
    let body = field(&mut input, 10)?;
    let bytes = scalar(&mut input, 16)?;
    let reports = scalar(&mut input, 24)?;
    let items = scalar(&mut input, 32)?;
    (input.is_empty()
        && (1..=BLOCK_BYTES).contains(&body.len())
        && valid_counts(bytes, reports, items))
    .then_some(())
}

fn count(raw: &[u8]) -> usize {
    // Every packed varint ends in a byte with its continuation bit clear.
    raw.iter().filter(|&&b| b < 128).count()
}

pub(super) fn columns(mut input: &[u8]) -> Option<()> {
    if field(&mut input, 10)?.is_empty() {
        return None;
    }
    let mut streams = 0;
    while input.first() == Some(&18) {
        if streams == MAX_TRAFFIC_ITEMS || field(&mut input, 18)?.is_empty() {
            return None;
        }
        streams += 1;
    }
    let bounds = count(field(&mut input, 26)?);
    let samples = count(field(&mut input, 34)?);
    let times = count(field(&mut input, 42)?);
    (input.is_empty()
        && streams != 0
        && (1..=MAX_TRAFFIC_ITEMS).contains(&times)
        && bounds == times * 2
        && samples.is_multiple_of(ROW)
        && (streams.max(times)..=MAX_TRAFFIC_ITEMS).contains(&(samples / ROW)))
    .then_some(())
}
