//! One bounded offline representation. A sender can pass the already
//! validated compressed body straight from its journal to the control
//! stream. Receivers reconstruct every report and independent timestamp.
use crate::v1::{TrafficBatchPage, TrafficBatchReport, TrafficPageColumns, TrafficPageFrame};
use crate::{MAX_TRAFFIC_ITEMS, Message};
use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use std::io::Write;

mod columns;
mod layout;
#[cfg(test)]
mod tests;

/// Maximum canonical size of the fully reconstructed logical page.
pub const PAGE_BYTES: usize = 1024 * 1024;
/// Independent caps for compressed bytes and decompressed columns.
pub const BLOCK_BYTES: usize = 2 * PAGE_BYTES;
const ROW: usize = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageError {
    /// An invalid or inconsistent page must not receive a receipt.
    Invalid,
    /// A valid group that cannot be represented must retain individual reports.
    Capacity,
    /// The encoder could not complete the compressed stream.
    Encoding,
}

#[must_use]
pub fn report_size(report: &TrafficBatchReport) -> usize {
    let bytes = report.encoded_len();
    bytes + 1 + prost::length_delimiter_len(bytes)
}

impl TrafficPageFrame {
    /// Build a frame without changing sequence, order, or sample boundaries.
    pub fn pack(reports: &[TrafficBatchReport]) -> Result<Self, PageError> {
        let columns = TrafficPageColumns::fold(reports)?;
        let raw = columns.encode_to_vec();
        if raw.len() > BLOCK_BYTES {
            return Err(PageError::Capacity);
        }
        let mut writer = ZlibEncoder::new(Vec::new(), Compression::fast());
        writer.write_all(&raw).map_err(|_| PageError::Encoding)?;
        let zlib_columns = writer.finish().map_err(|_| PageError::Encoding)?;
        if zlib_columns.len() > BLOCK_BYTES {
            return Err(PageError::Capacity);
        }
        Ok(Self {
            zlib_columns,
            decoded_bytes: size(raw.len())?,
            report_count: size(reports.len())?,
            item_count: size(columns.observations.len() / ROW)?,
        })
    }

    /// Check wire sizes before allocating for the protobuf control payload.
    #[must_use]
    pub fn bounded_wire(input: &[u8]) -> bool {
        layout::frame(input).is_some()
    }

    /// Validate the stored body even when its outer journal checksum passes.
    /// The returned frame can be used directly for handoff and retries.
    pub fn recover(body: &[u8]) -> Result<(Self, TrafficBatchPage), PageError> {
        let (columns, len) = inflate(body, None)?;
        let frame = Self {
            zlib_columns: body.to_vec(),
            decoded_bytes: size(len)?,
            report_count: size(columns.time_deltas.len())?,
            item_count: size(columns.observations.len() / ROW)?,
        };
        Ok((frame, columns.expand()?))
    }

    /// Validate all declarations, decode one complete stream, and restore the
    /// original reports. The hub still checks identity and accounting policy.
    pub fn unpack(&self) -> Result<TrafficBatchPage, PageError> {
        if !layout::valid_counts(self.decoded_bytes, self.report_count, self.item_count) {
            return Err(PageError::Invalid);
        }
        let (columns, _) = inflate(&self.zlib_columns, Some(self.decoded_bytes as usize))?;
        if columns.time_deltas.len() != self.report_count as usize
            || columns.observations.len() != self.item_count as usize * ROW
        {
            return Err(PageError::Invalid);
        }
        columns.expand()
    }
}

fn size(n: usize) -> Result<u32, PageError> {
    u32::try_from(n).map_err(|_| PageError::Capacity)
}

fn inflate(body: &[u8], declared: Option<usize>) -> Result<(TrafficPageColumns, usize), PageError> {
    if !(1..=BLOCK_BYTES).contains(&body.len()) {
        return Err(PageError::Invalid);
    }
    // The spare byte lets the decoder distinguish exact capacity from
    // oversized output even if its final checksum still needs consuming.
    let mut raw = vec![0; declared.unwrap_or(BLOCK_BYTES) + 1];
    let mut codec = Decompress::new(true);
    let state = codec
        .decompress(body, &mut raw, FlushDecompress::Finish)
        .map_err(|_| PageError::Invalid)?;
    let len = usize::try_from(codec.total_out()).map_err(|_| PageError::Invalid)?;
    if state != Status::StreamEnd
        || codec.total_in() != body.len() as u64
        || len > BLOCK_BYTES
        || declared.is_some_and(|n| n != len)
    {
        return Err(PageError::Invalid);
    }
    raw.truncate(len);
    layout::columns(&raw).ok_or(PageError::Invalid)?;
    let columns = TrafficPageColumns::decode(raw.as_slice()).map_err(|_| PageError::Invalid)?;
    // Reject non-minimal varints, duplicate or unknown fields in a stream
    // descriptor and alternate encodings of the same nested protobuf.
    if columns.encode_to_vec() != raw {
        return Err(PageError::Invalid);
    }
    Ok((columns, len))
}
