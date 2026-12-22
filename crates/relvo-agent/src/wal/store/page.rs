//! Hold one immutable, validated compressed body for both the WAL and
//! the wire. Handoffs never inflate it or rebuild reports on the sender.
use super::{KIND_BATCH, KIND_PAGE, WalError, encode_frame};
use relvo_proto::Message;
use relvo_proto::traffic_page::PageError;
pub(super) use relvo_proto::traffic_page::{PAGE_BYTES, report_size};
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{TrafficBatchPage, TrafficBatchReport, TrafficPageFrame};
use std::{borrow::Cow, sync::Arc};

fn corrupt(offset: usize) -> WalError {
    WalError::Corrupt {
        offset: offset as u64,
        reason: "invalid compressed traffic page",
    }
}

#[derive(Debug, Clone)]
pub(super) struct Page {
    pub first: u64,
    pub last: u64,
    item_count: u32,
    pub bytes: usize,
    pub node: String,
    reports: u32,
    decoded_bytes: u32,
    frame: Arc<[u8]>,
}

impl Page {
    fn index(reports: &[TrafficBatchReport], wire: &TrafficPageFrame) -> Self {
        Self {
            first: reports[0].seq_id,
            last: reports[reports.len() - 1].seq_id,
            item_count: wire.item_count,
            bytes: reports.iter().map(report_size).sum(),
            node: reports[0].node_id.clone(),
            reports: wire.report_count,
            decoded_bytes: wire.decoded_bytes,
            frame: encode_frame(KIND_PAGE, &wire.zlib_columns).into(),
        }
    }
    pub fn pack(reports: &[TrafficBatchReport]) -> Result<Self, WalError> {
        let wire = TrafficPageFrame::pack(reports).map_err(|error| match error {
            PageError::Capacity => WalError::Full("traffic page exceeds capacity"),
            PageError::Invalid => WalError::InvalidSample("invalid traffic page"),
            PageError::Encoding => {
                WalError::Io(std::io::Error::other("traffic page compression failed"))
            }
        })?;
        Ok(Self::index(reports, &wire))
    }
    pub fn recover(encoded: &[u8], offset: usize) -> Result<Self, WalError> {
        let (wire, page) = TrafficPageFrame::recover(encoded).map_err(|_| corrupt(offset))?;
        Ok(Self::index(&page.reports, &wire))
    }
    pub fn item_count(&self) -> usize {
        // Both pack and recover bound the count by MAX_TRAFFIC_ITEMS.
        self.item_count as usize
    }
    fn wire(&self) -> TrafficPageFrame {
        let end = self.frame.len() - super::super::format::FRAME_HASH_LEN;
        TrafficPageFrame {
            zlib_columns: self.frame[5..end].to_vec(),
            decoded_bytes: self.decoded_bytes,
            report_count: self.reports,
            item_count: self.item_count,
        }
    }
    pub fn unpack(&self) -> Result<TrafficBatchPage, WalError> {
        self.wire().unpack().map_err(|_| corrupt(0))
    }
}
#[derive(Clone, Debug)]
pub(super) enum Entry {
    Single(TrafficBatchReport),
    Page(Page),
}
impl Entry {
    pub fn len(&self) -> usize {
        match self {
            Self::Single(r) => r.items.len(),
            Self::Page(p) => p.item_count(),
        }
    }
    pub fn disk_len(&self) -> usize {
        match self {
            Self::Single(r) => r.encoded_len() + super::FRAME_OVERHEAD,
            Self::Page(p) => p.frame.len(),
        }
    }
    pub fn frame(&self) -> Cow<'_, [u8]> {
        match self {
            Self::Single(r) => Cow::Owned(encode_frame(KIND_BATCH, &r.encode_to_vec())),
            Self::Page(p) => Cow::Borrowed(&p.frame),
        }
    }
    pub fn payload(&self) -> Payload {
        match self {
            Self::Single(r) => Payload::TrafficBatchReport(r.clone()),
            Self::Page(p) => Payload::TrafficPageFrame(p.wire()),
        }
    }
    pub fn single(&self) -> Option<&TrafficBatchReport> {
        match self {
            Self::Single(r) => Some(r),
            Self::Page(_) => None,
        }
    }
    pub fn last(&self) -> u64 {
        match self {
            Self::Single(r) => r.seq_id,
            Self::Page(p) => p.last,
        }
    }
}

#[cfg(test)]
mod tests;
