//! Flux-Panel and FLVX forward-rule clipboard text, one unescaped
//! `remoteAddr|name|inPort` record per line. The exporter selects a tunnel
//! but omits its identity and settings. FLVX 1.0 partial backups use a
//! separate strict parser that verifies direct mode and port ownership.
//!
//! * [Flux-Panel clipboard exporter](https://github.com/bqlpfy/flux-panel/blob/9b5ccdb1f428454695bd81c034324aaa58eb91b8/vite-frontend/src/pages/forward.tsx#L817-L867)
//! * [FLVX clipboard exporter](https://github.com/Sagit-chu/flvx/blob/f357b30500ef99a6cf45d18f0c8a1e1881826b57/vite-frontend/src/pages/forward.tsx#L2798-L2839)
//! * [Address cardinality and port semantics](https://github.com/Sagit-chu/flvx/blob/f357b30500ef99a6cf45d18f0c8a1e1881826b57/skills/flvx-api/references/forwards.md#L69-L94)

mod backup;

use super::template::{self, Row, invalid_row};
use super::{ImportContext, ImportFormat, ImportOutcome, ImportParseError, ItemResult};

/// Only the verified partial export can be interpreted as structured input.
pub const CONTRACT_CHANGE_REQUEST: &str = "CCR-M3-W1-05-FLUX: only FLVX 1.0 partial exports containing tunnels and forwards are supported";

/// Clipboard text has no signature. Require explicit template selection.
#[must_use]
pub const fn detect(_bytes: &[u8]) -> bool {
    false
}

/// Parse an explicit clipboard template or FLVX partial export.
///
/// # Errors
/// Fails for unsupported structured exports, invalid text or document limits.
pub fn parse(bytes: &[u8], ctx: &ImportContext) -> Result<ImportOutcome, ImportParseError> {
    let text = template::document(bytes, ImportFormat::Flux)?;
    if text.trim_start().starts_with('{') {
        return backup::parse(text, ctx);
    }
    template::parse(
        ImportFormat::Flux,
        text,
        ctx,
        CONTRACT_CHANGE_REQUEST,
        parse_row,
    )
}

fn parse_row(line: &str) -> ItemResult<Row<'_>> {
    let mut parts = line.split('|');
    let (Some(remote), Some(name), Some(listen), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid_row());
    };
    template::endpoint(name, listen, remote)
}
