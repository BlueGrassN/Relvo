//! Feed a bounded prefix to an optional rule inspector, preserving all
//! previously read bytes (including proxy leftovers and dispatcher reads).
use crate::{
    ConnectionContext, CoreError,
    guard::Inspector,
    peek::{ADMISSION_BYTES, TLS_HELLO_TIMEOUT},
    prefixed_io::PrefixedStream,
};
use bytes::Bytes;
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt};

fn denied() -> CoreError {
    CoreError::PolicyDenied("ingress prefix rejected".to_owned())
}

pub(super) async fn preflight(
    inspector: &dyn Inspector,
    context: &ConnectionContext,
    reader: impl AsyncRead + Unpin,
    prefix: Bytes,
    timeout: Duration,
) -> Result<Bytes, CoreError> {
    if let Some(allow) = inspector.allows_prefix(context, &[]) {
        return allow.then_some(prefix).ok_or_else(denied);
    }
    let reader = io::Cursor::new(prefix).chain(reader);
    let (result, stream) = PrefixedStream::inspect_prefix(
        reader,
        ADMISSION_BYTES,
        Some(timeout.min(TLS_HELLO_TIMEOUT)),
        |buf| inspector.allows_prefix(context, buf),
    )
    .await?;
    if result != Some(true) {
        return Err(denied());
    }
    let (inspected, reader) = stream.into_parts();
    let (previous, _) = reader.into_inner();
    if previous.position() < previous.get_ref().len() as u64 {
        return Ok(previous.into_inner());
    }
    Ok(inspected)
}
