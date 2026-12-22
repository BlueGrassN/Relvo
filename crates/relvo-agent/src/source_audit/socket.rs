//! Linux abstract sockets live only in the local network namespace. Both
//! endpoints verify the kernel-reported UID. No files survive a crash.
use super::{LIMIT, Record, SourceLog};
use std::{io, sync::Weak, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::{Instant, timeout},
};
use uuid::Uuid;

const DEADLINE: Duration = Duration::from_secs(2);

fn uid() -> io::Result<u32> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let effective = status
        .lines()
        .find_map(|line| {
            line.strip_prefix("Uid:")?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .ok_or(io::ErrorKind::PermissionDenied)?;
    // Unmapped UIDs can collapse to the overflow ID across user namespaces.
    let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid")?;
    if overflow
        .trim()
        .parse::<u32>()
        .ok()
        .is_none_or(|id| id == effective)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(effective)
}

fn address(node: Uuid, owner: u32) -> String {
    format!("\0relvo.source-log.{owner}.{node}")
}

fn authorize(peer: &UnixStream, owner: u32) -> io::Result<()> {
    if peer.peer_cred()?.uid() == owner {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

pub(super) fn serve(node: Uuid, log: Weak<SourceLog>) -> io::Result<()> {
    let owner = uid()?;
    let listener = UnixListener::bind(address(node, owner))?;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                // An always-ready listener must never starve TTL cleanup.
                biased;
                _ = tick.tick() => {
                    let Some(active) = log.upgrade() else { return };
                    let mut rows = active.records.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let now = Instant::now();
                    active.expire(&mut rows, now);
                    if now >= active.until && rows.is_empty() {
                        return;
                    }
                }
                result = listener.accept() => {
                    let Ok((mut peer, _)) = result else {
                        // A transient accept error (e.g. a process FD limit)
                        // must not terminate the only idle expiry task.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    if authorize(&peer, owner).is_err() {
                        continue;
                    }
                    let Some(active) = log.upgrade() else { return };
                    let Ok(message) = serde_json::to_vec(&active.snapshot()) else { continue };
                    // One bounded writer at a time, independent of all permits.
                    let _ = timeout(Duration::from_millis(200), peer.write_all(&message)).await;
                }
            }
        }
    });
    Ok(())
}

pub(super) async fn read(node: Uuid) -> io::Result<Vec<Record>> {
    let owner = uid()?;
    let peer = UnixStream::connect(address(node, owner)).await?;
    authorize(&peer, owner)?;
    let mut data = Vec::new();
    peer.take(256 * 1024).read_to_end(&mut data).await?;
    let rows: Vec<Record> = serde_json::from_slice(&data)?;
    if rows.len() > LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(rows)
}

pub(super) fn print_snapshot(node: Uuid) -> io::Result<()> {
    use std::io::Write;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let rows = runtime.block_on(async { timeout(DEADLINE, read(node)).await })??;
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &rows)?;
    writeln!(output)
}

#[cfg(test)]
#[test]
fn reader_and_writer_deny_unrelated_local_users() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let (reader, writer) = UnixStream::pair().unwrap();
    let owner = uid().unwrap();
    for peer in [&reader, &writer] {
        authorize(peer, owner).unwrap();
        assert_eq!(
            authorize(peer, owner.wrapping_add(1)).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
