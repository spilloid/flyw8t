//! One short live test per Flywat pod. No administrative HTTP activation.
//! The private capability file is supplied by the operator after verifying the
//! enrolled canary and the authenticated VM bridge. Never auto-arm on restart.
#[path = "../tests/support_browser/alpha_provider.rs"]
mod alpha_provider;

use flyw8t_server::Shared;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::{fs, sync::Arc, time::Duration};
use tokio::time::{sleep, Instant};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const APPROVAL: &str = "/check/pilot/authorize";
const SOCKET: &str = "/check/pilot/console.sock";

fn socket_id() -> Option<(u64, u64)> {
    let m = fs::symlink_metadata(SOCKET).ok()?;
    (m.file_type().is_socket() && m.mode() & 0o077 == 0).then_some((m.dev(), m.ino()))
}

fn approval(device: Uuid) -> Option<Duration> {
    let m = fs::symlink_metadata(APPROVAL).ok()?;
    if !m.is_file() || m.mode() & 0o077 != 0 || m.len() > 100 {
        return None;
    }
    let text = fs::read_to_string(APPROVAL).ok()?;
    let (target, expiry) = text.trim().split_once(' ')?;
    if Uuid::parse_str(target).ok()? != device {
        return None;
    }
    let left = expiry
        .parse::<i64>()
        .ok()?
        .checked_sub(time::OffsetDateTime::now_utc().unix_timestamp())?;
    (1..=900)
        .contains(&left)
        .then_some(Duration::from_secs(left as u64))
}

pub(super) fn watch(state: Shared, shutdown: CancellationToken) {
    if !state.config.is_alpha || state.config.public_url != "https://flywat.spillerstech.us" {
        return;
    }
    let Some(device) = std::env::var("FLYWAT_CANARY_ID")
        .ok()
        .and_then(|id| Uuid::parse_str(&id).ok())
    else {
        return;
    };
    tokio::spawn(async move {
        while !shutdown.is_cancelled() {
            sleep(Duration::from_secs(1)).await;
            let Some(span) = approval(device) else {
                continue;
            };
            let Some(socket) = socket_id() else { continue };
            let Some(connection) = state.registry.current_conn(device) else {
                continue;
            };
            let end = Instant::now() + span;
            let eligible=sqlx::query_scalar::<_,bool>(
                "SELECT EXISTS (SELECT 1 FROM devices d JOIN device_credentials c ON c.device_id=d.id
                 WHERE d.id=$1 AND upper(d.hostname)='FLYWAT-ALPHA' AND lower(d.os_family)='windows'
                 AND d.retired_at IS NULL AND c.revoked_at IS NULL)")
                .bind(device).fetch_one(&state.db).await;
            if !matches!(eligible, Ok(true))
                || socket_id() != Some(socket)
                || Instant::now() >= end
                || state.registry.current_conn(device) != Some(connection)
                || shutdown.is_cancelled()
            {
                continue;
            }
            if fs::remove_file(APPROVAL).is_err() {
                continue;
            }
            if !state.desktop_alpha.arm(
                device,
                connection,
                Arc::new(alpha_provider::VmProvider),
                true,
            ) {
                return;
            }
            tracing::info!(%device, "Flywat operator window open");
            while socket_id() == Some(socket)
                && state.registry.current_conn(device) == Some(connection)
            {
                tokio::select! {
                    _ = shutdown.cancelled()=>break,
                    _ = tokio::time::sleep_until(end)=>break,
                    _ = sleep(Duration::from_millis(250))=>{}
                }
            }
            state.desktop_alpha.disarm();
            tracing::info!(%device, "Flywat operator window closed");
            return;
        }
    });
}
