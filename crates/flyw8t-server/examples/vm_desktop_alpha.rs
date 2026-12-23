//! Manually expose the isolated lab VM through the normal authenticated server.

#[path = "../tests/support_browser/alpha_provider.rs"]
mod alpha_provider;

use anyhow::{anyhow, ensure, Context, Result};
use flyw8t_server::{config::Config, Shared};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const ENROLLMENT_WAIT: Duration = Duration::from_secs(120);
const ARM_LIFETIME: Duration = Duration::from_secs(15 * 60);
const PROVIDER_SHUTDOWN_WAIT: Duration = Duration::from_secs(10);
const SERVER_SHUTDOWN_WAIT: Duration = Duration::from_secs(12);
const POLL: Duration = Duration::from_secs(1);
const USAGE: &str = "usage: vm_desktop_alpha <enrolled-device-uuid> <view|control>";

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let device: Uuid = args.next().context(USAGE)?.parse().context(USAGE)?;
    let mode = args.next().context(USAGE)?;
    ensure!(args.next().is_none(), "{USAGE}");
    let control = match mode.as_str() {
        "view" => false,
        "control" => true,
        _ => return Err(anyhow!("{USAGE}")),
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,sqlx=warn".into()),
        )
        .with_ansi(false)
        .init();
    let config = Config::from_env()?;
    ensure!(
        config.bind.ip().is_loopback(),
        "FLYW8T_BIND must be loopback"
    );
    ensure!(
        config.tls.is_some() && config.secure_cookies(),
        "set FLYW8T_TLS_CERT, FLYW8T_TLS_KEY, and an HTTPS FLYW8T_PUBLIC_URL"
    );

    // Check the already enrolled lab database before normal server initialization runs migrations.
    let preflight = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await
        .context("connecting to the lab database")?;
    timeout(Duration::from_secs(5), verify_lab(&preflight, device))
        .await
        .context("checking the lab database timed out")??;
    preflight.close().await;
    let state = flyw8t_server::init(config).await?;

    let shutdown = CancellationToken::new();
    let mut server = tokio::spawn(flyw8t_server::serve(state.clone(), shutdown.clone(), None));
    let mut pinned = None;
    let (result, server_finished) = tokio::select! {
        result = &mut server => (
            result.context("joining the lab server").and_then(|result| result)
                .and_then(|()| Err(anyhow!("the lab server stopped unexpectedly"))),
            true,
        ),
        result = shutdown_signal() => (result, false),
        result = supervise(&state, device, control, &mut pinned) => (result, false),
    };

    let cleanup = match pinned {
        Some(connection) => stop_provider(&state, device, connection).await,
        None => Ok(()),
    };
    if let Err(error) = &cleanup {
        tracing::error!(%error, "lab provider shutdown could not be confirmed");
    }
    shutdown.cancel();
    let stopped = if server_finished {
        Ok(())
    } else {
        match timeout(SERVER_SHUTDOWN_WAIT, &mut server).await {
            Ok(result) => result
                .context("joining the lab server")
                .and_then(|result| result),
            Err(_) => {
                server.abort();
                Err(anyhow!("graceful lab server shutdown timed out"))
            }
        }
    };
    result.and(cleanup).and(stopped)
}

async fn verify_lab(db: &PgPool, device: Uuid) -> Result<()> {
    let devices: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT d.id, d.hostname, d.os_family
         FROM devices d JOIN device_credentials c ON c.device_id = d.id
         WHERE d.retired_at IS NULL AND c.revoked_at IS NULL
         ORDER BY d.id LIMIT 2",
    )
    .fetch_all(db)
    .await?;
    let [(id, hostname, os)] = devices.as_slice() else {
        return Err(anyhow!(
            "the disposable database must have exactly one active enrolled device"
        ));
    };
    ensure!(
        *id == device
            && hostname.eq_ignore_ascii_case("FLYW8T-LAB")
            && os.eq_ignore_ascii_case("windows"),
        "the requested UUID must be the active enrolled Windows device FLYW8T-LAB"
    );
    Ok(())
}

fn verify_connections(state: &Shared, device: Uuid) -> Result<()> {
    ensure!(
        state
            .registry
            .connected_devices()
            .iter()
            .all(|id| *id == device),
        "another agent is connected to the lab server"
    );
    Ok(())
}

async fn supervise(
    state: &Shared,
    device: Uuid,
    control: bool,
    pinned: &mut Option<Uuid>,
) -> Result<()> {
    let connection = timeout(ENROLLMENT_WAIT, async {
        loop {
            verify_connections(state, device)?;
            if let Some(connection) = state.registry.current_conn(device) {
                verify_lab(&state.db, device).await?;
                verify_connections(state, device)?;
                if state.registry.current_conn(device) == Some(connection) {
                    return Ok::<_, anyhow::Error>(connection);
                }
            }
            sleep(POLL).await;
        }
    })
    .await
    .context("the enrolled lab VM did not connect in time")??;
    ensure!(
        state.desktop_alpha.arm(
            device,
            connection,
            Arc::new(alpha_provider::VmProvider),
            control
        ),
        "the lab desktop was already armed"
    );
    *pinned = Some(connection);
    tracing::info!(%device, %connection, control, "lab desktop armed for up to 15 minutes");

    match timeout(ARM_LIFETIME, async {
        loop {
            sleep(POLL).await;
            verify_connections(state, device)?;
            ensure!(
                state.registry.current_conn(device) == Some(connection),
                "the armed lab enrollment connection closed"
            );
            verify_lab(&state.db, device).await?;
        }
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Ok(()),
    }
}

async fn stop_provider(state: &Shared, device: Uuid, connection: Uuid) -> Result<()> {
    state.registry.unregister(device, connection);
    timeout(PROVIDER_SHUTDOWN_WAIT, async {
        while !state.desktop_alpha.is_idle_for(device) {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("the lab provider did not confirm cleanup in time")
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}
