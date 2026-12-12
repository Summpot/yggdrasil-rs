//! Startup order and shutdown of the daemon shared by both CLI modes.
use std::sync::Arc;

use anyhow::Result;
use tokio::task::JoinSet;
use yggdrasil::{Core, NodeConfig};

use crate::routing::RoutingRuntime;

mod admin;
mod discovery;
mod peers;
mod tun;

pub async fn run(config: NodeConfig) -> Result<()> {
    run_until(config, wait_for_shutdown()).await
}

async fn run_until(
    config: NodeConfig,
    shutdown: impl Future<Output = std::io::Result<()>>,
) -> Result<()> {
    let core = Arc::new(Core::new(&config)?);
    let allowed_keys = config.allowed_peer_keys()?;
    tracing::info!(
        address = %core.address(),
        subnet = %core.subnet(),
        public_key = %hex::encode(core.public_key().as_bytes()),
        "Starting Yggdrasil"
    );
    core.start().await?;

    let admin = admin::start(&config, &core).await?;
    let routing = Arc::new(RoutingRuntime::new(Arc::clone(&core)));
    let mut tasks = JoinSet::new();
    let (links, incoming) = peers::start(&mut tasks, &config, Arc::clone(&routing), allowed_keys)
        .await
        .unzip();
    if let Some(admin) = &admin {
        admin::attach(admin, &routing, links.as_ref());
    }
    let multicast = discovery::start(&mut tasks, &config, &core, links.as_ref()).await;
    if let (Some(admin), Some(mc)) = (&admin, &multicast) {
        admin::publish_interfaces(admin, mc);
    }
    let tun = tun::start(
        &mut tasks,
        &config,
        &core,
        routing,
        admin.as_ref(),
        incoming,
    )
    .await;

    let result = shutdown.await;
    tracing::info!("Shutting down gracefully...");
    if let Some(mc) = multicast {
        mc.stop();
    }
    if let Some(links) = links {
        links.stop();
    }
    // In particular, stop pending reads before requesting the TUN write
    // lock for device teardown.
    tasks.shutdown().await;
    if let Some(tun) = tun {
        if let Err(error) = tun.stop().await {
            tracing::warn!(%error,"Error stopping TUN adapter");
        }
    }
    if let Some(admin) = admin {
        if let Err(error) = admin.stop().await {
            tracing::warn!(%error,"Error stopping admin server");
        }
    }
    core.stop().await?;
    tracing::info!("Shutdown complete");
    result.map_err(Into::into)
}

async fn wait_for_shutdown() -> std::io::Result<()> {
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?
            .recv()
            .await;
        Ok::<(), std::io::Error>(())
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<std::io::Result<()>>();

    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result?;
            tracing::info!("Received Ctrl+C, initiating shutdown...");
        }
        result = terminate => {
            result?;
            tracing::info!("Received SIGTERM, initiating shutdown...");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
