//! Yggdrasil network daemon.
//!
//! A modern CLI for the Yggdrasil mesh networking daemon.
//! Supports both legacy yggdrasil-go compatible mode and modern subcommand-based usage.

mod admin_commands;
mod cli;
mod compat;
mod config_commands;
mod daemon;
mod routing;
mod service;

use std::path::PathBuf;
use std::process::ExitCode;
use tracing_subscriber::Layer;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use cli::{Cli, Commands};

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Check for compat mode first (before setting up logging)
    if let Some(Commands::Compat { args }) = &cli.command {
        return compat::run(args);
    }

    // Install the ring crypto provider for rustls
    // This is required because rustls doesn't auto-detect the provider
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    // Initialize tracing
    // Build filter for console that respects RUST_LOG env var, with CLI flag as fallback
    // Always reduce multicast module logs to trace level
    let default_console_filter = format!("{},yggdrasil_multicast::multicast=error", cli.log_level);
    let console_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&default_console_filter));

    // Create console layer with its filter
    let console_layer = tracing_subscriber::fmt::layer().with_filter(console_filter);

    // Optionally create file layer with trace-level filter
    if let Some(log_file) = &cli.log_file {
        // Use RollingFileAppender for better log management
        let file_dir = log_file
            .parent()
            .unwrap_or_else(|| std::path::Path::new("logs"));
        let file_name = log_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("yggdrasil.log");

        let file_appender = tracing_appender::rolling::never(file_dir, file_name);

        // File layer always uses trace level, but also respects RUST_LOG if set
        let file_filter =
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                // Default file filter: trace for everything
                tracing_subscriber::EnvFilter::new(
                    "trace,yggdrasil_multicast::multicast=warn,yggdrasil_link::peer_handler=warn",
                )
            });

        let file_layer = tracing_subscriber::fmt::layer()
            .with_writer(file_appender)
            .with_ansi(false)
            .with_filter(file_filter);

        tracing_subscriber::registry()
            .with(console_layer)
            .with(file_layer)
            .init();
    } else {
        tracing_subscriber::registry().with(console_layer).init();
    }

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {:#}", e);
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Some(Commands::Run {
            config,
            stdin,
            admin_listen,
            if_name,
            if_mtu,
            autoconf,
        }) => cmd_run(config, stdin, admin_listen, if_name, if_mtu, autoconf),
        Some(Commands::Config(command)) => command.run(),
        Some(Commands::Admin(command)) => command.run(&cli.endpoint),
        Some(Commands::Service { action }) => service::handle_service_command(action),
        Some(Commands::Compat { .. }) => unreachable!(), // Handled above
        None => {
            // Default: show help
            use clap::CommandFactory;
            Cli::command().print_help()?;
            println!();
            Ok(())
        }
    }
}

fn cmd_run(
    config_path: Option<PathBuf>,
    use_stdin: bool,
    admin_listen_override: Option<String>,
    if_name_override: Option<String>,
    if_mtu_override: Option<u64>,
    autoconf: bool,
) -> Result<()> {
    let mut config = config_commands::input::for_run(config_path, use_stdin, autoconf)?;

    // Apply command-line overrides
    if let Some(admin_listen) = admin_listen_override {
        config.admin_listen = admin_listen;
    }
    if let Some(if_name) = if_name_override {
        config.if_name = if_name;
    }
    if let Some(if_mtu) = if_mtu_override {
        config.if_mtu = if_mtu;
    }

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(daemon::run(config))
}
