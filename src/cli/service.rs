use std::path::PathBuf;

use super::LogLevel;
use clap::{ArgAction, Subcommand};

#[derive(Subcommand)]
pub enum ServiceCommand {
    /// Install Yggdrasil as a service
    Install {
        /// Service label/name (e.g. yggdrasil)
        #[arg(long, default_value = "yggdrasil")]
        label: String,

        /// Configuration file to use for the service
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional log file path for the service
        #[arg(long)]
        log_file: Option<PathBuf>,

        /// Log level for the service
        #[arg(long, value_enum, default_value = "info")]
        log_level: LogLevel,

        /// Automatically start the service with the OS
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        autostart: bool,

        /// Install as a user-level service (if supported)
        #[arg(long, action = ArgAction::SetTrue)]
        user: bool,

        /// Run the service as a specific user (platform dependent)
        #[arg(long)]
        username: Option<String>,

        /// Working directory for the service process
        #[arg(long)]
        working_directory: Option<PathBuf>,

        /// Generate a config file if missing
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        generate_config: bool,

        /// Disable automatic restart on failure
        #[arg(long, default_value_t = false, action = ArgAction::SetTrue)]
        disable_restart_on_failure: bool,
    },

    /// Uninstall the service
    Uninstall {
        /// Service label/name
        #[arg(long, default_value = "yggdrasil")]
        label: String,

        /// Target user-level service (if supported)
        #[arg(long, action = ArgAction::SetTrue)]
        user: bool,
    },

    /// Start the service
    Start {
        /// Service label/name
        #[arg(long, default_value = "yggdrasil")]
        label: String,

        /// Target user-level service (if supported)
        #[arg(long, action = ArgAction::SetTrue)]
        user: bool,
    },

    /// Stop the service
    Stop {
        /// Service label/name
        #[arg(long, default_value = "yggdrasil")]
        label: String,

        /// Target user-level service (if supported)
        #[arg(long, action = ArgAction::SetTrue)]
        user: bool,
    },

    /// Show the service status
    Status {
        /// Service label/name
        #[arg(long, default_value = "yggdrasil")]
        label: String,

        /// Target user-level service (if supported)
        #[arg(long, action = ArgAction::SetTrue)]
        user: bool,
    },
}
