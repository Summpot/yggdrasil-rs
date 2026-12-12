//! CLI definitions for yggdrasil command-line interface.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use yggdrasil::VERSION;

mod service;
pub use service::ServiceCommand;

/// Yggdrasil mesh networking daemon
#[derive(Parser)]
#[command(name = "yggdrasil")]
#[command(author, version = VERSION, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Log level (error, warn, info, debug, trace)
    #[arg(long, short = 'L', default_value = "info", global = true)]
    pub log_level: LogLevel,

    /// Log file path (logs to both console and file)
    #[arg(long, global = true)]
    pub log_file: Option<PathBuf>,

    /// Admin socket endpoint (for admin commands)
    #[arg(
        short = 'e',
        long,
        default_value = "tcp://localhost:9001",
        global = true
    )]
    pub endpoint: String,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogLevel::Error => write!(f, "error"),
            LogLevel::Warn => write!(f, "warn"),
            LogLevel::Info => write!(f, "info"),
            LogLevel::Debug => write!(f, "debug"),
            LogLevel::Trace => write!(f, "trace"),
        }
    }
}

#[derive(Subcommand)]
pub enum Commands {
    /// Run the Yggdrasil daemon
    #[command(alias = "start")]
    Run {
        /// Path to configuration file
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,

        /// Read configuration from stdin
        #[arg(long)]
        stdin: bool,

        /// Admin socket listen address (overrides config)
        #[arg(short = 'a', long = "admin-listen")]
        admin_listen: Option<String>,

        /// TUN interface name (overrides config)
        #[arg(short = 'n', long = "if-name")]
        if_name: Option<String>,

        /// TUN interface MTU (overrides config)
        #[arg(short = 'm', long = "if-mtu")]
        if_mtu: Option<u64>,

        /// Use automatic configuration (no config file)
        #[arg(long)]
        autoconf: bool,
    },

    /// Generate a new configuration
    #[command(alias = "genconf")]
    GenerateConfig {
        /// Output as JSON instead of HJSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Generate a new key pair
    #[command(alias = "genkeys")]
    GenerateKeys,

    /// Show node information from config
    #[command(alias = "nodeinfo")]
    Info {
        /// Configuration file to extract info from
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,

        /// Show IPv6 address
        #[arg(short = 'a', long)]
        address: bool,

        /// Show IPv6 subnet
        #[arg(short = 's', long)]
        subnet: bool,

        /// Show public key
        #[arg(short = 'p', long = "public-key", alias = "publickey")]
        public_key: bool,
    },

    /// Normalize/validate a configuration file
    #[command(alias = "normaliseconf")]
    NormalizeConfig {
        /// Configuration file to normalize
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,

        /// Output as JSON instead of HJSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Export private key in PEM format
    #[command(alias = "exportkey")]
    ExportKey {
        /// Configuration file to export from
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,
    },

    #[command(flatten)]
    Admin(crate::admin_commands::AdminCommand),

    /// Manage the Yggdrasil service/daemon
    #[command(name = "service")]
    Service {
        #[command(subcommand)]
        action: ServiceCommand,
    },

    /// Compatibility mode for yggdrasil-go (same CLI as yggdrasil-go)
    #[command(name = "compat")]
    Compat {
        /// All remaining arguments passed to compat mode
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}
