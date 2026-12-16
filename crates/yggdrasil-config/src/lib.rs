//! Configuration for the Yggdrasil network.
//!
//! This crate provides configuration structures and parsing for Yggdrasil nodes.

mod config;
mod defaults;
mod key_file;
mod peers;

pub use config::{ConfigError, MulticastInterfaceConfig, NodeConfig};
pub use defaults::{Defaults, get_defaults};
