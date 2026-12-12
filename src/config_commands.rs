//! Configuration output, independent of daemon startup and legacy flag parsing.
use anyhow::{Context, Result};
use clap::Subcommand;
use std::path::PathBuf;
use yggdrasil::NodeConfig;

pub(crate) mod input;

#[derive(Subcommand)]
pub enum ConfigCommand {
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
}

impl ConfigCommand {
    pub fn run(self) -> Result<()> {
        match self {
            Self::GenerateConfig { json } => generate(json),
            Self::GenerateKeys => generate_keys(),
            Self::Info {
                config,
                address,
                subnet,
                public_key,
            } => info(config, address, subnet, public_key),
            Self::NormalizeConfig { config, json } => normalize(&input::required(config)?, json),
            Self::ExportKey { config } => export_key(&input::required(config)?),
        }
    }
}

pub(crate) fn generate(json: bool) -> Result<()> {
    let config = NodeConfig::generate();
    let output = if json {
        config.to_json()?
    } else {
        config.to_hjson_with_comments()?
    };
    println!("{output}");
    Ok(())
}

pub(crate) fn normalize(config: &NodeConfig, json: bool) -> Result<()> {
    let output = if json {
        config.to_json()?
    } else {
        config.to_hjson()?
    };
    println!("{output}");
    Ok(())
}

pub(crate) fn export_key(config: &NodeConfig) -> Result<()> {
    print!("{}", config.private_key_pem()?);
    Ok(())
}

fn generate_keys() -> Result<()> {
    let private_key = yggdrasil_types::PrivateKey::generate();
    let public_key = private_key.public_key();
    let address =
        yggdrasil_address::addr_for_key(&public_key).context("Failed to derive address")?;
    let subnet =
        yggdrasil_address::subnet_for_key(&public_key).context("Failed to derive subnet")?;

    println!("Private key: {}", hex::encode(private_key.as_bytes()));
    println!("Public key:  {}", hex::encode(public_key.as_bytes()));
    println!("Address:     {}", address);
    println!("Subnet:      {}/64", subnet);
    Ok(())
}

fn info(config_path: Option<PathBuf>, address: bool, subnet: bool, public_key: bool) -> Result<()> {
    let config = input::required(config_path)?;
    let private_key = config.get_private_key()?;
    let pub_key = private_key.public_key();

    let show_all = !address && !subnet && !public_key;

    if address || show_all {
        let addr = yggdrasil_address::addr_for_key(&pub_key).context("Failed to derive address")?;
        if show_all {
            println!("Address: {}", addr);
        } else {
            println!("{}", addr);
        }
    }

    if subnet || show_all {
        let sub = yggdrasil_address::subnet_for_key(&pub_key).context("Failed to derive subnet")?;
        if show_all {
            println!("Subnet:  {}/64", sub);
        } else {
            println!("{}/64", sub);
        }
    }

    if public_key || show_all {
        if show_all {
            println!("Public key: {}", hex::encode(pub_key.as_bytes()));
        } else {
            println!("{}", hex::encode(pub_key.as_bytes()));
        }
    }

    Ok(())
}
