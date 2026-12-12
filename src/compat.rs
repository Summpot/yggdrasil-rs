//! Legacy flags have their own input and output precedence. Parse them
//! before installing the modern command's logging configuration.

use anyhow::{Context, Result};
use std::process::ExitCode;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use yggdrasil::{NodeConfig, VERSION};

use crate::config_commands::{self, input};

// When several flags are present, the highest-priority action wins,
// independent of the order on the command line.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Action {
    #[default]
    Run,
    ExportKey,
    Normalize,
    PublicKey,
    Subnet,
    Address,
    Generate,
    Version,
}

#[derive(Default)]
struct Options<'a> {
    action: Action,
    stdin: bool,
    file: Option<&'a str>,
    autoconf: bool,
    json: bool,
    log_level: Option<&'a str>,
}

impl<'a> Options<'a> {
    fn parse(args: &'a [String]) -> Self {
        let mut opts = Self::default();
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
                continue;
            };
            match flag {
                "useconf" => opts.stdin = true,
                "useconffile" => opts.file = args.next().or(opts.file),
                "autoconf" => opts.autoconf = true,
                "json" => opts.json = true,
                "loglevel" => opts.log_level = args.next().or(opts.log_level),
                "logto" => {
                    args.next();
                }
                _ => {
                    let action = match flag {
                        "version" => Action::Version,
                        "genconf" => Action::Generate,
                        "address" => Action::Address,
                        "subnet" => Action::Subnet,
                        "publickey" => Action::PublicKey,
                        "normaliseconf" => Action::Normalize,
                        "exportkey" => Action::ExportKey,
                        _ => continue,
                    };
                    opts.action = opts.action.max(action);
                }
            }
        }
        opts
    }

    fn config(&self) -> Result<Option<NodeConfig>> {
        let data = if self.stdin {
            input::read_stdin().map_err(|_| anyhow::anyhow!("Failed to read config from stdin"))?
        } else if let Some(path) = self.file {
            std::fs::read(path).context("Failed to read config file")?
        } else if self.autoconf {
            return Ok(Some(NodeConfig::generate()));
        } else if self.action == Action::Run {
            return Ok(None);
        } else {
            anyhow::bail!(
                "Error: You need to specify some config data using -useconf or -useconffile."
            );
        };
        Ok(Some(
            NodeConfig::from_hjson(&data).context("Failed to parse config")?,
        ))
    }

    fn execute(self) -> Result<()> {
        match self.action {
            Action::Version => {
                println!("Build name: yggdrasil");
                println!("Build version: {VERSION}");
                return Ok(());
            }
            Action::Generate => return config_commands::generate(self.json),
            _ => {}
        }
        let Some(config) = self.config()? else {
            print_usage();
            return Ok(());
        };
        let key = config
            .get_private_key()
            .context("Failed to get private key")?
            .public_key();
        match self.action {
            Action::Address => {
                if let Some(addr) = yggdrasil_address::addr_for_key(&key) {
                    println!("{addr}");
                }
            }
            Action::Subnet => {
                if let Some(subnet) = yggdrasil_address::subnet_for_key(&key) {
                    println!("{}", config_commands::subnet_output(subnet));
                }
            }
            Action::PublicKey => println!("{}", hex::encode(key.as_bytes())),
            Action::Normalize => config_commands::normalize(&config, self.json)?,
            Action::ExportKey => {
                config_commands::export_key(&config).context("Failed to export key")?
            }
            Action::Run => {
                let filter = format!(
                    "{},yggdrasil_multicast::multicast=trace",
                    self.log_level.unwrap_or("info")
                );
                let _ = tracing_subscriber::registry()
                    .with(tracing_subscriber::fmt::layer())
                    .with(tracing_subscriber::EnvFilter::new(&filter))
                    .try_init();
                let rt = tokio::runtime::Runtime::new().context("Failed to create runtime")?;
                rt.block_on(crate::daemon::run(config)).context("Error")?;
            }
            Action::Version | Action::Generate => unreachable!("handled before config input"),
        }
        Ok(())
    }
}

pub fn run(args: &[String]) -> ExitCode {
    match Options::parse(args).execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!("Usage:");
    println!("  -genconf           Generate a new configuration");
    println!("  -useconf           Read configuration from stdin");
    println!("  -useconffile PATH  Read configuration from file");
    println!("  -normaliseconf     Normalize configuration");
    println!("  -exportkey         Export private key in PEM format");
    println!("  -json              Output in JSON format");
    println!("  -autoconf          Use automatic configuration");
    println!("  -version           Show version");
    println!("  -address           Show IPv6 address");
    println!("  -subnet            Show IPv6 subnet");
    println!("  -publickey         Show public key");
}
