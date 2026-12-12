//! Service management commands for yggdrasil daemon.

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{Context, Result};
use service_manager::{
    ServiceInstallCtx, ServiceLabel, ServiceLevel, ServiceManager, ServiceStartCtx, ServiceStatus,
    ServiceStatusCtx, ServiceStopCtx, ServiceUninstallCtx,
};

mod config;

use crate::cli::{LogLevel, ServiceCommand};
use config::{default_config_path, ensure_config_file};

fn run_args(config: PathBuf, level: LogLevel, log_file: Option<PathBuf>) -> Vec<OsString> {
    let mut args = vec![
        "run".into(),
        "--config".into(),
        config.into_os_string(),
        "--log-level".into(),
        level.to_string().into(),
    ];
    if let Some(path) = log_file {
        args.push("--log-file".into());
        args.push(path.into_os_string());
    }
    args
}

/// Helper to create and configure a service manager
fn get_service_manager(
    label: String,
    user: bool,
) -> Result<(Box<dyn ServiceManager>, ServiceLabel)> {
    let label: ServiceLabel = label.parse()?;
    let mut manager =
        <dyn ServiceManager>::native().context("Failed to detect service management platform")?;

    if user {
        manager
            .set_level(ServiceLevel::User)
            .context("Service manager does not support user-level services")?;
    }

    Ok((manager, label))
}

pub fn handle_service_command(action: ServiceCommand) -> Result<()> {
    match action {
        ServiceCommand::Install {
            label,
            config,
            log_file,
            log_level,
            autostart,
            user,
            username,
            working_directory,
            generate_config,
            disable_restart_on_failure,
        } => {
            let (manager, label) = get_service_manager(label, user)?;

            // Determine program path (current executable)
            let program = std::env::current_exe().context("Failed to locate current executable")?;

            // Resolve configuration path (default matches yggdrasil-go packaging)
            let config_path = config.unwrap_or_else(default_config_path);
            ensure_config_file(&config_path, generate_config, username.as_deref())?;

            let args = run_args(config_path, log_level, log_file);
            let install_ctx = ServiceInstallCtx {
                label,
                program,
                args,
                contents: None,
                username,
                working_directory,
                environment: None,
                autostart,
                disable_restart_on_failure,
            };

            manager.install(install_ctx)?;
            println!("Service installed successfully");
        }
        ServiceCommand::Uninstall { label, user } => {
            let (manager, label) = get_service_manager(label, user)?;
            manager.uninstall(ServiceUninstallCtx { label })?;
            println!("Service uninstalled successfully");
        }
        ServiceCommand::Start { label, user } => {
            let (manager, label) = get_service_manager(label, user)?;
            manager.start(ServiceStartCtx { label })?;
            println!("Service started");
        }
        ServiceCommand::Stop { label, user } => {
            let (manager, label) = get_service_manager(label, user)?;
            manager.stop(ServiceStopCtx { label })?;
            println!("Service stopped");
        }
        ServiceCommand::Status { label, user } => {
            let (manager, label) = get_service_manager(label, user)?;
            match manager.status(ServiceStatusCtx { label })? {
                ServiceStatus::NotInstalled => println!("Service not installed"),
                ServiceStatus::Stopped(reason) => {
                    if let Some(reason) = reason {
                        println!("Service stopped: {reason}");
                    } else {
                        println!("Service stopped");
                    }
                }
                ServiceStatus::Running => println!("Service running"),
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    #[test]
    fn installed_arguments_parse_as_the_intended_daemon_invocation() {
        let config = PathBuf::from("config with spaces/yggdrasil.conf");
        for file in [None, Some(PathBuf::from("dir with spaces/log.txt"))] {
            let mut args = vec![OsString::from("yggdrasil")];
            args.extend(run_args(config.clone(), LogLevel::Warn, file.clone()));
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.log_level.to_string(), "warn");
            assert_eq!(cli.log_file, file);
            assert!(matches!(cli.command, Some(Commands::Run {
                config: Some(path), stdin:false, autoconf:false,
                admin_listen:None, if_name:None, if_mtu:None,
            }) if path == config));
        }
    }
}
