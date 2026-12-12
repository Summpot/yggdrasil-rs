//! Platform paths and creation of the initial service configuration.
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use yggdrasil::NodeConfig;

/// Get default configuration file path for the platform
pub(super) fn default_config_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        // Expand %PROGRAMDATA% to avoid literal env var in path
        if let Some(pd) = std::env::var_os("PROGRAMDATA") {
            let mut p = PathBuf::from(pd);
            p.push("Yggdrasil");
            p.push("yggdrasil.conf");
            p
        } else {
            PathBuf::from(r"C:\ProgramData\Yggdrasil\yggdrasil.conf")
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        PathBuf::from("/usr/local/etc/yggdrasil.conf")
    }

    #[cfg(all(unix, not(target_os = "freebsd")))]
    {
        PathBuf::from("/etc/yggdrasil.conf")
    }

    #[cfg(not(any(target_os = "windows", unix)))]
    {
        PathBuf::from("yggdrasil.conf")
    }
}

/// Ensure configuration file exists, optionally generating it
pub(super) fn ensure_config_file(
    path: &Path,
    generate: bool,
    _username: Option<&str>,
) -> Result<()> {
    if path.exists() {
        return Ok(());
    }

    if !generate {
        anyhow::bail!(
            "Config file not found: {:?}. Use --generate-config to create it.",
            path
        );
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create config directory: {:?}", parent))?;
    }

    let config = NodeConfig::generate();
    let content = config.to_hjson_with_comments()?;
    // Do not truncate a config created by another installer after the check.
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    // Set permissions when opening the private key, before writing any bytes.
    // A named service account may differ from the installer. Keep the site's
    // existing umask and ACL policy for that case.
    #[cfg(unix)]
    if _username.is_none() {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .with_context(|| format!("Failed to write generated config to {:?}", path))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_is_opt_in_and_never_replaces_an_existing_identity() {
        let dir = std::env::temp_dir().join(format!("ygg-service-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("with spaces").join("yggdrasil.conf");
        assert!(ensure_config_file(&path, false, None).is_err());
        assert!(!path.exists());
        ensure_config_file(&path, true, None).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "private keys exposed with mode {mode:o}");
        }
        let first = fs::read(&path).unwrap();
        assert!(
            NodeConfig::from_hjson(&first)
                .unwrap()
                .get_private_key()
                .is_ok()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        let permissions = fs::metadata(&path).unwrap().permissions();
        for generate in [true, false] {
            for account in [None, Some("service")] {
                ensure_config_file(&path, generate, account).unwrap();
                assert!(fs::read(&path).unwrap() == first);
                assert_eq!(fs::metadata(&path).unwrap().permissions(), permissions);
            }
        }
        fs::remove_file(&path).unwrap();
        fs::remove_dir(path.parent().unwrap()).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_cannot_redirect_config_creation() {
        let dir = std::env::temp_dir().join(format!("ygg-service-link-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let dest = dir.join("destination");
        let path = dir.join("config");
        std::os::unix::fs::symlink(&dest, &path).unwrap();
        assert!(ensure_config_file(&path, true, None).is_err());
        assert!(!dest.exists());
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
