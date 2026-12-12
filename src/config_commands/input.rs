//! Configuration sources for modern subcommands. Only daemon startup may
//! fall back to a generated identity on empty input.

use anyhow::{Context, Result};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
};
use yggdrasil::NodeConfig;

pub(crate) fn read_stdin() -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data)?;
    Ok(data)
}

fn from_file(path: &Path) -> Result<NodeConfig> {
    let data =
        std::fs::read(path).with_context(|| format!("Failed to read config file: {path:?}"))?;
    Ok(NodeConfig::from_hjson(&data)?)
}

pub(super) fn required(path: Option<PathBuf>) -> Result<NodeConfig> {
    if let Some(path) = path {
        from_file(&path)
    } else if !stdin_is_terminal() {
        Ok(NodeConfig::from_hjson(&read_stdin()?)?)
    } else {
        anyhow::bail!("No configuration provided. Use --config or pipe to stdin.")
    }
}

pub(crate) fn for_run(
    path: Option<PathBuf>,
    use_stdin: bool,
    autoconf: bool,
) -> Result<NodeConfig> {
    if autoconf {
        return Ok(NodeConfig::generate());
    }
    if let Some(path) = path {
        return from_file(&path);
    }
    if use_stdin || !stdin_is_terminal() {
        let data = read_stdin()?;
        if !data.is_empty() {
            return Ok(NodeConfig::from_hjson(&data)?);
        }
    }
    Ok(NodeConfig::generate())
}

#[cfg(unix)]
fn stdin_is_terminal() -> bool {
    use std::io::IsTerminal;
    io::stdin().is_terminal()
}

#[cfg(windows)]
fn stdin_is_terminal() -> bool {
    // Preserve native console detection, including the handling of pipes.
    use std::os::windows::io::AsRawHandle;
    let stdin = io::stdin();
    let mut mode = 0;
    // SAFETY: stdin owns this handle throughout the synchronous query.
    unsafe {
        windows_sys::Win32::System::Console::GetConsoleMode(stdin.as_raw_handle() as _, &mut mode)
            != 0
    }
}

#[cfg(not(any(unix, windows)))]
fn stdin_is_terminal() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autoconf_takes_priority_over_an_explicit_file() {
        let path = std::env::temp_dir().join(format!("absent-ygg-{}.conf", std::process::id()));
        assert!(!path.exists());
        assert!(
            for_run(Some(path.clone()), true, true)
                .unwrap()
                .get_private_key()
                .is_ok()
        );
        assert!(
            for_run(Some(path), true, false)
                .unwrap_err()
                .to_string()
                .starts_with("Failed to read config file: ")
        );
    }
}
