//! Utility functions for yggdrasil command-line tool.

use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result};
use yggdrasil::NodeConfig;

/// Load configuration from file or stdin
pub fn load_config(path: Option<PathBuf>) -> Result<NodeConfig> {
    if let Some(ref path) = path {
        let data = std::fs::read(path)
            .with_context(|| format!("Failed to read config file: {:?}", path))?;
        Ok(NodeConfig::from_hjson(&data)?)
    } else if !atty::is(atty::Stream::Stdin) {
        let mut data = Vec::new();
        std::io::stdin().read_to_end(&mut data)?;
        Ok(NodeConfig::from_hjson(&data)?)
    } else {
        anyhow::bail!("No configuration provided. Use --config or pipe to stdin.")
    }
}

/// Format duration in seconds to human-readable string
pub fn format_duration(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;

    if hours > 0 {
        format!("{}h{}m{}s", hours, minutes, secs)
    } else if minutes > 0 {
        format!("{}m{}s", minutes, secs)
    } else {
        format!("{}s", secs)
    }
}

/// Format bytes to human-readable string
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

// Re-implement atty for stdin detection
pub mod atty {
    pub enum Stream {
        Stdin,
    }

    pub fn is(stream: Stream) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = match stream {
                Stream::Stdin => std::io::stdin().as_raw_fd(),
            };
            unsafe { libc::isatty(fd) != 0 }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let handle = match stream {
                Stream::Stdin => std::io::stdin().as_raw_handle(),
            };
            unsafe {
                let mut mode = 0;
                windows_sys::Win32::System::Console::GetConsoleMode(handle as _, &mut mode) != 0
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            true
        }
    }
}
