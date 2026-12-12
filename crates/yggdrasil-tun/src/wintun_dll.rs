//! Select an exact copy of the bundled driver next to the executable.
//! The installation directory itself must be trusted.
use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};

use crate::TunError;

#[cfg(target_arch = "x86_64")]
static WINTUN_DLL: &[u8] = include_bytes!("../../../lib/amd64/wintun.dll");
#[cfg(target_arch = "aarch64")]
static WINTUN_DLL: &[u8] = include_bytes!("../../../lib/arm64/wintun.dll");

pub(super) struct Driver {
    pub path: String,
    // Deny replacement and writes between verification and device creation.
    _file: File,
}

pub(super) fn ensure_wintun_dll() -> Result<Driver, TunError> {
    let executable = env::current_exe()?;
    prepare(&executable)
        .map_err(|error| TunError::Device(format!("failed to prepare wintun.dll: {error}")))
}

fn prepare(executable: &Path) -> io::Result<Driver> {
    // Concurrent starts in the same process may race the first extraction.
    // Recheck every time, including after a previous attempt failed.
    static INSTALL: Mutex<()> = Mutex::new(());
    let _lock = INSTALL.lock().unwrap_or_else(|e| e.into_inner());
    let mut path = executable.with_file_name("wintun.dll");
    let file = match extract_at(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            // A different driver may belong to another application. Keep it
            // intact and use an executable-specific copy instead.
            path = executable.with_extension("wintun.dll");
            extract_at(&path)?
        }
        Err(error) => return Err(error),
    };
    let path = path
        .into_os_string()
        .into_string()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "non-Unicode driver path"))?;
    Ok(Driver { path, _file: file })
}

fn open_driver(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn extract_at(path: &Path) -> io::Result<File> {
    let mut file = match open_driver(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut new = File::options()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .open(path)?;
            new.write_all(WINTUN_DLL)?;
            drop(new);
            open_driver(path)?
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    let mismatch = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} does not match the embedded driver", path.display()),
        )
    };
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() != WINTUN_DLL.len() as u64
    {
        return Err(mismatch());
    }
    let mut bytes = vec![0; WINTUN_DLL.len()];
    file.read_exact(&mut bytes)?;
    if bytes != WINTUN_DLL {
        return Err(mismatch());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn workdir(name: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("yggdrasil-wintun-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn existing_files_are_neither_overwritten_nor_accepted_by_length() {
        for length in [WINTUN_DLL.len(), 5] {
            let dir = workdir(&length.to_string());
            let path = dir.join("wintun.dll");
            let existing = vec![0x55; length];
            fs::write(&path, &existing).unwrap();
            let result = extract_at(&path);
            let after = fs::read(&path).unwrap();
            let rejected = result.is_err();
            drop(result);
            fs::remove_file(path).unwrap();
            fs::remove_dir(dir).unwrap();
            assert!(
                rejected,
                "file of length {length} passed without matching embedded bytes"
            );
            assert!(after == existing, "an unrelated file was replaced");
        }
    }

    #[test]
    fn loading_is_pinned_to_the_verified_file_and_retried_after_a_failure() {
        let dir = workdir("pinned");
        let exe = dir.join("daemon.exe");
        let original = dir.join("wintun.dll");
        let alternate = dir.join("daemon.wintun.dll");
        fs::write(&original, b"keep this file").unwrap();
        fs::write(&alternate, b"also protected").unwrap();
        assert!(prepare(&exe).is_err());
        assert!(prepare(&exe).is_err());
        assert_eq!(fs::read(&alternate).unwrap(), b"also protected");
        fs::remove_file(&alternate).unwrap();
        let driver = prepare(&exe).unwrap();
        assert_eq!(Path::new(&driver.path), alternate);
        assert!(alternate.is_absolute());
        assert!(fs::read(&alternate).unwrap() == WINTUN_DLL);
        assert!(File::options().write(true).open(&alternate).is_err());
        assert_eq!(fs::read(&original).unwrap(), b"keep this file");
        drop(driver);
        fs::remove_file(alternate).unwrap();
        fs::remove_file(original).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn matching_embedded_file_is_reused_on_parallel_starts() {
        let dir = workdir("reuse");
        let exe = dir.join("node.exe");
        let path = dir.join("wintun.dll");
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let driver = prepare(&exe).unwrap();
                    assert_eq!(Path::new(&driver.path), path);
                });
            }
        });
        assert!(fs::read(&path).unwrap() == WINTUN_DLL);
        assert!(!dir.join("node.wintun.dll").exists());
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
