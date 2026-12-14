use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use crate::error::PkiError;

/// Create `path` with mode 0600 and write `bytes`. Fails with `Exists` if the path exists.
#[cfg(unix)]
pub fn write_private_new(path: &Path, bytes: &[u8]) -> Result<(), PkiError> {
    write_new(path, bytes, 0o600)
}

/// On a target without unix file modes this always fails: a private key is
/// never written with default permissions.
#[cfg(not(unix))]
pub fn write_private_new(_path: &Path, _bytes: &[u8]) -> Result<(), PkiError> {
    Err(PkiError::Io(std::io::Error::new(
        ErrorKind::Unsupported,
        "private key files need unix file modes",
    )))
}

/// Create `path` with mode 0644 and write `bytes`. Fails with `Exists` if the path exists.
pub fn write_public_new(path: &Path, bytes: &[u8]) -> Result<(), PkiError> {
    write_new(path, bytes, 0o644)
}

/// `create_new` is `O_CREAT | O_EXCL`: an existing file or symbolic link at
/// `path` is refused, never truncated or followed. A write that fails after
/// the file was created removes that file, so no partial file is left.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), PkiError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == ErrorKind::AlreadyExists {
            PkiError::Exists
        } else {
            PkiError::Io(error)
        }
    })?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        // The write error is the one to report; a failed removal changes nothing for the caller.
        let _ = fs::remove_file(path);
        return Err(PkiError::Io(error));
    }
    Ok(())
}
