//! An owner-only, unaliased SQLite file for a small durable store: the
//! parent is owned by this user and not group or world writable, and the file
//! and its sidecars are regular, single-link, owner-only files.

use std::path::{Path, PathBuf};

use chio_sqlite_file_identity::SqliteFileIdentity;

/// Why a durable store file was refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PrivateDbPathError {
    #[error("the store requires an owned, unaliased durable file")]
    InvalidPath,
    #[error("the store file identity changed")]
    FileIdentityChanged,
    #[error("store filesystem error: {0}")]
    Io(#[from] std::io::Error),
}

pub(crate) fn prepare(path: &Path) -> Result<PathBuf, PrivateDbPathError> {
    let text = path.to_string_lossy();
    if text.is_empty() || text == ":memory:" || text.starts_with("file:") {
        return Err(PrivateDbPathError::InvalidPath);
    }
    let name = path.file_name().ok_or(PrivateDbPathError::InvalidPath)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let parent = parent.canonicalize()?;
    validate_ownership(&std::fs::metadata(&parent)?)?;
    let path = parent.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
            return Err(PrivateDbPathError::InvalidPath);
        }
        Ok(metadata) => validate_file(&metadata)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
                return Err(PrivateDbPathError::InvalidPath);
            }
            Ok(metadata) => validate_file(&metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(path)
}

#[cfg(unix)]
fn validate_ownership(metadata: &std::fs::Metadata) -> Result<(), PrivateDbPathError> {
    use std::os::unix::fs::MetadataExt;
    if metadata.uid() != nix::unistd::geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err(PrivateDbPathError::InvalidPath);
    }
    Ok(())
}

#[cfg(unix)]
fn validate_file(metadata: &std::fs::Metadata) -> Result<(), PrivateDbPathError> {
    use std::os::unix::fs::MetadataExt;
    validate_ownership(metadata)?;
    if metadata.nlink() != 1 {
        return Err(PrivateDbPathError::InvalidPath);
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_ownership(_metadata: &std::fs::Metadata) -> Result<(), PrivateDbPathError> {
    Err(PrivateDbPathError::InvalidPath)
}

#[cfg(not(unix))]
fn validate_file(_metadata: &std::fs::Metadata) -> Result<(), PrivateDbPathError> {
    Err(PrivateDbPathError::InvalidPath)
}

#[cfg(unix)]
pub(crate) fn verify(path: &Path, identity: SqliteFileIdentity) -> Result<(), PrivateDbPathError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.dev() != identity.device
        || metadata.ino() != identity.inode
        || metadata.nlink() != 1
        || identity.link_count != 1
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o022 != 0
    {
        return Err(PrivateDbPathError::FileIdentityChanged);
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn verify(
    _path: &Path,
    _identity: SqliteFileIdentity,
) -> Result<(), PrivateDbPathError> {
    Err(PrivateDbPathError::InvalidPath)
}
