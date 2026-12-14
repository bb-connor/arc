//! Creates a new owner-only seed file. This is the only code that writes a
//! seed to disk. It never overwrites, never follows a link, never creates a
//! directory and never shows the seed.
use std::path::Path;

use chio_core_types::crypto::SEED_LEN;
use rand_core::RngCore as _;
use zeroize::Zeroizing;

use crate::seed_file::{RoleSeed, SeedBinding};
use crate::{KeyringError, Result};

/// Generate a fresh seed bound to `binding` and write it to `path` in the
/// one `chio-seed.v1` form.
///
/// The parent directory must exist. The file is created with `O_CREAT |
/// O_EXCL | O_NOFOLLOW | O_CLOEXEC` and mode `0o600`, so any existing path,
/// including a dangling symlink, is refused with
/// [`std::io::ErrorKind::AlreadyExists`] and left untouched. The file and its
/// directory are synced. If any step fails after the file is created, the
/// file is removed. Only Unix hosts are supported.
///
/// Returns the parsed seed, so the caller can show its binding, `KeyId` and
/// public key.
pub fn write_new_seed_file(path: &Path, binding: SeedBinding) -> Result<RoleSeed> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    rand_core::OsRng
        .try_fill_bytes(seed.as_mut_slice())
        .map_err(|_| KeyringError::StateInvariant("operating system random source failed"))?;
    let encoded = RoleSeed::encode(binding, &seed);
    let parsed = RoleSeed::parse(&encoded)
        .map_err(|_| KeyringError::StateInvariant("seed file encoding is not canonical"))?;
    write_new_owner_only_file(path, &encoded)?;
    Ok(parsed)
}

#[cfg(unix)]
fn write_new_owner_only_file(path: &Path, contents: &[u8]) -> Result<()> {
    use rustix::fs::{AtFlags, Mode, OFlags};

    let file_name = path.file_name().ok_or(KeyringError::StateInvariant(
        "seed file path has no file name",
    ))?;
    let parent_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = rustix::fs::open(
        parent_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| KeyringError::Io(error.into()))?;
    let descriptor = rustix::fs::openat(
        &parent,
        file_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|error| KeyringError::Io(error.into()))?;
    let file = std::fs::File::from(descriptor);
    let written = fill_owner_only_file(file, contents)
        .and_then(|()| rustix::fs::fsync(&parent).map_err(|error| KeyringError::Io(error.into())));
    if let Err(error) = written {
        // Best effort: the original error is the one reported. A file that
        // survives a failed removal holds a partial line the parser refuses.
        let _ = rustix::fs::unlinkat(&parent, file_name, AtFlags::empty());
        return Err(error);
    }
    Ok(())
}

#[cfg(unix)]
fn fill_owner_only_file(mut file: std::fs::File, contents: &[u8]) -> Result<()> {
    use std::io::Write as _;

    file.write_all(contents)?;
    file.sync_all()?;
    let stat = rustix::fs::fstat(&file).map_err(|error| KeyringError::Io(error.into()))?;
    let mode = rustix::fs::Mode::from_raw_mode(stat.st_mode);
    let foreign_bits = rustix::fs::Mode::from_raw_mode(0o177);
    if mode.intersects(foreign_bits) || stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(KeyringError::StateInvariant(
            "new seed file is not owner-only or not owned by the effective user",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_new_owner_only_file(_path: &Path, _contents: &[u8]) -> Result<()> {
    Err(KeyringError::StateInvariant(
        "seed files can be written only on Unix hosts",
    ))
}
