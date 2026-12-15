//! The public files that pass between the event steps, and the one way each
//! is read and written. They hold no secret: a prepared event is an unsigned
//! body, a detached authorization is one signature over a public statement.
use std::path::Path;

use chio_core_types::canonical::UntrustedJsonText;
use chio_core_types::crypto::{KeyId, Signature};
use chio_core_types::Hash;
use chio_keyring::RecoveryAuthorizerId;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::authorize::AuthorizeSlot;
use crate::CliError;

/// Schema of one detached authorization file.
pub const DETACHED_AUTHORIZATION_SCHEMA: &str = "chio.key-log.detached-authorization.v1";

/// One authorization of one prepared event, made by `chio key authorize`
/// and consumed by `chio key append`. Unsigned as a container: the
/// signature inside is checked when append replays the event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedAuthorization {
    pub schema: String,
    pub event_body_hash: Hash,
    pub slot: AuthorizeSlot,
    pub authorizer_key_id: KeyId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorizer_id: Option<RecoveryAuthorizerId>,
    pub signature: Signature,
}

/// Read a detached-authorization file exactly: bounded, no unknown member,
/// this schema only. Its signature is checked when append replays the event.
pub fn read_detached_authorization(path: &Path) -> Result<DetachedAuthorization, CliError> {
    read_public_document(
        path,
        DETACHED_AUTHORIZATION_SCHEMA,
        |authorization: &DetachedAuthorization| authorization.schema.as_str(),
    )
}

/// Read one bounded public JSON document that names exactly `schema`. A
/// symlink, a document over the canonical record cap, a member given twice,
/// an unknown member or another schema is refused.
pub(super) fn read_public_document<T: DeserializeOwned>(
    path: &Path,
    schema: &str,
    schema_of: impl Fn(&T) -> &str,
) -> Result<T, CliError> {
    // Regular file, no symlink followed, read one byte past the cap so an
    // oversized document is refused rather than truncated.
    let bytes = crate::signed_input::read_bounded_with_limit(
        path,
        chio_keyring::MAX_CANONICAL_RECORD_BYTES,
    )?;
    if bytes.len() > chio_keyring::MAX_CANONICAL_RECORD_BYTES {
        return Err(CliError::cli_other_error(format!(
            "{} exceeds {} bytes",
            path.display(),
            chio_keyring::MAX_CANONICAL_RECORD_BYTES
        )));
    }
    // Original-byte reader: a member given twice is refused rather than
    // resolved to its last value.
    let document: T =
        UntrustedJsonText::from_wire(&bytes, chio_keyring::MAX_CANONICAL_RECORD_BYTES)
            .and_then(|input| input.decode_document())
            .map_err(|error| {
                CliError::cli_other_error(format!(
                    "{} does not parse: {}",
                    path.display(),
                    error.code()
                ))
            })?;
    if schema_of(&document) != schema {
        return Err(CliError::cli_other_error(format!(
            "{} is not a {schema} document",
            path.display()
        )));
    }
    Ok(document)
}

/// Write a new public file (mode 0644). Never overwrites and never follows
/// a link: an existing path, a dangling symlink included, is refused.
pub(super) fn write_new_public_file(path: &Path, value: &impl Serialize) -> Result<(), CliError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    write_new_file(path, &bytes)
}

#[cfg(unix)]
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    let flags = i32::try_from(flags.bits())
        .map_err(|_| CliError::cli_other_error("open flags do not fit i32"))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| refusing_to_overwrite(path, error))?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(CliError::from);
    if let Err(error) = written {
        // Best effort: the write error is the one reported.
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_new_file(_path: &Path, _bytes: &[u8]) -> Result<(), CliError> {
    super::require_unix()
}

pub(super) fn refusing_to_overwrite(path: &Path, error: std::io::Error) -> CliError {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        CliError::cli_io_error(format!("refusing to overwrite {}", path.display()))
    } else {
        CliError::Io(error)
    }
}
