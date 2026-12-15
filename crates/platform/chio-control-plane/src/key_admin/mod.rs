//! `chio key` (card w8k): role seed files, key inspection, the three steps
//! of a key-log event (prepare, authorize, append), witness (collecting
//! witness signatures and writing the activation commit) and status.
//!
//! Every operation returns a [`KeyAdminReport`] naming each signature it
//! made. Nothing here returns, prints or logs a seed. Seeds are read only
//! from owner-only files through the signing custody reader, and written
//! only by [`chio_keyring::write_new_seed_file`].
//!
//! Prepare, append and status take an opened store and policy. The caller
//! opens them from the keyring configuration.

mod append;
mod authorize;
mod event;
mod files;
mod generate;
mod report;
mod show;
mod status;
mod witness;

pub use append::append_prepared_event;
pub use authorize::{authorize_prepared_event, AuthorizeRequest, AuthorizeSlot};
pub use event::{
    prepare_event, read_prepared_event, write_prepared_event, EventRequest, PreparedEvent,
    PREPARED_EVENT_SCHEMA,
};
pub use files::{
    read_detached_authorization, DetachedAuthorization, DETACHED_AUTHORIZATION_SCHEMA,
};
pub use generate::generate_seed_file;
pub use report::{KeyAdminExit, KeyAdminReport, SignatureLine};
pub use show::{show_public_key, show_seed_file};
pub use status::key_log_status;
pub use witness::witness_head;

#[cfg(all(test, unix))]
mod tests;

use crate::CliError;

fn keyring_error(error: chio_keyring::KeyringError) -> CliError {
    CliError::cli_other_error(error.to_string())
}

/// Every `chio key` command refuses on a host whose file modes cannot be
/// enforced.
fn require_unix() -> Result<(), CliError> {
    if cfg!(unix) {
        Ok(())
    } else {
        Err(CliError::cli_io_error(
            "chio key requires a Unix host (file modes cannot be enforced)",
        ))
    }
}
