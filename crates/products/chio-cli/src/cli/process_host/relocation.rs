//! Moving a host state directory.
//!
//! KNOWN GAP: retiring the authority store at one path and re-anchoring it at
//! another needs the kernel and a `DurableAdmissionCustody` over production
//! `DurableAuthorityBindings`, and none exists yet. `export` and `import`
//! refuse by name before touching the state directory.

use std::path::Path;

use super::state::error;
use crate::CliError;

/// Refusal while relocation has no durable-admission custody.
pub(super) const PROCESS_HOST_RELOCATION_UNAVAILABLE: &str = "PROCESS_HOST_RELOCATION_UNAVAILABLE";

fn unavailable(state: &Path) -> CliError {
    error(format!(
        "{PROCESS_HOST_RELOCATION_UNAVAILABLE}: host state {} cannot be relocated without production durable-admission custody",
        state.display()
    ))
}

pub(super) fn export(state: &Path) -> Result<(), CliError> {
    Err(unavailable(state))
}

pub(super) fn import(state: &Path) -> Result<(), CliError> {
    Err(unavailable(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_and_import_refuse_by_name() {
        let state = Path::new("/private/host");
        let expected = format!(
            "{PROCESS_HOST_RELOCATION_UNAVAILABLE}: host state /private/host cannot be relocated without production durable-admission custody"
        );
        for (command, result) in [("export", export(state)), ("import", import(state))] {
            match result {
                Ok(()) => panic!("{command} was not refused"),
                Err(refused) => assert!(refused.to_string().contains(&expected), "{refused}"),
            }
        }
    }
}
