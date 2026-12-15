//! Operator-pinned key files for CLI verifiers.
//!
//! A pin file is the one strict JSON form parsed by
//! `chio_core::crypto::parse_pinned_key_file` (`{"signerPublicKeys":[...]}`,
//! pk1 text only). This module only reads the file within a bound and turns
//! the parsed keys into the role selection a verifier takes.

use std::path::Path;

use chio_core::crypto::{parse_pk1_key_list, AuthorityRole, DisjointRoleKeys, PublicKey};
use chio_kernel::receipt_store::TrustedKernelKeys;

use crate::CliError;

/// The keys pinned by the file `flag` names, enrolled under `role` by the
/// one pin-file loader. An unreadable, malformed, empty or duplicated list
/// is refused with an error that names the flag.
pub(crate) fn pinned_role_keys_from_file(
    path: &Path,
    flag: &str,
    role: AuthorityRole,
) -> Result<(Vec<PublicKey>, DisjointRoleKeys), CliError> {
    chio_control_plane::load_pinned_keys(path, role)
        .map_err(|error| CliError::policy_error(format!("{flag}: {error}")))
}

fn enroll(
    keys: Vec<PublicKey>,
    flag: &str,
    role: AuthorityRole,
) -> Result<(Vec<PublicKey>, DisjointRoleKeys), CliError> {
    let roles = DisjointRoleKeys::from_pins(keys.iter().cloned().map(|key| (role, key))).map_err(
        |error| CliError::policy_error(format!("{flag} is not a disjoint pin set: {error}")),
    )?;
    Ok((keys, roles))
}

/// The pinned Receipt keys named by `flag`.
pub(crate) fn trusted_receipt_keys_from_file(
    path: &Path,
    flag: &str,
) -> Result<TrustedKernelKeys, CliError> {
    let (keys, roles) = pinned_role_keys_from_file(path, flag, AuthorityRole::Receipt)?;
    receipt_selection(keys, &roles, flag)
}

/// The Receipt keys given as repeated pk1 `flag` values. An empty, malformed
/// or duplicated list is refused with an error that names the flag.
pub(crate) fn trusted_receipt_keys_from_list(
    keys: &[String],
    flag: &str,
) -> Result<TrustedKernelKeys, CliError> {
    let keys = parse_pk1_key_list(keys)
        .map_err(|error| CliError::policy_error(format!("invalid {flag}: {error}")))?;
    let (keys, roles) = enroll(keys, flag, AuthorityRole::Receipt)?;
    receipt_selection(keys, &roles, flag)
}

fn receipt_selection(
    keys: Vec<PublicKey>,
    roles: &DisjointRoleKeys,
    flag: &str,
) -> Result<TrustedKernelKeys, CliError> {
    TrustedKernelKeys::new(keys, roles)
        .map_err(|error| CliError::policy_error(format!("{flag} selection is invalid: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_refuses_a_key_repeated_under_one_role() {
        let key = chio_core::Keypair::from_seed(&[5; 32]).public_key();
        let pins = [
            (AuthorityRole::Subject, key.clone()),
            (AuthorityRole::Subject, key),
        ];
        let refused = match enroll_disjoint(pins, "schemaKeys") {
            Ok(_) => panic!("a repeated key was enrolled"),
            Err(error) => error,
        };
        assert_eq!(refused, "schemaKeys repeats one key under one role");
    }

    fn write(dir: &tempfile::TempDir, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn receipt_pin_file_loads_pk1_keys() {
        let dir = tempfile::tempdir().unwrap();
        let key = chio_core::Keypair::from_seed(&[3; 32]).public_key();
        let path = write(
            &dir,
            "pins.json",
            &serde_json::json!({ "signerPublicKeys": [key.to_text()] }).to_string(),
        );
        let selected =
            trusted_receipt_keys_from_file(&path, "--trusted-receipt-keys-file").unwrap();
        assert_eq!(selected.keys().cloned().collect::<Vec<_>>(), vec![key]);
    }

    #[test]
    fn receipt_pin_file_refuses_empty_hex_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let key = chio_core::Keypair::from_seed(&[3; 32]).public_key();
        let empty = write(&dir, "empty.json", r#"{"signerPublicKeys":[]}"#);
        let hex = write(
            &dir,
            "hex.json",
            &serde_json::json!({ "signerPublicKeys": [hex::encode(key.as_bytes())] }).to_string(),
        );
        let missing = dir.path().join("absent.json");
        for path in [empty, hex, missing] {
            let error = trusted_receipt_keys_from_file(&path, "--trusted-receipt-keys-file")
                .err()
                .unwrap();
            assert!(error.to_string().contains("--trusted-receipt-keys-file"));
        }
    }
}

/// Keys pinned per signed schema, as deployment configuration names them:
/// each schema id maps to the pk1 keys that may sign it.
pub(crate) type SchemaKeyPins = std::collections::BTreeMap<String, Vec<String>>;

/// Enroll `pins` plus the separately pinned `extra` keys, each under the
/// role the signed-artifact registry assigns its schema. An unregistered
/// schema, a malformed key, or one key enrolled for two roles is refused
/// with an error that names `source`.
pub(crate) fn schema_role_keys(
    pins: &SchemaKeyPins,
    extra: &[(&str, &PublicKey)],
    source: &str,
) -> Result<DisjointRoleKeys, String> {
    let role_of = |schema: &str| {
        chio_core::crypto::registered_wrapper_schema_role(schema).ok_or_else(|| {
            format!("{source} names {schema}, which is not a registered signed schema")
        })
    };
    let mut enrolled = Vec::new();
    for (schema, keys) in pins {
        let role = role_of(schema)?;
        for text in keys {
            let key = PublicKey::from_text(text)
                .map_err(|error| format!("{source} key for {schema} is invalid: {error}"))?;
            enrolled.push((role, key));
        }
    }
    for (schema, key) in extra {
        enrolled.push((role_of(schema)?, (*key).clone()));
    }
    enroll_disjoint(enrolled, source)
}

/// The one enrollment step for pinned role keys: a key listed twice is
/// refused, whether under the same role or under two roles.
pub(crate) fn enroll_disjoint(
    pins: impl IntoIterator<Item = (AuthorityRole, PublicKey)>,
    source: &str,
) -> Result<DisjointRoleKeys, String> {
    let mut enrolled = std::collections::BTreeMap::new();
    for (role, key) in pins {
        match enrolled.insert(key.id(), (role, key)) {
            Some((existing, _)) if existing == role => {
                return Err(format!("{source} repeats one key under one role"));
            }
            Some(_) => return Err(format!("{source} enrolls one key for two roles")),
            None => {}
        }
    }
    DisjointRoleKeys::from_pins(enrolled.into_values())
        .map_err(|error| format!("{source} is invalid: {error}"))
}
