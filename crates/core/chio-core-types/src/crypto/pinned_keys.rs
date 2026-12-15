//! The one parser for operator-pinned pk1 public key lists.
//!
//! A pin list is operator configuration, never message input. Every entry
//! is `pk1.` text: hex and any other encoding refuse the whole list, as do
//! an empty list and a key given twice.
//!
//! The file form is strict JSON with unknown fields refused:
//!
//! ```json
//! { "signerPublicKeys": ["pk1...."] }
//! ```
//!
//! Hosts read the file and pass its text here. An environment or flag that
//! carries keys splits its value and calls [`parse_pk1_key_list`].

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;

use super::{AuthorityRole, DisjointRoleKeys, PublicKey};
use crate::canonical::UntrustedJsonText;
use crate::error::{Error, Result};

/// One ML-DSA-87 `pk1.` key is 3,460 characters, so 256 KiB holds about 70
/// pinned keys with JSON quoting and whitespace. A pin file larger than that
/// is refused before it is parsed.
pub const PINNED_KEY_FILE_MAX_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PinnedKeyFile {
    signer_public_keys: Vec<String>,
}

/// Parse a list of pk1 key texts. Refuses an empty list, any entry that is
/// not canonical `pk1.` text, and a key given twice.
pub fn parse_pk1_key_list<S: AsRef<str>>(entries: &[S]) -> Result<Vec<PublicKey>> {
    if entries.is_empty() {
        return Err(Error::InvalidPublicKey(String::from(
            "pinned key list is empty",
        )));
    }
    let mut seen = BTreeSet::new();
    let mut keys = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let key = PublicKey::from_text(entry.as_ref()).map_err(|_| {
            Error::InvalidPublicKey(alloc::format!(
                "pinned key entry {index} is not pk1 public key text"
            ))
        })?;
        let id = key.id();
        if !seen.insert(id) {
            return Err(Error::InvalidKeyId(alloc::format!(
                "pinned key list repeats {id}"
            )));
        }
        keys.push(key);
    }
    Ok(keys)
}

/// Parse the strict JSON pin file form into its keys. The text must be at
/// most [`PINNED_KEY_FILE_MAX_BYTES`] bytes, and a duplicate member, an
/// unknown member or any other shape refuses the whole file.
pub fn parse_pinned_key_file(text: &str) -> Result<Vec<PublicKey>> {
    // Original-byte reader: the size bound applies first, and a member
    // given twice is refused rather than resolved to its last value.
    let file: PinnedKeyFile =
        UntrustedJsonText::from_wire(text.as_bytes(), PINNED_KEY_FILE_MAX_BYTES)
            .and_then(|input| input.decode_document())
            .map_err(|error| Error::UntrustedInput(error.into()))?;
    parse_pk1_key_list(&file.signer_public_keys)
}

/// Parse the strict JSON pin file form and enroll every key under `role`.
pub fn parse_pinned_key_file_for_role(text: &str, role: AuthorityRole) -> Result<DisjointRoleKeys> {
    DisjointRoleKeys::from_pins(
        parse_pinned_key_file(text)?
            .into_iter()
            .map(|key| (role, key)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Keypair, RoleKeyResolver};

    fn key(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn file(entries: &[String]) -> String {
        serde_json::json!({ "signerPublicKeys": entries }).to_string()
    }

    #[test]
    fn list_parse_accepts_distinct_pk1_keys() -> Result<()> {
        let (a, b) = (key(1), key(2));
        let keys = parse_pk1_key_list(&[a.to_text(), b.to_text()])?;
        assert_eq!(keys, alloc::vec![a, b]);
        Ok(())
    }

    #[test]
    fn list_parse_refuses_empty() {
        let empty: [&str; 0] = [];
        assert!(matches!(
            parse_pk1_key_list(&empty),
            Err(Error::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn list_parse_refuses_hex_and_other_text() {
        let pk1 = key(1).to_text();
        let hex_text = hex::encode(key(1).as_bytes());
        for bad in [hex_text.as_str(), "", " ", "pk1.", "not a key"] {
            assert!(
                matches!(
                    parse_pk1_key_list(&[pk1.as_str(), bad]),
                    Err(Error::InvalidPublicKey(_))
                ),
                "entry {bad:?} must refuse the list"
            );
        }
        let padded = alloc::format!(" {pk1}");
        assert!(parse_pk1_key_list(&[padded]).is_err());
    }

    #[test]
    fn list_parse_refuses_duplicates() {
        let a = key(1).to_text();
        assert!(matches!(
            parse_pk1_key_list(&[a.clone(), key(2).to_text(), a]),
            Err(Error::InvalidKeyId(_))
        ));
    }

    #[test]
    fn file_parse_accepts_the_strict_form() -> Result<()> {
        let (a, b) = (key(1), key(2));
        let keys = parse_pinned_key_file(&file(&[a.to_text(), b.to_text()]))?;
        assert_eq!(keys, alloc::vec![a, b]);
        Ok(())
    }

    #[test]
    fn file_parse_refuses_unknown_fields_and_other_shapes() {
        let a = key(1).to_text();
        for bad in [
            serde_json::json!({ "signerPublicKeys": [a], "extra": true }).to_string(),
            serde_json::json!({ "signer_public_keys": [a] }).to_string(),
            serde_json::json!([a]).to_string(),
            serde_json::json!({}).to_string(),
            String::from("not json"),
        ] {
            assert!(
                matches!(parse_pinned_key_file(&bad), Err(Error::UntrustedInput(_))),
                "file {bad} must refuse"
            );
        }
    }

    #[test]
    fn file_parse_refuses_a_duplicate_member_even_when_the_last_is_valid() {
        let valid = key(1).to_text();
        let text =
            alloc::format!("{{\"signerPublicKeys\":[\"x\"],\"signerPublicKeys\":[\"{valid}\"]}}");
        assert!(
            matches!(
                parse_pinned_key_file(&text),
                Err(Error::UntrustedInput(ref cause)) if cause.code() == "urn:chio:error:attest:signed-json-invalid-input"
            ),
            "duplicate member must refuse"
        );
    }

    #[test]
    fn file_parse_refuses_an_oversized_file_before_parsing() {
        let mut text = file(&[key(1).to_text()]);
        text.push_str(&" ".repeat(PINNED_KEY_FILE_MAX_BYTES));
        assert!(
            matches!(
                parse_pinned_key_file(&text),
                Err(Error::UntrustedInput(ref cause)) if cause.code() == "urn:chio:error:attest:signed-json-too-large"
            ),
            "oversized file must refuse"
        );
    }

    #[test]
    fn file_parse_refuses_empty_hex_and_duplicates() {
        let a = key(1).to_text();
        assert!(matches!(
            parse_pinned_key_file(&file(&[])),
            Err(Error::InvalidPublicKey(_))
        ));
        assert!(matches!(
            parse_pinned_key_file(&file(&[hex::encode(key(1).as_bytes())])),
            Err(Error::InvalidPublicKey(_))
        ));
        assert!(matches!(
            parse_pinned_key_file(&file(&[a.clone(), a])),
            Err(Error::InvalidKeyId(_))
        ));
    }

    #[test]
    fn file_keys_enroll_only_under_the_named_role() -> Result<()> {
        let a = key(1);
        let pins =
            parse_pinned_key_file_for_role(&file(&[a.to_text()]), AuthorityRole::OperatorConfig)?;
        assert_eq!(
            pins.resolve(AuthorityRole::OperatorConfig, &a.id()),
            Some(a.clone())
        );
        assert_eq!(pins.resolve(AuthorityRole::Capability, &a.id()), None);
        Ok(())
    }
}
