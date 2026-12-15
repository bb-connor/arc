//! The public key registration an operator supplies for an export, apart
//! from seed custody, so that a seed file cannot choose its own trust pin.

use std::path::Path;

use chio_core::canonical::UntrustedJsonText;
use chio_core::crypto::PublicKey;
use serde::Deserialize;

use crate::signed_input::read_bounded_with_limit;
use crate::CliError;

/// Four ML-DSA-87 `pk1.` keys (3,460 characters each) in a JSON object take
/// about 14 KiB. The bound leaves room for whitespace and refuses anything
/// larger before parsing.
pub const EXPORT_REGISTRATION_MAX_BYTES: usize = 32 * 1024;

const REFUSED: &str =
    "authority registration must name exactly capability, subject, receipt and checkpoint pk1. keys";

/// The public keys registered for one export, one for each purpose.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportAuthorityRegistration {
    pub capability: PublicKey,
    pub subject: PublicKey,
    pub receipt: PublicKey,
    pub checkpoint: PublicKey,
}

impl ExportAuthorityRegistration {
    /// Read the registration from a regular file, with no symlinks followed.
    ///
    /// # Errors
    /// Refuse an unreadable file, a file over the bound, a duplicate or
    /// unknown member, a missing member, and any key that is not `pk1.` text.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let bytes = read_bounded_with_limit(path, EXPORT_REGISTRATION_MAX_BYTES)?;
        Self::parse(&bytes)
    }

    /// Parse registration bytes under the same rules as [`Self::load`].
    ///
    /// # Errors
    /// See [`Self::load`].
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        if bytes.len() > EXPORT_REGISTRATION_MAX_BYTES {
            return Err(CliError::cli_other_error(
                "authority registration exceeds 32 KiB",
            ));
        }
        UntrustedJsonText::from_wire(bytes, EXPORT_REGISTRATION_MAX_BYTES)
            .and_then(|input| input.decode_document())
            .map_err(|_| CliError::cli_other_error(REFUSED))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use chio_core::crypto::Keypair;

    fn pin(seed: u8) -> String {
        Keypair::from_seed(&[seed; 32]).public_key().to_text()
    }

    fn document(members: &[(&str, String)]) -> Vec<u8> {
        let body: Vec<String> = members
            .iter()
            .map(|(name, value)| format!("\"{name}\":\"{value}\""))
            .collect();
        format!("{{{}}}", body.join(",")).into_bytes()
    }

    fn complete() -> Vec<(&'static str, String)> {
        vec![
            ("capability", pin(11)),
            ("subject", pin(12)),
            ("receipt", pin(13)),
            ("checkpoint", pin(14)),
        ]
    }

    #[test]
    fn a_complete_registration_parses() {
        let registration =
            ExportAuthorityRegistration::parse(&document(&complete())).expect("registration");
        assert_eq!(registration.receipt.to_text(), pin(13));
    }

    #[test]
    fn a_duplicate_member_is_refused_even_when_the_last_value_is_valid() {
        let mut members = complete();
        members.insert(2, ("receipt", pin(99)));
        assert!(ExportAuthorityRegistration::parse(&document(&members)).is_err());
    }

    #[test]
    fn an_unknown_member_is_refused() {
        let mut members = complete();
        members.push(("kernel", pin(13)));
        assert!(ExportAuthorityRegistration::parse(&document(&members)).is_err());
    }

    #[test]
    fn a_missing_member_is_refused() {
        let mut members = complete();
        members.pop();
        assert!(ExportAuthorityRegistration::parse(&document(&members)).is_err());
    }

    #[test]
    fn an_unlabelled_key_is_refused() {
        let mut members = complete();
        members[0].1 = members[0].1.trim_start_matches("pk1.").to_owned();
        assert!(ExportAuthorityRegistration::parse(&document(&members)).is_err());
    }

    #[test]
    fn a_bare_hex_key_is_refused() {
        let mut members = complete();
        let key = Keypair::from_seed(&[11; 32]).public_key();
        members[0].1 = key
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(ExportAuthorityRegistration::parse(&document(&members)).is_err());
    }

    #[test]
    fn an_oversized_registration_is_refused_before_parsing() {
        let mut bytes = document(&complete());
        bytes.resize(EXPORT_REGISTRATION_MAX_BYTES + 1, b' ');
        assert!(ExportAuthorityRegistration::parse(&bytes).is_err());
    }
}
