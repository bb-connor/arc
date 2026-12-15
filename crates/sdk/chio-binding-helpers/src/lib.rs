#![forbid(unsafe_code)]
//! Bindings-friendly invariant helpers for multi-language Chio SDKs.
//!
//! This crate intentionally exposes a small surface over `chio-core`:
//!
//! - canonical JSON from raw JSON strings
//! - capability parsing and verification helpers
//! - hashing and signing helpers
//! - signed manifest parsing and verification helpers
//! - receipt parsing and verification helpers
//!
//! Session runtime, transport, auth, and callback orchestration stay in the
//! language-native SDKs.

pub mod canonical;
pub mod capability;
pub mod error;
pub mod hashing;
pub mod manifest;
pub mod receipt;
pub mod signing;
mod trust;

/// Maximum byte length of each JSON text argument.
pub(crate) const MAX_JSON_INPUT_BYTES: usize = 1024 * 1024;

pub use canonical::canonicalize_json_str;
pub use capability::{
    capability_signing_body_canonical_json, parse_capability_json, verify_capability,
    verify_capability_json, CapabilityVerification,
};
pub use error::{Error, ErrorCode, Result};
pub use hashing::{sha256_hex_bytes, sha256_hex_utf8};
pub use manifest::{
    parse_signed_manifest_json, signed_manifest_body_canonical_json, verify_signed_manifest,
    verify_signed_manifest_json, ManifestVerification,
};
pub use receipt::{
    parse_receipt_json, receipt_body_canonical_json, verify_receipt, verify_receipt_json,
    ReceiptDecisionKind, ReceiptVerification,
};
pub use signing::{
    attach_signature, generate_seed, is_valid_key_id, is_valid_public_key, is_valid_signature,
    key_id, public_key_from_seed, sign_json, sign_json_with_seed, signing_input, verify_json,
    WrappedJsonSignature, SEED_LEN,
};
pub use trust::trusted_keys;

#[cfg(test)]
mod tests {
    use super::{ErrorCode, Result, MAX_JSON_INPUT_BYTES};
    use chio_core::crypto::{kat::KatSigner, AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner};
    use std::sync::Arc;

    pub fn signer(role: AuthorityRole, byte: u8) -> RoleSigner {
        RoleSigner::new(role, Arc::new(KatSigner::from_seed(&[byte; 32])))
    }

    pub fn policy_cases<T: std::fmt::Debug>(
        json: &str,
        role: AuthorityRole,
        key: PublicKey,
        verify: impl Fn(&str, &[(KeyId, PublicKey)], &[(AuthorityRole, KeyId)]) -> Result<T>,
    ) -> Result<T> {
        let id = key.id();
        let other = Keypair::from_seed(&[99; 32]).public_key();
        let pins = [(role, id)];
        let keys = [(id, key.clone())];
        let refused =
            |result: Result<T>, code| assert_eq!(result.err().map(|e| e.code()), Some(code));
        refused(verify(json, &keys, &[]), ErrorCode::InvalidKeyId);
        refused(verify(json, &[], &pins), ErrorCode::UnresolvedSigner);
        // A partially provisioned snapshot must fail even when this signer is present.
        refused(
            verify(json, &keys, &[(role, id), (role, other.id())]),
            ErrorCode::UnresolvedSigner,
        );
        refused(
            verify(json, &keys, &[(AuthorityRole::Subject, id)]),
            ErrorCode::UnresolvedSigner,
        );
        refused(
            verify(json, &keys, &[(role, id), (role, id)]),
            ErrorCode::InvalidKeyId,
        );
        refused(
            verify(json, &[(id, key.clone()), (id, key.clone())], &pins),
            ErrorCode::InvalidKeyId,
        );
        refused(
            verify(json, &[(id, other.clone())], &pins),
            ErrorCode::InvalidKeyId,
        );
        refused(
            verify(
                json,
                &[(id, key), (other.id(), other.clone())],
                &[(role, other.id())],
            ),
            ErrorCode::UnresolvedSigner,
        );
        refused(
            verify(r#"{"outer":{"id":1,"id":2}}"#, &keys, &pins),
            ErrorCode::UntrustedInput,
        );
        assert!(json.len() <= MAX_JSON_INPUT_BYTES);
        let padded = format!("{json}{}", " ".repeat(MAX_JSON_INPUT_BYTES - json.len()));
        refused(
            verify(&(padded.clone() + " "), &keys, &pins),
            ErrorCode::UntrustedInput,
        );
        verify(&padded, &keys, &pins)
    }
}
