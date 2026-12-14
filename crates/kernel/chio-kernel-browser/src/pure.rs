//! Receipt signing. Only the public path accepts an evaluated content preimage.
use alloc::sync::Arc;
use chio_core_types::{
    crypto::{AuthorityRole, Keypair, RoleSigner},
    receipt::body::ChioReceipt,
};
use chio_kernel_core::{
    sign_receipt, sign_receipt_relaying_trusted_body, ReceiptSigner, ReceiptSigningError,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{BindingError, SignReceiptRequestJson};

#[derive(Clone, Copy)]
pub(crate) enum SigningPath {
    Public,
    Relay,
}

// No fallible work takes place until the source has been erased. The only
// fixed-size Rust copy is erased on return, including malformed JSON paths.
fn take_seed(source: &mut [u8]) -> Result<Zeroizing<[u8; 32]>, BindingError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    let valid_length = source.len() == seed.len();
    if valid_length {
        seed.copy_from_slice(source);
    }
    source.zeroize();
    if !valid_length {
        return Err(BindingError::new(
            "invalid_seed_length",
            "expected a 32-byte signing seed",
        ));
    }
    if seed.iter().all(|byte| *byte == 0) {
        return Err(BindingError::new(
            "weak_entropy",
            "refusing an all-zero signing seed",
        ));
    }
    Ok(seed)
}

fn signing_error(error: ReceiptSigningError) -> BindingError {
    match error {
        ReceiptSigningError::RoleMismatch { .. } => {
            BindingError::new("internal", "receipt role unavailable")
        }
        ReceiptSigningError::SignerKeyMismatch => {
            BindingError::new("signer_key_mismatch", "receipt signing key changed")
        }
        ReceiptSigningError::AdmissionMismatch => BindingError::new(
            "admission_mismatch",
            "browser receipt signing cannot attest a supplied subject",
        ),
        ReceiptSigningError::ContentHashMismatch { .. } => BindingError::new(
            "receipt_signing_failed",
            "WYSIWYS refused an inconsistent content hash",
        ),
        ReceiptSigningError::SigningFailed(_) => {
            BindingError::new("receipt_signing_failed", "receipt signing failed")
        }
    }
}

fn sign(
    input: SignReceiptRequestJson,
    seed: Zeroizing<[u8; 32]>,
    path: SigningPath,
) -> Result<ChioReceipt, BindingError> {
    let mut body = input.body;
    if body.subject.is_some() {
        return Err(signing_error(ReceiptSigningError::AdmissionMismatch));
    }
    let key = Keypair::from_seed(&seed);
    drop(seed);
    body.signer = key.public_key().id();
    let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
    let signer = ReceiptSigner::new(&role).map_err(signing_error)?;
    match path {
        SigningPath::Public => {
            let content = input.canonical_content.ok_or_else(|| {
                BindingError::new(
                    "canonical_content_required",
                    "public signing requires the exact content preimage",
                )
            })?;
            sign_receipt(body, &signer, &content)
        }
        SigningPath::Relay => sign_receipt_relaying_trusted_body(body, &signer),
    }
    .map_err(signing_error)
}

/// Recompute the content hash and sign a subjectless receipt. Wipes the caller's seed.
pub fn sign_receipt_pure(
    input: SignReceiptRequestJson,
    signing_seed: &mut [u8],
) -> Result<ChioReceipt, BindingError> {
    sign(input, take_seed(signing_seed)?, SigningPath::Public)
}

/// Sign an already trusted upstream body. The producer must have checked the
/// preimage. This separate relay path also wipes the caller's seed.
pub fn sign_receipt_relaying_trusted_body_pure(
    input: SignReceiptRequestJson,
    signing_seed: &mut [u8],
) -> Result<ChioReceipt, BindingError> {
    sign(input, take_seed(signing_seed)?, SigningPath::Relay)
}

#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) fn sign_json(
    raw: &str,
    source: &mut [u8],
    path: SigningPath,
) -> Result<ChioReceipt, BindingError> {
    let seed = take_seed(source)?;
    let label = match path {
        SigningPath::Public => "sign_receipt body",
        SigningPath::Relay => "sign_receipt_relaying_trusted_body body",
    };
    let input = chio_core_types::canonical::UntrustedJsonText::from_wire(
        raw.as_bytes(),
        crate::MAX_JSON_INPUT_BYTES,
    )
    .and_then(|text| text.decode_signed())
    .map_err(|error| BindingError::new("invalid_json_input", alloc::format!("{label}: {error}")))?;
    sign(input, seed, path)
}
