//! ## Wire format
//!
//! ```text
//! envelope = {
//!     "payloadType": "application/vnd.in-toto+json",
//!     "payload":     base64(canonical_json(in_toto_statement)),
//!     "signatures":  [
//!         { "keyid": key_id(dsse_pubkey_a), "sig": base64(sig_a) },
//!         { "keyid": key_id(dsse_pubkey_b), "sig": base64(sig_b) },
//!     ],
//! }
//! ```
//!
//! Each signature is ML-DSA-87 over the PAE bytes:
//!
//! ```text
//! pae = "DSSEv1" SP LEN(payloadType) SP payloadType SP
//!                 LEN(statement_bytes) SP statement_bytes
//! ```
//!
//! where `statement_bytes` is the raw canonical-JSON of the in-toto Statement
//! (NOT the base64 of it: that goes on the wire, but the signed message is the
//! pre-base64 bytes). LEN values are decimal ASCII per the DSSE v1 spec.
//!
//! ## Scope boundary
//!
//! This module emits both the DSSE signature-slice profile
//! (`chio.bilateral-signature-slice.v1`) and the strict Chio bilateral
//! invocation predicate (`chio.bilateral-cosign-invocation.v1`). Strict Chio
//! conformance uses `chio.bilateral-cosign-invocation.v1` and does not
//! carry the local `receipt_canonical_json` helper field.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chio_core_types::canonical::canonical_json_bytes;
use chio_core_types::crypto::{
    ensure_schema_role, verify_exempt, AuthorityRole, ExemptFormat, KeyId, PublicKey, RoleSigner,
    Signature, SIGNATURE_LEN,
};
use chio_core_types::receipt::body::{ChioReceipt, CHIO_RECEIPT_SCHEMA};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

use crate::bilateral::{
    select_dsse_key, sign_pae, BilateralCoSigningError, BilateralCoSigningProtocol,
    DsseCoSigningRequest,
};

#[path = "bilateral_dsse/builder.rs"]
mod builder;
#[path = "bilateral_dsse/policy.rs"]
mod policy;
#[path = "bilateral_dsse/sign.rs"]
mod sign;
#[path = "bilateral_dsse/types.rs"]
mod types;
#[path = "bilateral_dsse/typestate_handlers.rs"]
pub(crate) mod typestate_handlers;
#[path = "bilateral_dsse/verify.rs"]
mod verify;

#[cfg(feature = "typestate")]
#[path = "_generated/bilateral_dsse_producer_typestate.rs"]
pub mod typestate;

pub use self::builder::{
    build_chio_bilateral_invocation_predicate, build_chio_bilateral_invocation_statement,
    build_predicate, build_predicate_full, build_statement, pae, receipt_subject_name,
    BilateralPredicateExtensions,
};
pub use self::policy::{
    require_policy_evaluation_allow_admission, validate_policy_evaluation_summary,
};
pub use self::sign::{
    sign_chio_bilateral_dsse_envelope, sign_chio_bilateral_dsse_envelope_with_cosigner,
    sign_dsse_envelope, sign_dsse_envelope_full, sign_dsse_envelope_with_cosigner,
    ToolHostSigningKeys,
};
pub use self::types::{
    BilateralPredicate, CapabilityLeaseRef, DsseEnvelope, DsseSignature, DsseStatement,
    GovernanceReceiptRef, HashRecord, KernelIdentity, PolicyEvaluationSummary, PolicyVerdict,
    StatementSubject, SubjectDigest, TreatyBindingRef, BILATERAL_DSSE_ENVELOPE_SCHEMA,
    DEFAULT_CONSISTENCY_MODEL, DEFAULT_COSIGN_MODE, DEFAULT_CROSS_ORG_VISIBILITY,
    PAYLOAD_TYPE_IN_TOTO, PREDICATE_BODY_SCHEMA, PREDICATE_TYPE_BILATERAL,
    PREDICATE_TYPE_CHIO_BILATERAL_INVOCATION, RECEIPT_SUBJECT_NAME_PREFIX, STATEMENT_TYPE_V1,
    VALID_CROSS_ORG_VISIBILITY,
};
pub(crate) use self::verify::{
    require_independent_keys, verify_chio_bilateral_dsse_envelope_inner, verify_cosigning_request,
    verify_host_receipt,
};
pub use self::verify::{verify_chio_bilateral_dsse_envelope, verify_dsse_envelope};

use self::types::PAE_PREFIX;
use self::verify::{validate_treaty_operational_refs, validate_treaty_receipt_refs};

#[cfg(test)]
use self::verify::{receipt_body_digest_hex, receipt_canonical_digest_hex};

// ---------------------------------------------------------------------------
// Tests (encoding round-trip + happy path; negative paths live in
// chio-conformance/tests/b4_bilateral_dsse_signature_slice.rs)
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use chio_core_types::crypto::Keypair;
    use std::sync::{Arc, LazyLock};

    pub(crate) fn receipt_key() -> &'static Keypair {
        static RECEIPT: LazyLock<Keypair> = LazyLock::new(Keypair::generate);
        &RECEIPT
    }

    pub(crate) fn dsse_signer(kp: &Keypair) -> RoleSigner {
        RoleSigner::new(AuthorityRole::ExemptDsse, Arc::new(kp.clone()))
    }

    pub(crate) fn receipt_signer(kp: &Keypair) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp.clone()))
    }

    pub(crate) fn host_keys(dsse: &RoleSigner) -> ToolHostSigningKeys<'_> {
        static PIN: LazyLock<PublicKey> = LazyLock::new(|| receipt_key().public_key());
        ToolHostSigningKeys {
            dsse,
            receipt: &PIN,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "bilateral_dsse/tests.rs"]
mod tests;
