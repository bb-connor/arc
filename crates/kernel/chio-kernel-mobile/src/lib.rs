#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
//! Swift and Kotlin bindings to the portable Chio kernel.
//!
//! [`PortableKernel`] pins the host's issuer keys and replay authority.
//! Every evaluation binds the request to a fresh subject proof. Receipt
//! signing is separate and cannot issue receipts that claim a subject.
//!
//! # `unsafe` posture
//!
//! UniFFI generates the C ABI used by Swift and Kotlin. The single
//! handwritten unsafe trait implementation in `signing_seed` specifies
//! how the generated shim takes ownership of an input bytes frame.
//! Its transparent wrapper has the layout of UniFFI's RustBuffer and
//! wipes that allocation even if argument conversion unwinds.

// UniFFI-generated scaffolding (included at the bottom of this file)
// emits a `const UNIFFI_META_CONST_UDL_*` item preceded by a doc
// comment that has a blank line between it and the item. Rustc +
// clippy in the strict workspace configuration flag that as
// `empty-line-after-doc-comments`; since we don't author the
// generated file, we allow it crate-wide here.
#![allow(
    clippy::empty_line_after_doc_comments,
    reason = "The platform crate separates generated binding documentation from its implementation."
)]

mod clock;
mod errors;
mod evaluate_input;
mod rng;
mod signing_seed;

pub use clock::MobileClock;
pub use errors::ChioMobileError;
pub use rng::MobileRng;
pub use signing_seed::SigningSeed;

use serde::{Deserialize, Serialize};

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chio_core_types::canonical::{JsonObject, UntrustedJsonText};
use chio_core_types::capability::{
    attenuation::ScopeHash, features::CapabilityNegotiation, scope::ToolGrant,
    token::CapabilityToken,
};
use chio_core_types::receipt::body::ChioReceiptBody;
use chio_core_types::{AuthorityRole, DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleSigner};
use chio_custody_hw::{
    parse_mobile_receipt_envelopes, verify_app_attest, verify_play_integrity,
    AppAttestVerificationInput, AttestationError, PlayIntegrityVerificationInput,
};

use chio_kernel_core::portable_config::{KernelConfigJson, PortableConfigError};
use chio_kernel_core::subject_proof::{
    verify_subject_proof, PortableNonceStore, ProofRequest, SubjectProofError, SubjectProofPolicy,
};
use chio_kernel_core::{
    evaluate_full_with_root, sign_receipt as core_sign_receipt,
    sign_receipt_relaying_trusted_body as core_relay_trusted_body,
    verify_capability_full_with_root, BudgetRegistry, BudgetSplitError, CapabilityError,
    CapabilityFeatureContext, Clock, EvaluateInput, InMemoryBudgetRegistry, KernelCoreError,
    NoopBudgetRegistry, PortableToolCallRequest, ReceiptSigner, ReceiptSigningError, Verdict,
    VerifiedCapability,
};
use chio_security_types::replay_store::{ReplayStoreError, ReplayStoreLease};

/// Verified capability snapshot projected across the FFI.
///
/// Mirrors [`chio_kernel_core::VerifiedCapability`] but swaps the
/// structured `ChioScope` for its JSON encoding. Mobile
/// callers that want to inspect the scope pass `scope_json` through
/// their host-side Chio SDK decoder.
#[derive(Debug, Clone)]
pub struct CapabilityVerificationRecord {
    pub id: String,
    pub subject_key_id: String,
    pub issuer_key_id: String,
    pub scope_json: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub evaluated_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluateRequest {
    capability: CapabilityToken,
    subject_key: Option<String>,
    caller_proof: Option<String>,
    request: JsonObject<EvaluateRequestBody>,
    peer_capabilities: Option<JsonObject<CapabilityNegotiation>>,
    direct_root_capability: Option<CapabilityToken>,
    #[serde(default)]
    capability_trust_roots: BTreeMap<KeyId, ScopeHash>,
    #[serde(default)]
    parent_budget_snapshots: Vec<JsonObject<ParentBudgetSnapshot>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyCapabilityRequest {
    token: CapabilityToken,
    peer_capabilities: Option<JsonObject<CapabilityNegotiation>>,
    direct_root_capability: Option<CapabilityToken>,
    #[serde(default)]
    capability_trust_roots: BTreeMap<KeyId, ScopeHash>,
    #[serde(default)]
    parent_budget_snapshots: Vec<JsonObject<ParentBudgetSnapshot>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParentBudgetSnapshot {
    parent_token_id: String,
    parent_share_bps: u16,
    #[serde(default)]
    admitted_children: Vec<JsonObject<AdmittedChildBudget>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmittedChildBudget {
    child_token_id: String,
    share_bps: u16,
}

/// Tool-call request payload.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluateRequestBody {
    request_id: String,
    tool_name: String,
    server_id: String,
    arguments: serde_json::Value,
    #[serde(default)]
    governed_intent: Option<serde_json::Value>,
    #[serde(default)]
    approval_token: Option<serde_json::Value>,
    #[serde(default)]
    approval_tokens: Vec<serde_json::Value>,
    #[serde(default)]
    threshold_approval_proposal: Option<serde_json::Value>,
    #[serde(default)]
    supplemental_authorization: Option<serde_json::Value>,
}

impl EvaluateRequestBody {
    fn has_unsupported_authorization_extensions(&self) -> bool {
        self.governed_intent.is_some()
            || self.approval_token.is_some()
            || !self.approval_tokens.is_empty()
            || self.threshold_approval_proposal.is_some()
            || self.supplemental_authorization.is_some()
    }
}

#[derive(Debug, Serialize)]
struct EvaluateResponse {
    verdict: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_grant_index: Option<usize>,
}

// ---------------------------------------------------------------------------
// FFI entry points.
// ---------------------------------------------------------------------------

fn decode_hex_argument(label: &str, value: &str) -> Result<Vec<u8>, ChioMobileError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    if trimmed.is_empty() {
        return Err(ChioMobileError::InvalidHex {
            message: format!("{label}: value must not be empty"),
        });
    }
    hex::decode(trimmed).map_err(|error| ChioMobileError::InvalidHex {
        message: format!("{label}: {error}"),
    })
}

/// Decode the canonical-content preimage for WYSIWYS signing.
///
/// Unlike [`decode_hex_argument`], an empty hex string (or a bare `0x`) decodes
/// to an empty `Vec<u8>` rather than being rejected. A zero-chunk stream receipt
/// has an empty-byte canonical preimage, which encodes to the empty hex string;
/// rejecting it would make valid empty-stream receipts fail closed at the mobile
/// signer even though their `content_hash` is the sha256 of the empty preimage.
/// All non-empty values still go through the strict hex decode.
fn decode_canonical_content_hex(value: &str) -> Result<Vec<u8>, ChioMobileError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    decode_hex_argument("canonical content", value)
}

fn map_attestation_error(error: AttestationError) -> ChioMobileError {
    ChioMobileError::AttestationRejected {
        message: format!("{}: {error}", error.urn()),
    }
}

fn chio_hash(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

fn validate_capability_trust_roots(
    roots: &BTreeMap<KeyId, ScopeHash>,
) -> Result<(), ChioMobileError> {
    if roots.values().any(|value| {
        value.is_empty() || value.trim() != value || value.chars().any(char::is_control)
    }) {
        return Err(ChioMobileError::InvalidCapability {
            message: "scope hashes must be non-empty, unpadded and control-free".into(),
        });
    }
    Ok(())
}

fn validate_budget_token_id(value: &str) -> Result<(), ChioMobileError> {
    if value.is_empty() || value.trim() != value {
        return Err(ChioMobileError::InvalidCapability {
            message: "budget token IDs must be non-empty and unpadded".into(),
        });
    }
    Ok(())
}

fn seed_budget_registry(
    budgets: &mut InMemoryBudgetRegistry,
    snapshots: &[JsonObject<ParentBudgetSnapshot>],
) -> Result<(), ChioMobileError> {
    for JsonObject(snapshot) in snapshots {
        validate_budget_token_id(&snapshot.parent_token_id)?;
        budgets
            .register_parent(snapshot.parent_token_id.clone(), snapshot.parent_share_bps)
            .map_err(|error| budget_seed_error("parent budget snapshot", &error))?;
        for JsonObject(child) in &snapshot.admitted_children {
            validate_budget_token_id(&child.child_token_id)?;
            budgets
                .try_admit_child(
                    snapshot.parent_token_id.as_str(),
                    child.child_token_id.clone(),
                    child.share_bps,
                )
                .map_err(|error| budget_seed_error("admitted child budget snapshot", &error))?;
        }
    }
    Ok(())
}

fn budget_seed_error(context: &str, error: &BudgetSplitError) -> ChioMobileError {
    ChioMobileError::InvalidCapability {
        message: format!("{context}: {error}"),
    }
}

/// Maximum byte length of each JSON text argument.
const MAX_JSON_INPUT_BYTES: usize = 1024 * 1024;

const MEDIATED_AUTHORIZATION_REQUIRED: &str =
    "grant requires mediated authorization (DPoP/usage accounting) unavailable to the offline mobile gate";

/// Whether the matched grant carries authority the offline gate cannot
/// enforce: DPoP proof of possession or invocation and spend accounting. A
/// missing matched grant is never enforceable.
fn requires_mediated_authorization(matched_grant: Option<&ToolGrant>) -> bool {
    matched_grant.is_none_or(|grant| {
        grant.dpop_required == Some(true)
            || grant.max_invocations.is_some()
            || grant.max_cost_per_invocation.is_some()
            || grant.max_total_cost.is_some()
    })
}

fn unavailable() -> ChioMobileError {
    ChioMobileError::Internal {
        message: "kernel replay state unavailable".into(),
    }
}

fn config_error(error: PortableConfigError) -> ChioMobileError {
    let message = error.to_string();
    match error {
        PortableConfigError::InvalidKey => ChioMobileError::InvalidKey { message },
        PortableConfigError::Clock => ChioMobileError::Internal { message },
        _ => ChioMobileError::InvalidConfig { message },
    }
}

fn proof_error(error: SubjectProofError) -> ChioMobileError {
    match error {
        SubjectProofError::StoreFull => ChioMobileError::ProofStoreUnavailable {
            message: "proof_store_unavailable".into(),
        },
        _ => ChioMobileError::SubjectProofRefused {
            message: format!("subject_proof_refused: {error:?}"),
        },
    }
}

impl EvaluateResponse {
    fn deny(reason: String) -> Self {
        Self {
            verdict: "deny",
            reason: Some(reason),
            matched_grant_index: None,
        }
    }

    fn json(&self) -> Result<String, ChioMobileError> {
        serde_json::to_string(self).map_err(|error| ChioMobileError::Internal {
            message: format!("serialize evaluate response: {error}"),
        })
    }
}

/// Host-owned issuer pins, clock and replay state shared by all calls on this handle.
pub struct PortableKernel {
    keys: DisjointRoleKeys,
    policy: SubjectProofPolicy,
    nonces: Mutex<PortableNonceStore>,
    clock: Arc<dyn Clock>,
    _lease: ReplayStoreLease,
}

impl PortableKernel {
    /// Reserve the configured replay store until the last handle is released.
    pub fn new(config_json: String) -> Result<Self, ChioMobileError> {
        let config = KernelConfigJson::decode(&config_json).map_err(config_error)?;
        Self::from_config(config, Arc::new(MobileClock::new()))
    }

    fn from_config(
        config: KernelConfigJson,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ChioMobileError> {
        let parts = config.into_parts(clock.as_ref()).map_err(config_error)?;
        let lease = ReplayStoreLease::acquire(&parts.policy.authority().destination_store_uuid)
            .map_err(|error| match error {
                ReplayStoreError::InUse => ChioMobileError::InvalidConfig {
                    message: "replay_store_in_use".into(),
                },
                ReplayStoreError::Unavailable => unavailable(),
            })?;
        Ok(Self {
            keys: parts.keys,
            policy: parts.policy,
            nonces: Mutex::new(parts.nonces),
            clock,
            _lease: lease,
        })
    }

    fn ensure_ready(&self) -> Result<(), ChioMobileError> {
        if self.nonces.is_poisoned() {
            return Err(unavailable());
        }
        Ok(())
    }

    /// Verify the complete capability, prove subject possession and evaluate one request.
    pub fn evaluate(&self, request_json: String) -> Result<String, ChioMobileError> {
        self.ensure_ready()?;
        let JsonObject(parsed): JsonObject<EvaluateRequest> =
            evaluate_input::decode_evaluate_request(&request_json, MAX_JSON_INPUT_BYTES).map_err(
                |error| ChioMobileError::InvalidJson {
                    message: format!("evaluate request: {error}"),
                },
            )?;
        let JsonObject(request) = parsed.request;
        if request.has_unsupported_authorization_extensions() {
            return Err(ChioMobileError::InvalidCapability {
                message: "mobile portable evaluation cannot authenticate governed approvals or supplemental authorization".to_string(),
            });
        }
        let (Some(subject_key), Some(caller_proof)) = (parsed.subject_key, parsed.caller_proof)
        else {
            return Err(ChioMobileError::SubjectProofRefused {
                message: "subject_proof_required".into(),
            });
        };
        let subject_key =
            PublicKey::from_text(&subject_key).map_err(|_| ChioMobileError::InvalidKey {
                message: "invalid subject public key".into(),
            })?;
        validate_capability_trust_roots(&parsed.capability_trust_roots)?;
        let peer = parsed
            .peer_capabilities
            .map(|peer| peer.0)
            .unwrap_or_else(CapabilityNegotiation::t1_default);
        let direct_root = parsed.direct_root_capability.as_ref();
        let roots = |issuer: &KeyId| parsed.capability_trust_roots.get(issuer).cloned();
        let clock = self.clock.as_ref();

        // Authenticate the signed family and its independent root before spending
        // a nonce. Only evaluation can charge the request's actual registry.
        let verified = match verify_capability_full_with_root(
            &parsed.capability,
            &self.keys,
            clock,
            CapabilityFeatureContext {
                peer: &peer,
                direct_root,
            },
            &roots,
            &mut NoopBudgetRegistry,
        ) {
            Ok(verified) => verified,
            Err(error) => {
                return EvaluateResponse::deny(
                    KernelCoreError::InvalidCapability(error).deny_reason(),
                )
                .json()
            }
        };
        let mut budgets = InMemoryBudgetRegistry::new();
        seed_budget_registry(&mut budgets, &parsed.parent_budget_snapshots)?;
        let proven = {
            let mut nonces = self.nonces.lock().map_err(|_| unavailable())?;
            verify_subject_proof(
                &caller_proof,
                &subject_key,
                &verified,
                &ProofRequest {
                    server_id: &request.server_id,
                    tool_name: &request.tool_name,
                    arguments: &request.arguments,
                },
                &self.policy,
                clock,
                &mut nonces,
            )
            .map_err(proof_error)?
        };
        let portable_request = PortableToolCallRequest {
            request_id: request.request_id,
            tool_name: request.tool_name,
            server_id: request.server_id,
            agent_id: proven.subject().to_hex(),
            arguments: request.arguments,
        };
        let verdict = evaluate_full_with_root(
            EvaluateInput {
                request: &portable_request,
                capability: &parsed.capability,
                keys: &self.keys,
                clock,
                guards: &[],
                session_filesystem_roots: None,
            },
            &peer,
            direct_root,
            &roots,
            &mut budgets,
        );
        if verdict.verified.as_ref().is_some_and(|actual| {
            actual.id() != proven.capability_id()
                || actual.subject() != proven.subject()
                || !actual.same_verified_body(&verified)
        }) {
            return EvaluateResponse::deny("verified capability differs from subject proof".into())
                .json();
        }
        let matched_grant = verdict
            .verified
            .as_ref()
            .zip(verdict.matched_grant_index)
            .and_then(|(verified, index)| verified.scope().grants.get(index));
        let response = match verdict.verdict {
            Verdict::Allow if requires_mediated_authorization(matched_grant) => EvaluateResponse {
                verdict: "deny",
                reason: Some(MEDIATED_AUTHORIZATION_REQUIRED.to_string()),
                matched_grant_index: verdict.matched_grant_index,
            },
            Verdict::Allow => EvaluateResponse {
                verdict: "allow",
                reason: None,
                matched_grant_index: verdict.matched_grant_index,
            },
            Verdict::Deny => EvaluateResponse {
                verdict: "deny",
                reason: verdict.reason,
                matched_grant_index: verdict.matched_grant_index,
            },
            Verdict::PendingApproval => EvaluateResponse {
                verdict: "deny",
                reason: Some(
                    "kernel-core returned PendingApproval; mobile FFI treats as fail-closed deny"
                        .to_string(),
                ),
                matched_grant_index: verdict.matched_grant_index,
            },
        };

        response.json()
    }

    /// Check a token against the instance's issuer set and platform clock.
    /// Use the contextual method for independent scope and family checks.
    pub fn verify_capability(
        &self,
        token_json: String,
    ) -> Result<CapabilityVerificationRecord, ChioMobileError> {
        self.ensure_ready()?;
        let token: CapabilityToken =
            UntrustedJsonText::from_wire(token_json.as_bytes(), MAX_JSON_INPUT_BYTES)
                .and_then(|text| text.decode_signed())
                .map_err(|error| ChioMobileError::InvalidJson {
                    message: format!("capability token: {error}"),
                })?;
        let verified = chio_kernel_core::verify_capability(&token, &self.keys, self.clock.as_ref())
            .map_err(capability_error)?;
        verification_record(&verified)
    }

    /// Verify scope pins, negotiated family evidence and host budget snapshots.
    pub fn verify_capability_with_context(
        &self,
        request_json: String,
    ) -> Result<CapabilityVerificationRecord, ChioMobileError> {
        self.ensure_ready()?;
        let JsonObject(parsed): JsonObject<VerifyCapabilityRequest> =
            UntrustedJsonText::from_wire(request_json.as_bytes(), MAX_JSON_INPUT_BYTES)
                .and_then(|text| text.decode_signed())
                .map_err(|error| ChioMobileError::InvalidJson {
                    message: format!("verify capability request: {error}"),
                })?;
        validate_capability_trust_roots(&parsed.capability_trust_roots)?;
        let peer = parsed
            .peer_capabilities
            .map(|peer| peer.0)
            .unwrap_or_else(CapabilityNegotiation::t1_default);
        let roots = |issuer: &KeyId| parsed.capability_trust_roots.get(issuer).cloned();
        let mut budgets = InMemoryBudgetRegistry::new();
        seed_budget_registry(&mut budgets, &parsed.parent_budget_snapshots)?;
        let verified = verify_capability_full_with_root(
            &parsed.token,
            &self.keys,
            self.clock.as_ref(),
            CapabilityFeatureContext {
                peer: &peer,
                direct_root: parsed.direct_root_capability.as_ref(),
            },
            &roots,
            &mut budgets,
        )
        .map_err(capability_error)?;
        verification_record(&verified)
    }
}

fn capability_error(error: CapabilityError) -> ChioMobileError {
    match error {
        CapabilityError::UntrustedIssuer => ChioMobileError::InvalidCapability {
            message: "capability issuer is not in the trusted authority set".to_string(),
        },
        CapabilityError::InvalidSignature => ChioMobileError::InvalidCapability {
            message: "capability signature failed to verify".to_string(),
        },
        CapabilityError::NotYetValid => ChioMobileError::InvalidCapability {
            message: "capability is not yet valid".to_string(),
        },
        CapabilityError::Expired => ChioMobileError::InvalidCapability {
            message: "capability has expired".to_string(),
        },
        CapabilityError::AttenuationViolation(message) => ChioMobileError::InvalidCapability {
            message: format!("capability rejected by chain binding: {message}"),
        },
        CapabilityError::BudgetSplitRejected(err) => ChioMobileError::InvalidCapability {
            message: format!("capability rejected by sibling-sum budget split: {err}"),
        },
        CapabilityError::Internal(msg) => ChioMobileError::Internal {
            message: format!("capability verification failed: {msg}"),
        },
    }
}

fn verification_record(
    verified: &VerifiedCapability,
) -> Result<CapabilityVerificationRecord, ChioMobileError> {
    let scope_json =
        serde_json::to_string(verified.scope()).map_err(|error| ChioMobileError::Internal {
            message: format!("serialize capability scope: {error}"),
        })?;

    Ok(CapabilityVerificationRecord {
        id: verified.id().to_owned(),
        subject_key_id: verified.subject().to_hex(),
        issuer_key_id: verified.issuer().to_hex(),
        scope_json,
        issued_at: verified.issued_at(),
        expires_at: verified.expires_at(),
        evaluated_at: verified.evaluated_at(),
    })
}

#[cfg(test)]
thread_local! {
    static LAST_SEED_WIPE: std::cell::Cell<Option<(usize, bool, bool)>> = const { std::cell::Cell::new(None) };
}

fn role_signer_from_seed(seed: SigningSeed) -> Result<RoleSigner, ChioMobileError> {
    // Ownership ends here on success, error or unwind, before parsing the body.
    match <&[u8; 32]>::try_from(seed.bytes()) {
        Err(_) => Err(ChioMobileError::InvalidSeed {
            message: "signing seed must contain exactly 32 bytes".into(),
        }),
        Ok(bytes) if bytes.iter().all(|byte| *byte == 0) => Err(ChioMobileError::WeakEntropy {
            message: "all-zero signing seed refused".into(),
        }),
        Ok(bytes) => Ok(RoleSigner::new(
            AuthorityRole::Receipt,
            Arc::new(Keypair::from_seed(bytes)),
        )),
    }
}

fn map_signing_error(error: ReceiptSigningError) -> ChioMobileError {
    match error {
        ReceiptSigningError::SignerKeyMismatch => ChioMobileError::SignerKeyMismatch {
            message: "receipt signer does not match signing key".into(),
        },
        ReceiptSigningError::AdmissionMismatch => ChioMobileError::SigningFailed {
            message: "a subject-bearing receipt requires kernel admission".into(),
        },
        ReceiptSigningError::RoleMismatch { .. } => ChioMobileError::Internal {
            message: "invalid signing role".into(),
        },
        ReceiptSigningError::ContentHashMismatch { recomputed, claimed } => {
            ChioMobileError::SigningFailed {
                message: format!(
                    "receipt content_hash mismatch: body claimed {claimed} but signer recomputed {recomputed} over the canonical content (WYSIWYS refused)"
                ),
            }
        }
        ReceiptSigningError::SigningFailed(msg) => ChioMobileError::SigningFailed { message: msg },
    }
}

/// Sign a subject-free receipt after checking its exact canonical content preimage.
/// The caller must wipe any host-side copies of the seed.
pub fn sign_receipt(
    body_json: String,
    canonical_content_hex: String,
    signing_seed: impl Into<SigningSeed>,
) -> Result<String, ChioMobileError> {
    let role = role_signer_from_seed(signing_seed.into())?;
    let body: ChioReceiptBody =
        UntrustedJsonText::from_wire(body_json.as_bytes(), MAX_JSON_INPUT_BYTES)
            .and_then(|text| text.decode_signed())
            .map_err(|error| ChioMobileError::InvalidJson {
                message: format!("receipt body: {error}"),
            })?;
    let canonical_content = decode_canonical_content_hex(&canonical_content_hex)?;
    let signer = ReceiptSigner::new(&role).map_err(map_signing_error)?;
    let receipt =
        core_sign_receipt(body, &signer, &canonical_content).map_err(map_signing_error)?;
    serde_json::to_string(&receipt).map_err(|error| ChioMobileError::Internal {
        message: format!("serialize signed receipt: {error}"),
    })
}

/// Relay a trusted, subject-free body without checking a content preimage.
/// Caller-controlled content must go through [`sign_receipt`] instead.
pub fn sign_receipt_relaying_trusted_body(
    body_json: String,
    signing_seed: impl Into<SigningSeed>,
) -> Result<String, ChioMobileError> {
    let role = role_signer_from_seed(signing_seed.into())?;
    let body: ChioReceiptBody =
        UntrustedJsonText::from_wire(body_json.as_bytes(), MAX_JSON_INPUT_BYTES)
            .and_then(|text| text.decode_signed())
            .map_err(|error| ChioMobileError::InvalidJson {
                message: format!("receipt body: {error}"),
            })?;
    let signer = ReceiptSigner::new(&role).map_err(map_signing_error)?;
    let receipt = core_relay_trusted_body(body, &signer).map_err(map_signing_error)?;
    serde_json::to_string(&receipt).map_err(|error| ChioMobileError::Internal {
        message: format!("serialize signed receipt: {error}"),
    })
}

#[cfg(test)]
mod tests;

/// Produce an App Attest challenge envelope bound to `challenge_hex`.
///
/// The iOS host app still calls DeviceCheck to produce the platform
/// attestation object. This entry point returns the exact server
/// challenge envelope the native platform evidence must bind to before
/// `verify_app_attest_evidence` accepts it.
pub fn attest_app_attest(key_id: String, challenge_hex: String) -> Result<String, ChioMobileError> {
    let challenge = decode_hex_argument("App Attest challenge", &challenge_hex)?;
    if key_id.trim().is_empty() {
        return Err(ChioMobileError::AttestationRejected {
            message: "App Attest key_id is empty".to_string(),
        });
    }

    serde_json::to_string(&serde_json::json!({
        "schema": "chio.mobile.app-attest.challenge.v1",
        "platform": "app_attest",
        "key_id": key_id,
        "challenge_hex": hex::encode(&challenge),
        "challenge_sha256": hex::encode(chio_hash(&challenge)),
        "verifier": "chio-custody-hw::attestation::verify_app_attest",
        "status": "requires_platform_evidence"
    }))
    .map_err(|error| ChioMobileError::Internal {
        message: format!("serialize App Attest challenge envelope: {error}"),
    })
}

/// Verify App Attest platform evidence against the issued challenge.
pub fn verify_app_attest_evidence(
    key_id: String,
    challenge_hex: String,
    app_id: String,
    attestation_cbor_hex: String,
    previous_counter: i64,
) -> Result<String, ChioMobileError> {
    let challenge = decode_hex_argument("App Attest challenge", &challenge_hex)?;
    let attestation_cbor =
        decode_hex_argument("App Attest attestation object", &attestation_cbor_hex)?;
    let previous_counter = if previous_counter < 0 {
        None
    } else {
        let counter = u32::try_from(previous_counter).map_err(|error| {
            ChioMobileError::AttestationRejected {
                message: format!("App Attest previous_counter: {error}"),
            }
        })?;
        Some(counter)
    };
    let verified = verify_app_attest(AppAttestVerificationInput {
        attestation_cbor: &attestation_cbor,
        key_id: &key_id,
        challenge: &challenge,
        app_id: &app_id,
        previous_counter,
        production: true,
        allow_development_fixture: false,
    })
    .map_err(map_attestation_error)?;

    serde_json::to_string(&serde_json::json!({
        "schema": "chio.mobile.attestation-evidence.v1",
        "platform": "app_attest",
        "key_id": verified.key_id,
        "app_id": verified.app_id,
        "counter": verified.counter,
        "challenge_hash": verified.challenge_hash_hex,
        "app_id_hash": verified.app_id_hash_hex,
        "credential_public_key_sha256": verified.credential_public_key_sha256_hex,
        "apple_root_sha256": verified.root_fingerprint_sha256_hex
    }))
    .map_err(|error| ChioMobileError::Internal {
        message: format!("serialize App Attest evidence envelope: {error}"),
    })
}

/// Produce a Play Integrity challenge envelope bound to `nonce_hex`.
///
/// The Android host app still calls the Play Integrity API to produce the
/// JWS. This entry point returns the nonce envelope that the JWS must bind
/// to before `verify_play_integrity_evidence` accepts it.
pub fn attest_play_integrity(nonce_hex: String) -> Result<String, ChioMobileError> {
    let nonce = decode_hex_argument("Play Integrity nonce", &nonce_hex)?;
    serde_json::to_string(&serde_json::json!({
        "schema": "chio.mobile.play-integrity.challenge.v1",
        "platform": "play_integrity",
        "nonce_hex": hex::encode(&nonce),
        "nonce_sha256": hex::encode(chio_hash(&nonce)),
        "verifier": "chio-custody-hw::attestation::verify_play_integrity",
        "status": "requires_platform_evidence"
    }))
    .map_err(|error| ChioMobileError::Internal {
        message: format!("serialize Play Integrity challenge envelope: {error}"),
    })
}

/// Verify a Play Integrity JWS against an issuer nonce and JWKS.
pub fn verify_play_integrity_evidence(
    token: String,
    expected_nonce: String,
    expected_package_name: String,
    expected_audience: String,
    jwks_json: String,
) -> Result<String, ChioMobileError> {
    let verified = verify_play_integrity(PlayIntegrityVerificationInput {
        token: &token,
        expected_nonce: &expected_nonce,
        expected_package_name: &expected_package_name,
        expected_audience: &expected_audience,
        jwks_json: &jwks_json,
        allow_caller_supplied_jwks: false,
    })
    .map_err(map_attestation_error)?;

    serde_json::to_string(&serde_json::json!({
        "schema": "chio.mobile.attestation-evidence.v1",
        "platform": "play_integrity",
        "package_name": verified.package_name,
        "nonce": verified.nonce,
        "app_recognition_verdict": verified.app_recognition_verdict,
        "device_recognition_verdict": verified.device_recognition_verdict
    }))
    .map_err(|error| ChioMobileError::Internal {
        message: format!("serialize Play Integrity evidence envelope: {error}"),
    })
}

/// Shape-check a mobile receipt against App Attest or Play Integrity evidence.
///
/// This does not authorize a capability or prove device integrity. It returns
/// an explicit non-authoritative status until full receipt-chain verification
/// is wired to trusted issuer pins and challenge binding.
pub fn inspect_mobile_receipt_envelopes(
    receipt_json: String,
    evidence_json: String,
) -> Result<String, ChioMobileError> {
    let verified = parse_mobile_receipt_envelopes(&receipt_json, &evidence_json)
        .map_err(map_attestation_error)?;
    serde_json::to_string(&serde_json::json!({
        "schema": "chio.mobile.receipt-inspection.v1",
        "status": "shape_only",
        "receipt_kind": "trace_observation",
        "boundary_class": "detect_only",
        "result": "observed",
        "authoritative": false,
        "authorized": false,
        "receipt_schema": verified.receipt_schema,
        "evidence_schema": verified.evidence_schema,
        "platform": verified.platform
    }))
    .map_err(|error| ChioMobileError::Internal {
        message: format!("serialize mobile receipt verification: {error}"),
    })
}

// ---------------------------------------------------------------------------
// UniFFI scaffolding inclusion.
// ---------------------------------------------------------------------------
//
// This macro pulls in the `extern "C"` shim that `build.rs` writes
// into `$OUT_DIR`. The file name matches the UDL stem; UniFFI looks
// up the scaffolding by that key. Must live at the crate root so the
// generated symbols are visible to the linker.
uniffi::include_scaffolding!("chio_kernel_mobile");
