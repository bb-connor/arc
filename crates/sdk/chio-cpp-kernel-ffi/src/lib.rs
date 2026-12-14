//! Offline C ABI for a host-owned kernel with pinned issuers and replay state.
//! All request and result strings carry UTF-8. Receipt seeds are mutable bytes.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]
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

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::{Arc, Mutex};

use chio_core_types::canonical::{JsonObject, UntrustedJsonText};
use chio_core_types::capability::{
    attenuation::ScopeHash, features::CapabilityNegotiation, scope::ToolGrant,
    token::CapabilityToken,
};
use chio_core_types::receipt::body::ChioReceiptBody;
use chio_core_types::{AuthorityRole, DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleSigner};
use chio_kernel_core::clock::SystemClock;
use chio_kernel_core::portable_config::{KernelConfigJson, PortableConfigError};
use chio_kernel_core::subject_proof::{
    verify_subject_proof, PortableNonceStore, ProofRequest, SubjectProofError, SubjectProofPolicy,
};
use chio_kernel_core::{
    evaluate_full_with_root, sign_receipt as core_sign_receipt,
    sign_receipt_relaying_trusted_body as core_relay_trusted_body, verify_capability,
    verify_capability_full_with_root, BudgetRegistry, BudgetSplitError, CapabilityError,
    CapabilityFeatureContext, Clock, EvaluateInput, InMemoryBudgetRegistry, KernelCoreError,
    NoopBudgetRegistry, PortableToolCallRequest, ReceiptSigner, ReceiptSigningError, Verdict,
    VerifiedCapability,
};
use chio_security_types::replay_store::{ReplayStoreError, ReplayStoreLease};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

mod evaluate_input;

const MAX_JSON_INPUT_BYTES: usize = 1024 * 1024;

/// C ABI version of this kernel FFI surface. Clients gate on
/// `chio_kernel_ffi_abi_version()` before calling any other symbol.
pub const CHIO_CPP_KERNEL_FFI_ABI_VERSION: u32 = 2;

pub const CHIO_KERNEL_FFI_STATUS_OK: i32 = 0;
pub const CHIO_KERNEL_FFI_STATUS_ERROR: i32 = 1;
pub const CHIO_KERNEL_FFI_STATUS_PANIC: i32 = 2;
pub const CHIO_KERNEL_FFI_STATUS_NULL_ARGUMENT: i32 = 3;

pub const CHIO_KERNEL_FFI_ERROR_NONE: i32 = 0;
pub const CHIO_KERNEL_FFI_ERROR_INVALID_JSON: i32 = 1;
pub const CHIO_KERNEL_FFI_ERROR_INVALID_HEX: i32 = 2;
pub const CHIO_KERNEL_FFI_ERROR_INVALID_CAPABILITY: i32 = 3;
// Code 4 is permanently retired.
pub const CHIO_KERNEL_FFI_ERROR_SIGNER_KEY_MISMATCH: i32 = 5;
pub const CHIO_KERNEL_FFI_ERROR_SIGNING_FAILED: i32 = 6;
pub const CHIO_KERNEL_FFI_ERROR_INVALID_KEY: i32 = 7;
pub const CHIO_KERNEL_FFI_ERROR_SUBJECT_PROOF_REFUSED: i32 = 8;
pub const CHIO_KERNEL_FFI_ERROR_PROOF_STORE_UNAVAILABLE: i32 = 9;
pub const CHIO_KERNEL_FFI_ERROR_INVALID_CONFIG: i32 = 10;
pub const CHIO_KERNEL_FFI_ERROR_WEAK_ENTROPY: i32 = 11;
pub const CHIO_KERNEL_FFI_ERROR_INVALID_SEED: i32 = 12;
pub const CHIO_KERNEL_FFI_ERROR_INTERNAL: i32 = 255;

#[repr(C)]
pub struct ChioKernelFfiBuffer {
    pub ptr: *mut u8,
    pub len: usize,
}

#[repr(C)]
pub struct ChioKernelFfiResult {
    pub status: i32,
    pub error_code: i32,
    pub data: ChioKernelFfiBuffer,
}

impl ChioKernelFfiBuffer {
    fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
        }
    }

    fn from_string(value: String) -> Self {
        let bytes = value.into_bytes();
        if bytes.is_empty() {
            return Self::empty();
        }
        let boxed = bytes.into_boxed_slice();
        let len = boxed.len();
        let ptr = Box::into_raw(boxed).cast::<u8>();
        Self { ptr, len }
    }
}

#[derive(Debug)]
enum KernelFfiError {
    NullArgument(&'static str),
    InvalidJson(String),
    InvalidHex(String),
    InvalidCapability(String),
    SignerKeyMismatch,
    SigningFailed(String),
    InvalidKey,
    SubjectProofRefused(String),
    ProofStoreUnavailable,
    InvalidConfig(String),
    WeakEntropy,
    InvalidSeed,
    Internal(String),
}

impl KernelFfiError {
    fn into_result(self) -> ChioKernelFfiResult {
        let (code, message) = match self {
            Self::NullArgument(name) => {
                return err_string(
                    CHIO_KERNEL_FFI_STATUS_NULL_ARGUMENT,
                    CHIO_KERNEL_FFI_ERROR_INTERNAL,
                    format!("{name} must not be null"),
                )
            }
            Self::InvalidJson(message) => (CHIO_KERNEL_FFI_ERROR_INVALID_JSON, message),
            Self::InvalidHex(message) => (CHIO_KERNEL_FFI_ERROR_INVALID_HEX, message),
            Self::InvalidCapability(message) => (CHIO_KERNEL_FFI_ERROR_INVALID_CAPABILITY, message),
            Self::SignerKeyMismatch => (
                CHIO_KERNEL_FFI_ERROR_SIGNER_KEY_MISMATCH,
                "receipt signer does not match the signing key".into(),
            ),
            Self::SigningFailed(message) => (CHIO_KERNEL_FFI_ERROR_SIGNING_FAILED, message),
            Self::InvalidKey => (CHIO_KERNEL_FFI_ERROR_INVALID_KEY, "invalid_key".into()),
            Self::SubjectProofRefused(message) => {
                (CHIO_KERNEL_FFI_ERROR_SUBJECT_PROOF_REFUSED, message)
            }
            Self::ProofStoreUnavailable => (
                CHIO_KERNEL_FFI_ERROR_PROOF_STORE_UNAVAILABLE,
                "proof_store_unavailable".into(),
            ),
            Self::InvalidConfig(message) => (CHIO_KERNEL_FFI_ERROR_INVALID_CONFIG, message),
            Self::WeakEntropy => (CHIO_KERNEL_FFI_ERROR_WEAK_ENTROPY, "weak_entropy".into()),
            Self::InvalidSeed => (CHIO_KERNEL_FFI_ERROR_INVALID_SEED, "invalid_seed".into()),
            Self::Internal(message) => (CHIO_KERNEL_FFI_ERROR_INTERNAL, message),
        };
        err_string(CHIO_KERNEL_FFI_STATUS_ERROR, code, message)
    }

    fn invalid_json(context: &str, error: impl std::fmt::Display) -> Self {
        Self::InvalidJson(format!("{context}: {error}"))
    }

    fn invalid_hex(context: &str, error: impl std::fmt::Display) -> Self {
        Self::InvalidHex(format!("{context}: {error}"))
    }

    fn internal(context: &str, error: impl std::fmt::Display) -> Self {
        Self::Internal(format!("{context}: {error}"))
    }
}

impl From<PortableConfigError> for KernelFfiError {
    fn from(error: PortableConfigError) -> Self {
        match error {
            PortableConfigError::InvalidKey => Self::InvalidKey,
            PortableConfigError::Clock => Self::Internal(error.to_string()),
            _ => Self::InvalidConfig(error.to_string()),
        }
    }
}

impl From<SubjectProofError> for KernelFfiError {
    fn from(error: SubjectProofError) -> Self {
        match error {
            SubjectProofError::StoreFull => Self::ProofStoreUnavailable,
            _ => Self::SubjectProofRefused(format!("subject_proof_refused: {error:?}")),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluateRequestEnvelope {
    capability: CapabilityToken,
    request: JsonObject<EvaluateRequestBody>,
    subject_key: Option<String>,
    caller_proof: Option<String>,
    peer_capabilities: Option<JsonObject<CapabilityNegotiation>>,
    direct_root_capability: Option<CapabilityToken>,
    #[serde(default)]
    capability_trust_roots: BTreeMap<String, ScopeHash>,
    #[serde(default)]
    parent_budget_snapshots: Vec<JsonObject<ParentBudgetSnapshot>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyCapabilityRequestEnvelope {
    token: CapabilityToken,
    peer_capabilities: Option<JsonObject<CapabilityNegotiation>>,
    direct_root_capability: Option<CapabilityToken>,
    #[serde(default)]
    capability_trust_roots: BTreeMap<String, ScopeHash>,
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

#[derive(Debug, Serialize)]
struct VerifiedCapabilityResponse {
    id: String,
    subject_key_id: String,
    issuer_key_id: String,
    scope_json: String,
    issued_at: u64,
    expires_at: u64,
    evaluated_at: u64,
}

fn ok_string(value: String) -> ChioKernelFfiResult {
    ChioKernelFfiResult {
        status: CHIO_KERNEL_FFI_STATUS_OK,
        error_code: CHIO_KERNEL_FFI_ERROR_NONE,
        data: ChioKernelFfiBuffer::from_string(value),
    }
}

fn err_string(status: i32, error_code: i32, message: String) -> ChioKernelFfiResult {
    ChioKernelFfiResult {
        status,
        error_code,
        data: ChioKernelFfiBuffer::from_string(message),
    }
}

fn run_ffi(f: impl FnOnce() -> Result<String, KernelFfiError>) -> ChioKernelFfiResult {
    match catch_unwind(AssertUnwindSafe(|| match f() {
        Ok(value) => ok_string(value),
        Err(error) => error.into_result(),
    })) {
        Ok(result) => result,
        Err(payload) => {
            // A custom payload's destructor may itself panic. Never run a
            // second such destructor on the way out to C.
            if let Err(second) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                std::mem::forget(second);
            }
            err_string(
                CHIO_KERNEL_FFI_STATUS_PANIC,
                CHIO_KERNEL_FFI_ERROR_INTERNAL,
                "panic while executing Chio kernel FFI helper".into(),
            )
        }
    }
}

/// # Safety
/// Each non-null pointer must reference a NUL-terminated string that remains
/// readable and unmodified throughout the returned borrow.
unsafe fn read_c_str<'a>(
    ptr: *const c_char,
    name: &'static str,
) -> Result<&'a str, KernelFfiError> {
    if ptr.is_null() {
        return Err(KernelFfiError::NullArgument(name));
    }
    // SAFETY: the host keeps this string valid for this call.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| KernelFfiError::InvalidJson(format!("{name} must be valid UTF-8")))
}

fn serialize<T: Serialize>(value: &T) -> Result<String, KernelFfiError> {
    serde_json::to_string(value).map_err(|error| KernelFfiError::internal("serialize JSON", error))
}

fn validate_capability_trust_roots(
    roots: &BTreeMap<String, ScopeHash>,
) -> Result<(), KernelFfiError> {
    for (issuer, scope_hash) in roots {
        KeyId::from_hex(issuer)
            .map_err(|error| KernelFfiError::invalid_hex("capability trust root issuer", error))?;
        validate_trust_root_scope_hash("capability_trust_roots[].scope_hash", scope_hash)?;
    }
    Ok(())
}

fn validate_trust_root_scope_hash(field: &str, value: &str) -> Result<(), KernelFfiError> {
    if value.trim().is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(KernelFfiError::InvalidCapability(format!(
            "{field} must be non-empty, unpadded, and control-free"
        )));
    }
    Ok(())
}

fn seed_budget_registry(
    budgets: &mut InMemoryBudgetRegistry,
    snapshots: &[JsonObject<ParentBudgetSnapshot>],
) -> Result<(), KernelFfiError> {
    for JsonObject(snapshot) in snapshots {
        validate_budget_token_id(
            "parent_budget_snapshots[].parent_token_id",
            &snapshot.parent_token_id,
        )?;
        budgets
            .register_parent(snapshot.parent_token_id.clone(), snapshot.parent_share_bps)
            .map_err(|error| budget_seed_error("parent budget snapshot", &error))?;
        for JsonObject(child) in &snapshot.admitted_children {
            validate_budget_token_id(
                "parent_budget_snapshots[].admitted_children[].child_token_id",
                &child.child_token_id,
            )?;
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

fn validate_budget_token_id(field: &str, value: &str) -> Result<(), KernelFfiError> {
    if value.trim().is_empty() || value.trim() != value {
        return Err(KernelFfiError::InvalidCapability(format!(
            "{field} must be non-empty and unpadded"
        )));
    }
    Ok(())
}

fn budget_seed_error(context: &str, error: &BudgetSplitError) -> KernelFfiError {
    KernelFfiError::InvalidCapability(format!("{context}: {error}"))
}

fn capability_error(error: CapabilityError) -> KernelFfiError {
    match error {
        CapabilityError::UntrustedIssuer => KernelFfiError::InvalidCapability(
            "capability issuer is not in the trusted authority set".to_string(),
        ),
        CapabilityError::InvalidSignature => {
            KernelFfiError::InvalidCapability("capability signature failed to verify".to_string())
        }
        CapabilityError::NotYetValid => {
            KernelFfiError::InvalidCapability("capability is not yet valid".to_string())
        }
        CapabilityError::Expired => {
            KernelFfiError::InvalidCapability("capability has expired".to_string())
        }
        CapabilityError::AttenuationViolation(message) => KernelFfiError::InvalidCapability(
            format!("capability rejected by chain binding: {message}"),
        ),
        CapabilityError::BudgetSplitRejected(err) => KernelFfiError::InvalidCapability(format!(
            "capability rejected by sibling-sum budget split: {err}"
        )),
        CapabilityError::Internal(message) => {
            KernelFfiError::Internal(format!("capability verification failed: {message}"))
        }
    }
}

fn verified_response(verified: &VerifiedCapability) -> Result<String, KernelFfiError> {
    serialize(&VerifiedCapabilityResponse {
        id: verified.id().to_owned(),
        subject_key_id: verified.subject().to_hex(),
        issuer_key_id: verified.issuer().to_hex(),
        scope_json: serialize(verified.scope())?,
        issued_at: verified.issued_at(),
        expires_at: verified.expires_at(),
        evaluated_at: verified.evaluated_at(),
    })
}

fn requires_mediated_authorization(grant: Option<&ToolGrant>) -> bool {
    grant.is_none_or(|grant| {
        grant.dpop_required == Some(true)
            || grant.max_invocations.is_some()
            || grant.max_cost_per_invocation.is_some()
            || grant.max_total_cost.is_some()
    })
}

fn deny(reason: String, matched_grant_index: Option<usize>) -> Result<String, KernelFfiError> {
    serialize(&EvaluateResponse {
        verdict: "deny",
        reason: Some(reason),
        matched_grant_index,
    })
}

/// Opaque kernel instance. Use chio_kernel_new and chio_kernel_free.
pub struct ChioKernel {
    keys: DisjointRoleKeys,
    policy: SubjectProofPolicy,
    clock: Arc<dyn Clock>,
    nonces: Mutex<PortableNonceStore>,
    _lease: ReplayStoreLease,
}

impl ChioKernel {
    fn new(config_json: &str) -> Result<Self, KernelFfiError> {
        Self::from_config(
            KernelConfigJson::decode(config_json)?,
            Arc::new(SystemClock),
        )
    }

    #[cfg(test)]
    fn with_clock(config_json: &str, clock: Arc<dyn Clock>) -> Result<Self, KernelFfiError> {
        Self::from_config(KernelConfigJson::decode(config_json)?, clock)
    }

    fn from_config(
        config: KernelConfigJson,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, KernelFfiError> {
        let parts = config.into_parts(clock.as_ref())?;
        let lease = ReplayStoreLease::acquire(&parts.policy.authority().destination_store_uuid)
            .map_err(|error| match error {
                ReplayStoreError::InUse => {
                    KernelFfiError::InvalidConfig("replay_store_in_use".into())
                }
                ReplayStoreError::Unavailable => {
                    KernelFfiError::Internal("replay registry unavailable".into())
                }
            })?;
        Ok(Self {
            keys: parts.keys,
            policy: parts.policy,
            clock,
            nonces: Mutex::new(parts.nonces),
            _lease: lease,
        })
    }

    fn evaluate(
        &self,
        request_json: &str,
        nonces: &mut PortableNonceStore,
    ) -> Result<String, KernelFfiError> {
        let JsonObject(parsed) = evaluate_input::decode_evaluate_request::<
            JsonObject<EvaluateRequestEnvelope>,
        >(request_json, MAX_JSON_INPUT_BYTES)
        .map_err(|error| KernelFfiError::invalid_json("evaluate request", error))?;
        let JsonObject(request) = parsed.request;
        if request.has_unsupported_authorization_extensions() {
            return Err(KernelFfiError::InvalidCapability(
                "C++ portable evaluation cannot authenticate governed approvals or supplemental authorization".into(),
            ));
        }
        let (Some(proof), Some(key)) = (parsed.caller_proof, parsed.subject_key) else {
            return Err(KernelFfiError::SubjectProofRefused(
                "subject_proof_required".into(),
            ));
        };
        let subject_key = PublicKey::from_text(&key).map_err(|_| KernelFfiError::InvalidKey)?;
        validate_capability_trust_roots(&parsed.capability_trust_roots)?;
        let peer = parsed
            .peer_capabilities
            .map(|peer| peer.0)
            .unwrap_or_else(CapabilityNegotiation::t1_default);
        let direct_root = parsed.direct_root_capability.as_ref();
        let resolver =
            |issuer: &KeyId| parsed.capability_trust_roots.get(&issuer.to_hex()).cloned();
        let clock = self.clock.as_ref();

        // Authenticate negotiated features and chain binding before consuming a
        // proof. Only the final evaluation admits the child into the budget.
        let verified = match verify_capability_full_with_root(
            &parsed.capability,
            &self.keys,
            clock,
            CapabilityFeatureContext {
                peer: &peer,
                direct_root,
            },
            &resolver,
            &mut NoopBudgetRegistry,
        ) {
            Ok(verified) => verified,
            Err(error) => {
                return deny(
                    KernelCoreError::InvalidCapability(error).deny_reason(),
                    None,
                )
            }
        };
        let mut budgets = InMemoryBudgetRegistry::new();
        seed_budget_registry(&mut budgets, &parsed.parent_budget_snapshots)?;
        let proven = verify_subject_proof(
            &proof,
            &subject_key,
            &verified,
            &ProofRequest {
                server_id: &request.server_id,
                tool_name: &request.tool_name,
                arguments: &request.arguments,
            },
            &self.policy,
            clock,
            nonces,
        )?;
        let request = PortableToolCallRequest {
            request_id: request.request_id,
            tool_name: request.tool_name,
            server_id: request.server_id,
            agent_id: proven.subject().to_hex(),
            arguments: request.arguments,
        };
        let evaluation = evaluate_full_with_root(
            EvaluateInput {
                request: &request,
                capability: &parsed.capability,
                keys: &self.keys,
                clock,
                guards: &[],
                session_filesystem_roots: None,
            },
            &peer,
            direct_root,
            &resolver,
            &mut budgets,
        );
        let index = evaluation.matched_grant_index;
        if evaluation.verified.as_ref().is_some_and(|checked| {
            checked.subject() != proven.subject()
                || checked.id() != proven.capability_id()
                || !checked.same_verified_body(&verified)
        }) {
            return deny(
                "subject proof does not match the evaluated capability".into(),
                None,
            );
        }
        let matched = evaluation
            .verified
            .as_ref()
            .zip(index)
            .and_then(|(checked, index)| checked.scope().grants.get(index));
        match evaluation.verdict {
            Verdict::Allow if requires_mediated_authorization(matched) => deny(
                "grant requires mediated authorization unavailable to the offline C++ gate".into(),
                index,
            ),
            Verdict::Allow => serialize(&EvaluateResponse {
                verdict: "allow",
                reason: None,
                matched_grant_index: index,
            }),
            Verdict::Deny => serialize(&EvaluateResponse {
                verdict: "deny",
                reason: evaluation.reason,
                matched_grant_index: index,
            }),
            Verdict::PendingApproval => deny(
                "offline C++ gate cannot approve a pending call".into(),
                index,
            ),
        }
    }

    // Signature and validity inspection only. This does not admit a call.
    fn verify_capability(&self, token_json: &str) -> Result<String, KernelFfiError> {
        let token: CapabilityToken =
            UntrustedJsonText::from_wire(token_json.as_bytes(), MAX_JSON_INPUT_BYTES)
                .and_then(|text| text.decode_signed())
                .map_err(|error| KernelFfiError::invalid_json("capability token", error))?;
        let verified =
            verify_capability(&token, &self.keys, self.clock.as_ref()).map_err(capability_error)?;
        verified_response(&verified)
    }

    fn verify_capability_with_context(&self, request_json: &str) -> Result<String, KernelFfiError> {
        let JsonObject(parsed) =
            UntrustedJsonText::from_wire(request_json.as_bytes(), MAX_JSON_INPUT_BYTES)
                .and_then(|text| {
                    text.decode_signed::<JsonObject<VerifyCapabilityRequestEnvelope>>()
                })
                .map_err(|error| {
                    KernelFfiError::invalid_json("verify capability request", error)
                })?;
        validate_capability_trust_roots(&parsed.capability_trust_roots)?;
        let peer = parsed
            .peer_capabilities
            .map(|peer| peer.0)
            .unwrap_or_else(CapabilityNegotiation::t1_default);
        let resolver =
            |issuer: &KeyId| parsed.capability_trust_roots.get(&issuer.to_hex()).cloned();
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
            &resolver,
            &mut budgets,
        )
        .map_err(capability_error)?;
        verified_response(&verified)
    }
}

fn map_signing_error(error: ReceiptSigningError) -> KernelFfiError {
    match error {
        ReceiptSigningError::RoleMismatch { .. } =>
            KernelFfiError::Internal("invalid receipt signer role".into()),
        ReceiptSigningError::SignerKeyMismatch => KernelFfiError::SignerKeyMismatch,
        ReceiptSigningError::AdmissionMismatch =>
            KernelFfiError::SigningFailed("AdmissionMismatch: receipt subject requires verified admission".into()),
        ReceiptSigningError::ContentHashMismatch { recomputed, claimed } =>
            KernelFfiError::SigningFailed(format!(
                "receipt content_hash mismatch: body claimed {claimed} but signer recomputed {recomputed} over the canonical content (WYSIWYS refused)"
            )),
        ReceiptSigningError::SigningFailed(_) => KernelFfiError::SigningFailed("receipt signing failed".into()),
    }
}

fn receipt_body(body_json: &str) -> Result<ChioReceiptBody, KernelFfiError> {
    let body: ChioReceiptBody =
        UntrustedJsonText::from_wire(body_json.as_bytes(), MAX_JSON_INPUT_BYTES)
            .and_then(|text| text.decode_signed())
            .map_err(|error| KernelFfiError::invalid_json("receipt body", error))?;
    if body.subject.is_some() {
        return Err(map_signing_error(ReceiptSigningError::AdmissionMismatch));
    }
    Ok(body)
}

fn sign_receipt_json_str(
    body_json: &str,
    canonical_content_hex: &str,
    signer: &ReceiptSigner<'_>,
) -> Result<String, KernelFfiError> {
    let body = receipt_body(body_json)?;
    let canonical_content = hex::decode(
        canonical_content_hex
            .strip_prefix("0x")
            .unwrap_or(canonical_content_hex),
    )
    .map_err(|error| KernelFfiError::invalid_hex("canonical content", error))?;
    let signed = core_sign_receipt(body, signer, &canonical_content).map_err(map_signing_error)?;
    serialize(&signed)
}

fn sign_receipt_relaying_trusted_body_json_str(
    body_json: &str,
    signer: &ReceiptSigner<'_>,
) -> Result<String, KernelFfiError> {
    let signed =
        core_relay_trusted_body(receipt_body(body_json)?, signer).map_err(map_signing_error)?;
    serialize(&signed)
}

struct SeedBuffer<'a>(&'a mut [u8]);

impl Drop for SeedBuffer<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// # Safety
/// Every non-null seed must name an exclusive, writable allocation of len
/// initialized bytes, disjoint from any other input, within Rust slice limits.
unsafe fn with_seed(
    seed: *mut u8,
    len: usize,
    action: impl FnOnce(&ReceiptSigner<'_>) -> Result<String, KernelFfiError>,
) -> Result<String, KernelFfiError> {
    if seed.is_null() {
        return Err(KernelFfiError::NullArgument("signing_seed"));
    }
    if isize::try_from(len).is_err() {
        return Err(KernelFfiError::InvalidSeed);
    }
    // SAFETY: the C caller grants exclusive access for the duration of this call.
    let input = SeedBuffer(unsafe { std::slice::from_raw_parts_mut(seed, len) });
    if len != 32 {
        return Err(KernelFfiError::InvalidSeed);
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(input.0);
    drop(input);
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(KernelFfiError::WeakEntropy);
    }
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::from_seed(&bytes)));
    drop(bytes);
    let signer = ReceiptSigner::new(&signer).map_err(map_signing_error)?;
    action(&signer)
}

/// Serialize access to the proof store, including verification-only calls.
/// A panic during any operation poisons the handle, which must then be freed.
///
/// # Safety
/// A non-null pointer must name a live kernel until this call finishes.
unsafe fn with_kernel(
    kernel: *const ChioKernel,
    action: impl FnOnce(&ChioKernel, &mut PortableNonceStore) -> Result<String, KernelFfiError>,
) -> Result<String, KernelFfiError> {
    // SAFETY: callers pass a null or live handle, never racing its destruction.
    let kernel = unsafe { kernel.as_ref() }.ok_or(KernelFfiError::NullArgument("kernel"))?;
    let mut nonces = kernel
        .nonces
        .lock()
        .map_err(|_| KernelFfiError::Internal("kernel_unavailable".into()))?;
    action(kernel, &mut nonces)
}

/// Check this value before using any other symbol.
#[no_mangle]
pub extern "C" fn chio_kernel_ffi_abi_version() -> u32 {
    CHIO_CPP_KERNEL_FFI_ABI_VERSION
}

#[no_mangle]
pub extern "C" fn chio_kernel_build_info() -> ChioKernelFfiResult {
    run_ffi(|| {
        #[derive(Serialize)]
        struct BuildInfo<'a> {
            crate_name: &'a str,
            crate_version: &'a str,
            abi_version: u32,
            target: String,
            features: Vec<&'a str>,
        }
        serialize(&BuildInfo {
            crate_name: env!("CARGO_PKG_NAME"),
            crate_version: env!("CARGO_PKG_VERSION"),
            abi_version: CHIO_CPP_KERNEL_FFI_ABI_VERSION,
            target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            features: Vec::new(),
        })
    })
}

/// Release the data buffer of any result, including an error. Empty is a no-op.
///
/// # Safety
/// Return the original pointer and length exactly once after the last use.
#[no_mangle]
pub unsafe extern "C" fn chio_kernel_buffer_free(buffer: ChioKernelFfiBuffer) {
    if buffer.ptr.is_null() || buffer.len == 0 {
        return;
    }
    // SAFETY: this restores the boxed byte slice transferred by from_string.
    unsafe {
        drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
            buffer.ptr, buffer.len,
        )));
    }
}

/// Reserve a replay store and construct a kernel. The output is written only
/// on success. The host must use a fresh replay authority for each deployment.
///
/// # Safety
/// Non-null config_json must be a readable NUL-terminated C string. UTF-8 is checked here.
/// Non-null out_kernel must be writable, aligned and disjoint from the input.
#[no_mangle]
pub unsafe extern "C" fn chio_kernel_new(
    config_json: *const c_char,
    out_kernel: *mut *mut ChioKernel,
) -> ChioKernelFfiResult {
    run_ffi(|| {
        if out_kernel.is_null() {
            return Err(KernelFfiError::NullArgument("out_kernel"));
        }
        // SAFETY: config_json remains readable during decoding.
        let config = unsafe { read_c_str(config_json, "config_json") }?;
        let handle = Box::new(ChioKernel::new(config)?);
        // SAFETY: out_kernel names exclusive writable pointer storage.
        unsafe { out_kernel.write(Box::into_raw(handle)) };
        Ok(String::new())
    })
}

/// Release a kernel and its replay reservation. NULL is a no-op.
///
/// # Safety
/// Free a live handle from chio_kernel_new exactly once, after all users
/// have finished. Concurrent or subsequent calls with that handle are invalid.
#[no_mangle]
pub unsafe extern "C" fn chio_kernel_free(kernel: *mut ChioKernel) {
    let result = run_ffi(|| {
        if !kernel.is_null() {
            // SAFETY: the caller transfers the original box back exactly once.
            drop(unsafe { Box::from_raw(kernel) });
        }
        Ok(String::new())
    });
    // SAFETY: this void export consumes any diagnostic buffer locally.
    unsafe { chio_kernel_buffer_free(result.data) };
}

/// Evaluate a proof-bound invocation. The host supplies authenticated scope roots and budget snapshots.
///
/// # Safety
/// Non-null kernel must remain live for this call. Non-null request_json
/// must name a readable NUL-terminated C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn chio_kernel_evaluate_json(
    kernel: *const ChioKernel,
    request_json: *const c_char,
) -> ChioKernelFfiResult {
    run_ffi(|| {
        let read = |kernel: &ChioKernel, nonces: &mut PortableNonceStore| {
            // SAFETY: the host keeps the NUL-terminated input live for this call.
            let text = unsafe { read_c_str(request_json, "request_json") }?;
            kernel.evaluate(text, nonces)
        };
        // SAFETY: the host keeps the handle live until the operation returns.
        unsafe { with_kernel(kernel, read) }
    })
}

/// Inspect capability signature and time bounds without authorizing an invocation.
///
/// # Safety
/// Non-null kernel must remain live for this call. Non-null token_json
/// must name a readable NUL-terminated C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn chio_kernel_verify_capability_json(
    kernel: *const ChioKernel,
    token_json: *const c_char,
) -> ChioKernelFfiResult {
    run_ffi(|| {
        let read = |kernel: &ChioKernel, _: &mut PortableNonceStore| {
            // SAFETY: the host keeps the NUL-terminated input live for this call.
            let text = unsafe { read_c_str(token_json, "token_json") }?;
            kernel.verify_capability(text)
        };
        // SAFETY: the host keeps the handle live until the operation returns.
        unsafe { with_kernel(kernel, read) }
    })
}

/// Verify a capability with negotiated features, scope roots and parent budgets.
///
/// # Safety
/// Non-null kernel must remain live for this call. Non-null request_json
/// must name a readable NUL-terminated C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn chio_kernel_verify_capability_with_context_json(
    kernel: *const ChioKernel,
    request_json: *const c_char,
) -> ChioKernelFfiResult {
    run_ffi(|| {
        let read = |kernel: &ChioKernel, _: &mut PortableNonceStore| {
            // SAFETY: the host keeps the NUL-terminated input live for this call.
            let text = unsafe { read_c_str(request_json, "request_json") }?;
            kernel.verify_capability_with_context(text)
        };
        // SAFETY: the host keeps the handle live until the operation returns.
        unsafe { with_kernel(kernel, read) }
    })
}

/// Recompute content_hash over the exact hex-encoded content before signing.
/// The entire non-null signing_seed buffer is zeroed on every return, including
/// an invalid length, a null string argument or an error.
///
/// # Safety
/// Non-null strings must be readable and NUL-terminated. A non-null seed must
/// be an exclusive writable range of signing_seed_len initialized bytes within
/// one allocation, no longer than PTRDIFF_MAX and disjoint from both strings.
#[no_mangle]
pub unsafe extern "C" fn chio_kernel_sign_receipt_json(
    body_json: *const c_char,
    canonical_content_hex: *const c_char,
    signing_seed: *mut u8,
    signing_seed_len: usize,
) -> ChioKernelFfiResult {
    run_ffi(|| {
        let sign = |signer: &ReceiptSigner<'_>| {
            // SAFETY: the body string stays live and does not alias the seed.
            let body = unsafe { read_c_str(body_json, "body_json") }?;
            // SAFETY: the preimage string stays live and does not alias the seed.
            let content = unsafe { read_c_str(canonical_content_hex, "canonical_content_hex") }?;
            sign_receipt_json_str(body, content, signer)
        };
        // SAFETY: the seed is an exclusive writable slice for this call.
        unsafe { with_seed(signing_seed, signing_seed_len, sign) }
    })
}

/// Relay an upstream-trusted receipt body without recomputing its content hash.
/// The entire non-null signing_seed buffer is zeroed on every return, including
/// an invalid length, a null body or an error.
///
/// # Safety
/// Non-null body_json must be readable and NUL-terminated. A non-null seed
/// must be an exclusive writable range of signing_seed_len initialized bytes
/// within one allocation, no longer than PTRDIFF_MAX and disjoint from the body.
#[no_mangle]
pub unsafe extern "C" fn chio_kernel_sign_receipt_relaying_trusted_body_json(
    body_json: *const c_char,
    signing_seed: *mut u8,
    signing_seed_len: usize,
) -> ChioKernelFfiResult {
    run_ffi(|| {
        let sign = |signer: &ReceiptSigner<'_>| {
            // SAFETY: the body string stays live and does not alias the seed.
            let body = unsafe { read_c_str(body_json, "body_json") }?;
            sign_receipt_relaying_trusted_body_json_str(body, signer)
        };
        // SAFETY: the seed is an exclusive writable slice for this call.
        unsafe { with_seed(signing_seed, signing_seed_len, sign) }
    })
}

#[cfg(test)]
mod tests;
