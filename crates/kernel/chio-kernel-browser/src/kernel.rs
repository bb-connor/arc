//! Instance-owned platform time, authority pins and bounded proof replay state.
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    sync::Arc,
};
use core::cell::RefCell;

use chio_core_types::{
    canonical::UntrustedJsonText,
    capability::{attenuation::ScopeHash, features::CapabilityNegotiation, token::CapabilityToken},
    crypto::{
        ensure_schema_role, AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver,
    },
    receipt::{
        body::{ChioReceipt, CHIO_RECEIPT_SCHEMA},
        decision::Decision,
    },
};
use chio_kernel_core::{
    evaluate_full_with_root,
    portable_config::{KernelConfigJson, PortableConfigError},
    subject_proof::{
        verify_subject_proof, PortableNonceStore, ProofRequest, SubjectProofError,
        SubjectProofPolicy,
    },
    verify_capability, verify_capability_full_with_root, BudgetRegistry, CapabilityError,
    CapabilityFeatureContext, Clock, EvaluateInput, EvaluationVerdict, InMemoryBudgetRegistry,
    KernelCoreError, NoopBudgetRegistry, Verdict,
};

use crate::wire::{
    BindingError, CapabilityVerificationJson, EvaluateRequestJson, EvaluationVerdictJson,
    ParentBudgetSnapshotJson, VerifyCapabilityRequestJson, VerifyReceiptResultJson,
};

fn unavailable() -> BindingError {
    BindingError::new("kernel_unavailable", "browser kernel state is unavailable")
}

#[cfg(not(target_arch = "wasm32"))]
use chio_security_types::replay_store::{ReplayStoreError, ReplayStoreLease};

#[cfg(not(target_arch = "wasm32"))]
fn reserve(id: &str) -> Result<ReplayStoreLease, BindingError> {
    ReplayStoreLease::acquire(id).map_err(|error| match error {
        ReplayStoreError::InUse => store_busy(),
        ReplayStoreError::Unavailable => unavailable(),
    })
}

fn store_busy() -> BindingError {
    BindingError::new("replay_store_in_use", "proof replay store already in use")
}

// A single-threaded browser module holds its own set. Host-native drivers
// above join the same registry as mobile and the C ABI.
#[cfg(target_arch = "wasm32")]
std::thread_local! {
    static STORES: RefCell<alloc::collections::BTreeSet<String>> =
        const { RefCell::new(alloc::collections::BTreeSet::new()) };
}

#[cfg(target_arch = "wasm32")]
struct ReplayStoreLease(String);

#[cfg(target_arch = "wasm32")]
fn reserve(id: &str) -> Result<ReplayStoreLease, BindingError> {
    STORES
        .try_with(|stores| {
            let mut stores = stores.try_borrow_mut().map_err(|_| unavailable())?;
            if !stores.insert(id.to_string()) {
                return Err(store_busy());
            }
            Ok(ReplayStoreLease(id.to_string()))
        })
        .map_err(|_| unavailable())?
}

#[cfg(target_arch = "wasm32")]
impl Drop for ReplayStoreLease {
    fn drop(&mut self) {
        let _ = STORES.try_with(|stores| {
            if let Ok(mut stores) = stores.try_borrow_mut() {
                stores.remove(&self.0);
            }
        });
    }
}

pub(crate) fn config_error(error: PortableConfigError) -> BindingError {
    let code = match error {
        PortableConfigError::InvalidKey => "invalid_key",
        PortableConfigError::Clock => "kernel_unavailable",
        _ => "invalid_config",
    };
    BindingError::new(code, error.to_string())
}

fn proof_error(error: SubjectProofError) -> BindingError {
    let code = if matches!(error, SubjectProofError::StoreFull) {
        "proof_store_unavailable"
    } else {
        "subject_proof_refused"
    };
    BindingError::new(code, format!("subject proof refused ({error:?})"))
}

fn verification_error(error: CapabilityError) -> BindingError {
    // Preserve the standalone verifier's diagnostics. Evaluation uses the
    // portable kernel's normal deny reasons instead.
    let message = match error {
        CapabilityError::UntrustedIssuer => "capability issuer is not in the trusted set".into(),
        CapabilityError::InvalidSignature => "capability signature did not verify".into(),
        CapabilityError::NotYetValid => {
            "capability is not yet valid (clock is before issued_at)".into()
        }
        CapabilityError::Expired => {
            "capability has expired (clock is at or after expires_at)".into()
        }
        CapabilityError::BudgetSplitRejected(reason) => {
            format!("capability rejected by sibling-sum budget split: {reason}")
        }
        other => KernelCoreError::InvalidCapability(other).deny_reason(),
    };
    BindingError::new("capability_verification_failed", message)
}

fn denied(reason: String) -> EvaluationVerdictJson {
    EvaluationVerdictJson::from_core(EvaluationVerdict {
        verdict: Verdict::Deny,
        reason: Some(reason),
        matched_grant_index: None,
        verified: None,
    })
}

fn budgets(snapshots: &[ParentBudgetSnapshotJson]) -> Result<InMemoryBudgetRegistry, BindingError> {
    let mut registry = InMemoryBudgetRegistry::new();
    for parent in snapshots {
        registry
            .register_parent(parent.parent_token_id.clone(), parent.parent_share_bps)
            .map_err(|error| {
                BindingError::new(
                    "invalid_budget_snapshot",
                    format!("parent budget snapshot: {error}"),
                )
            })?;
        for child in &parent.admitted_children {
            registry
                .try_admit_child(
                    &parent.parent_token_id,
                    child.child_token_id.clone(),
                    child.share_bps,
                )
                .map_err(|error| {
                    BindingError::new(
                        "invalid_budget_snapshot",
                        format!("admitted child budget snapshot: {error}"),
                    )
                })?;
        }
    }
    Ok(registry)
}

fn roots(map: &BTreeMap<KeyId, ScopeHash>) -> impl Fn(&KeyId) -> Option<ScopeHash> + '_ {
    move |issuer: &KeyId| map.get(issuer).cloned()
}

/// Trusted host configuration and proof store for one browser kernel.
pub struct PortableKernelCore {
    keys: DisjointRoleKeys,
    has_receipt_signers: bool,
    policy: SubjectProofPolicy,
    nonces: RefCell<PortableNonceStore>,
    clock: Arc<dyn Clock>,
    _lease: ReplayStoreLease,
}

impl PortableKernelCore {
    /// Reserve the configured replay store for this kernel's lifetime.
    pub fn new(config: KernelConfigJson) -> Result<Self, BindingError> {
        #[cfg(target_arch = "wasm32")]
        let clock = crate::BrowserClock::new();
        #[cfg(not(target_arch = "wasm32"))]
        let clock = chio_security_types::clock::SystemClock;
        Self::build(config, Arc::new(clock))
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn with_clock(
        config: KernelConfigJson,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, BindingError> {
        Self::build(config, clock)
    }

    fn build(config: KernelConfigJson, clock: Arc<dyn Clock>) -> Result<Self, BindingError> {
        let parts = config.into_parts(clock.as_ref()).map_err(config_error)?;
        let lease = reserve(&parts.policy.authority().destination_store_uuid)?;
        Ok(Self {
            keys: parts.keys,
            policy: parts.policy,
            has_receipt_signers: parts.has_receipt_signers,
            nonces: RefCell::new(parts.nonces),
            clock,
            _lease: lease,
        })
    }

    /// Check issuer, negotiated roots and proof, then evaluate against the
    /// original request. Browser capability success still needs mediation.
    pub fn evaluate(
        &self,
        input: EvaluateRequestJson,
    ) -> Result<EvaluationVerdictJson, BindingError> {
        if input.request.has_unsupported_authorization_extensions() {
            return Err(BindingError::new("unsupported_authorization_extension",
                "browser portable evaluation cannot authenticate governed approvals or supplemental authorization"));
        }
        let (Some(key), Some(proof)) = (input.subject_key, input.caller_proof) else {
            return Err(BindingError::new(
                "subject_proof_required",
                "both subject_key and caller_proof are required",
            ));
        };
        let subject = PublicKey::from_text(&key)
            .map_err(|_| BindingError::new("invalid_key", "invalid subject public key"))?;
        let peer = input
            .peer_capabilities
            .unwrap_or_else(CapabilityNegotiation::t1_default);
        let direct_root = input.direct_root_capability.as_ref();
        let resolver = roots(&input.capability_trust_roots);
        let clock = self.clock.as_ref();

        // Validate negotiated families and issuer scope before consuming a
        // nonce. Only the final evaluation may admit an actual child share.
        let verified = match verify_capability_full_with_root(
            &input.capability,
            &self.keys,
            clock,
            CapabilityFeatureContext {
                peer: &peer,
                direct_root,
            },
            &resolver,
            &mut NoopBudgetRegistry,
        ) {
            Ok(value) => value,
            Err(error) => {
                return Ok(denied(
                    KernelCoreError::InvalidCapability(error).deny_reason(),
                ))
            }
        };
        let mut registry = budgets(&input.parent_budget_snapshots)?;
        let proven = {
            let mut nonces = self.nonces.try_borrow_mut().map_err(|_| unavailable())?;
            verify_subject_proof(
                &proof,
                &subject,
                &verified,
                &ProofRequest {
                    server_id: &input.request.server_id,
                    tool_name: &input.request.tool_name,
                    arguments: &input.request.arguments,
                },
                &self.policy,
                clock,
                &mut nonces,
            )
            .map_err(proof_error)?
        };
        let request = input.request.into_proven_request(proven.subject());
        let verdict = evaluate_full_with_root(
            EvaluateInput {
                request: &request,
                capability: &input.capability,
                keys: &self.keys,
                clock,
                guards: &[],
                session_filesystem_roots: input.session_filesystem_roots.as_deref(),
            },
            &peer,
            direct_root,
            &resolver,
            &mut registry,
        );
        if verdict.verified.as_ref().is_some_and(|value| {
            !verified.same_verified_body(value)
                || value.id() != proven.capability_id()
                || value.subject() != proven.subject()
        }) {
            return Ok(denied("capability does not match subject proof".into()));
        }
        Ok(EvaluationVerdictJson::from_core(verdict))
    }

    /// Check the issuer, signature, ordinary delegation and validity window.
    /// Use the contextual method when checking independently pinned scope.
    pub fn verify_capability(
        &self,
        token: &CapabilityToken,
    ) -> Result<CapabilityVerificationJson, BindingError> {
        verify_capability(token, &self.keys, self.clock.as_ref())
            .map(Into::into)
            .map_err(verification_error)
    }

    /// Check issuer scope and negotiated family evidence with sibling budgets.
    pub fn verify_capability_with_context(
        &self,
        input: VerifyCapabilityRequestJson,
    ) -> Result<CapabilityVerificationJson, BindingError> {
        let peer = input
            .peer_capabilities
            .unwrap_or_else(CapabilityNegotiation::t1_default);
        let mut registry = budgets(&input.parent_budget_snapshots)?;
        verify_capability_full_with_root(
            &input.token,
            &self.keys,
            self.clock.as_ref(),
            CapabilityFeatureContext {
                peer: &peer,
                direct_root: input.direct_root_capability.as_ref(),
            },
            &roots(&input.capability_trust_roots),
            &mut registry,
        )
        .map(Into::into)
        .map_err(verification_error)
    }

    /// Verify original receipt bytes under the independently pinned Receipt role.
    pub fn verify_receipt(&self, envelope: &[u8]) -> Result<VerifyReceiptResultJson, BindingError> {
        if !self.has_receipt_signers {
            return Err(BindingError::new(
                "receipt_signers_unconfigured",
                "no receipt signers configured",
            ));
        }
        let receipt: ChioReceipt =
            UntrustedJsonText::from_wire(envelope, crate::MAX_JSON_INPUT_BYTES)
                .and_then(|text| text.decode_signed())
                .map_err(|error| {
                    BindingError::new(
                        "invalid_receipt_envelope",
                        format!("invalid receipt: {error}"),
                    )
                })?;
        ensure_schema_role(CHIO_RECEIPT_SCHEMA, AuthorityRole::Receipt)
            .map_err(|_| unavailable())?;
        let signer = self
            .keys
            .resolve(AuthorityRole::Receipt, &receipt.signer)
            .filter(|key| key.id() == receipt.signer)
            .ok_or_else(|| {
                BindingError::new("receipt_signer_untrusted", "receipt signer is not pinned")
            })?;
        if !matches!(receipt.verify_signature(&signer), Ok(true))
            || !matches!(receipt.action.verify_hash(), Ok(true))
        {
            return Err(BindingError::new(
                "receipt_signature_invalid",
                "invalid signature, receipt id or action hash",
            ));
        }
        let semantics = receipt.semantic_fields();
        let decision = receipt.decision.as_ref();
        Ok(VerifyReceiptResultJson {
            verification: "signature_verified".into(),
            signer_key_id: signer.id().to_hex(),
            receipt_id: receipt.id.clone(),
            receipt_id_valid: true,
            decision: match decision {
                Some(Decision::Allow) => "allow",
                Some(Decision::Deny { .. }) => "deny",
                Some(Decision::Cancelled { .. }) => "cancelled",
                Some(Decision::Incomplete { .. }) => "incomplete",
                None => "none",
            }
            .into(),
            receipt_kind: semantics.receipt_kind.as_str().into(),
            boundary_class: semantics.boundary_class.as_str().into(),
            result: semantics.result_label(decision).into(),
            authorized: semantics.is_authorized(decision),
            parameter_hash_valid: true,
        })
    }
}
