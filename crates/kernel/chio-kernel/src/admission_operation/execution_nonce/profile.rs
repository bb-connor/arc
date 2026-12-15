//! Context-bound nonce signatures. The operation ID is authenticated context,
//! reconstructed from the trusted admission, never selected by the presented nonce.

use super::*;
use crate::execution_nonce::{
    validate_execution_nonce_binding_and_expiry, ExecutionNonce, ExecutionNonceConfig,
};
use chio_core::canonical::CanonicalBytes;
use chio_core::crypto::{
    ensure_schema_role, sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole, Signature,
};

/// Nonce profile reserved for the operation-owned admission authority.
pub const OPERATION_EXECUTION_NONCE_SCHEMA: &str = "chio.operation_execution_nonce.v1";

#[derive(Serialize)]
struct SigningContext<'a> {
    operation_id: &'a crate::admission_operation::AdmissionOperationId,
    nonce: &'a ExecutionNonce,
}

/// Canonical signing body; the wrapper binds it to
/// `chio.operation_execution_nonce.v1`.
fn signing_body(
    operation_id: &crate::admission_operation::AdmissionOperationId,
    nonce: &ExecutionNonce,
) -> Result<CanonicalBytes, AdmissionOperationStoreError> {
    let body = CanonicalBytes::from_serializable(&SigningContext {
        operation_id,
        nonce,
    })
    .map_err(invalid)?;
    if body.len() > MAX_NONCE_BYTES {
        return Err(invalid("operation nonce exceeds its signing bound"));
    }
    Ok(body)
}

// Selection comes from the frozen Dispatch slot. A verify-only key or an
// outcome from a signer that rotated after the snapshot cannot replace it.
fn selected_dispatch(
    snapshot: &KernelAuthoritySnapshot,
) -> Result<&PublicKey, AdmissionOperationStoreError> {
    ensure_schema_role(OPERATION_EXECUTION_NONCE_SCHEMA, AuthorityRole::Dispatch)
        .map_err(invalid)?;
    let key = snapshot.dispatch_key();
    if snapshot.authorities().dispatch().role() != AuthorityRole::Dispatch
        || snapshot.authorities().key_id(AuthorityRole::Dispatch) != Some(snapshot.dispatch_id())
        || key.id() != snapshot.dispatch_id()
    {
        return Err(invalid("operation nonce Dispatch snapshot is inconsistent"));
    }
    Ok(key)
}

fn sign_operation_nonce(
    snapshot: &KernelAuthoritySnapshot,
    body: &CanonicalBytes,
) -> Result<Signature, AdmissionOperationStoreError> {
    let expected = selected_dispatch(snapshot)?;
    // Preserve the exact bounded signing bytes. The wrapper helper verifies
    // the atomic outcome under its reported key, which must also be selected.
    let outcome = sign_wrapped_bytes(
        snapshot.authorities().dispatch(),
        OPERATION_EXECUTION_NONCE_SCHEMA,
        body,
    )
    .map_err(invalid)?;
    if outcome.public_key != *expected {
        return Err(invalid(
            "operation nonce signer differs from selected Dispatch key",
        ));
    }
    Ok(outcome.signature)
}

impl AdmissionExecutionNonceReservationV1 {
    /// Create signature-checked material for one immutable operation.
    /// The caller must still revalidate authorization and persist unique issuance
    /// before delivering it. This method neither reserves nor commits a nonce.
    pub fn mint_for_operation(
        operation: &AdmissionOperationV1,
        original: &RetainedToolAdmissionRequestV1,
        snapshot: &KernelAuthoritySnapshot,
        config: &ExecutionNonceConfig,
        now_unix_ms: u64,
    ) -> Result<Self, AdmissionOperationStoreError> {
        original.validate_binding(operation.binding())?;
        if !operation
            .binding()
            .participant_requirements()
            .execution_nonce
            || now_unix_ms > crate::admission_operation::I_JSON_MAX_SAFE_INTEGER
        {
            return Err(invalid(
                "operation nonce issuance binding or time is invalid",
            ));
        }
        let now = i64::try_from(now_unix_ms / 1_000).map_err(invalid)?;
        let ttl = i64::try_from(config.nonce_ttl_secs).map_err(invalid)?;
        let maximum_expiry =
            i64::try_from(crate::admission_operation::I_JSON_MAX_SAFE_INTEGER / 1_000)
                .map_err(invalid)?;
        let expires = now
            .checked_add(ttl)
            .filter(|expires| *expires > now && *expires <= maximum_expiry)
            .ok_or_else(|| invalid("operation nonce issuance interval is invalid"))?;
        let nonce = ExecutionNonce {
            schema: OPERATION_EXECUTION_NONCE_SCHEMA.into(),
            nonce_id: uuid::Uuid::now_v7().as_hyphenated().to_string(),
            issued_at: now,
            expires_at: expires,
            bound_to: expected_binding(operation, original),
            reserved_hold_id: None,
            reserving_request_id: None,
        };
        let body = signing_body(operation.binding().operation_id(), &nonce)?;
        let signature = sign_operation_nonce(snapshot, &body)?;
        let signed = SignedExecutionNonce { nonce, signature };
        Self::verify(operation, original, &signed, snapshot, now_unix_ms)
    }
}

pub(super) fn verify(
    presented: &SignedExecutionNonce,
    operation: &AdmissionOperationV1,
    snapshot: &KernelAuthoritySnapshot,
    binding: &NonceBinding,
    now: i64,
) -> Result<(), AdmissionOperationStoreError> {
    verify_operation_execution_nonce_at(
        presented,
        operation.binding().operation_id(),
        snapshot,
        binding,
        now,
    )
}

/// Verify the operation-bound signature, exact request binding and validity at
/// a caller-authenticated historical time. This does not consume a nonce, prove
/// reservation or custody, or authorize any new dispatch. The operation ID,
/// original authority snapshot, binding and time must come from independently
/// authenticated evidence. Never fall back to a live or verify-only key.
pub fn verify_operation_execution_nonce_at(
    presented: &SignedExecutionNonce,
    operation_id: &crate::admission_operation::AdmissionOperationId,
    snapshot: &KernelAuthoritySnapshot,
    binding: &NonceBinding,
    now: i64,
) -> Result<(), AdmissionOperationStoreError> {
    AdmissionIdentifier::try_new("execution_nonce_id", presented.nonce.nonce_id.clone())?;
    if presented.nonce.schema != OPERATION_EXECUTION_NONCE_SCHEMA
        || presented.nonce.issued_at < 0
        || presented.nonce.issued_at > now
        || presented.nonce.expires_at <= presented.nonce.issued_at
        || presented.nonce.expires_at
            > i64::try_from(crate::admission_operation::I_JSON_MAX_SAFE_INTEGER / 1_000)
                .map_err(invalid)?
    {
        return Err(invalid("operation nonce issuance interval is invalid"));
    }
    validate_execution_nonce_binding_and_expiry(presented, binding, now).map_err(invalid)?;
    let body = signing_body(operation_id, &presented.nonce)?;
    if verify_wrapped_bytes(
        selected_dispatch(snapshot)?,
        OPERATION_EXECUTION_NONCE_SCHEMA,
        &body,
        &presented.signature,
    )
    .is_err()
    {
        return Err(invalid(
            "operation-bound execution nonce signature is invalid",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
    use chio_core::crypto::{
        KeySet, Keypair, RoleKeyResolver, RoleSigner, Signer, SigningMessage, SigningOutcome,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn snapshot_for(
        dispatch: Arc<dyn Signer>,
        retired: Option<PublicKey>,
    ) -> Result<KernelAuthoritySnapshot, Box<dyn std::error::Error>> {
        let authorities = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::generate())),
                dispatch: RoleSigner::new(AuthorityRole::Dispatch, dispatch),
                capability: RoleSigner::new(
                    AuthorityRole::Capability,
                    Arc::new(Keypair::generate()),
                ),
                checkpoint: None,
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Local,
        )?;
        let mut verify_only = BTreeMap::new();
        if let Some(key) = retired {
            verify_only.insert(AuthorityRole::Dispatch, KeySet::from_untrusted_keys([key])?);
        }
        Ok(KernelAuthoritySnapshot::new(
            Arc::new(authorities),
            &verify_only,
            &KeySet::default(),
        )?)
    }

    fn operation_case() -> Result<
        (
            crate::admission_operation::AdmissionOperationId,
            NonceBinding,
            ExecutionNonce,
        ),
        Box<dyn std::error::Error>,
    > {
        let operation =
            crate::admission_operation::AdmissionOperationId::from_persisted("a".repeat(64))?;
        let binding = NonceBinding {
            subject_id: Keypair::generate().public_key().id().to_hex(),
            request_id: "original-request".into(),
            capability_id: "original-capability".into(),
            tool_server: "original-server".into(),
            tool_name: "append".into(),
            parameter_hash: "b".repeat(64),
        };
        let nonce = ExecutionNonce {
            schema: OPERATION_EXECUTION_NONCE_SCHEMA.into(),
            nonce_id: "original-nonce".into(),
            issued_at: 100,
            expires_at: 130,
            bound_to: binding.clone(),
            reserved_hold_id: None,
            reserving_request_id: None,
        };
        Ok((operation, binding, nonce))
    }

    #[test]
    fn operation_nonce_rejects_valid_signature_from_rotated_backend(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct RotatingDispatch {
            original: Keypair,
            replacement: Keypair,
            rotated: AtomicBool,
        }

        impl Signer for RotatingDispatch {
            fn public_key(&self) -> chio_core_types::Result<PublicKey> {
                if self.rotated.load(Ordering::SeqCst) {
                    Ok(self.replacement.public_key())
                } else {
                    Ok(self.original.public_key())
                }
            }

            fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
                self.rotated.store(true, Ordering::SeqCst);
                self.replacement.sign(message)
            }
        }

        let backend = Arc::new(RotatingDispatch {
            original: Keypair::generate(),
            replacement: Keypair::generate(),
            rotated: AtomicBool::new(false),
        });
        let snapshot = snapshot_for(backend.clone(), None)?;
        assert_eq!(snapshot.dispatch_key(), &backend.original.public_key());
        let (operation, _, nonce) = operation_case()?;
        let body = signing_body(&operation, &nonce)?;
        // The Dispatch role signer pins its installed key and refuses the
        // rotated backend before the nonce profile sees an outcome.
        assert_eq!(
            sign_operation_nonce(&snapshot, &body),
            Err(invalid(chio_core_types::Error::SignerKeyMismatch))
        );
        assert!(backend.rotated.load(Ordering::SeqCst));
        assert_eq!(snapshot.dispatch_key(), &backend.original.public_key());
        Ok(())
    }

    #[test]
    fn historical_nonce_requires_original_operation_request_key_and_time(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = Keypair::generate();
        let snapshot = snapshot_for(Arc::new(key.clone()), None)?;
        let (operation, binding, nonce) = operation_case()?;
        let signature = sign_operation_nonce(&snapshot, &signing_body(&operation, &nonce)?)?;
        let signed = SignedExecutionNonce { nonce, signature };
        verify_operation_execution_nonce_at(&signed, &operation, &snapshot, &binding, 100)?;
        verify_operation_execution_nonce_at(&signed, &operation, &snapshot, &binding, 129)?;
        let mut unregistered = signed.clone();
        unregistered.nonce.schema = "chio.operation_execution_nonce.v2".into();
        let body = signing_body(&operation, &unregistered.nonce)?;
        unregistered.signature = sign_operation_nonce(&snapshot, &body)?;
        assert_eq!(
            verify_operation_execution_nonce_at(
                &unregistered,
                &operation,
                &snapshot,
                &binding,
                100
            ),
            Err(AdmissionOperationStoreError::Invariant(
                "operation nonce issuance interval is invalid".into()
            ))
        );
        assert_eq!(
            verify_operation_execution_nonce_at(&signed, &operation, &snapshot, &binding, 99),
            Err(AdmissionOperationStoreError::Invariant(
                "operation nonce issuance interval is invalid".into()
            ))
        );
        for now in [130, 131] {
            assert_eq!(
                verify_operation_execution_nonce_at(&signed, &operation, &snapshot, &binding, now),
                Err(AdmissionOperationStoreError::Invariant(
                    crate::execution_nonce::ExecutionNonceError::Expired {
                        now,
                        expires_at: 130,
                    }
                    .to_string()
                ))
            );
        }
        let other =
            crate::admission_operation::AdmissionOperationId::from_persisted("c".repeat(64))?;
        assert!(
            verify_operation_execution_nonce_at(&signed, &other, &snapshot, &binding, 100).is_err()
        );
        assert!(verify_operation_execution_nonce_at(
            &signed,
            &operation,
            &snapshot_for(Arc::new(Keypair::generate()), None)?,
            &binding,
            100
        )
        .is_err());
        // A genuine signature under a retired verify-only Dispatch key
        // cannot stand in for the selected key of another snapshot.
        let rotated = snapshot_for(Arc::new(Keypair::generate()), Some(key.public_key()))?;
        assert_eq!(
            rotated
                .resolver()
                .resolve(AuthorityRole::Dispatch, &key.public_key().id()),
            Some(key.public_key())
        );
        assert_eq!(
            verify_operation_execution_nonce_at(&signed, &operation, &rotated, &binding, 100),
            Err(AdmissionOperationStoreError::Invariant(
                "operation-bound execution nonce signature is invalid".into()
            ))
        );
        let body = signing_body(&operation, &signed.nonce)?;
        for (label, signature) in crate::wrapper_refusals::refused_signatures_over(&key, &body) {
            let mut refused = signed.clone();
            refused.signature = signature;
            assert_eq!(
                verify_operation_execution_nonce_at(&refused, &operation, &snapshot, &binding, 100),
                Err(AdmissionOperationStoreError::Invariant(
                    "operation-bound execution nonce signature is invalid".into()
                )),
                "{label}"
            );
        }
        let mut substituted = binding;
        substituted.request_id = "another-request".into();
        assert!(verify_operation_execution_nonce_at(
            &signed,
            &operation,
            &snapshot,
            &substituted,
            100
        )
        .is_err());
        Ok(())
    }
}
