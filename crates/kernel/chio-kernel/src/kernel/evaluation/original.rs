//! One-use binding for a single evaluation operation. Possession of a request,
//! nonce or snapshot alone cannot establish its original authority.

use std::ptr;
use std::sync::Arc;

use crate::admission_operation::{
    BoundedAdmissionText, LOCAL_SYSTEM_TENANT_ID, MAX_ADMISSION_TENANT_BYTES,
};
use crate::execution_nonce::SignedExecutionNonce;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::kernel::{ChioKernel, KernelError};
use crate::ToolCallRequest;

#[derive(PartialEq, Eq)]
pub(super) enum EvaluationPurpose {
    Evaluate,
    PreflightReservation,
    CallerReservation,
    CallerStart,
    AuthenticatedManifest,
}

#[derive(PartialEq, Eq)]
struct SessionBinding<'a> {
    session_id: &'a crate::SessionId,
    anchor_id: &'a str,
    auth_epoch: u64,
}

enum Input<'a> {
    Request(&'a ToolCallRequest),
    Session(&'a ToolCallRequest, SessionBinding<'a>),
    Start(&'a SignedExecutionNonce, &'a serde_json::Value),
}

/// Original in-process selection for one operation on the exact borrowed inputs.
/// There is no production issuer until a trusted host can establish provenance.
#[must_use]
pub struct OriginalEvaluationAuthority<'a> {
    owner: &'a ChioKernel,
    snapshot: &'a Arc<KernelAuthoritySnapshot>,
    tenant: ReceiptTenant<'a>,
    purpose: EvaluationPurpose,
    input: Input<'a>,
}

impl<'a> OriginalEvaluationAuthority<'a> {
    pub(super) fn for_request(
        self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
        purpose: EvaluationPurpose,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        self.consume(kernel, purpose, Input::Request(request))
    }

    /// Compare the current session coordinates supplied after the wrapper
    /// checks lineage. Only the retained selection can supply the tenant.
    pub(super) fn for_session_request(
        self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
        session_id: &crate::SessionId,
        anchor_id: &str,
        auth_epoch: u64,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        self.consume(
            kernel,
            EvaluationPurpose::AuthenticatedManifest,
            Input::Session(
                request,
                SessionBinding {
                    session_id,
                    anchor_id,
                    auth_epoch,
                },
            ),
        )
    }

    pub(super) fn for_start(
        self,
        kernel: &ChioKernel,
        nonce: &SignedExecutionNonce,
        arguments: &serde_json::Value,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        self.consume(
            kernel,
            EvaluationPurpose::CallerStart,
            Input::Start(nonce, arguments),
        )
    }

    fn consume(
        self,
        kernel: &ChioKernel,
        purpose: EvaluationPurpose,
        observed: Input<'_>,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        let exact = match (self.input, observed) {
            (Input::Request(original), Input::Request(request)) => {
                matches!(
                    purpose,
                    EvaluationPurpose::Evaluate
                        | EvaluationPurpose::PreflightReservation
                        | EvaluationPurpose::CallerReservation
                ) && ptr::eq(original, request)
            }
            (Input::Session(original, retained), Input::Session(request, current)) => {
                ptr::eq(original, request)
                    && retained == current
                    && matches!(self.tenant, ReceiptTenant::Authenticated(_))
            }
            (Input::Start(original, args), Input::Start(nonce, arguments)) => {
                ptr::eq(original, nonce) && ptr::eq(args, arguments)
            }
            _ => false,
        };
        if !ptr::eq(self.owner, kernel) || self.purpose != purpose || !exact {
            return Err(KernelError::DurableAdmission(
                "original evaluation authority does not match this operation".into(),
            ));
        }
        if let ReceiptTenant::Authenticated(tenant) = self.tenant {
            if tenant == LOCAL_SYSTEM_TENANT_ID {
                return Err(
                    crate::admission_operation::AdmissionOperationError::ReservedLocalSystemTenant
                        .into(),
                );
            }
            BoundedAdmissionText::<MAX_ADMISSION_TENANT_BYTES>::try_new(
                "authenticated_tenant_id",
                tenant,
            )?;
        }
        Ok(super::EvaluationAuthority {
            snapshot: self.snapshot,
            tenant: self.tenant,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_nonce::{mint_execution_nonce, ExecutionNonceConfig, NonceBinding};
    use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
    use crate::kernel::{
        KernelConfig, DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
    };
    use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
    use chio_core_types::crypto::Keypair;
    use chio_core_types::receipt::decision::ToolCallAction;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn kernel() -> TestResult<ChioKernel> {
        let roles = KernelAuthorities::derive_local(&LocalRootSeed::new([61; 32]))?;
        Ok(ChioKernel::new_with_clock(
            KernelConfig {
                authorities: Arc::new(roles),
                verify_only_keys: Default::default(),
                capability_issuers: Default::default(),
                capability_trust_roots: Default::default(),
                max_delegation_depth: 5,
                policy_hash: chio_core::sha256_hex(b"original-evaluation-test"),
                allow_sampling: false,
                allow_sampling_tool_use: false,
                allow_elicitation: false,
                max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
                max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
                require_web3_evidence: false,
                allow_ephemeral_receipt_log: true,
                allow_ephemeral_revocation_store: true,
                checkpoint_batch_size: 0,
                retention_config: None,
                memory_budget: crate::MemoryBudgetConfig::defaults(),
                deadlines: crate::HotPathDeadlineConfig::default(),
            },
            chio_test_support::clock::clock(),
        )?)
    }

    fn request(kernel: &ChioKernel) -> TestResult<ToolCallRequest> {
        let subject = Keypair::generate().public_key();
        let scope = ChioScope {
            grants: vec![ToolGrant {
                server_id: "docs".into(),
                tool_name: "read".into(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        };
        Ok(ToolCallRequest {
            request_id: "original-evaluation".into(),
            capability: kernel.issue_capability(&subject, scope, 300)?,
            tool_name: "read".into(),
            server_id: "docs".into(),
            agent_id: subject.id().to_hex(),
            arguments: serde_json::json!({"page": 1}),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
    }

    #[test]
    fn exact_request_owner_and_operation_survive_rotation() -> TestResult {
        use EvaluationPurpose::*;
        let owner = kernel()?;
        let other = kernel()?;
        let request = request(&owner)?;
        let original = owner.authority_snapshot();
        let pin = |purpose| OriginalEvaluationAuthority {
            owner: &owner,
            snapshot: &original,
            tenant: ReceiptTenant::LocalSystem,
            purpose,
            input: Input::Request(&request),
        };
        let retained = pin(Evaluate);
        let current = owner.reload_authorities(
            &original,
            Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
                [62; 32],
            ))?),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        )?;
        assert_ne!(original.dispatch_id(), current.dispatch_id());
        let selected = retained.for_request(&owner, &request, Evaluate)?;
        assert!(Arc::ptr_eq(selected.snapshot, &original));
        assert!(!Arc::ptr_eq(selected.snapshot, &current));
        assert!(matches!(selected.tenant, ReceiptTenant::LocalSystem));
        assert!(pin(Evaluate)
            .for_request(&other, &request, Evaluate)
            .is_err());
        assert!(pin(Evaluate)
            .for_request(&owner, &request.clone(), Evaluate)
            .is_err());
        assert!(pin(CallerStart)
            .for_request(&owner, &request, CallerStart)
            .is_err());
        for purpose in [PreflightReservation, CallerReservation, CallerStart] {
            assert!(pin(Evaluate)
                .for_request(&owner, &request, purpose)
                .is_err());
        }
        assert!(pin(PreflightReservation)
            .for_request(&owner, &request, CallerReservation)
            .is_err());
        Ok(())
    }

    #[test]
    fn original_tenant_is_validated_without_local_fallback() -> TestResult {
        let owner = kernel()?;
        let snapshot = owner.authority_snapshot();
        let request = request(&owner)?;
        for tenant in [
            "",
            " tenant",
            "tenant ",
            "a\nb",
            LOCAL_SYSTEM_TENANT_ID,
            &"x".repeat(MAX_ADMISSION_TENANT_BYTES + 1),
        ] {
            let pin = OriginalEvaluationAuthority {
                owner: &owner,
                snapshot: &snapshot,
                tenant: ReceiptTenant::Authenticated(tenant),
                purpose: EvaluationPurpose::CallerReservation,
                input: Input::Request(&request),
            };
            assert!(matches!(
                pin.for_request(&owner, &request, EvaluationPurpose::CallerReservation),
                Err(KernelError::DurableAdmission(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn manifest_requires_the_original_request_and_current_session_anchor() -> TestResult {
        use chio_core_types::session::{OAuthBearerFederatedClaims, OAuthBearerSessionAuthInput};
        use EvaluationPurpose::{AuthenticatedManifest, Evaluate};

        let owner = kernel()?;
        let request = request(&owner)?;
        let snapshot = owner.authority_snapshot();
        let id = owner.open_session(request.agent_id.clone(), Vec::new())?;
        let auth = |subject: &str| {
            crate::SessionAuthContext::streamable_http_oauth_bearer_with_claims(
                OAuthBearerSessionAuthInput {
                    principal: None,
                    issuer: None,
                    subject: Some(subject.into()),
                    audience: None,
                    scopes: Vec::new(),
                    federated_claims: OAuthBearerFederatedClaims {
                        tenant_id: Some("tenant-a".into()),
                        ..Default::default()
                    },
                    enterprise_identity: None,
                    token_fingerprint: None,
                    origin: None,
                },
            )
        };
        owner.set_session_auth_context(&id, auth("first"))?;
        let anchor = owner.with_session(&id, |session| Ok(session.session_anchor()))?;
        let pin = || OriginalEvaluationAuthority {
            owner: &owner,
            snapshot: &snapshot,
            tenant: ReceiptTenant::Authenticated("tenant-a"),
            purpose: AuthenticatedManifest,
            input: Input::Session(
                &request,
                SessionBinding {
                    session_id: &id,
                    anchor_id: anchor.id(),
                    auth_epoch: anchor.auth_epoch(),
                },
            ),
        };
        let epoch = anchor.auth_epoch();
        let selected = pin().for_session_request(&owner, &request, &id, anchor.id(), epoch)?;
        assert!(Arc::ptr_eq(selected.snapshot, &snapshot));
        assert_eq!(
            selected
                .checked_session_tenant(&owner, Some(&id))?
                .as_deref(),
            Some("tenant-a")
        );
        let other = crate::SessionId::new("different-session");
        assert!(pin()
            .for_session_request(&owner, &request, &other, anchor.id(), epoch)
            .is_err());
        assert!(pin()
            .for_session_request(&owner, &request.clone(), &id, anchor.id(), epoch)
            .is_err());
        assert!(pin().for_request(&owner, &request, Evaluate).is_err());
        let wrong_route = OriginalEvaluationAuthority {
            input: Input::Request(&request),
            ..pin()
        };
        assert!(wrong_route
            .for_request(&owner, &request, AuthenticatedManifest)
            .is_err());
        let ordinary = OriginalEvaluationAuthority {
            purpose: Evaluate,
            input: Input::Request(&request),
            ..pin()
        };
        assert!(ordinary
            .for_session_request(&owner, &request, &id, anchor.id(), epoch)
            .is_err());
        let local = OriginalEvaluationAuthority {
            tenant: ReceiptTenant::LocalSystem,
            ..pin()
        };
        assert!(local
            .for_session_request(&owner, &request, &id, anchor.id(), epoch)
            .is_err());

        // A new authentication epoch for the same tenant cannot reuse the pin.
        owner.set_session_auth_context(&id, auth("second"))?;
        let next = owner.with_session(&id, |session| Ok(session.session_anchor()))?;
        assert_ne!(next.id(), anchor.id());
        assert!(next.auth_epoch() > epoch);
        for (anchor_id, auth_epoch) in [
            (next.id(), epoch),
            (anchor.id(), next.auth_epoch()),
            (next.id(), next.auth_epoch()),
        ] {
            assert!(matches!(
                pin().for_session_request(&owner, &request, &id, anchor_id, auth_epoch),
                Err(KernelError::DurableAdmission(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn caller_start_binds_both_original_objects() -> TestResult {
        let owner = kernel()?;
        let snapshot = owner.authority_snapshot();
        let request = request(&owner)?;
        let arguments = &request.arguments;
        let nonce = mint_execution_nonce(
            &snapshot,
            NonceBinding {
                subject_id: request.agent_id.clone(),
                request_id: request.request_id.clone(),
                capability_id: request.capability.id.clone(),
                tool_server: request.server_id.clone(),
                tool_name: request.tool_name.clone(),
                parameter_hash: ToolCallAction::from_parameters(arguments.clone())?.parameter_hash,
            },
            &ExecutionNonceConfig::default(),
            1_700_000_000,
        )?;
        let pin = |purpose| OriginalEvaluationAuthority {
            owner: &owner,
            snapshot: &snapshot,
            tenant: ReceiptTenant::Authenticated("tenant-a"),
            purpose,
            input: Input::Start(&nonce, arguments),
        };
        let start = || pin(EvaluationPurpose::CallerStart);
        let other = kernel()?;
        assert!(start().for_start(&other, &nonce, arguments).is_err());
        let id = owner.open_session(request.agent_id.clone(), Vec::new())?;
        let anchor = owner.with_session(&id, |session| Ok(session.session_anchor()))?;
        assert!(start()
            .for_session_request(&owner, &request, &id, anchor.id(), anchor.auth_epoch())
            .is_err());
        let session_pin = OriginalEvaluationAuthority {
            purpose: EvaluationPurpose::AuthenticatedManifest,
            input: Input::Session(
                &request,
                SessionBinding {
                    session_id: &id,
                    anchor_id: anchor.id(),
                    auth_epoch: anchor.auth_epoch(),
                },
            ),
            ..start()
        };
        assert!(session_pin.for_start(&owner, &nonce, arguments).is_err());
        let selected = start().for_start(&owner, &nonce, arguments)?;
        assert!(selected.checked_session_tenant(&owner, None).is_err());
        assert!(Arc::ptr_eq(selected.snapshot, &snapshot));
        assert!(matches!(
            selected.tenant,
            ReceiptTenant::Authenticated("tenant-a")
        ));
        assert!(start()
            .for_start(&owner, &nonce.clone(), arguments)
            .is_err());
        assert!(start()
            .for_start(&owner, &nonce, &arguments.clone())
            .is_err());
        assert!(start()
            .for_request(&owner, &request, EvaluationPurpose::CallerStart)
            .is_err());
        assert!(pin(EvaluationPurpose::CallerReservation)
            .for_start(&owner, &nonce, arguments)
            .is_err());
        Ok(())
    }
}
