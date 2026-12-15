use super::*;
use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
use chio_core::capability::attenuation::DelegationParent;
use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet, RoleKeyResolver, RoleSigner};

#[test]
fn kg2_receipt_key_cannot_issue_after_distinct_authority_configuration(
) -> Result<(), Box<dyn std::error::Error>> {
    // Keep the Receipt key in the test's hands, distinct from the Capability
    // slot, then present a token that the Receipt key signed as an issuer.
    let receipt_key = Arc::new(make_keypair());
    let fresh = |role| RoleSigner::new(role, Arc::new(make_keypair()));
    let mut config = make_config();
    config.authorities = Arc::new(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, receipt_key.clone()),
            dispatch: fresh(AuthorityRole::Dispatch),
            capability: fresh(AuthorityRole::Capability),
            checkpoint: Some(fresh(AuthorityRole::Checkpoint)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?);
    let mut kernel = make_kernel(config);
    let effects = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-a",
        vec!["read_file"],
        effects.clone(),
    )));
    let subject = make_keypair();
    let issued = make_capability(
        &kernel,
        &subject,
        make_scope(vec![make_grant("srv-a", "read_file")]),
        300,
    );
    let mut body = issued.body();
    body.id = "cap-signed-by-receipt-key".to_string();
    body.issuer = receipt_key.public_key().id();
    let capability = CapabilityToken::sign(
        body,
        &RoleSigner::new(AuthorityRole::Capability, receipt_key.clone()),
    )?;
    let response = kernel.evaluate_tool_call_blocking(&make_request(
        "receipt-key-is-not-issuer",
        &capability,
        "read_file",
        "srv-a",
    ))?;
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.output.is_none());
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("not found among trusted")
            || reason.contains("not a trusted CA")));
    assert!(response
        .receipt
        .verify_signature(&receipt_key.public_key())?);
    Ok(())
}

#[test]
fn hosted_aggregate_family_uses_signed_root_lineage_before_enforcement(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = current_unix_timestamp();
    let issuer = Arc::new(make_keypair());
    let issuer_pin = issuer.public_key();
    let issuer_signer = RoleSigner::new(AuthorityRole::Capability, issuer.clone());
    let root_subject = make_keypair();
    let delegatee = make_keypair();
    let remote_key = make_keypair();
    let remote_kernel_id = "kernel.aggregate-origin";

    let mut root_grant = make_grant("srv-a", "read_file");
    root_grant.operations.push(Operation::Delegate);
    let root_scope = make_scope(vec![root_grant]);
    let trusted_scope_hash = scope_hash(&root_scope)?;
    let root = CapabilityToken::sign_aggregate_family_root(
        CapabilityTokenBody {
            id: "cap-hosted-aggregate-root".to_string(),
            issuer: issuer_pin.id(),
            subject: root_subject.public_key().id(),
            scope: root_scope.clone(),
            issued_at: now.saturating_sub(1),
            expires_at: now.saturating_add(300),
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        4,
        &issuer_signer,
    )?;
    let child_scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    let receipt = chio_core::capability::attenuation::delegate(
        DelegationParent {
            token: &root,
            issuer_key: &issuer_pin,
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(root_subject.clone())),
        &delegatee.public_key(),
        chio_core_types::ScopeAttenuation::empty(),
        now,
        [13_u8; 16],
    )?;
    let proof = AttenuationProof {
        parent_scope_hash: trusted_scope_hash.clone(),
        child_scope_hash: scope_hash(&child_scope)?,
        normalized_subset_proof: compute_attenuation_witness(&root_scope, &child_scope)?,
    };
    let child = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "cap-hosted-aggregate-child".to_string(),
                issuer: issuer_pin.id(),
                subject: delegatee.public_key().id(),
                scope: child_scope,
                issued_at: now,
                expires_at: now.saturating_add(200),
                delegation_chain: receipt.complete_chain(),
                aggregate_invocation_budget: root.aggregate_invocation_budget.clone(),
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        KeySet::from_untrusted_keys([root_subject.public_key()])?,
        &issuer_signer,
    )?;
    let mut wrong_root_body = root.body();
    wrong_root_body.id = "cap-hosted-aggregate-wrong-root".to_string();
    wrong_root_body.subject = make_keypair().public_key().id();
    wrong_root_body.aggregate_invocation_budget = None;
    let wrong_root =
        CapabilityToken::sign_aggregate_family_root(wrong_root_body, 4, &issuer_signer)?;

    let mut capabilities = chio_core::capability::features::CapabilityNegotiation::v1_default();
    capabilities.features.insert(
        chio_core::capability::features::AGGREGATE_INVOCATION_BUDGET.to_string(),
        true,
    );
    let peer = chio_federation::trust_establishment::FederationPeer {
        kernel_id: remote_kernel_id.to_string(),
        public_key: remote_key.public_key(),
        conformance_tier: Default::default(),
        established_at: now.saturating_sub(1),
        rotation_due: now.saturating_add(300),
        capabilities,
        ladder_manifest_ref: None,
    };
    let make_hosted_kernel = || -> Result<ChioKernel, Box<dyn std::error::Error>> {
        let config = hosted_family_config(&issuer, &trusted_scope_hash, None)?;
        Ok(make_kernel(config).with_federation_peers(vec![peer.clone()]))
    };

    let valid_path = unique_receipt_db_path("chio-hosted-aggregate-valid-root");
    let valid_store = SqliteReceiptStore::open(&valid_path)?;
    valid_store.record_capability_snapshot(&root, None)?;
    drop(valid_store);
    let mut valid_kernel = make_hosted_kernel()?;
    valid_kernel.set_receipt_store(Box::new(SqliteReceiptStore::open(&valid_path)?))?;
    valid_kernel
        .verify_capability_full_pre_admit(
            &valid_kernel.authority_snapshot(),
            &child,
            Some(remote_kernel_id),
            now,
        )
        .map_err(std::io::Error::other)?;

    let missing_path = unique_receipt_db_path("chio-hosted-aggregate-missing-root");
    let mut missing_kernel = make_hosted_kernel()?;
    missing_kernel.set_receipt_store(Box::new(SqliteReceiptStore::open(&missing_path)?))?;
    let missing_error = match missing_kernel.verify_capability_full_pre_admit(
        &missing_kernel.authority_snapshot(),
        &child,
        Some(remote_kernel_id),
        now,
    ) {
        Err(error) => error,
        Ok(_) => {
            return Err(std::io::Error::other("missing signed root lineage was accepted").into());
        }
    };
    assert!(missing_error.contains("missing signed capability root snapshot"));

    let mismatch_path = unique_receipt_db_path("chio-hosted-aggregate-mismatched-root");
    let mismatch_store = SqliteReceiptStore::open(&mismatch_path)?;
    mismatch_store.record_capability_snapshot(&root, None)?;
    mismatch_store.connection()?.execute(
        "UPDATE capability_lineage SET signed_capability_json = ?1 WHERE capability_id = ?2",
        params![serde_json::to_string(&wrong_root)?, root.id],
    )?;
    drop(mismatch_store);
    let mut mismatch_kernel = make_hosted_kernel()?;
    mismatch_kernel.set_receipt_store(Box::new(SqliteReceiptStore::open(&mismatch_path)?))?;
    let mismatch_error = match mismatch_kernel.verify_capability_full_pre_admit(
        &mismatch_kernel.authority_snapshot(),
        &child,
        Some(remote_kernel_id),
        now,
    ) {
        Err(error) => error,
        Ok(_) => {
            return Err(
                std::io::Error::other("mismatched signed root lineage was accepted").into(),
            );
        }
    };
    assert!(mismatch_error.contains("does not match requested root"));

    for path in [valid_path, missing_path, mismatch_path] {
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}

#[test]
fn hosted_cumulative_family_requires_matching_signed_root_lineage(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = current_unix_timestamp();
    let issuer = Arc::new(make_keypair());
    let issuer_pin = issuer.public_key();
    let issuer_signer = RoleSigner::new(AuthorityRole::Capability, issuer.clone());
    let root_subject = make_keypair();
    let delegatee = make_keypair();
    let remote_key = make_keypair();
    let remote_kernel_id = "kernel.cumulative-origin";

    let cumulative_constraint = |threshold_units,
                                 root_binding: Option<
        chio_core::capability::cumulative_approval::CumulativeApprovalRootBinding,
    >| {
        Constraint::RequireCumulativeApprovalAbove {
            threshold: MonetaryAmount {
                units: threshold_units,
                currency: "USD".to_string(),
            },
            approval_budget_id: "budget-1".to_string(),
            approval_budget_epoch: 1,
            cumulative_approval_root_binding: root_binding.map(Box::new),
        }
    };
    let mut root_grant = make_grant("srv-a", "read_file");
    root_grant.operations.push(Operation::Delegate);
    root_grant
        .constraints
        .push(cumulative_constraint(100, None));
    let root_body = CapabilityTokenBody {
        id: "cap-hosted-cumulative-root".to_string(),
        issuer: issuer_pin.id(),
        subject: root_subject.public_key().id(),
        scope: make_scope(vec![root_grant]),
        issued_at: now.saturating_sub(1),
        expires_at: now.saturating_add(300),
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    let root =
        CapabilityToken::sign_cumulative_approval_family_root(root_body.clone(), &issuer_signer)?;
    // Pin the signed root's bound policy independently of the child.
    let trusted_scope_hash = scope_hash(&root.scope)?;
    let parent = DelegationParent {
        token: &root,
        issuer_key: &issuer_pin,
        trusted_scope_hash: &trusted_scope_hash,
    };
    let binding = root
        .scope
        .grants
        .first()
        .and_then(|grant| grant.constraints.first())
        .and_then(Constraint::cumulative_approval_root_binding)
        .cloned()
        .ok_or_else(|| std::io::Error::other("cumulative root binding missing"))?;
    let mut child_grant = make_grant("srv-a", "read_file");
    child_grant
        .constraints
        .push(cumulative_constraint(80, Some(binding)));
    let child_scope = make_scope(vec![child_grant]);
    let receipt = chio_core::capability::attenuation::delegate(
        parent,
        &child_scope,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(root_subject.clone())),
        &delegatee.public_key(),
        chio_core_types::ScopeAttenuation::empty(),
        now,
        [15_u8; 16],
    )?;
    let child = CapabilityToken::sign_cumulative_descendant(
        CapabilityTokenBody {
            id: "cap-hosted-cumulative-child".to_string(),
            issuer: issuer_pin.id(),
            subject: delegatee.public_key().id(),
            scope: child_scope,
            issued_at: now,
            expires_at: now.saturating_add(200),
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: None,
        },
        KeySet::from_untrusted_keys([root_subject.public_key()])?,
        parent,
        &issuer_signer,
    )?;
    let mut wrong_root_body = root_body;
    wrong_root_body.subject = make_keypair().public_key().id();
    let wrong_root =
        CapabilityToken::sign_cumulative_approval_family_root(wrong_root_body, &issuer_signer)?;

    let mut capabilities = chio_core::capability::features::CapabilityNegotiation::v1_default();
    capabilities.features.insert(
        chio_core::capability::features::CUMULATIVE_APPROVAL_BUDGET.to_string(),
        true,
    );
    let peer = chio_federation::trust_establishment::FederationPeer {
        kernel_id: remote_kernel_id.to_string(),
        public_key: remote_key.public_key(),
        conformance_tier: Default::default(),
        established_at: now.saturating_sub(1),
        rotation_due: now.saturating_add(300),
        capabilities,
        ladder_manifest_ref: None,
    };
    // The origin cosigns with its own DSSE key. The host enrolls that key
    // beside the origin identity; neither is any local slot key.
    let origin_dsse = Arc::new(make_keypair());
    let federation = HostedFederation {
        kernel_id: remote_kernel_id,
        identity: remote_key.public_key(),
        origin_dsse: origin_dsse.public_key(),
        local_dsse: Arc::new(make_keypair()),
        receipt: Arc::new(make_keypair()),
    };
    let make_hosted_kernel = || -> Result<ChioKernel, Box<dyn std::error::Error>> {
        let config = hosted_family_config(&issuer, &trusted_scope_hash, Some(&federation))?;
        let mut kernel = make_kernel(config).with_federation_peers(vec![peer.clone()]);
        kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));
        kernel.set_federation_cosigner(std::sync::Arc::new(
            chio_federation::bilateral::InProcessCoSigner::new(
                remote_kernel_id,
                RoleSigner::new(AuthorityRole::ExemptDsse, origin_dsse.clone()),
                federation.local_dsse.public_key(),
                federation.receipt.public_key(),
            )?,
        ));
        Ok(kernel)
    };

    let valid_path = unique_receipt_db_path("chio-hosted-cumulative-valid-root");
    let valid_store = SqliteReceiptStore::open(&valid_path)?;
    valid_store.record_capability_snapshot(&root, None)?;
    drop(valid_store);
    let mut valid_kernel = make_hosted_kernel()?;
    valid_kernel.set_receipt_store(Box::new(SqliteReceiptStore::open(&valid_path)?))?;
    valid_kernel.verify_capability_full_pre_admit(
        &valid_kernel.authority_snapshot(),
        &child,
        Some(remote_kernel_id),
        now,
    )?;
    let mut valid_request =
        make_request("req-hosted-cumulative-valid", &child, "read_file", "srv-a");
    valid_request.federated_origin_kernel_id = Some(remote_kernel_id.to_string());
    let valid_response = valid_kernel.evaluate_tool_call_blocking(&valid_request)?;
    assert_eq!(valid_response.verdict, Verdict::Deny);
    let valid_reason = valid_response.reason.as_deref().unwrap_or_default();
    assert!(
        valid_reason.contains("qualified admission"),
        "{valid_reason}"
    );

    let missing_path = unique_receipt_db_path("chio-hosted-cumulative-missing-root");
    let mut missing_kernel = make_hosted_kernel()?;
    missing_kernel.set_receipt_store(Box::new(SqliteReceiptStore::open(&missing_path)?))?;
    let missing_error = missing_kernel
        .verify_capability_full_pre_admit(
            &missing_kernel.authority_snapshot(),
            &child,
            Some(remote_kernel_id),
            now,
        )
        .expect_err("missing cumulative root lineage must fail closed");
    assert!(missing_error.contains("missing signed capability root snapshot"));
    let mut missing_request = make_request(
        "req-hosted-cumulative-missing",
        &child,
        "read_file",
        "srv-a",
    );
    missing_request.federated_origin_kernel_id = Some(remote_kernel_id.to_string());
    let missing_response = missing_kernel.evaluate_tool_call_blocking(&missing_request)?;
    assert_eq!(missing_response.verdict, Verdict::Deny);
    let missing_reason = missing_response.reason.as_deref().unwrap_or_default();
    assert!(
        missing_reason.contains("missing signed capability root snapshot"),
        "{missing_reason}"
    );

    let mismatch_path = unique_receipt_db_path("chio-hosted-cumulative-mismatched-root");
    let mismatch_store = SqliteReceiptStore::open(&mismatch_path)?;
    mismatch_store.record_capability_snapshot(&root, None)?;
    mismatch_store.connection()?.execute(
        "UPDATE capability_lineage SET signed_capability_json = ?1 WHERE capability_id = ?2",
        params![serde_json::to_string(&wrong_root)?, root.id],
    )?;
    drop(mismatch_store);
    let mut mismatch_kernel = make_hosted_kernel()?;
    mismatch_kernel.set_receipt_store(Box::new(SqliteReceiptStore::open(&mismatch_path)?))?;
    let mismatch_error = mismatch_kernel
        .verify_capability_full_pre_admit(
            &mismatch_kernel.authority_snapshot(),
            &child,
            Some(remote_kernel_id),
            now,
        )
        .expect_err("mismatched cumulative root lineage must fail closed");
    assert!(mismatch_error.contains("does not originate from the authenticated root"));
    let mut mismatch_request = make_request(
        "req-hosted-cumulative-mismatched",
        &child,
        "read_file",
        "srv-a",
    );
    mismatch_request.federated_origin_kernel_id = Some(remote_kernel_id.to_string());
    let mismatch_response = mismatch_kernel.evaluate_tool_call_blocking(&mismatch_request)?;
    assert_eq!(mismatch_response.verdict, Verdict::Deny);
    let mismatch_reason = mismatch_response.reason.as_deref().unwrap_or_default();
    assert!(
        mismatch_reason.contains("does not originate from the authenticated root"),
        "{mismatch_reason}"
    );

    for path in [valid_path, missing_path, mismatch_path] {
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}

/// The origin peer a hosted kernel enrolls for DSSE cosigning, with the
/// host's own DSSE and Receipt keys kept outside the origin's custody.
struct HostedFederation {
    kernel_id: &'static str,
    identity: PublicKey,
    origin_dsse: PublicKey,
    local_dsse: Arc<Keypair>,
    receipt: Arc<Keypair>,
}

/// Install the family issuer as the hosted kernel's Capability slot and pin
/// the root policy independently of every token presented to the kernel.
fn hosted_family_config(
    issuer: &Arc<Keypair>,
    trusted_scope_hash: &str,
    federation: Option<&HostedFederation>,
) -> Result<KernelConfig, Box<dyn std::error::Error>> {
    let fresh = |role| RoleSigner::new(role, Arc::new(make_keypair()));
    let mut config = make_config();
    let spec = KernelAuthoritiesSpec {
        receipt: federation.map_or_else(
            || fresh(AuthorityRole::Receipt),
            |federation| RoleSigner::new(AuthorityRole::Receipt, federation.receipt.clone()),
        ),
        dispatch: fresh(AuthorityRole::Dispatch),
        capability: RoleSigner::new(AuthorityRole::Capability, issuer.clone()),
        checkpoint: Some(fresh(AuthorityRole::Checkpoint)),
        finding_pool: None,
        exempt_dsse: federation.map(|federation| {
            RoleSigner::new(AuthorityRole::ExemptDsse, federation.local_dsse.clone())
        }),
    };
    config.authorities = Arc::new(match federation {
        Some(federation) => KernelAuthorities::new(spec, AuthorityProfile::CheckpointingFederated)?
            .with_federation_peer(
                federation.kernel_id.into(),
                federation.identity.clone(),
                federation.origin_dsse.clone(),
            )?,
        None => KernelAuthorities::new(spec, AuthorityProfile::Checkpointing)?,
    });
    if let Some(federation) = federation {
        for (role, key) in [
            (
                AuthorityRole::FederationIdentity,
                federation.identity.clone(),
            ),
            (AuthorityRole::ExemptDsse, federation.origin_dsse.clone()),
        ] {
            let keys = KeySet::from_untrusted_keys([key])?;
            assert!(config.verify_only_keys.insert(role, keys).is_none());
        }
    }
    assert!(config
        .capability_trust_roots
        .insert(issuer.public_key().id(), trusted_scope_hash.to_string())
        .is_none());
    Ok(config)
}

#[test]
fn production_evaluate_rejects_direct_attenuated_without_trust_root_resolver() {
    let issuer = make_keypair();
    let subject = make_keypair();
    let mut config = make_config();
    let issuer_pin = issuer.public_key();
    config.capability_issuers = KeySet::from_untrusted_keys([issuer_pin.clone()]).unwrap();
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer));
    let mut kernel = make_kernel(config);
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let capability = make_direct_attenuated_capability(
        &signer,
        subject.public_key().id(),
        make_scope(vec![make_grant("srv-a", "read_file")]),
    )
    .unwrap();
    assert!(capability.verify_signature(&issuer_pin).unwrap());
    let snapshot = kernel.authority_snapshot();
    assert!(snapshot
        .current_capability_issuer(&issuer_pin.id())
        .is_some());
    assert!(snapshot.trusted_scope_hash(&issuer_pin.id()).is_none());
    let response = kernel
        .evaluate_tool_call_blocking(&make_request(
            "req-direct-attenuated",
            &capability,
            "read_file",
            "srv-a",
        ))
        .expect("attenuated rejection should produce a deny receipt");

    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.unwrap_or_default();
    assert!(
        reason.contains("chain-binding") && reason.contains("trust-root"),
        "expected chain-binding deny, got: {reason}"
    );
}

#[test]
fn local_default_without_store_invokes_tool() {
    let mut kernel = make_kernel(make_config());
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-a",
        vec!["read_file"],
        std::sync::Arc::clone(&invocations),
    )));

    let subject = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let snapshot = kernel.authority_snapshot();
    let subject_id = subject.public_key().id();
    let capability = make_capability(&kernel, &subject, scope, 60);
    let request = make_request("req-local-no-store", &capability, "read_file", "srv-a");
    assert_eq!(
        Some(request.capability.issuer),
        snapshot.authorities().key_id(AuthorityRole::Capability)
    );
    assert_eq!(request.capability.subject, subject_id);
    assert_eq!(request.agent_id, subject_id.to_hex());
    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("local default without a receipt store should invoke the tool");

    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        1,
        "ordinary local dispatch must not require a receipt store"
    );
    assert_eq!(kernel.receipt_log().len(), 1);
}

#[test]
fn admit_capability_budget_fails_closed_on_a_poisoned_registry() {
    let kernel = make_kernel(make_config());

    // Prepare a real parent and a narrower Invoke-only child before damaging
    // the registry. No policy is inferred from the submitted capability.
    let parent_key = make_keypair();
    let mut grant = make_grant("srv-a", "read_file");
    grant.operations.push(Operation::Delegate);
    let policy = make_scope(vec![grant]);
    set_capability_trust_root_for_scope(&kernel, &policy);
    let parent = make_capability(&kernel, &parent_key, policy, 300);
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();
    let snapshot = kernel.authority_snapshot();
    let delegated = make_chain_bound_capability(
        &snapshot,
        "cap-delegated-poison",
        &parent,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_key)),
        &make_keypair().public_key(),
        make_scope(vec![make_grant("srv-a", "read_file")]),
        Some(5_000),
    )
    .unwrap();

    // Poison the monetary lock by panicking while it is held: the exact hazard a
    // panicking critical section leaves behind.
    let poison = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = kernel.budget_registry.lock().expect("uncontended lock");
        panic!("poison the budget registry");
    }));
    assert!(poison.is_err());
    assert!(
        kernel.budget_registry.lock().is_err(),
        "the budget registry lock must now be poisoned"
    );

    let result = kernel.admit_capability_budget(&delegated);
    assert!(
        result.is_err(),
        "a poisoned monetary lock must deny admission, got {result:?}"
    );
    assert_eq!(
        result.unwrap_err(),
        "budget registry lock poisoned; failing closed"
    );
    assert!(kernel.ensure_tcb_locks_healthy().is_err());
}

#[test]
fn poisoned_tcb_lock_denies_at_the_pre_dispatch_gate() {
    let mut kernel = make_kernel(make_config());
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-a",
        vec!["read_file"],
        std::sync::Arc::clone(&invocations),
    )));

    let subject = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(&kernel, &subject, scope, 60);

    // A prior panic poisoned a TCB lock; the kernel recorded it.
    kernel.record_tcb_lock_poison("budget_registry");

    let response = kernel
        .evaluate_tool_call_blocking(&make_request(
            "req-poisoned-gate",
            &capability,
            "read_file",
            "srv-a",
        ))
        .expect("evaluation returns a verdict rather than an error");
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        0,
        "a poisoned TCB lock must deny before the tool executes"
    );
}

#[test]
fn issue_and_use_capability() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let snapshot = kernel.authority_snapshot();
    let subject_id = agent_kp.public_key().id();
    let cap = make_capability(&kernel, &agent_kp, scope, 300);
    let request = make_request("req-1", &cap, "read_file", "srv-a");
    assert_eq!(
        Some(request.capability.issuer),
        snapshot.authorities().key_id(AuthorityRole::Capability)
    );
    assert_eq!(request.capability.subject, subject_id);
    assert_eq!(request.agent_id, subject_id.to_hex());

    let receipt_id = snapshot
        .authorities()
        .key_id(AuthorityRole::Receipt)
        .unwrap();
    let receipt_key = snapshot
        .resolve(AuthorityRole::Receipt, &receipt_id)
        .unwrap();
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(
        response.verdict,
        Verdict::Allow,
        "unexpected deny reason: {:?}",
        response.reason
    );
    assert!(matches!(response.output, Some(ToolCallOutput::Value(_))));
    assert!(response.reason.is_none());

    // Receipt was logged.
    assert_eq!(kernel.receipt_log().len(), 1);

    // Receipt signature verifies.
    let receipt_log = kernel.receipt_log();
    let r = receipt_log.get(0).unwrap();
    assert_eq!(r.signer, receipt_id);
    assert!(r.verify_signature(&receipt_key).unwrap());
}

struct FixedIssuanceAuthority {
    signer: Arc<Keypair>,
    current_issuer: PublicKey,
    substitute_subject: bool,
}

impl CapabilityAuthority for FixedIssuanceAuthority {
    fn authority_key_id(&self) -> Result<KeyId, KernelError> {
        Ok(self.current_issuer.id())
    }

    fn trusted_key_ids(&self) -> Vec<KeyId> {
        vec![self.signer.public_key().id(), self.current_issuer.id()]
    }

    fn issue_capability(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        CapabilityToken::sign(
            CapabilityTokenBody {
                id: "cap-kernel-substitution".to_string(),
                issuer: self.signer.public_key().id(),
                subject: if self.substitute_subject {
                    Keypair::generate().public_key().id()
                } else {
                    subject.id()
                },
                scope,
                issued_at: 100,
                expires_at: 100_u64.saturating_add(ttl_seconds),
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &RoleSigner::new(AuthorityRole::Capability, self.signer.clone()),
        )
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }
}

/// The kernel no longer installs a pluggable issuer; it issues only through
/// its Capability slot. Apply the same response check the kernel applies to
/// that slot's output, pinned to the authority's current issuer.
fn issue_through_kernel_response_check(
    authority: &FixedIssuanceAuthority,
    subject: &PublicKey,
) -> Result<CapabilityToken, KernelError> {
    let scope = ChioScope::default();
    let capability = authority.issue_capability(subject, scope.clone(), 60)?;
    crate::validate_issued_capability_response_with_binding_at(
        &capability,
        subject,
        &scope,
        60,
        &authority.current_issuer,
        100,
        crate::authority::DEFAULT_CAPABILITY_ISSUANCE_CLOCK_SKEW_SECONDS,
        None,
    )?;
    Ok(capability)
}

#[test]
fn kernel_rejects_trusted_signed_issuance_substitution() {
    let signer = Arc::new(Keypair::generate());
    let authority = FixedIssuanceAuthority {
        current_issuer: signer.public_key(),
        signer,
        substitute_subject: true,
    };
    let requested_subject = Keypair::generate().public_key();

    let result = issue_through_kernel_response_check(&authority, &requested_subject);

    assert!(matches!(
        result,
        Err(KernelError::CapabilityIssuanceFailed(_))
    ));
}

#[test]
fn kernel_rejects_historical_issuance_key() {
    let authority = FixedIssuanceAuthority {
        signer: Arc::new(Keypair::generate()),
        current_issuer: Keypair::generate().public_key(),
        substitute_subject: false,
    };

    let result = issue_through_kernel_response_check(&authority, &Keypair::generate().public_key());

    assert!(matches!(result, Err(KernelError::UntrustedIssuer)));
}

#[path = "capability_validation/issuance_admission.rs"]
mod issuance_admission;
use issuance_admission::FreezeChecks;

fn issuance_security_context(subject: &PublicKey) -> SecurityInvocationContext {
    issuance_security_context_at(subject, 1)
}

fn issuance_security_context_at(subject: &PublicKey, generation: u64) -> SecurityInvocationContext {
    SecurityInvocationContext::V1(SecurityInvocationContextV1::new(
        chio_security_types::ports::TenantId::new("tenant-issuance")
            .unwrap_or_else(|error| panic!("tenant: {error}")),
        chio_security_types::ports::SessionId::new("session-issuance")
            .unwrap_or_else(|error| panic!("session: {error}")),
        chio_security_types::PrincipalId::new(subject.id().to_hex())
            .unwrap_or_else(|error| panic!("principal: {error}")),
        chio_security_types::ports::IsolationEpochId::new("epoch-issuance")
            .unwrap_or_else(|error| panic!("epoch: {error}")),
        chio_security_types::ports::LineageId::new("lineage-issuance")
            .unwrap_or_else(|error| panic!("lineage: {error}")),
        generation,
    ))
}

#[test]
fn installed_issuance_admission_requires_context_and_allows_exact_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut kernel = make_kernel(make_config());
    let kernel_checks = Arc::new(FreezeChecks::default());
    kernel
        .set_capability_issuance_admission_authority(kernel_checks.clone())
        .unwrap_or_else(|error| panic!("install issuance admission: {error}"));
    let subject = Keypair::generate().public_key();

    assert!(matches!(
        kernel.issue_capability(&subject, ChioScope::default(), 60),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "authoritative tenant and lineage context is required for capability issuance"
    ));
    assert!(matches!(
        kernel.issue_aggregate_family_root(&subject, ChioScope::default(), 60, 2),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason.contains("tenant and lineage context")
    ));
    let context = issuance_security_context(&subject);
    kernel_checks.assert_checks(&context, 0);
    let issuer = issuance_admission::selected_issuer(&kernel);
    let capability = kernel.issue_capability_with_security_context(
        &subject,
        ChioScope::default(),
        60,
        &context,
    )?;
    kernel_checks.assert_checks(&context, 2);
    assert_eq!(capability.subject, subject.id());
    assert_eq!(capability.issuer, issuer.id());
    assert!(capability.verify_signature(&issuer)?);
    // The local admission checks do not create a signed workload binding.
    assert!(capability.security_binding()?.is_none());
    Ok(())
}

#[test]
fn installed_issuance_admission_rejects_freeze_and_principal_substitution() {
    let subject = Keypair::generate().public_key();
    let mut frozen_kernel = make_kernel(make_config());
    let frozen_kernel_checks = Arc::new(FreezeChecks::denying(1));
    frozen_kernel
        .set_capability_issuance_admission_authority(frozen_kernel_checks.clone())
        .unwrap_or_else(|error| panic!("install issuance admission: {error}"));
    assert!(matches!(
        frozen_kernel.issue_capability_with_security_context(
            &subject,
            ChioScope::default(),
            60,
            &issuance_security_context(&subject),
        ),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason.starts_with("active issuance freeze rejected capability admission:")
    ));
    frozen_kernel_checks.assert_checks(&issuance_security_context(&subject), 1);

    let mut open_kernel = make_kernel(make_config());
    let open_kernel_checks = Arc::new(FreezeChecks::default());
    open_kernel
        .set_capability_issuance_admission_authority(open_kernel_checks.clone())
        .unwrap_or_else(|error| panic!("install issuance admission: {error}"));
    let substituted = Keypair::generate().public_key();
    assert!(matches!(
        open_kernel.issue_capability_with_security_context(
            &subject,
            ChioScope::default(),
            60,
            &issuance_security_context(&substituted),
        ),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "capability issuance context does not bind the requested subject"
    ));
    open_kernel_checks.assert_checks(&issuance_security_context(&substituted), 0);
}

#[test]
fn kernel_accepts_capabilities_from_configured_authority() {
    let config = make_config();
    let issuer_id = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .unwrap();
    let mut kernel = make_kernel(config);
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let issuer_pin = issuance_admission::selected_issuer(&kernel);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);
    let request = make_request("req-authority-1", &cap, "read_file", "srv-a");

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(cap.issuer, issuer_id);
    assert!(cap.verify_signature(&issuer_pin).unwrap());
    assert_eq!(
        response.verdict,
        Verdict::Allow,
        "unexpected deny reason: {:?}",
        response.reason
    );
}

#[test]
fn kernel_reports_capability_issuer_trust() {
    let config = make_config();
    let authority = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .unwrap();
    let receipt = config.authorities.key_id(AuthorityRole::Receipt).unwrap();
    let untrusted = make_keypair().public_key().id();
    let kernel = make_kernel(config);

    assert!(kernel.capability_issuer_is_trusted(&authority));
    assert!(!kernel.capability_issuer_is_trusted(&receipt));
    assert!(!kernel.capability_issuer_is_trusted(&untrusted));
}

#[test]
fn expired_capability_denied() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let snapshot = kernel.authority_snapshot();
    let issuer = snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .unwrap();
    let now = current_unix_timestamp();
    let cap = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-expired".to_string(),
            issuer,
            subject: agent_kp.public_key().id(),
            scope,
            issued_at: now.checked_sub(60).unwrap(),
            expires_at: now,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        snapshot.authorities().capability(),
    )
    .unwrap();
    let request = make_request("req-1", &cap, "read_file", "srv-a");

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(reason.contains("expired"), "reason was: {reason}");

    // Denial also produces a receipt.
    assert_eq!(kernel.receipt_log().len(), 1);
    assert!(kernel.receipt_log().get(0).unwrap().is_denied());
}

#[test]
fn revoked_capability_denied() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);

    kernel.revoke_capability(&cap.id).unwrap();

    let request = make_request("req-1", &cap, "read_file", "srv-a");
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(reason.contains("revoked"), "reason was: {reason}");
}

#[test]
fn sqlite_revocation_store_survives_kernel_restart() {
    let path = unique_receipt_db_path("chio-kernel-revocations");
    let config = make_config();
    let original_slots = Arc::clone(&config.authorities);
    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);

    let cap = {
        let mut kernel = make_kernel(config);
        set_capability_trust_root_for_scope(&kernel, &scope);
        kernel.set_revocation_store(Box::new(SqliteRevocationStore::open(&path).unwrap()));
        kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

        let cap = make_capability(&kernel, &agent_kp, scope.clone(), 300);
        kernel.revoke_capability(&cap.id).unwrap();
        cap
    };

    let mut restored_config = make_config();
    restored_config.authorities = original_slots;
    let mut restarted = make_kernel(restored_config);
    set_capability_trust_root_for_scope(&restarted, &scope);
    restarted.set_revocation_store(Box::new(SqliteRevocationStore::open(&path).unwrap()));
    restarted.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let request = make_request("req-revoked-after-restart", &cap, "read_file", "srv-a");
    let response = restarted.evaluate_tool_call_blocking(&request).unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response.reason.as_deref().unwrap_or("").contains("revoked"),
        "reason was: {:?}",
        response.reason
    );

    let _ = std::fs::remove_file(path);
}

#[test]
fn out_of_scope_tool_denied() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new(
        "srv-a",
        vec!["read_file", "write_file"],
    )));

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);

    // Request write_file, but capability only grants read_file.
    let request = make_request("req-1", &cap, "write_file", "srv-a");
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("not in capability scope"),
        "reason was: {reason}"
    );
}

#[test]
fn subject_mismatch_denied() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);
    let mut request = make_request("req-1", &cap, "read_file", "srv-a");
    request.agent_id = make_keypair().public_key().id().to_hex();

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(reason.contains("does not match capability subject"));
}

#[test]
fn path_prefix_constraint_is_enforced() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let agent_kp = make_keypair();
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "read_file".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::PathPrefix("/app/src".to_string())],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);

    let allowed = make_request_with_arguments(
        "req-allow",
        &cap,
        "read_file",
        "srv-a",
        serde_json::json!({"path": "/app/src/lib.rs"}),
    );
    let denied = make_request_with_arguments(
        "req-deny",
        &cap,
        "read_file",
        "srv-a",
        serde_json::json!({"path": "/etc/passwd"}),
    );

    assert_eq!(
        kernel
            .evaluate_tool_call_blocking(&allowed)
            .unwrap()
            .verdict,
        Verdict::Allow
    );
    let denied_response = kernel.evaluate_tool_call_blocking(&denied).unwrap();
    assert_eq!(denied_response.verdict, Verdict::Deny);
    assert!(denied_response
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("not in capability scope"));
}

#[test]
fn domain_exact_constraint_is_enforced() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["fetch"])));

    let agent_kp = make_keypair();
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "fetch".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::DomainExact("api.example.com".to_string())],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);

    let allowed = make_request_with_arguments(
        "req-allow",
        &cap,
        "fetch",
        "srv-a",
        serde_json::json!({"url": "https://api.example.com/v1/data"}),
    );
    let denied = make_request_with_arguments(
        "req-deny",
        &cap,
        "fetch",
        "srv-a",
        serde_json::json!({"url": "https://evil.example.com/v1/data"}),
    );

    assert_eq!(
        kernel
            .evaluate_tool_call_blocking(&allowed)
            .unwrap()
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        kernel.evaluate_tool_call_blocking(&denied).unwrap().verdict,
        Verdict::Deny
    );
}

#[test]
fn unregistered_server_denied() {
    let kernel = make_kernel(make_config());
    // No tool servers registered.

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-missing", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);
    let request = make_request("req-1", &cap, "read_file", "srv-missing");

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(reason.contains("not registered"), "reason was: {reason}");
}

#[test]
fn untrusted_issuer_denied() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let rogue_kp = make_keypair();
    let agent_kp = make_keypair();

    // Sign a capability with the rogue key (not trusted by this kernel).
    let body = CapabilityTokenBody {
        id: "cap-rogue".to_string(),
        issuer: rogue_kp.public_key().id(),
        subject: agent_kp.public_key().id(),
        scope: make_scope(vec![make_grant("srv-a", "read_file")]),
        issued_at: current_unix_timestamp(),
        expires_at: current_unix_timestamp() + 300,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let snapshot = kernel.authority_snapshot();
    let receipt_id = snapshot
        .authorities()
        .key_id(AuthorityRole::Receipt)
        .unwrap();
    let receipt_key = snapshot
        .resolve(AuthorityRole::Receipt, &receipt_id)
        .unwrap();
    let rogue_pin = rogue_kp.public_key();
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(rogue_kp));
    let cap = CapabilityToken::sign(body, &signer).unwrap();
    assert!(cap.verify_signature(&rogue_pin).unwrap());
    assert!(snapshot
        .current_capability_issuer(&rogue_pin.id())
        .is_none());

    let request = ToolCallRequest {
        request_id: "req-rogue".to_string(),
        capability: cap,
        tool_name: "read_file".to_string(),
        server_id: "srv-a".to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments: serde_json::json!({}),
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
    };

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("not found among trusted") || reason.contains("not a trusted CA"),
        "reason was: {reason}"
    );
    assert_eq!(response.receipt.signer, receipt_id);
    assert!(response.receipt.verify_signature(&receipt_key).unwrap());
    assert!(matches!(
        response.receipt.decision,
        Some(chio_core::receipt::decision::Decision::Deny { .. })
    ));
}

#[test]
fn supplemental_authorization_is_rejected_before_dispatch_when_unconfigured() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));
    let agent = make_keypair();
    let capability = make_pinned_capability(
        &kernel,
        &agent,
        make_scope(vec![make_grant("srv-a", "read_file")]),
        300,
    );
    let request = ToolCallRequest {
        request_id: "req-supplemental-unconfigured".to_string(),
        capability,
        tool_name: "read_file".to_string(),
        server_id: "srv-a".to_string(),
        agent_id: agent.public_key().id().to_hex(),
        arguments: serde_json::json!({}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: Some(
            chio_core::capability::supplemental_authorization::OpaqueSupplementalAuthorization {
                signed_extension: "b3BhcXVl".to_string(),
            },
        ),
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("unsupported extension must produce a signed denial");

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.reason.as_deref().is_some_and(
        |reason| reason.contains("supplemental authorization requires an installed verifier")
    ));
}

#[test]
fn wildcard_server_grant_allows_real_server() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("filesystem", vec!["read_file"])));

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("*", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);

    let request = make_request("req-1", &cap, "read_file", "filesystem");
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Allow);
}

#[test]
fn revoked_ancestor_capability_denies_descendant() {
    let path = unique_receipt_db_path("chio-kernel-revoked-ancestor-lineage");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();

    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let parent_kp = make_keypair();
    let child_kp = make_keypair();
    let mut parent_grant = make_grant("srv-a", "read_file");
    parent_grant.operations.push(Operation::Delegate);
    let scope = make_scope(vec![parent_grant]);
    let parent = make_capability(&kernel, &parent_kp, scope.clone(), 300);
    seed_store
        .record_capability_snapshot(&parent, None)
        .unwrap();
    drop(seed_store);
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    set_capability_trust_root_for_scope(&kernel, &scope);
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();

    let snapshot = kernel.authority_snapshot();
    let delegator = RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_kp));
    let child = make_chain_bound_capability(
        &snapshot,
        "cap-child",
        &parent,
        &delegator,
        &child_kp.public_key(),
        scope.clone(),
        None,
    )
    .expect("issue child under independently pinned parent policy");

    kernel.revoke_capability(&parent.id).unwrap();

    let request = make_request("req-1", &child, "read_file", "srv-a");
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .unwrap_or("")
        .contains(&parent.id));

    let _ = std::fs::remove_file(path);
}

#[test]
fn delegated_tool_call_records_observed_capability_lineage() {
    let path = unique_receipt_db_path("chio-kernel-observed-lineage");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();

    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let parent_kp = make_keypair();
    let child_kp = make_keypair();
    let mut parent_grant = make_grant("srv-a", "read_file");
    parent_grant.operations.push(Operation::Delegate);
    let parent_scope = make_scope(vec![parent_grant]);
    let parent = make_capability(&kernel, &parent_kp, parent_scope.clone(), 300);
    let child_scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    seed_store
        .record_capability_snapshot(&parent, None)
        .unwrap();
    drop(seed_store);

    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    set_capability_trust_root_for_scope(&kernel, &parent_scope);
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();

    let snapshot = kernel.authority_snapshot();
    let delegator = RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_kp));
    let child = make_chain_bound_capability(
        &snapshot,
        "cap-observed-child",
        &parent,
        &delegator,
        &child_kp.public_key(),
        child_scope,
        None,
    )
    .expect("issue child under independently pinned parent policy");

    let response = kernel
        .evaluate_tool_call_blocking(&make_request("req-observed", &child, "read_file", "srv-a"))
        .unwrap();
    assert_eq!(
        response.verdict,
        Verdict::Allow,
        "unexpected deny reason: {:?}",
        response.reason
    );

    let reopened = SqliteReceiptStore::open(&path).unwrap();
    let chain = reopened.get_delegation_chain(&child.id).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].capability_id, parent.id);
    assert_eq!(chain[0].delegation_depth, 0);
    assert_eq!(chain[1].capability_id, child.id);
    assert_eq!(
        chain[1].parent_capability_id.as_deref(),
        Some(parent.id.as_str())
    );
    assert_eq!(chain[1].delegation_depth, 1);

    let _ = std::fs::remove_file(path);
}

#[test]
fn delegated_tool_call_without_parent_snapshot_denies() {
    let path = unique_receipt_db_path("chio-kernel-missing-parent-lineage");
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let parent_kp = make_keypair();
    let child_kp = make_keypair();

    let mut parent_grant = make_grant("srv-a", "read_file");
    parent_grant.operations.push(Operation::Delegate);
    let parent_scope = make_scope(vec![parent_grant]);
    let parent = make_capability(&kernel, &parent_kp, parent_scope.clone(), 300);
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    set_capability_trust_root_for_scope(&kernel, &parent_scope);
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();

    let child_scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    let snapshot = kernel.authority_snapshot();
    let delegator = RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_kp));
    let child = make_chain_bound_capability(
        &snapshot,
        "cap-missing-parent",
        &parent,
        &delegator,
        &child_kp.public_key(),
        child_scope,
        None,
    )
    .expect("issue child under independently pinned parent policy");

    let response = kernel
        .evaluate_tool_call_blocking(&make_request(
            "req-missing-parent",
            &child,
            "read_file",
            "srv-a",
        ))
        .unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("missing signed capability root snapshot"),
        "{reason}"
    );

    let _ = std::fs::remove_file(path);
}

// Strict issuance rejects malformed links before signing. Limit this path to
// admission refusal tests and check both the issuer and the expected refusal.
fn sign_refusal_fixture(
    snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
    token: &mut CapabilityToken,
    expected_refusal: &str,
) {
    let id = snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .unwrap();
    let issuer = snapshot.current_capability_issuer(&id).unwrap();
    assert_eq!(token.issuer, id);
    let (outcome, _) = chio_core_types::crypto::sign_wrapped_for_identity(
        snapshot.authorities().capability(),
        &issuer,
        chio_core_types::capability::token::CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
    )
    .unwrap();
    token.signature = outcome.signature;
    assert!(token.verify_signature(&issuer).unwrap());
    let error = token.validate_ordinary_delegation().unwrap_err();
    assert!(error.to_string().contains(expected_refusal), "{error}");
}

#[test]
fn delegated_tool_call_without_delegate_operation_denies() {
    let path = unique_receipt_db_path("chio-kernel-missing-delegate-op");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();

    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let parent_kp = make_keypair();
    let child_kp = make_keypair();

    let parent_scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    let parent = make_capability(&kernel, &parent_kp, parent_scope.clone(), 300);
    seed_store
        .record_capability_snapshot(&parent, None)
        .unwrap();
    drop(seed_store);
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    set_capability_trust_root_for_scope(&kernel, &parent_scope);
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();

    let child_scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    let snapshot = kernel.authority_snapshot();
    let delegator = RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_kp.clone()));
    let link = make_chain_bound_delegation_link(
        &parent.id,
        &delegator,
        child_kp.public_key().id(),
        &parent_scope,
        current_unix_timestamp(),
    )
    .unwrap();
    assert!(link.verify_signature(&parent_kp.public_key()).unwrap());
    // Preserve the Invoke-only policy. A valid identity witness cannot
    // authorize delegation on a grant that lacks Delegate.
    let mut child = make_direct_attenuated_capability(
        snapshot.authorities().capability(),
        child_kp.public_key().id(),
        child_scope,
    )
    .unwrap();
    child.id = "cap-missing-delegate".into();
    child.issued_at = link.timestamp;
    child.expires_at = parent.expires_at;
    child.delegation_chain = vec![link];
    child.keys = Some(KeySet::from_untrusted_keys([parent_kp.public_key()]).unwrap());
    sign_refusal_fixture(
        &snapshot,
        &mut child,
        "parent capability scope does not authorize delegation",
    );

    let response = kernel
        .evaluate_tool_call_blocking(&make_request(
            "req-missing-delegate",
            &child,
            "read_file",
            "srv-a",
        ))
        .unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("parent capability scope does not authorize delegation"),
        "{reason}"
    );

    let _ = std::fs::remove_file(path);
}

#[test]
fn delegated_tool_call_with_scope_escalation_denies() {
    let path = unique_receipt_db_path("chio-kernel-scope-escalation");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();

    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let parent_kp = make_keypair();
    let child_kp = make_keypair();
    let parent_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "read_file".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: vec![Constraint::PathPrefix("/workspace/safe".to_string())],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    let parent = make_capability(&kernel, &parent_kp, parent_scope.clone(), 300);
    seed_store
        .record_capability_snapshot(&parent, None)
        .unwrap();
    drop(seed_store);
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    set_capability_trust_root_for_scope(&kernel, &parent_scope);
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();

    let child_scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    let link_timestamp = current_unix_timestamp();
    let link = make_chain_bound_delegation_link(
        &parent.id,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_kp.clone())),
        child_kp.public_key().id(),
        &parent_scope,
        link_timestamp,
    )
    .unwrap();
    let child = make_escalated_plain_capability(
        &kernel,
        "cap-escalated-child",
        child_kp.public_key(),
        (parent_scope.clone(), child_scope.clone()),
        vec![link],
        &[parent_kp.public_key()],
    );

    let response = kernel
        .evaluate_tool_call_blocking(&make_request(
            "req-escalated-child",
            &child,
            "read_file",
            "srv-a",
        ))
        .unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    // A plain chain only passes scope through, so the escalated leaf is
    // refused at its hop before any subset comparison.
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("plain delegation link 0 does not match token scope hash"),
        "{reason}"
    );

    let _ = std::fs::remove_file(path);
}

#[test]
fn delegated_tool_call_with_delegatee_subject_mismatch_denies() {
    let path = unique_receipt_db_path("chio-kernel-delegatee-mismatch");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();

    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let parent_kp = make_keypair();
    let child_kp = make_keypair();
    let other_child_kp = make_keypair();
    let mut parent_grant = make_grant("srv-a", "read_file");
    parent_grant.operations.push(Operation::Delegate);
    let parent_scope = make_scope(vec![parent_grant]);
    let parent = make_capability(&kernel, &parent_kp, parent_scope.clone(), 300);
    seed_store
        .record_capability_snapshot(&parent, None)
        .unwrap();
    drop(seed_store);
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    set_capability_trust_root_for_scope(&kernel, &parent_scope);
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();

    let child_scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    let snapshot = kernel.authority_snapshot();
    let delegator = RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_kp.clone()));
    let mut child = make_chain_bound_capability(
        &snapshot,
        "cap-delegatee-mismatch",
        &parent,
        &delegator,
        &other_child_kp.public_key(),
        child_scope,
        None,
    )
    .unwrap();
    assert!(child.delegation_chain[0]
        .verify_signature(&parent_kp.public_key())
        .unwrap());
    child.subject = child_kp.public_key().id();
    assert_ne!(child.subject, child.delegation_chain[0].delegatee);
    sign_refusal_fixture(
        &snapshot,
        &mut child,
        "final delegatee does not match token subject",
    );

    let response = kernel
        .evaluate_tool_call_blocking(&make_request(
            "req-delegatee-mismatch",
            &child,
            "read_file",
            "srv-a",
        ))
        .unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("delegatee"));

    let _ = std::fs::remove_file(path);
}

#[test]
fn delegated_tool_call_exceeding_configured_max_depth_denies() {
    let path = unique_receipt_db_path("chio-kernel-max-delegation-depth");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();

    let mut config = make_config();
    config.max_delegation_depth = 1;
    let mut kernel = make_kernel(config);
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let root_kp = make_keypair();
    let parent_kp = make_keypair();
    let child_kp = make_keypair();

    let mut delegable_grant = make_grant("srv-a", "read_file");
    delegable_grant.operations.push(Operation::Delegate);
    let delegable_scope = make_scope(vec![delegable_grant.clone()]);
    let root = make_capability(&kernel, &root_kp, delegable_scope.clone(), 300);
    seed_store.record_capability_snapshot(&root, None).unwrap();

    let root_to_parent = make_chain_bound_delegation_link(
        &root.id,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(root_kp.clone())),
        parent_kp.public_key().id(),
        &delegable_scope,
        current_unix_timestamp(),
    )
    .unwrap();
    let snapshot = kernel.authority_snapshot();
    let parent = CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: "cap-max-depth-parent".to_string(),
            issuer: snapshot
                .authorities()
                .key_id(AuthorityRole::Capability)
                .unwrap(),
            subject: parent_kp.public_key().id(),
            scope: delegable_scope.clone(),
            issued_at: current_unix_timestamp(),
            expires_at: current_unix_timestamp() + 300,
            delegation_chain: vec![root_to_parent.clone()],
            aggregate_invocation_budget: None,
        },
        KeySet::from_untrusted_keys([root_kp.public_key()]).unwrap(),
        snapshot.authorities().capability(),
    )
    .unwrap();
    seed_store
        .record_capability_snapshot(&parent, Some(root.id.as_str()))
        .unwrap();
    drop(seed_store);

    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    set_capability_trust_root_for_scope(&kernel, &delegable_scope);
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();

    // A plain chain passes the delegated scope through unchanged.
    let child_scope = delegable_scope.clone();
    let parent_to_child = make_chain_bound_delegation_link(
        &parent.id,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_kp.clone())),
        child_kp.public_key().id(),
        &delegable_scope,
        current_unix_timestamp(),
    )
    .unwrap();
    let child = make_chain_bound_plain_capability(
        &kernel,
        "cap-max-depth-child",
        child_kp.public_key(),
        child_scope,
        vec![root_to_parent, parent_to_child],
        &[root_kp.public_key(), parent_kp.public_key()],
    );

    let response = kernel
        .evaluate_tool_call_blocking(&make_request("req-max-depth", &child, "read_file", "srv-a"))
        .unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("delegation depth 2 exceeds maximum 1"));

    let _ = std::fs::remove_file(path);
}

#[test]
fn delegated_tool_call_with_truncated_ancestor_chain_denies() {
    let path = unique_receipt_db_path("chio-kernel-truncated-lineage");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();

    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));

    let root_kp = make_keypair();
    let parent_kp = make_keypair();
    let child_kp = make_keypair();

    let mut delegable_grant = make_grant("srv-a", "read_file");
    delegable_grant.operations.push(Operation::Delegate);
    let delegable_scope = make_scope(vec![delegable_grant.clone()]);
    let root = make_capability(&kernel, &root_kp, delegable_scope.clone(), 300);
    seed_store.record_capability_snapshot(&root, None).unwrap();

    set_capability_trust_root_for_scope(&kernel, &delegable_scope);
    let snapshot = kernel.authority_snapshot();
    let issuer = snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .unwrap();
    let root_to_parent = make_chain_bound_delegation_link(
        &root.id,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(root_kp.clone())),
        parent_kp.public_key().id(),
        &delegable_scope,
        current_unix_timestamp(),
    )
    .unwrap();
    let parent = CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: "cap-truncated-parent".into(),
            issuer,
            subject: parent_kp.public_key().id(),
            scope: delegable_scope.clone(),
            issued_at: root_to_parent.timestamp,
            expires_at: root.expires_at,
            delegation_chain: vec![root_to_parent],
            aggregate_invocation_budget: None,
        },
        KeySet::from_untrusted_keys([root_kp.public_key()]).unwrap(),
        snapshot.authorities().capability(),
    )
    .unwrap();
    seed_store
        .record_capability_snapshot(&parent, Some(root.id.as_str()))
        .unwrap();
    drop(seed_store);

    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    kernel
        .register_budget_parent(parent.id.clone(), 10_000)
        .unwrap();

    let child_scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    // Deliberately omit the signed first hop from the leaf while keeping
    // the parent's genuine two-generation lineage in the store.
    let parent_to_child = make_chain_bound_delegation_link(
        &parent.id,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_kp.clone())),
        child_kp.public_key().id(),
        &delegable_scope,
        current_unix_timestamp(),
    )
    .unwrap();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&delegable_scope).unwrap(),
        child_scope_hash: scope_hash(&child_scope).unwrap(),
        normalized_subset_proof: compute_attenuation_witness(&delegable_scope, &child_scope)
            .unwrap(),
    };
    let child = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "cap-truncated-child".into(),
                issuer,
                subject: child_kp.public_key().id(),
                scope: child_scope,
                issued_at: parent_to_child.timestamp,
                expires_at: parent.expires_at,
                delegation_chain: vec![parent_to_child],
                aggregate_invocation_budget: None,
            },
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        KeySet::from_untrusted_keys([parent_kp.public_key()]).unwrap(),
        snapshot.authorities().capability(),
    )
    .unwrap();

    let response = kernel
        .evaluate_tool_call_blocking(&make_request(
            "req-truncated-lineage",
            &child,
            "read_file",
            "srv-a",
        ))
        .unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("root evidence is not a direct token"),
        "{reason}"
    );

    let _ = std::fs::remove_file(path);
}

#[test]
fn wildcard_tool_grant_allows_any_tool() {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["anything"])));

    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "*")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = make_capability(&kernel, &agent_kp, scope, 300);

    let request = make_request("req-1", &cap, "anything", "srv-a");
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(
        response.verdict,
        Verdict::Allow,
        "unexpected deny reason: {:?}",
        response.reason
    );
}

#[test]
fn in_memory_revocation_store() {
    let store = InMemoryRevocationStore::default();
    assert!(!store.is_revoked("cap-1").unwrap());
    assert!(store.revoke("cap-1").unwrap());
    assert!(store.is_revoked("cap-1").unwrap());
    assert!(!store.revoke("cap-1").unwrap());
}

#[test]
fn dpop_required_grant_allows_when_valid_proof_provided() {
    let agent_kp = Keypair::generate();
    let server = "dpop-srv";
    let tool = "secure_op";
    let (kernel, cap) = make_dpop_kernel_and_cap(&agent_kp, server, tool);

    let arguments = serde_json::json!({"action": "read"});
    let proof = make_dpop_proof(
        &agent_kp,
        &cap,
        server,
        tool,
        &arguments,
        "dpop-allow-nonce-001",
    );

    let request = ToolCallRequest {
        request_id: "req-dpop-allow".to_string(),
        capability: cap,
        tool_name: tool.to_string(),
        server_id: server.to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments,
        dpop_proof: Some(proof),
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(
        response.verdict,
        Verdict::Allow,
        "valid DPoP proof should allow; reason: {:?}",
        response.reason
    );
}

#[test]
fn dpop_required_grant_denies_when_no_proof_provided() {
    let agent_kp = Keypair::generate();
    let server = "dpop-srv";
    let tool = "secure_op";
    let (kernel, cap) = make_dpop_kernel_and_cap(&agent_kp, server, tool);

    let request = ToolCallRequest {
        request_id: "req-dpop-deny-no-proof".to_string(),
        capability: cap,
        tool_name: tool.to_string(),
        server_id: server.to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments: serde_json::json!({"action": "read"}),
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
    };

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(
        response.verdict,
        Verdict::Deny,
        "missing DPoP proof should deny"
    );
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("DPoP proof"),
        "denial reason should mention DPoP; got: {reason}"
    );
}

#[test]
fn dpop_required_grant_denies_when_proof_has_wrong_tool_name() {
    let agent_kp = Keypair::generate();
    let server = "dpop-srv";
    let tool = "secure_op";
    let (kernel, cap) = make_dpop_kernel_and_cap(&agent_kp, server, tool);

    let arguments = serde_json::json!({"action": "read"});
    // Proof claims wrong tool name -- binding check should fail.
    let proof = make_dpop_proof(
        &agent_kp,
        &cap,
        server,
        "other_tool",
        &arguments,
        "dpop-wrong-tool-nonce",
    );

    let request = ToolCallRequest {
        request_id: "req-dpop-deny-wrong-tool".to_string(),
        capability: cap,
        tool_name: tool.to_string(),
        server_id: server.to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments,
        dpop_proof: Some(proof),
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(
        response.verdict,
        Verdict::Deny,
        "proof with wrong tool name should deny"
    );
}

#[test]
fn dpop_not_required_grant_allows_without_proof() {
    // Verify non-DPoP grants are unaffected.
    let mut kernel = make_kernel(make_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(EchoServer::new("srv", vec!["echo"])));

    let grant = make_grant("srv", "echo");
    let scope = make_scope(vec![grant]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), scope, 3600)
        .unwrap();

    let request = make_request("req-no-dpop", &cap, "echo", "srv");
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(
        response.verdict,
        Verdict::Allow,
        "non-DPoP grant should allow without proof"
    );
}

#[test]
fn kernel_error_report_includes_out_of_scope_context() {
    let report = KernelError::OutOfScope {
        tool: "read_file".to_string(),
        server: "fs".to_string(),
    }
    .report();

    assert_eq!(report.code, "CHIO-KERNEL-OUT-OF-SCOPE-TOOL");
    assert_eq!(report.context["tool"], "read_file");
    assert_eq!(report.context["server"], "fs");
    assert!(report
        .suggested_fix
        .contains("Issue a capability that grants this tool"));
}

#[test]
fn kernel_error_report_includes_request_cancel_context() {
    let report = KernelError::RequestCancelled {
        request_id: "req-123".to_string().into(),
        reason: "operator cancelled".to_string(),
    }
    .report();

    assert_eq!(report.code, "CHIO-KERNEL-REQUEST-CANCELLED");
    assert_eq!(report.context["request_id"], "req-123");
    assert_eq!(report.context["reason"], "operator cancelled");
    assert!(report.suggested_fix.contains("cancelled request ID"));
}
struct AdmissionTestClock(std::sync::atomic::AtomicU64);

impl chio_security_types::clock::Clock for AdmissionTestClock {
    fn read(
        &self,
    ) -> Result<chio_security_types::clock::ClockReading, chio_security_types::clock::ClockError>
    {
        use chio_security_types::clock::{ClockError, ClockReading, MonotonicInstant, UnixMillis};
        let milliseconds = self.0.load(Ordering::SeqCst);
        if milliseconds == 0 {
            return Err(ClockError::Unavailable);
        }
        Ok(ClockReading::new(
            UnixMillis::new(milliseconds),
            MonotonicInstant::from_nanos(milliseconds * 1_000_000),
        ))
    }
}

fn admission_clock_fixture(
    clock: Arc<AdmissionTestClock>,
) -> Result<(ChioKernel, CapabilityToken), Box<dyn std::error::Error>> {
    let mut config = make_config();
    let scope = ChioScope::default();
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .unwrap();
    assert!(config
        .capability_trust_roots
        .insert(issuer, scope_hash(&scope)?)
        .is_none());
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "pre-admit-owned-clock".into(),
            issuer,
            subject: make_keypair().public_key().id(),
            scope,
            issued_at: 100,
            expires_at: 110,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        config.authorities.capability(),
    )?;
    Ok((ChioKernel::new_with_clock(config, clock)?, token))
}

#[test]
fn pre_admit_clock_accepts_before_exact_expiry() -> Result<(), Box<dyn std::error::Error>> {
    let (kernel, token) =
        admission_clock_fixture(Arc::new(AdmissionTestClock(AtomicU64::new(109_999))))?;
    let _verified =
        kernel.verify_capability_full_pre_admit(&kernel.authority_snapshot(), &token, None, 109)?;
    Ok(())
}

#[test]
fn pre_admit_clock_rejects_fresh_exact_expiry() -> Result<(), Box<dyn std::error::Error>> {
    let (kernel, token) =
        admission_clock_fixture(Arc::new(AdmissionTestClock(AtomicU64::new(110_000))))?;
    let result =
        kernel.verify_capability_full_pre_admit(&kernel.authority_snapshot(), &token, None, 109);
    assert!(matches!(result, Err(reason) if reason.contains("expired")));
    Ok(())
}

#[test]
fn pre_admit_clock_retains_later_caller_floor() -> Result<(), Box<dyn std::error::Error>> {
    let (kernel, token) =
        admission_clock_fixture(Arc::new(AdmissionTestClock(AtomicU64::new(109_000))))?;
    let result =
        kernel.verify_capability_full_pre_admit(&kernel.authority_snapshot(), &token, None, 110);
    assert!(matches!(result, Err(reason) if reason.contains("expired")));
    Ok(())
}

#[test]
fn pre_admit_clock_preserves_unavailable_cause() -> Result<(), Box<dyn std::error::Error>> {
    let (kernel, token) = admission_clock_fixture(Arc::new(AdmissionTestClock(AtomicU64::new(0))))?;
    assert_eq!(
        kernel
            .verify_capability_full_pre_admit(&kernel.authority_snapshot(), &token, None, 109)
            .map(|_| ()),
        Err(KernelError::Clock(chio_security_types::clock::ClockError::Unavailable).to_string()),
    );
    Ok(())
}

#[test]
fn pre_admit_clock_preserves_regression_cause() -> Result<(), Box<dyn std::error::Error>> {
    let clock = Arc::new(AdmissionTestClock(AtomicU64::new(109_000)));
    let (kernel, token) = admission_clock_fixture(clock.clone())?;
    assert_eq!(kernel.read_authority_time()?.get(), 109_000);
    clock.0.store(108_000, Ordering::SeqCst);
    assert_eq!(
        kernel
            .verify_capability_full_pre_admit(&kernel.authority_snapshot(), &token, None, 109)
            .map(|_| ()),
        Err(
            KernelError::Clock(chio_security_types::clock::ClockError::WallClockRegression)
                .to_string()
        ),
    );
    Ok(())
}
