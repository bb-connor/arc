use super::*;
use chio_core::capability::attenuation::scope_hash;
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core_types::crypto::{AuthorityRole, KeySet, PublicKey, RoleSigner};
use chio_federation::bilateral::{
    BilateralCoSigningError, BilateralCoSigningProtocol, DsseCoSigningRequest,
    DsseCoSigningResponse, InProcessCoSigner,
};
use chio_federation::bilateral_dsse::{verify_chio_bilateral_dsse_envelope, DsseEnvelope};
use chio_federation::trust_establishment::{
    ConformanceTier, FederationPeer, KernelTrustExchange, PeerHandshakeEnvelope,
};
use chio_kernel::{
    AuthorityProfile, FederationTreatyAdmissionBinding, FederationTreatyVerification,
    KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
    QualifiedAdmissionProjectionStore, RuntimeAdmissionContext, RuntimeAdmissionDecision,
    RuntimeAdmissionHook, VerifiedFederationTreatyMaterial,
};
use chio_store_sqlite::SqliteReceiptStore;

#[path = "../support/treaty_dsse.rs"]
mod treaty_dsse;
use treaty_dsse::TreatyDsseAdmissionHook;

const ORIGIN: &str = "kernel.org-a";
const HOST: &str = "kernel.org-b";

// Both owners use the same operator pins. Neither an accepted handshake nor
// a persisted treaty supplies the signing key for a bilateral statement.
struct FederationKeys {
    origin_identity: PublicKey,
    origin_dsse: Arc<Keypair>,
    local_dsse: PublicKey,
    receipt: PublicKey,
    authorities: Arc<KernelAuthorities>,
}

impl FederationKeys {
    fn provision() -> Result<(Self, FederationPeer), Box<dyn Error>> {
        let identity = Arc::new(Keypair::generate());
        let origin_identity = identity.public_key();
        let origin_dsse = Arc::new(Keypair::generate());
        let local_dsse = Arc::new(Keypair::generate());
        let receipt = Arc::new(Keypair::generate());
        let fresh = |role| RoleSigner::new(role, Arc::new(Keypair::generate()));
        let authorities = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, receipt.clone()),
                dispatch: fresh(AuthorityRole::Dispatch),
                capability: fresh(AuthorityRole::Capability),
                checkpoint: Some(fresh(AuthorityRole::Checkpoint)),
                finding_pool: None,
                exempt_dsse: Some(RoleSigner::new(
                    AuthorityRole::ExemptDsse,
                    local_dsse.clone(),
                )),
            },
            AuthorityProfile::CheckpointingFederated,
        )?
        .with_federation_peer(
            ORIGIN.into(),
            origin_identity.clone(),
            origin_dsse.public_key(),
        )?;
        let trust = KernelTrustExchange::new_with_backend(
            HOST,
            Box::new(fresh(AuthorityRole::FederationIdentity)),
        )
        .with_trusted_peer(ORIGIN, origin_identity.clone());
        let now = now_unix_ms()? / 1_000;
        let envelope = PeerHandshakeEnvelope::sign_with_backend(
            ORIGIN,
            HOST,
            "retained-federation-sqlite",
            now,
            ConformanceTier::Bronze,
            &RoleSigner::new(AuthorityRole::FederationIdentity, identity),
        )?;
        let peer = trust.accept_envelope(&envelope, ORIGIN, now)?;
        assert_eq!(peer.public_key.id(), origin_identity.id());
        assert_eq!(peer.public_key.as_bytes(), origin_identity.as_bytes());
        Ok((
            Self {
                origin_identity,
                origin_dsse,
                local_dsse: local_dsse.public_key(),
                receipt: receipt.public_key(),
                authorities: Arc::new(authorities),
            },
            peer,
        ))
    }

    fn config(&self, policy: &ChioScope) -> Result<KernelConfig, Box<dyn Error>> {
        let mut config = caller_kernel_config(self.authorities.clone());
        let issuer = self
            .authorities
            .key_id(AuthorityRole::Capability)
            .ok_or("issuer")?;
        config
            .capability_trust_roots
            .insert(issuer, scope_hash(policy)?);
        for (role, key) in [
            (
                AuthorityRole::FederationIdentity,
                self.origin_identity.clone(),
            ),
            (AuthorityRole::ExemptDsse, self.origin_dsse.public_key()),
        ] {
            config
                .verify_only_keys
                .insert(role, KeySet::from_untrusted_keys([key])?);
        }
        Ok(config)
    }

    fn origin_signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::ExemptDsse, self.origin_dsse.clone())
    }

    fn check_bilateral(
        &self,
        envelope: &DsseEnvelope,
        receipt: &ChioReceipt,
    ) -> Result<(), Box<dyn Error>> {
        let origin = self.origin_dsse.public_key();
        let verify = |a, b| verify_chio_bilateral_dsse_envelope(envelope, a, b);
        assert!(matches!(
            verify(&self.origin_identity, &self.local_dsse),
            Err(BilateralCoSigningError::OrgASignatureInvalid)
        ));
        assert!(matches!(
            verify(&origin, &self.receipt),
            Err(BilateralCoSigningError::OrgBSignatureInvalid)
        ));
        let statement = verify(&origin, &self.local_dsse)?;
        assert_eq!(statement.predicate.tool_server_a.kernel_id, ORIGIN);
        assert_eq!(statement.predicate.tool_server_b.kernel_id, HOST);
        assert_eq!(statement.predicate.invocation_id, receipt.id);
        assert_eq!(statement.subject.len(), 1);
        assert_eq!(
            statement.subject[0].digest.sha256,
            sha256_hex(&canonical_json_bytes(&receipt.body())?)
        );
        let treaty = statement
            .predicate
            .treaty_binding_ref
            .ok_or("original treaty")?;
        assert_eq!(treaty.treaty_id, "treaty-buyer-vendor");
        assert_eq!(treaty.admission_report_sha256, "3".repeat(64));
        assert_eq!(treaty.request_sha256, receipt.action.parameter_hash);
        assert_eq!(treaty.outcome_sha256, receipt.content_hash);
        assert_eq!(
            treaty.remote_receipt_sha256,
            sha256_hex(&canonical_json_bytes(receipt)?)
        );
        Ok(())
    }
}

fn treaty_snapshot(
    config: &KernelConfig,
) -> Result<Arc<KernelAuthoritySnapshot>, KernelAuthoritiesError> {
    KernelAuthoritySnapshot::new_with_roots(
        config.authorities.clone(),
        &config.verify_only_keys,
        &config.capability_issuers,
        &config.capability_trust_roots,
    )
    .map(Arc::new)
}

#[test]
fn sqlite_federation_rejects_swapped_peer_identity_and_dsse_pins() -> Result<(), Box<dyn Error>> {
    let (keys, _) = FederationKeys::provision()?;
    let mut config = keys.config(&scope())?;
    treaty_snapshot(&config)?;
    // Both keys remain available, but each is installed for the wrong role.
    config.verify_only_keys.insert(
        AuthorityRole::FederationIdentity,
        KeySet::from_untrusted_keys([keys.origin_dsse.public_key()])?,
    );
    config.verify_only_keys.insert(
        AuthorityRole::ExemptDsse,
        KeySet::from_untrusted_keys([keys.origin_identity.clone()])?,
    );
    assert!(matches!(
        treaty_snapshot(&config),
        Err(KernelAuthoritiesError::InvalidResolverKeys)
    ));
    Ok(())
}

fn serving_kernel(
    config: KernelConfig,
    peer: FederationPeer,
    authority: &SqliteAuthorityStore,
    receipts: Arc<SqliteReceiptStore>,
    origins: Arc<RetainedTestOrigins>,
) -> Result<ChioKernel, Box<dyn Error>> {
    let authorities = config.authorities.clone();
    let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?
        .with_federation_peers(vec![peer]);
    assert!(kernel.has_installed_authorities(&authorities));
    kernel.set_federation_local_kernel_id(HOST);
    // Wait on the actor's verification barrier before using either owner.
    receipts.flush_receipt_writes()?;
    kernel.set_receipt_store_handle(receipts.clone())?;
    assert!(
        !receipts.writer_serving_closed(),
        "{:?}",
        receipts.receipt_store_health()?
    );
    kernel.set_durable_admission_store(
        Arc::new(authority.admission_operation_store()),
        Arc::new(authority.tool_outcome_store()),
        authority.mutation_fence(),
        origins.clone(),
        origins.clone(),
    )?;
    kernel.set_budget_store_handle(Arc::new(authority.budget_store()));
    Ok(kernel)
}

struct UnavailableCosigner(Arc<AtomicU64>);

impl BilateralCoSigningProtocol for UnavailableCosigner {
    fn request_dsse_cosignature(
        &self,
        _: &DsseCoSigningRequest,
    ) -> Result<DsseCoSigningResponse, BilateralCoSigningError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(BilateralCoSigningError::PeerRejected(
            "injected outage after local completion".into(),
        ))
    }
}

struct RejectNewRuntimeAdmission(Arc<AtomicU64>);

impl RuntimeAdmissionHook for RejectNewRuntimeAdmission {
    fn name(&self) -> &str {
        "no-new-admission-during-recovery"
    }

    fn evaluate(
        &self,
        _: &RuntimeAdmissionContext<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(RuntimeAdmissionDecision::deny(
            "fresh admission is deliberately unavailable",
            None,
        ))
    }
}

#[test]
fn sqlite_retained_federation_context_survives_owner_restart_without_redispatch(
) -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    secure_directory(directory.path())?;
    let lock_root = directory.path().join("locks");
    create_private_directory(&lock_root)?;
    let database = directory.path().join("authority.db");
    let receipts = directory.path().join("receipts.db");
    let (keys, peer) = FederationKeys::provision()?;
    let subject = Keypair::generate().public_key();
    let mut policy = scope();
    policy.grants[0].max_invocations = Some(2);
    let config = keys.config(&policy)?;
    let restart_config = keys.config(&policy)?;
    let snapshot = treaty_snapshot(&config)?;
    let original_receipt = config.authorities.freeze(AuthorityRole::Receipt)?;
    assert_eq!(original_receipt.key_id(), keys.receipt.id());
    SqliteAuthorityStore::provision(&database, &lock_root)?;
    let origins = RetainedTestOrigins::new();
    let invocations = Arc::new(AtomicU64::new(0));

    let (request, operation_id, raw_before, receipt_before, before) = {
        let authority = SqliteAuthorityStore::open_serving_with_clock(
            &database,
            &lock_root,
            chio_test_support::clock::clock(),
        )?;
        let operations = authority.admission_operation_store();
        let outcomes = authority.tool_outcome_store();
        let receipt_store = SqliteReceiptStore::open(
            &receipts,
            kernel_checkpoint_trust(receipt_trust(keys.receipt.clone())?, &config.authorities)?,
        )?;
        let mut kernel = serving_kernel(
            config,
            peer.clone(),
            &authority,
            Arc::new(receipt_store),
            origins.clone(),
        )?;
        kernel.set_runtime_admission_hook(Arc::new(TreatyDsseAdmissionHook::new(
            keys.origin_dsse.clone(),
            snapshot,
            keys.receipt.clone(),
            keys.local_dsse.clone(),
        )));
        let outages = Arc::new(AtomicU64::new(0));
        kernel.set_federation_cosigner(Arc::new(UnavailableCosigner(outages.clone())));
        kernel.register_tool_server(Box::new(MutationServer {
            invocations: invocations.clone(),
        }));
        let capability = kernel.issue_capability(&subject, policy, 300)?;
        let mut request = request(&capability);
        request.federated_origin_kernel_id = Some(ORIGIN.into());
        let result = kernel.evaluate_tool_call_blocking(&request);
        assert!(
            matches!(result, Err(KernelError::Internal(reason)) if reason.contains("bilateral co-sign failed"))
        );
        assert_eq!(outages.load(Ordering::SeqCst), 1);
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
        let projected = operations.list_admission_receipts_after(None, 10)?;
        assert_eq!(projected.len(), 1);
        assert!(projected[0].verify_signature_for_subject(&keys.receipt, &subject.id())?);
        assert!(kernel.federation_dsse_envelope(&projected[0].id).is_none());
        let receipt_before = canonical_json_bytes(&projected[0])?;
        let metadata: AdmissionReceiptMetadataV1 = serde_json::from_value(
            projected[0].metadata.as_ref().ok_or("receipt metadata")?
                [ADMISSION_RECEIPT_METADATA_KEY]
                .clone(),
        )?;
        assert_eq!(metadata.projected_state, AdmissionOperationState::Completed);
        let operation_id = metadata.operation_id;
        let raw = outcomes
            .load_raw_invocation_by_operation(&operation_id)?
            .ok_or("raw outcome")?;
        let raw_before = raw.canonical_blob()?.bytes().to_vec();
        let persisted = raw.to_persisted();
        assert_eq!(persisted.receipt_signing_identity, original_receipt);
        assert!(persisted.federation_context_json.is_some());
        assert_eq!(
            authority
                .budget_store()
                .get_usage(&capability.id, 0)?
                .ok_or("usage")?
                .invocation_count,
            1
        );
        (
            request,
            operation_id,
            raw_before,
            receipt_before,
            authority.mutation_fence(),
        )
    };

    // Drop every old owner handle before reopening the physical authority.
    let authority = SqliteAuthorityStore::open_serving_with_clock(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
    )?;
    let after = authority.mutation_fence();
    assert_eq!(after.store_uuid, before.store_uuid);
    assert_ne!(after.lease_id, before.lease_id);
    assert!(after.owner_epoch > before.owner_epoch);
    let outcomes = authority.tool_outcome_store();
    let receipt_store = SqliteReceiptStore::open_existing(
        &receipts,
        kernel_checkpoint_trust(
            receipt_trust(keys.receipt.clone())?,
            &restart_config.authorities,
        )?,
    )?;
    let mut kernel = serving_kernel(
        restart_config,
        peer,
        &authority,
        Arc::new(receipt_store),
        origins.clone(),
    )?;
    kernel.register_tool_server(Box::new(MutationServer {
        invocations: invocations.clone(),
    }));
    let admissions = Arc::new(AtomicU64::new(0));
    kernel.set_runtime_admission_hook(Arc::new(RejectNewRuntimeAdmission(admissions.clone())));
    kernel.set_federation_cosigner(Arc::new(InProcessCoSigner::new(
        ORIGIN,
        keys.origin_signer(),
        keys.local_dsse.clone(),
        keys.receipt.clone(),
    )?));
    // Public replay still requires a registered target, live peer and valid capability.
    // The already executed operation must not reacquire runtime admission.
    let response = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert!(response
        .receipt
        .verify_signature_for_subject(&keys.receipt, &subject.id())?);
    assert_eq!(canonical_json_bytes(&response.receipt)?, receipt_before);
    assert_eq!(admissions.load(Ordering::SeqCst), 0);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    let raw = outcomes
        .load_raw_invocation_by_operation(&operation_id)?
        .ok_or("raw after restart")?;
    assert_eq!(raw.canonical_blob()?.bytes(), raw_before.as_slice());
    assert_eq!(
        authority
            .budget_store()
            .get_usage(&request.capability.id, 0)?
            .ok_or("usage")?
            .invocation_count,
        1
    );
    let envelope = kernel
        .federation_dsse_envelope(&response.receipt.id)
        .ok_or("recovered bilateral statement")?;
    keys.check_bilateral(&envelope, &response.receipt)?;
    let repeated = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(repeated.verdict, Verdict::Allow);
    assert_eq!(
        canonical_json_bytes(&repeated.receipt)?,
        canonical_json_bytes(&response.receipt)?
    );
    assert_eq!(admissions.load(Ordering::SeqCst), 0);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}
