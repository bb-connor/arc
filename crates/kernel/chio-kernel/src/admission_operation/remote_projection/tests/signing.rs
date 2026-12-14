use super::*;
use crate::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot};
use chio_core::crypto::{KeySet, Signer, SigningMessage, SigningOutcome};
use std::sync::atomic::{AtomicBool, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn snapshot() -> TestResult<Arc<KernelAuthoritySnapshot>> {
    let slot = |role| RoleSigner::new(role, Arc::new(Keypair::generate()));
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: slot(AuthorityRole::Receipt),
            dispatch: slot(AuthorityRole::Dispatch),
            capability: slot(AuthorityRole::Capability),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    Ok(Arc::new(KernelAuthoritySnapshot::new(
        Arc::new(slots),
        &Default::default(),
        &KeySet::default(),
    )?))
}

fn incident() -> TestResult<(AdmissionOperationV1, AdmissionTerminalProjection)> {
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::GovernedActiveResponse,
        namespace: AuthenticatedRequestNamespace::for_local_system(AdmissionIdentifier::try_new(
            "coordinator_authority_id",
            "remote-store",
        )?)?,
        request_id: AdmissionIdentifier::try_new("request_id", "remote-request")?,
        capability_id: AdmissionIdentifier::try_new("capability_id", "remote-capability")?,
        authorization_capability_hash: AdmissionDigest::try_new(
            "authorization_capability_hash",
            sha256_hex(b"capability"),
        )?,
        request_binding: AdmissionRequestBindingV1::new(
            AdmissionDigest::try_new("immutable_request_hash", sha256_hex(b"request"))?,
            AdmissionParticipantRequirements {
                approval: true,
                ..AdmissionParticipantRequirements::NONE
            },
        )?,
        policy_hash: AdmissionDigest::try_new("policy_hash", sha256_hex(b"policy"))?,
        effect_class: SideEffectClass::SideEffecting,
    })?;
    let source = AdmissionOperationV1::prepare(binding, 3)?;
    let context = AdmissionProjectionContext {
        operation_id: source.binding().operation_id().clone(),
        request_id: source.binding().request_id().clone(),
        expected_operation_version: source.version(),
        trusted_time_unix_ms: 50_000,
        coordinator_lease_id: AdmissionIdentifier::try_new("coordinator_lease_id", "claim")?,
        coordinator_lease_epoch: source.coordinator_lease_epoch(),
        store_fence: StoreMutationFence {
            store_uuid: "remote-store".into(),
            lease_id: "owner".into(),
            owner_epoch: 3,
        },
    };
    let projection = verified_pre_dispatch_incident_projection(&source, context)?;
    Ok((source, projection))
}

fn capabilities() -> AdmissionProjectionCapabilities {
    AdmissionProjectionCapabilities {
        operation_terminal: true,
        incident_terminal: true,
        ..Default::default()
    }
}

#[test]
fn remote_terminal_is_the_verified_successor_and_preserves_purpose() -> TestResult {
    let (source, projection) = incident()?;
    let original = snapshot()?;
    let authority = |usage| {
        OriginalAdmissionAuthority::for_test(source.binding(), Arc::clone(&original), usage)
    };
    let fresh = authority(AdmissionAuthorityUse::Fresh)?;
    let historical = authority(AdmissionAuthorityUse::Historical)?;
    let signer = original.authorities().receipt()?;
    let (envelope, terminal) = SignedAdmissionTerminalProjectionV1::from_verified_with_terminal(
        &source,
        &projection,
        &capabilities(),
        &signer,
        &fresh,
    )?;
    let expected = source.apply_terminal_projection(
        &projection,
        &capabilities(),
        &fresh,
        AdmissionAuthorityUse::Fresh,
    )?;
    assert_eq!(&terminal.operation_id, source.binding().operation_id());
    assert_eq!(
        terminal.state,
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(Some(&terminal.replay), expected.terminal_replay());
    assert_eq!(
        terminal,
        envelope
            .verify(&historical, AdmissionAuthorityUse::Historical)?
            .terminal()?
    );
    assert!(envelope
        .verify(&historical, AdmissionAuthorityUse::Fresh)
        .is_err());
    assert!(SignedAdmissionTerminalProjectionV1::from_verified(
        &source,
        &projection,
        &capabilities(),
        &signer,
        &historical,
    )
    .is_err());
    let envelope_only = SignedAdmissionTerminalProjectionV1::from_verified(
        &source,
        &projection,
        &capabilities(),
        &signer,
        &fresh,
    )?;
    assert_eq!(
        envelope_only
            .verify(&fresh, AdmissionAuthorityUse::Fresh)?
            .terminal()?,
        terminal
    );
    Ok(())
}

#[test]
fn a_valid_replacement_receipt_signature_cannot_choose_its_own_authority() -> TestResult {
    let (source, projection) = incident()?;
    let original = snapshot()?;
    let replacement = snapshot()?;
    let fresh = OriginalAdmissionAuthority::for_test(
        source.binding(),
        Arc::clone(&original),
        AdmissionAuthorityUse::Fresh,
    )?;
    let foreign = OriginalAdmissionAuthority::for_test(
        source.binding(),
        Arc::clone(&replacement),
        AdmissionAuthorityUse::Fresh,
    )?;
    let signer = replacement.authorities().receipt()?;
    assert_eq!(
        SignedAdmissionTerminalProjectionV1::from_verified_with_terminal(
            &source,
            &projection,
            &capabilities(),
            &signer,
            &fresh,
        ),
        Err(AdmissionOperationError::TerminalProjectionBindingMismatch)
    );
    let envelope = SignedAdmissionTerminalProjectionV1::from_verified(
        &source,
        &projection,
        &capabilities(),
        &signer,
        &foreign,
    )?;
    assert!(envelope
        .verify(&foreign, AdmissionAuthorityUse::Fresh)
        .is_ok());
    assert!(envelope
        .verify(&fresh, AdmissionAuthorityUse::Fresh)
        .is_err());
    Ok(())
}

// The wrapper sees a consistent replacement. The projection must still
// enforce the original selection made before the backend rotated.
struct RotatingReceipt {
    original: PublicKey,
    replacement: Keypair,
    selected: AtomicBool,
    signed: AtomicBool,
}

impl Signer for RotatingReceipt {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        if self.selected.swap(true, Ordering::SeqCst) {
            Ok(self.replacement.public_key())
        } else {
            Ok(self.original.clone())
        }
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.signed.store(true, Ordering::SeqCst);
        self.replacement.sign(message)
    }
}

#[test]
fn a_backend_rotation_during_projection_never_changes_the_receipt_pin() -> TestResult {
    let (source, projection) = incident()?;
    let fresh = OriginalAdmissionAuthority::for_test(
        source.binding(),
        snapshot()?,
        AdmissionAuthorityUse::Fresh,
    )?;
    let backend = Arc::new(RotatingReceipt {
        original: fresh.receipt_key().clone(),
        replacement: Keypair::generate(),
        selected: AtomicBool::new(false),
        signed: AtomicBool::new(false),
    });
    let role = RoleSigner::new(AuthorityRole::Receipt, backend.clone());
    let signer = ReceiptSigner::new(&role).map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        SignedAdmissionTerminalProjectionV1::from_verified_with_terminal(
            &source,
            &projection,
            &capabilities(),
            &signer,
            &fresh,
        ),
        Err(AdmissionOperationError::TerminalProjectionBindingMismatch)
    );
    assert!(backend.signed.load(Ordering::SeqCst));
    Ok(())
}
