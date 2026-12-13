use super::*;

use chio_core::crypto::{Keypair, SigningMessage, SigningOutcome};
use chio_core::receipt::security::{
    ActiveDefensePolicyBinding, ActiveDefenseReceiptHeader, FlowDenialReceiptBody,
};
use chio_security_types::ports::{
    Digest32, ErrorCode, EventId, OpaqueReceiptRef, RecordId, TenantId,
};
use std::sync::atomic::{AtomicUsize, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

enum Fault {
    None,
    OfflineAfterEnrollment,
    RotateBeforeSigning,
    WrongSignature,
    RotateAfterRoleCheck,
}

struct Backend {
    key: Keypair,
    replacement: Keypair,
    fault: Fault,
    reads: AtomicUsize,
    signatures: AtomicUsize,
    post_sign_reads: AtomicUsize,
}

impl Backend {
    fn new(fault: Fault) -> Arc<Self> {
        Arc::new(Self {
            key: Keypair::from_seed(&[64; 32]),
            replacement: Keypair::from_seed(&[65; 32]),
            fault,
            reads: AtomicUsize::new(0),
            signatures: AtomicUsize::new(0),
            post_sign_reads: AtomicUsize::new(0),
        })
    }

    fn signer(self: &Arc<Self>, role: AuthorityRole) -> Arc<RoleSigner> {
        Arc::new(RoleSigner::new(role, self.clone()))
    }

    fn enroll(self: &Arc<Self>) -> Result<SecurityReceiptAuthority, Error> {
        SecurityReceiptAuthority::new(self.signer(AuthorityRole::Receipt), self.key.public_key())
    }
}

impl Signer for Backend {
    fn public_key(&self) -> Result<PublicKey, Error> {
        let enrolled = self.reads.fetch_add(1, Ordering::SeqCst) > 0;
        match self.fault {
            Fault::OfflineAfterEnrollment if enrolled => {
                Err(Error::SigningFailed("offline".into()))
            }
            Fault::RotateBeforeSigning if enrolled => Ok(self.replacement.public_key()),
            // The role signer checks the outcome first. Rotate between that
            // check and the control plane's final read of the backend key.
            Fault::RotateAfterRoleCheck
                if self.signatures.load(Ordering::SeqCst) > 0
                    && self.post_sign_reads.fetch_add(1, Ordering::SeqCst) > 0 =>
            {
                Ok(self.replacement.public_key())
            }
            _ => Ok(self.key.public_key()),
        }
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, Error> {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        if matches!(self.fault, Fault::WrongSignature) {
            return Ok(SigningOutcome {
                public_key: self.key.public_key(),
                signature: self.replacement.sign(message)?.signature,
            });
        }
        self.key.sign(message)
    }
}

fn native_body(pin: &PublicKey) -> TestResult<ChioReceiptBody> {
    let evidence = ActiveDefenseReceiptBody::FlowDenial(FlowDenialReceiptBody {
        header: ActiveDefenseReceiptHeader::new(
            1_700_000_000_123,
            TenantId::new("tenant")?,
            RecordId::new("transition")?,
            vec![OpaqueReceiptRef::new("prior")?],
        )?,
        policy: ActiveDefensePolicyBinding {
            policy_version: RecordId::new("policy")?,
            policy_hash: Digest32::new([1; 32]),
        },
        request_hash: Digest32::new([2; 32]),
        source_label_hash: Digest32::new([3; 32]),
        destination_label_hash: Digest32::new([4; 32]),
        guard_evidence_hash: Digest32::new([5; 32]),
        denial_code: ErrorCode::new("flow.clearance_denied")?,
        event_id: EventId::new("event")?,
    });
    Ok(NativeSecurityReceiptSink::expected_system_receipt(
        &evidence,
        pin.id(),
    )?)
}

#[test]
fn enrollment_requires_receipt_role_and_independent_pin() {
    let backend = Backend::new(Fault::None);
    for role in AuthorityRole::ALL {
        if role != AuthorityRole::Receipt {
            assert!(matches!(
                SecurityReceiptAuthority::new(backend.signer(role), backend.key.public_key()),
                Err(Error::RoleRefusedSchema { role: refused }) if refused == role
            ));
        }
    }
    assert_eq!(backend.reads.load(Ordering::SeqCst), 0);
    assert!(matches!(
        SecurityReceiptAuthority::new(
            backend.signer(AuthorityRole::Receipt),
            backend.replacement.public_key(),
        ),
        Err(Error::SignerKeyMismatch)
    ));
    assert_eq!(backend.signatures.load(Ordering::SeqCst), 0);
}

#[test]
fn readiness_check_signs_no_artifact() -> TestResult {
    let backend = Backend::new(Fault::None);
    let authority = backend.enroll()?;
    authority.check_ready()?;
    assert_eq!(backend.signatures.load(Ordering::SeqCst), 0);

    let body = native_body(authority.pinned())?;
    let receipt = authority.sign_system_receipt(body.clone())?;
    assert_eq!(backend.signatures.load(Ordering::SeqCst), 1);
    assert!(receipt.verify_signature(&backend.key.public_key())?);
    let mut projected = receipt.body();
    projected.id.clear();
    assert_eq!(
        canonical_json_bytes(&projected)?,
        canonical_json_bytes(&body)?
    );
    Ok(())
}

#[test]
fn unavailable_or_changed_backend_cannot_replace_the_pin() -> TestResult {
    for fault in [Fault::OfflineAfterEnrollment, Fault::RotateBeforeSigning] {
        let backend = Backend::new(fault);
        let authority = backend.enroll()?;
        assert!(authority.check_ready().is_err());
        assert!(authority
            .sign_system_receipt(native_body(authority.pinned())?)
            .is_err());
        assert_eq!(authority.pinned(), &backend.key.public_key());
        assert_eq!(backend.signatures.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

#[test]
fn failed_post_sign_self_check_releases_nothing() -> TestResult {
    for fault in [Fault::WrongSignature, Fault::RotateAfterRoleCheck] {
        let backend = Backend::new(fault);
        let authority = backend.enroll()?;
        let result = authority.sign_system_receipt(native_body(authority.pinned())?);
        assert!(result.is_err());
        assert_eq!(backend.signatures.load(Ordering::SeqCst), 1);
    }
    Ok(())
}

#[test]
fn altered_or_ambiguous_system_envelopes_never_reach_the_signer() -> TestResult {
    let backend = Backend::new(Fault::None);
    let authority = backend.enroll()?;
    let body = native_body(authority.pinned())?;
    let mut substituted = body.clone();
    substituted.signer = backend.replacement.public_key().id();
    assert!(matches!(
        authority.sign_system_receipt(substituted),
        Err(Error::SignerKeyMismatch)
    ));
    let mutations: &[fn(&mut ChioReceiptBody)] = &[
        |b| b.subject = Some(b.signer),
        |b| b.id = "nonce".into(),
        |b| b.tool_server = "other".into(),
        |b| b.tool_name = "other".into(),
        |b| b.timestamp += 1,
        |b| b.decision = None,
        |b| b.capability_id = "other".into(),
        |b| b.tenant_id = Some("other".into()),
        |b| b.content_hash = "11".repeat(32),
        |b| b.policy_hash = "22".repeat(32),
        |b| b.metadata = None,
        |b| b.metadata = Some(serde_json::json!({"response_simulation_report": {}})),
    ];
    for mutate in mutations {
        let mut changed = body.clone();
        mutate(&mut changed);
        assert!(authority.sign_system_receipt(changed).is_err());
    }
    for key in [
        "extra",
        "active_defense_evidence_id",
        "response_simulation_report",
    ] {
        let mut changed = body.clone();
        changed.metadata.as_mut().ok_or("missing native evidence")?[key] =
            serde_json::json!("other");
        assert!(authority.sign_system_receipt(changed).is_err());
    }
    assert_eq!(backend.signatures.load(Ordering::SeqCst), 0);
    Ok(())
}
