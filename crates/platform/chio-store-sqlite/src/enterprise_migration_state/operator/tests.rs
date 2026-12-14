use super::super::VerifiedTransition;
use super::*;
use chio_core::{
    canonical_json_bytes, sha256, verify_wrapped, Keypair, SigningMessage, SigningOutcome,
};
use chio_security_types::ports::{PortError, RecordId};
use chio_security_types::{EnterpriseMigrationControl, EnterpriseMigrationScopeKind};
use std::sync::{
    atomic::{AtomicUsize, Ordering::SeqCst},
    Arc,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn body(pin: &PublicKey) -> TestResult<EnterpriseMigrationTransitionBody> {
    Ok(EnterpriseMigrationTransitionBody::enforced(
        EnterpriseMigrationKey {
            deployment_id: RecordId::new("deployment-a")?,
            scope_kind: EnterpriseMigrationScopeKind::Deployment,
            scope_id: RecordId::new("scope-a")?,
            control: EnterpriseMigrationControl::KeyLogVerification,
        },
        Digest32::new([1; 32]),
        Digest32::new([2; 32]),
        Digest32::new([3; 32]),
        Digest32::new([4; 32]),
        9_007_199_254_740_991,
        pin.to_text(),
    )?)
}

fn ledger(pin: &PublicKey) -> TestResult<SqliteEnterpriseMigrationOpenPolicy> {
    let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::OperatorConfig, pin.clone())])?;
    Ok(SqliteEnterpriseMigrationOpenPolicy::new(
        vec![pin.clone()],
        vec![],
        &enrolled,
    )?)
}

struct Probe {
    selected: PublicKey,
    signing: Keypair,
    reads: AtomicUsize,
    signs: AtomicUsize,
}

impl Probe {
    fn new(selected: &PublicKey, signing: Keypair) -> Arc<Self> {
        Arc::new(Self {
            selected: selected.clone(),
            signing,
            reads: AtomicUsize::new(0),
            signs: AtomicUsize::new(0),
        })
    }
}

impl Signer for Probe {
    fn public_key(&self) -> chio_core::Result<PublicKey> {
        // Model an installation that can rotate between selection and sign.
        // Its new signature and reported key agree, but the ledger pin must win.
        if self.reads.fetch_add(1, SeqCst) == 0 {
            Ok(self.selected.clone())
        } else {
            Ok(self.signing.public_key())
        }
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core::Result<SigningOutcome> {
        self.signs.fetch_add(1, SeqCst);
        Signer::sign(&self.signing, message)
    }
}

#[test]
fn ledger_refuses_empty_duplicate_wrong_role_and_unenrolled_pins() -> TestResult {
    let pin = Keypair::from_seed(&[11; 32]).public_key();
    let wrong = Keypair::from_seed(&[12; 32]).public_key();
    let missing = Keypair::from_seed(&[13; 32]).public_key();
    let enrolled = DisjointRoleKeys::from_pins([
        (AuthorityRole::OperatorConfig, pin.clone()),
        (AuthorityRole::Capability, wrong.clone()),
    ])?;
    assert!(matches!(
        SqliteEnterpriseMigrationOpenPolicy::new(vec![], vec![], &enrolled),
        Err(StoreError::MissingTrustedSigner)
    ));
    for rejected in [pin.clone(), wrong, missing] {
        assert!(matches!(
            SqliteEnterpriseMigrationOpenPolicy::new(
                vec![pin.clone(), rejected],
                vec![],
                &enrolled
            ),
            Err(StoreError::InvalidOpenPolicy)
        ));
    }
    let head = EnterpriseMigrationHead {
        key: body(&pin)?.key,
        transition_digest: Digest32::new([8; 32]),
    };
    let duplicate = EnterpriseMigrationHead {
        transition_digest: Digest32::new([9; 32]),
        ..head.clone()
    };
    assert!(matches!(
        SqliteEnterpriseMigrationOpenPolicy::new(vec![pin], vec![head, duplicate], &enrolled),
        Err(StoreError::InvalidOpenPolicy)
    ));
    Ok(())
}

#[test]
fn operator_selection_precedes_backend_access_and_rejects_key_drift() -> TestResult {
    let pin = Keypair::from_seed(&[21; 32]).public_key();
    let other = Keypair::from_seed(&[22; 32]).public_key();
    let enrolled = DisjointRoleKeys::from_pins([
        (AuthorityRole::OperatorConfig, pin.clone()),
        (AuthorityRole::OperatorConfig, other.clone()),
    ])?;
    let selected = SqliteEnterpriseMigrationOpenPolicy::new(vec![pin.clone()], vec![], &enrolled)?;
    let probe = Probe::new(&other, Keypair::from_seed(&[22; 32]));
    let operator = RoleSigner::new(AuthorityRole::OperatorConfig, probe.clone());
    let wrong_role = RoleSigner::new(AuthorityRole::Capability, probe.clone());
    let mut too_late = body(&pin)?;
    too_late.trusted_at_unix_ms += 1;
    let mut short_key = body(&pin)?;
    short_key.signer_public_key = "pk1.AAAA".into();
    for rejected in [body(&other)?, too_late, short_key] {
        assert!(matches!(
            sign_enterprise_migration_transition(rejected, &operator, &selected),
            Err(StoreError::Cryptography)
        ));
    }
    assert!(sign_enterprise_migration_transition(body(&pin)?, &wrong_role, &selected).is_err());
    assert_eq!(probe.reads.load(SeqCst), 0);
    assert!(sign_enterprise_migration_transition(body(&pin)?, &operator, &selected).is_err());
    assert_eq!(probe.signs.load(SeqCst), 0);

    let foreign = sign_enterprise_migration_transition(body(&other)?, &operator, &ledger(&other)?)?;
    assert!(enterprise_migration_transition_digest(&foreign, &selected).is_err());

    let drift = Probe::new(&pin, Keypair::from_seed(&[22; 32]));
    let operator = RoleSigner::new(AuthorityRole::OperatorConfig, drift.clone());
    assert!(sign_enterprise_migration_transition(body(&pin)?, &operator, &selected).is_err());
    assert_eq!(drift.signs.load(SeqCst), 1);
    Ok(())
}

#[test]
fn registry_projection_excludes_local_text_and_binds_all_unsigned_fields() -> TestResult {
    let key = Keypair::from_seed(&[31; 32]);
    let pin = key.public_key();
    let policy = ledger(&pin)?;
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(key));
    let transition = sign_enterprise_migration_transition(body(&pin)?, &signer, &policy)?;
    let expected = serde_json::json!({
        "signature_domain": "chio.enterprise-migration-transition.v1",
        "schema_version": 1,
        "key": {
            "deployment_id": "deployment-a",
            "scope_kind": "deployment",
            "scope_id": "scope-a",
            "control": "key_log_verification"
        },
        "posture_digest": vec![1; 32],
        "evidence_digest": vec![2; 32],
        "authorization_digest": vec![3; 32],
        "intent_digest": vec![4; 32],
        "trusted_at_unix_ms": 9_007_199_254_740_991_u64,
        "signer": pin.id().to_string()
    });
    let signature = Signature::from_text(&transition.signature)?;
    verify_wrapped(
        &pin,
        ENTERPRISE_MIGRATION_TRANSITION_SCHEMA,
        &expected,
        &signature,
    )?;
    assert!(verify_wrapped(
        &pin,
        ENTERPRISE_MIGRATION_TRANSITION_SCHEMA,
        &transition.body,
        &signature
    )
    .is_err());
    let mut bytes = b"chio.enterprise-migration.transition.body-digest.v1\0".to_vec();
    bytes.extend(canonical_json_bytes(&expected)?);
    assert_eq!(
        enterprise_migration_transition_digest(&transition, &policy)?,
        Digest32::new(*sha256(&bytes).as_bytes())
    );
    Ok(())
}

#[test]
fn storage_rejects_signature_replacement_even_for_an_identical_verified_body() -> TestResult {
    let key = Keypair::from_seed(&[41; 32]);
    let pin = key.public_key();
    let policy = ledger(&pin)?;
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(key));
    let submitted = sign_enterprise_migration_transition(body(&pin)?, &signer, &policy)?;
    let replacement = sign_enterprise_migration_transition(body(&pin)?, &signer, &policy)?;
    let digest = enterprise_migration_transition_digest(&submitted, &policy)?;
    assert_eq!(
        digest,
        enterprise_migration_transition_digest(&replacement, &policy)?
    );
    assert_ne!(submitted.signature, replacement.signature);
    let read = VerifiedTransition {
        transition: replacement,
        digest,
    };
    read.require_exact_insert(&read.transition, digest)?;
    assert_eq!(
        read.require_exact_insert(&submitted, digest),
        Err(PortError::integrity_failure())
    );
    let mut changed = read.transition.clone();
    changed.body.key.scope_id = RecordId::new("scope-b")?;
    assert!(read.require_exact_insert(&changed, digest).is_err());
    assert!(read
        .require_exact_insert(&read.transition, Digest32::new([0; 32]))
        .is_err());
    assert!(enterprise_migration_transition_digest(&changed, &policy).is_err());
    Ok(())
}

#[test]
fn noncanonical_or_unverified_evidence_never_yields_a_digest() -> TestResult {
    let key = Keypair::from_seed(&[51; 32]);
    let pin = key.public_key();
    let policy = ledger(&pin)?;
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(key));
    let mut transition = sign_enterprise_migration_transition(body(&pin)?, &signer, &policy)?;
    let original = transition.signature.clone();
    for signature in [
        String::from("sig1.AAAA"),
        format!("{original}="),
        Signature::from_bytes(&[0; chio_core::SIGNATURE_LEN])?.to_text(),
    ] {
        transition.signature = signature;
        assert!(enterprise_migration_transition_digest(&transition, &policy).is_err());
    }
    transition.signature = original;
    transition.body.signer_public_key.push('=');
    assert!(enterprise_migration_transition_digest(&transition, &policy).is_err());
    Ok(())
}
