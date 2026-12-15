//! Receipt signature binding only. Verified capability subjects are fixture inputs.
//! Grant validation and holder proof are outside this test boundary.

use std::sync::Arc;

use chio_core_types::crypto::{sign_wrapped, verify_wrapped};
use chio_core_types::receipt::{
    body::{
        chio_receipt_id, ChioReceipt, ChioReceiptBody, ChioReceiptIdInput,
        CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA, CHIO_KERNEL_TOOL_SERVER,
        FINDING_POOL_MUTATION_TOOL_NAME,
    },
    decision::{Decision, ToolCallAction},
    kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
    signing::{ChioReceiptSigningBody, ReceiptSigningHandle},
};
use chio_core_types::{
    canonical_json_bytes, sha256_hex, AuthorityRole, Error, KeyId, Keypair, PublicKey, Result,
    RoleSigner,
};
use serde_json::{json, Value};

fn receipt_signer() -> (RoleSigner, PublicKey) {
    let key = Keypair::from_seed(&[31; 32]);
    let pin = key.public_key();
    (RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)), pin)
}

fn operation(
    pin: &PublicKey,
    verified_subject: Option<KeyId>,
    nonce: &str,
    metadata: Option<Value>,
) -> Result<ChioReceiptBody> {
    Ok(ChioReceiptBody {
        id: nonce.into(),
        timestamp: 1_710_000_000,
        capability_id: "cap-1".into(),
        tool_server: "files".into(),
        tool_name: "read".into(),
        action: ToolCallAction::from_parameters(json!({"path": "example.txt"}))?,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: sha256_hex(br#"{"ok":true}"#),
        policy_hash: sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata,
        trust_level: TrustLevel::default(),
        tenant_id: Some("tenant-1".into()),
        signer: pin.id(),
        subject: verified_subject,
    })
}

fn reload(receipt: &ChioReceipt) -> Result<ChioReceipt> {
    let serde: ChioReceipt = serde_json::from_slice(&serde_json::to_vec(receipt)?)?;
    let stored = canonical_json_bytes(receipt)?;
    assert_eq!(canonical_json_bytes(&serde)?, stored);
    let restored: ChioReceipt = serde_json::from_slice(&stored)?;
    assert_eq!(canonical_json_bytes(&restored)?, stored);
    Ok(restored)
}

fn check_projection(
    receipt: &ChioReceipt,
    pin: &PublicKey,
    expected: &ChioReceiptBody,
) -> Result<()> {
    let body = receipt.body();
    assert_eq!(body.subject, expected.subject);
    assert_eq!(body.metadata, expected.metadata);
    assert_eq!(body.signer, pin.id());

    // Independently derive the ID preimage from the operation with the
    // expected stored metadata, excluding both nonce slot and signature.
    let Value::Object(mut input) = serde_json::to_value(expected)? else {
        panic!("receipt body must serialize as an object");
    };
    assert_eq!(input.remove("id"), Some(json!(expected.id)));
    assert_eq!(
        input.get("subject").cloned(),
        expected.subject.map(serde_json::to_value).transpose()?
    );
    assert_eq!(input.get("signer"), Some(&json!(pin.id())));
    assert_eq!(
        serde_json::to_value(ChioReceiptIdInput::from(&body))?,
        json!(input)
    );
    assert_eq!(receipt.id, sha256_hex(&canonical_json_bytes(&input)?));
    assert_eq!(chio_receipt_id(&body)?, receipt.id);
    let signed = json!({"id": receipt.id, "body": input});
    assert_eq!(
        serde_json::to_value(ChioReceiptSigningBody::from(&body))?,
        signed
    );
    verify_wrapped(pin, "chio.receipt.v1", &signed, &receipt.signature)
}

#[test]
fn subject_and_nonce_survive_storage_in_every_metadata_shape() -> Result<()> {
    let (signer, pin) = receipt_signer();
    let alice = Keypair::from_seed(&[32; 32]).public_key().id();
    let bob = Keypair::from_seed(&[33; 32]).public_key().id();
    assert_ne!(alice, bob);
    assert_ne!(alice, pin.id());
    assert_ne!(bob, pin.id());

    for (metadata, bound) in [
        (None, json!({"chio_receipt_signing_nonce":"n"})),
        (
            Some(json!({"trace":3})),
            json!({"trace":3,"chio_receipt_signing_nonce":"n"}),
        ),
        (
            Some(json!(["trace"])),
            json!({"original_metadata":["trace"],"chio_receipt_signing_nonce":"n"}),
        ),
    ] {
        let mut ids = std::collections::BTreeSet::new();
        for (nonce, stored) in [("", metadata.clone()), ("n", Some(bound))] {
            for subject in [alice, bob] {
                let mut request = operation(&pin, Some(subject), nonce, metadata.clone())?;
                let receipt = reload(&ChioReceipt::sign(request.clone(), &signer)?)?;
                request.metadata = stored.clone();
                check_projection(&receipt, &pin, &request)?;
                assert!(ids.insert(receipt.id.clone()));
                assert!(receipt.verify_signature_for_subject(&pin, &subject)?);
            }
        }
    }
    Ok(())
}

#[test]
fn hedged_resigning_preserves_id_and_subject_swaps_fail_after_reload() -> Result<()> {
    let (signer, pin) = receipt_signer();
    let other = Keypair::from_seed(&[32; 32]).public_key();
    let alice = other.id();
    let bob = Keypair::from_seed(&[33; 32]).public_key().id();
    let request = operation(&pin, Some(alice), "n", Some(json!({"subject":bob})))?;
    let first = reload(&ChioReceipt::sign(request.clone(), &signer)?)?;
    let second = reload(&ChioReceipt::sign(request, &signer)?)?;
    assert_eq!(first.id, second.id);
    assert_ne!(first.signature, second.signature);
    assert!(first.verify_signature_for_subject(&pin, &alice)?);
    assert!(second.verify_signature_for_subject(&pin, &alice)?);
    assert!(!first.verify_signature_for_subject(&pin, &bob)?);
    assert!(matches!(
        first.verify_signature_for_subject(&other, &alice),
        Err(Error::SignerKeyMismatch)
    ));

    let mut swapped = first;
    swapped.subject = Some(bob);
    let mut stale_id = reload(&swapped)?;
    let new_id = chio_receipt_id(&stale_id.body())?;
    assert_ne!(stale_id.id, new_id);
    assert!(!stale_id.verify_signature_for_subject(&pin, &bob)?);
    stale_id.id = new_id;
    let stale_signature = reload(&stale_id)?;
    assert_eq!(
        chio_receipt_id(&stale_signature.body())?,
        stale_signature.id
    );
    assert!(!stale_signature.verify_signature_for_subject(&pin, &bob)?);
    Ok(())
}

#[test]
fn valid_wrapper_cannot_authorize_a_stale_id_after_subject_change() -> Result<()> {
    let (signer, pin) = receipt_signer();
    let alice = Keypair::from_seed(&[32; 32]).public_key().id();
    let bob = Keypair::from_seed(&[33; 32]).public_key().id();
    let mut receipt = ChioReceipt::sign(operation(&pin, Some(alice), "n", None)?, &signer)?;
    assert!(receipt.verify_signature_for_subject(&pin, &alice)?);
    let original_id = receipt.id.clone();

    // Sign Bob's body with Alice's receipt ID. Normal issuance recomputes
    // the ID, so use the wrapper primitive to isolate the verifier's ID check.
    receipt.subject = Some(bob);
    let stale = ChioReceiptSigningBody::from(&receipt.body());
    let (outcome, _) = sign_wrapped(&signer, "chio.receipt.v1", &stale)?;
    assert_eq!(outcome.public_key, pin);
    receipt.signature = outcome.signature;

    let restored = reload(&receipt)?;
    let body = restored.body();
    body.validate_signable_semantics()?;
    assert_eq!(body.signer, pin.id());
    assert_eq!(body.subject, Some(bob));
    assert_eq!(body.id, original_id);
    let signed = ChioReceiptSigningBody::from(&body);
    verify_wrapped(&pin, "chio.receipt.v1", &signed, &restored.signature)?;
    let recomputed = sha256_hex(&canonical_json_bytes(&signed.body)?);
    assert_eq!(chio_receipt_id(&body)?, recomputed);
    assert_ne!(restored.id, recomputed);
    assert!(!restored.verify_signature(&pin)?);
    assert!(!restored.verify_signature_for_subject(&pin, &bob)?);
    Ok(())
}

#[test]
fn subjectless_signature_cannot_bind_metadata_or_signer_and_null_is_invalid() -> Result<()> {
    let (signer, pin) = receipt_signer();
    let claimed = Keypair::from_seed(&[32; 32]).public_key().id();
    let request = operation(&pin, None, "", Some(json!({"subject":claimed})))?;
    let receipt = reload(&ChioReceipt::sign(request.clone(), &signer)?)?;
    check_projection(&receipt, &pin, &request)?;
    assert!(receipt.verify_signature(&pin)?);
    assert!(!receipt.verify_signature_for_subject(&pin, &claimed)?);
    assert!(!receipt.verify_signature_for_subject(&pin, &pin.id())?);

    reject_null_subject(&receipt)?;
    reject_null_subject(&receipt.body())?;
    reject_null_subject(&ChioReceiptIdInput::from(&receipt.body()))
}

fn reject_null_subject<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T) -> Result<()> {
    let mut wire = serde_json::to_value(value)?;
    assert!(wire.get("subject").is_none());
    wire["subject"] = Value::Null;
    let error = serde_json::from_value::<T>(wire)
        .err()
        .map(|err| err.to_string());
    assert_eq!(
        error.as_deref(),
        Some("invalid type: null, expected a 64-character lowercase hex key id")
    );
    Ok(())
}

/// CR-6: a finding-pool mutation receipt is the receipt body under its own
/// FindingPool wrapper id, selected by the body's kernel tool server and pool
/// tool name. It never verifies as an ordinary receipt, and a Receipt-role
/// signer cannot produce it.
#[test]
fn finding_pool_mutation_receipt_signs_only_under_its_own_schema() -> Result<()> {
    let key = Keypair::from_seed(&[34; 32]);
    let pin = key.public_key();
    let shared: Arc<Keypair> = Arc::new(key);
    let pool = RoleSigner::new(AuthorityRole::FindingPool, shared.clone());
    let content = || ReceiptSigningHandle::from_content_preimage(br#"{"ok":true}"#.to_vec());
    let pool_body = || -> Result<ChioReceiptBody> {
        let mut body = operation(&pin, None, "pool", None)?;
        body.tool_server = CHIO_KERNEL_TOOL_SERVER.to_owned();
        body.tool_name = FINDING_POOL_MUTATION_TOOL_NAME.to_owned();
        Ok(body)
    };

    let receipt = ChioReceipt::sign_with_handle(pool_body()?, &pool, content())?;
    assert_eq!(
        receipt.wrapper_schema(),
        CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA
    );
    let body = receipt.body();
    verify_wrapped(
        &pin,
        CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA,
        &ChioReceiptSigningBody::from(&body),
        &receipt.signature,
    )?;
    assert!(!matches!(receipt.verify_signature(&pin), Ok(true)));

    let receipt_role = RoleSigner::new(AuthorityRole::Receipt, shared);
    assert!(matches!(
        ChioReceipt::sign_with_handle(pool_body()?, &receipt_role, content()),
        Err(Error::RoleRefusedSchema { .. })
    ));
    assert!(matches!(
        ChioReceipt::sign_with_handle(operation(&pin, None, "pool", None)?, &pool, content()),
        Err(Error::RoleRefusedSchema { .. })
    ));
    Ok(())
}
