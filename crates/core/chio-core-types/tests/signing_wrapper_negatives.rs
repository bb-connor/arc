#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{
    assemble_wrapper, sign_wrapped, sign_wrapped_bytes, sign_wrapped_for_identity, verify_wrapped,
    verify_wrapped_bytes, verify_wrapper, AuthorityRole, ExemptFormat, Keypair, PublicKey,
    RoleSigner, Signature, Signer, SigningMessage, SigningOutcome, SigningWrapper,
    SIGNING_WRAPPER_LEN,
};
use chio_core_types::{CanonicalBytes, Error, Result};
use chio_test_support::stack::on_big_stack;
use ml_dsa::{ExpandedSigningKey, MlDsa87, B32};

struct CountingSigner {
    inner: Keypair,
    calls: AtomicUsize,
}

impl CountingSigner {
    fn new(keypair: Keypair) -> Self {
        Self {
            inner: keypair,
            calls: AtomicUsize::new(0),
        }
    }

    fn sign_calls(&self) -> usize {
        self.calls.load(SeqCst)
    }
}

impl Signer for CountingSigner {
    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.inner.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        self.calls.fetch_add(1, SeqCst);
        Signer::sign(&self.inner, message)
    }
}

struct UnreadableIdentity {
    signed: AtomicBool,
}

impl Signer for UnreadableIdentity {
    fn public_key(&self) -> Result<PublicKey> {
        Err(Error::InvalidPublicKey("selector unreadable".into()))
    }

    fn sign(&self, _message: SigningMessage<'_>) -> Result<SigningOutcome> {
        self.signed.store(true, SeqCst);
        Err(Error::InvalidSignature("unreachable".into()))
    }
}

fn body() -> CanonicalBytes {
    CanonicalBytes::from_serializable(&serde_json::json!({"a": 1})).unwrap()
}

fn capability_body(issuer: &PublicKey) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: "cap-algorithm-member".to_string(),
        issuer: issuer.id(),
        subject: Keypair::from_seed(&[12; 32]).public_key().id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "echo".to_string(),
                operations: vec![Operation::Invoke],
                constraints: Vec::new(),
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: Vec::new(),
            prompt_grants: Vec::new(),
        },
        issued_at: 1_792_234_800,
        expires_at: 1_792_238_400,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    }
}

/// The ml-dsa expanded key for the same FIPS 204 seed a [`Keypair`] uses,
/// so a test can sign inputs the production signer never would.
fn ml_dsa_key(seed: [u8; 32]) -> Box<ExpandedSigningKey<MlDsa87>> {
    Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&B32::from(seed)))
}

fn deterministic_signature(
    key: &ExpandedSigningKey<MlDsa87>,
    message: &[u8],
    context: &[u8],
) -> Signature {
    let signature = key.sign_deterministic(message, context).unwrap();
    Signature::from_bytes(signature.encode().as_slice()).unwrap()
}

#[test]
fn unregistered_schema_id_refuses_before_signing() {
    let signer = CountingSigner::new(Keypair::from_seed(&[1; 32]));
    let err = sign_wrapped_bytes(&signer, "chio.unregistered-fixture.v1", &body()).unwrap_err();
    assert!(
        matches!(err, Error::UnregisteredSchemaId(ref id) if id == "chio.unregistered-fixture.v1")
    );
    assert_eq!(signer.sign_calls(), 0);
    let key = signer.public_key().unwrap();
    assert!(matches!(
        sign_wrapped_for_identity(
            &signer,
            &key,
            "chio.unregistered-fixture.v1",
            &serde_json::json!({"a": 1})
        ),
        Err(Error::UnregisteredSchemaId(_))
    ));
    assert!(matches!(
        Keypair::from_seed(&[1; 32]).sign_wrapped("chio.unregistered-fixture.v1", &body()),
        Err(Error::UnregisteredSchemaId(_))
    ));
    assert_eq!(signer.sign_calls(), 0);
}

#[test]
fn unregistered_schema_id_refuses_verification() {
    let kp = Keypair::from_seed(&[1; 32]);
    let sig = kp.sign_wrapped("chio.receipt.v1", &body()).unwrap();
    assert!(matches!(
        verify_wrapped_bytes(&kp.public_key(), "chio.unregistered-fixture.v1", &body(), &sig),
        Err(Error::UnregisteredSchemaId(ref id)) if id == "chio.unregistered-fixture.v1"
    ));
    assert!(matches!(
        verify_wrapped(
            &kp.public_key(),
            "chio.unregistered-fixture.v1",
            &serde_json::json!({"a": 1}),
            &sig
        ),
        Err(Error::UnregisteredSchemaId(_))
    ));
}

#[test]
fn unreadable_identity_refuses_artifact_signing() {
    let inner = Arc::new(UnreadableIdentity {
        signed: AtomicBool::new(false),
    });
    let signer = RoleSigner::new(AuthorityRole::Capability, inner.clone());
    let issuer = Keypair::from_seed(&[7u8; 32]).public_key();
    assert!(matches!(
        CapabilityToken::sign(capability_body(&issuer), &signer),
        Err(Error::InvalidPublicKey(ref m)) if m == "selector unreadable"
    ));
    assert!(!inner.signed.load(SeqCst));
}

#[test]
fn wrapped_signing_for_another_identity_refuses() {
    let signer = CountingSigner::new(Keypair::from_seed(&[1; 32]));
    let other = Keypair::from_seed(&[2; 32]).public_key();
    assert!(matches!(
        sign_wrapped_for_identity(
            &signer,
            &other,
            "chio.receipt.v1",
            &serde_json::json!({"a": 1})
        ),
        Err(Error::InvalidPublicKey(_))
    ));
}

#[test]
fn signature_wrapped_for_one_schema_fails_under_every_other_schema_id() -> Result<()> {
    use chio_core_types::{KNOWN_SIGNED_ARTIFACT_SCHEMAS, UNSIGNED_BODY_SCHEMAS};

    const SOURCE: &str = "chio.capability.v1";
    let kp = Keypair::from_seed(&[3; 32]);
    let key = kp.public_key();
    let value = serde_json::json!({"a": 1});
    let (outcome, canonical) = sign_wrapped(&kp, SOURCE, &value)?;
    let signature = &outcome.signature;
    verify_wrapped(&key, SOURCE, &value, signature)?;
    verify_wrapped_bytes(&key, SOURCE, &canonical, signature)?;

    let mut checked = 0;
    for &target in KNOWN_SIGNED_ARTIFACT_SCHEMAS {
        if target == SOURCE || UNSIGNED_BODY_SCHEMAS.contains(&target) {
            continue;
        }
        for (api, result) in [
            (
                "verify_wrapped",
                verify_wrapped(&key, target, &value, signature),
            ),
            (
                "verify_wrapped_bytes",
                verify_wrapped_bytes(&key, target, &canonical, signature),
            ),
        ] {
            assert!(
                matches!(result, Err(Error::SignatureRejected)),
                "{api} under {target} returned {result:?}"
            );
        }
        checked += 1;
    }
    assert_eq!(
        checked + 1 + UNSIGNED_BODY_SCHEMAS.len(),
        KNOWN_SIGNED_ARTIFACT_SCHEMAS.len()
    );
    Ok(())
}

#[test]
fn wrong_key_rejects() {
    let kp = Keypair::from_seed(&[3; 32]);
    let sig = kp.sign_wrapped("chio.receipt.v1", &body()).unwrap();
    let other = Keypair::from_seed(&[4; 32]).public_key();
    assert!(matches!(
        verify_wrapped_bytes(&other, "chio.receipt.v1", &body(), &sig),
        Err(Error::SignatureRejected)
    ));
}

proptest::proptest! {
    #[test]
    fn no_byte_string_is_both_a_wrapper_and_an_exempt_message(
        arbitrary in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..=2 * SIGNING_WRAPPER_LEN),
        schema_digest in proptest::prelude::any::<[u8; 64]>(),
        body_digest in proptest::prelude::any::<[u8; 64]>(),
    ) {
        // Random bytes alone are unlikely to hit the 24-byte wrapper prefix.
        let wrapper = assemble_wrapper(schema_digest, body_digest);
        proptest::prop_assert!(SigningWrapper::from_bytes(&wrapper).is_ok());

        // Exercise the accepting side of each exempt parser at wrapper length too.
        let mut jws = [b'A'; SIGNING_WRAPPER_LEN];
        jws[..4].copy_from_slice(b"e30.");
        let mut pae = b"DSSEv1 4 type 134 ".to_vec();
        pae.extend_from_slice(&wrapper[..134]);
        proptest::prop_assert_eq!(pae.len(), SIGNING_WRAPPER_LEN);
        proptest::prop_assert!(SigningMessage::exempt(ExemptFormat::JwsSigningInput, &jws).is_ok());
        proptest::prop_assert!(SigningMessage::exempt(ExemptFormat::DssePae, &pae).is_ok());

        for bytes in [arbitrary.as_slice(), &wrapper, &jws, pae.as_slice()] {
            let wrapped = SigningWrapper::from_bytes(bytes).is_ok();
            for format in [ExemptFormat::JwsSigningInput, ExemptFormat::DssePae] {
                let exempt = SigningMessage::exempt(format, bytes).is_ok();
                proptest::prop_assert!(!(wrapped && exempt), "overlap with {:?}: {:?}", format, bytes);
            }
        }
    }
}

#[test]
fn nonempty_context_signature_is_refused() {
    on_big_stack(|| {
        let seed = [5; 32];
        let public_key = Keypair::from_seed(&seed).public_key();
        let wrapper = SigningWrapper::new("chio.receipt.v1", &body()).unwrap();
        let key = ml_dsa_key(seed);
        // Control: the same key, message and an empty context verify, so the
        // refusal below is about the context alone.
        let control = deterministic_signature(&key, wrapper.as_bytes(), &[]);
        verify_wrapper(&public_key, &wrapper, &control).unwrap();
        let with_context = deterministic_signature(&key, wrapper.as_bytes(), b"ctx");
        assert!(matches!(
            verify_wrapper(&public_key, &wrapper, &with_context),
            Err(Error::SignatureRejected)
        ));
        assert!(matches!(
            verify_wrapped_bytes(&public_key, "chio.receipt.v1", &body(), &with_context),
            Err(Error::SignatureRejected)
        ));
    });
}

#[test]
fn signature_over_the_bare_body_is_refused() {
    on_big_stack(|| {
        let seed = [6; 32];
        let kp = Keypair::from_seed(&seed);
        let bare = deterministic_signature(&ml_dsa_key(seed), body().as_bytes(), &[]);
        assert!(matches!(
            verify_wrapped_bytes(&kp.public_key(), "chio.receipt.v1", &body(), &bare),
            Err(Error::SignatureRejected)
        ));
        // The production signer refuses the bare body as an exempt input too.
        assert!(matches!(
            kp.sign_exempt(ExemptFormat::JwsSigningInput, body().as_bytes()),
            Err(Error::ExemptFormatRejected(_))
        ));
    });
}

mod algorithm_member {
    use super::*;
    use chio_core_types::receipt::body::{chio_receipt_id, ChioReceipt, ChioReceiptBody};
    use chio_core_types::receipt::decision::{Decision, ToolCallAction};
    use chio_core_types::receipt::kinds::TrustLevel;

    fn fixture(role: AuthorityRole, seed: [u8; 32]) -> (RoleSigner, PublicKey) {
        let signer = RoleSigner::new(role, Arc::new(Keypair::from_seed(&seed)));
        (signer, Keypair::from_seed(&seed).public_key())
    }

    fn receipt_body(key: &PublicKey, metadata: Option<serde_json::Value>) -> ChioReceiptBody {
        ChioReceiptBody {
            id: String::new(),
            timestamp: 1_792_234_800,
            capability_id: "cap-algorithm-member".to_string(),
            tool_server: "srv".to_string(),
            tool_name: "echo".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({"a": 1})).unwrap(),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: chio_core_types::sha256_hex(br#"{"ok":true}"#),
            policy_hash: "policy".to_string(),
            evidence: Vec::new(),
            metadata,
            trust_level: TrustLevel::default(),
            tenant_id: None,
            signer: key.id(),
            subject: None,
        }
    }

    fn with_member(value: &impl serde::Serialize, algorithm: &str) -> serde_json::Value {
        let mut value = serde_json::to_value(value).unwrap();
        value["algorithm"] = serde_json::json!(algorithm);
        value
    }

    #[test]
    fn capability_with_algorithm_member_fails_decoding() {
        let (signer, pinned) = fixture(AuthorityRole::Capability, [11; 32]);
        let token = CapabilityToken::sign(capability_body(&pinned), &signer).unwrap();
        assert!(token.verify_signature(&pinned).unwrap());
        for algorithm in ["ed25519", "ml-dsa-87"] {
            assert!(
                serde_json::from_value::<CapabilityToken>(with_member(&token, algorithm))
                    .unwrap_err()
                    .to_string()
                    .contains("unknown field `algorithm`")
            );
        }
    }

    #[test]
    fn receipt_with_algorithm_member_fails_decoding() {
        let (signer, pinned) = fixture(AuthorityRole::Receipt, [14; 32]);
        let receipt = ChioReceipt::sign(receipt_body(&pinned, None), &signer).unwrap();
        assert!(receipt.verify_signature(&pinned).unwrap());
        for algorithm in ["ed25519", "ml-dsa-87"] {
            assert!(
                serde_json::from_value::<ChioReceipt>(with_member(&receipt, algorithm))
                    .unwrap_err()
                    .to_string()
                    .contains("unknown field `algorithm`")
            );
        }
    }

    #[test]
    fn evidence_body_with_an_algorithm_member_is_refused() -> Result<()> {
        use chio_core_types::receipt::evidence::{
            EvidenceExportManifest, EvidenceExportQuery, EVIDENCE_EXPORT_MANIFEST_SCHEMA,
        };

        // The current manifest records an attached artifact by file path, digest and length.
        let artifact = b"third-party statement";
        let manifest = serde_json::json!({
            "schema": EVIDENCE_EXPORT_MANIFEST_SCHEMA,
            "exportedAt": 1_792_234_800,
            "query": EvidenceExportQuery::admin_all(),
            "counts": {
                "toolReceipts": 0, "childReceipts": 0, "checkpoints": 0,
                "capabilityLineage": 0, "inclusionProofs": 0, "uncheckpointedReceipts": 0
            },
            "proofCoverage": {"checkpointedReceipts": 0, "uncheckpointedReceipts": 0},
            "childReceiptScope": "full_query_window",
            "files": [{
                "path": "partner/statement.txt",
                "sha256": chio_core_types::sha256_hex(artifact),
                "bytes": artifact.len()
            }]
        });
        let clean: EvidenceExportManifest = serde_json::from_value(manifest.clone())?;
        assert_eq!(clean.files.len(), 1);
        for algorithm in ["ed25519", "ml-dsa-87"] {
            let mut nested = manifest.clone();
            nested["files"][0]["algorithm"] = serde_json::json!(algorithm);
            for changed in [with_member(&manifest, algorithm), nested] {
                let result = serde_json::from_value::<EvidenceExportManifest>(changed);
                assert!(
                    matches!(&result, Err(error) if error.to_string().contains("unknown field `algorithm`")),
                    "unexpected evidence decode result: {result:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn receipt_id_survives_outer_signature_change() {
        let (signer, pinned) = fixture(AuthorityRole::Receipt, [14; 32]);
        let mut receipt = ChioReceipt::sign(receipt_body(&pinned, None), &signer).unwrap();
        let id = receipt.id.clone();
        receipt.signature = Keypair::from_seed(&[13; 32])
            .sign_exempt(ExemptFormat::JwsSigningInput, b"aGVhZGVy.b3RoZXI")
            .unwrap();
        assert_eq!(chio_receipt_id(&receipt.body()).unwrap(), id);
    }

    #[test]
    fn receipt_id_follows_nested_signature_change() {
        let (signer, pinned) = fixture(AuthorityRole::Receipt, [14; 32]);
        let nested =
            |signature: &str| Some(serde_json::json!({"child_receipt_signature": signature}));
        let first = ChioReceipt::sign(receipt_body(&pinned, nested("aa")), &signer).unwrap();
        let second = ChioReceipt::sign(receipt_body(&pinned, nested("bb")), &signer).unwrap();
        assert_ne!(first.id, second.id);
    }
}
