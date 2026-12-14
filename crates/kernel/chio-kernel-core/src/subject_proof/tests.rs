use super::{
    verify_subject_proof, verify_subject_proof_with, DpopProof, DpopProofBody, PortableNonceStore,
    ProofReplayAuthority, ProofRequest, ProvenSubject, SubjectProofError, SubjectProofPolicy,
    MAX_CALLER_PROOF_BYTES, MAX_CALLER_PROOF_TEXT_BYTES,
};
use crate::{test_keys::PinnedRoleKeys, verify_capability, FixedClock, VerifiedCapability};
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::boxed::Box as Shared;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as Shared;
use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use chio_core_types::{
    capability::{
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    crypto::{
        canonical_json_bytes, sha256_hex, sign_wrapped, AuthorityRole, Keypair, PublicKey,
        RoleSigner,
    },
    signed_artifact::CHIO_DPOP_PROOF_SCHEMA,
};
use core::cell::Cell;
use serde_json::{json, Value};
use SubjectProofError::{
    Binding, Clock, Malformed, Policy, Replayed, Signature, SignerNotSubject, Stale, StoreFull,
};

const START: u64 = 100;
const NOW: u64 = 500;
const NONCE: &str = "0123456789abcdef";
const SERVER: &str = "files";
const TOOL: &str = "read";

fn authority() -> ProofReplayAuthority {
    ProofReplayAuthority {
        destination_store_uuid: "c4ab13ba-f381-4b60-89ea-64ec31c31161".into(),
        dpop_authority_id: "portable".into(),
        expectation_id: "tenant-read".into(),
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    }
}

fn store(capacity: usize) -> PortableNonceStore {
    PortableNonceStore::new(capacity).expect("bounded nonce store")
}

fn verified(issuer: &Keypair, subject: &Keypair, id: &str) -> VerifiedCapability {
    let issuer_key = issuer.public_key();
    let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer_key.clone()]);
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: id.into(),
            issuer: issuer_key.id(),
            subject: subject.public_key().id(),
            issued_at: START,
            expires_at: 2_000,
            scope: ChioScope {
                grants: vec![ToolGrant {
                    server_id: SERVER.into(),
                    tool_name: TOOL.into(),
                    operations: vec![Operation::Invoke],
                    constraints: Vec::new(),
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: Some(true),
                }],
                ..ChioScope::default()
            },
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, Shared::new(issuer.clone())),
    )
    .expect("CA signature");
    verify_capability(&token, &keys, &FixedClock::new(NOW))
        .expect("independently pinned capability")
}

fn sign(key: &Keypair, body: DpopProofBody) -> DpopProof {
    let signer = RoleSigner::new(AuthorityRole::Subject, Shared::new(key.clone()));
    let (outcome, _) =
        sign_wrapped(&signer, CHIO_DPOP_PROOF_SCHEMA, &body).expect("Subject signature");
    DpopProof {
        body,
        signature: outcome.signature,
    }
}

fn encode(proof: &DpopProof) -> String {
    Base64UrlUnpadded::encode_string(&canonical_json_bytes(proof).expect("canonical proof"))
}

struct Fixture {
    subject: Keypair,
    capability: VerifiedCapability,
    arguments: Value,
    policy: SubjectProofPolicy,
}

impl Fixture {
    fn new() -> Self {
        Self::for_issuer(&Keypair::generate())
    }

    fn for_issuer(issuer: &Keypair) -> Self {
        let subject = Keypair::generate();
        let capability = verified(issuer, &subject, "cap-read");
        let policy = SubjectProofPolicy::new(authority(), &FixedClock::new(START)).expect("policy");
        Self {
            subject,
            capability,
            arguments: json!({"path":"file","offset":0}),
            policy,
        }
    }

    fn body(&self) -> DpopProofBody {
        DpopProofBody {
            schema: CHIO_DPOP_PROOF_SCHEMA.into(),
            replay_authority: authority(),
            capability_id: self.capability.id().into(),
            tool_server: SERVER.into(),
            tool_name: TOOL.into(),
            action_hash: sha256_hex(
                &canonical_json_bytes(&self.arguments).expect("canonical arguments"),
            ),
            nonce: NONCE.into(),
            issued_at: NOW,
            agent_key_id: self.subject.public_key().id(),
        }
    }

    fn proof(&self, nonce: &str, issued_at: u64) -> String {
        encode(&sign(
            &self.subject,
            DpopProofBody {
                nonce: nonce.into(),
                issued_at,
                ..self.body()
            },
        ))
    }

    fn request(&self) -> ProofRequest<'_> {
        ProofRequest {
            server_id: SERVER,
            tool_name: TOOL,
            arguments: &self.arguments,
        }
    }

    fn verify(
        &self,
        wire: &str,
        now: u64,
        nonces: &mut PortableNonceStore,
    ) -> Result<ProvenSubject, SubjectProofError> {
        verify_subject_proof(
            wire,
            &self.subject.public_key(),
            &self.capability,
            &self.request(),
            &self.policy,
            &FixedClock::new(now),
            nonces,
        )
    }

    fn before_crypto(&self, wire: &str, key: &PublicKey, expected: SubjectProofError) {
        let calls = Cell::new(0);
        let mut nonces = store(1);
        let result = verify_subject_proof_with(
            wire,
            key,
            &self.capability,
            &self.request(),
            &self.policy,
            &FixedClock::new(NOW),
            (&mut nonces, || calls.set(calls.get() + 1)),
        );
        assert_eq!(result.unwrap_err(), expected);
        assert_eq!(calls.get(), 0);
        assert_eq!(nonces.len(), 0);
    }
}

#[test]
fn valid_proof_yields_the_capability_subject() {
    let f = Fixture::new();
    assert_eq!(f.policy.authority(), &authority());
    let mut nonces = store(2);
    for nonce in [NONCE.to_string(), "~".repeat(128)] {
        let wire = f.proof(&nonce, NOW);
        let proven = f.verify(&wire, NOW, &mut nonces).expect("valid proof");
        assert_eq!(proven.subject(), f.subject.public_key().id());
        assert_eq!(proven.capability_id(), f.capability.id());
    }
    assert_eq!(nonces.len(), 2);
}

#[test]
fn proof_signed_under_another_key_is_refused() {
    let f = Fixture::new();
    let mut nonces = store(1);
    let forged = encode(&sign(&Keypair::generate(), f.body()));
    assert_eq!(f.verify(&forged, NOW, &mut nonces).unwrap_err(), Signature);
    assert_eq!(nonces.len(), 0);
    f.verify(&f.proof(NONCE, NOW), NOW, &mut nonces)
        .expect("forgery did not consume nonce");
}

#[test]
fn subject_key_of_another_key_is_refused_before_signature_work() {
    let f = Fixture::new();
    let other = Keypair::generate();
    let proof = encode(&sign(
        &other,
        DpopProofBody {
            agent_key_id: other.public_key().id(),
            ..f.body()
        },
    ));
    f.before_crypto(&proof, &other.public_key(), SignerNotSubject);
    // Isolate the supplied key mismatch with the correct id in the body.
    let valid = f.proof(NONCE, NOW);
    f.before_crypto(&valid, &other.public_key(), SignerNotSubject);
    let calls = Cell::new(0);
    verify_subject_proof_with(
        &valid,
        &f.subject.public_key(),
        &f.capability,
        &f.request(),
        &f.policy,
        &FixedClock::new(NOW),
        (&mut store(1), || calls.set(calls.get() + 1)),
    )
    .expect("positive counter control");
    assert_eq!(calls.get(), 1);
}

#[test]
fn proof_naming_another_agent_key_id_is_refused() {
    let f = Fixture::new();
    let body = DpopProofBody {
        agent_key_id: Keypair::generate().public_key().id(),
        ..f.body()
    };
    f.before_crypto(
        &encode(&sign(&f.subject, body)),
        &f.subject.public_key(),
        SignerNotSubject,
    );
}

#[test]
fn replayed_proof_is_refused() {
    let f = Fixture::new();
    let wire = f.proof(NONCE, NOW);
    let mut nonces = store(1);
    f.verify(&wire, NOW, &mut nonces)
        .expect("first presentation");
    assert_eq!(f.verify(&wire, NOW, &mut nonces).unwrap_err(), Replayed);
}

#[test]
fn resigned_proof_with_the_same_nonce_is_refused() {
    let f = Fixture::new();
    let mut nonces = store(2);
    let body = f.body();
    let first = encode(&sign(&f.subject, body.clone()));
    let second = encode(&sign(&f.subject, body));
    f.verify(&first, NOW, &mut nonces).expect("first signature");
    assert_eq!(f.verify(&second, NOW, &mut nonces).unwrap_err(), Replayed);
    assert_eq!(nonces.len(), 1);
}

#[test]
fn same_nonce_under_another_subject_is_accepted() {
    let issuer = Keypair::generate();
    let mut f = Fixture::for_issuer(&issuer);
    let mut nonces = store(2);
    f.verify(&f.proof(NONCE, NOW), NOW, &mut nonces)
        .expect("first use");
    // A different grant for the same subject must not reset the nonce.
    f.capability = verified(&issuer, &f.subject, "second");
    assert_eq!(
        f.verify(&f.proof(NONCE, NOW), NOW, &mut nonces)
            .unwrap_err(),
        Replayed
    );
    f.subject = Keypair::generate();
    f.capability = verified(&issuer, &f.subject, "third");
    f.verify(&f.proof(NONCE, NOW), NOW, &mut nonces)
        .expect("distinct subject");
    assert_eq!(nonces.len(), 2);
}

#[test]
fn proof_for_another_tool_server_tool_arguments_or_capability_is_refused() {
    let f = Fixture::new();
    let other_hash = sha256_hex(br#"{"offset":1,"path":"file"}"#);
    for body in [
        DpopProofBody {
            tool_server: "other".into(),
            ..f.body()
        },
        DpopProofBody {
            tool_name: "write".into(),
            ..f.body()
        },
        DpopProofBody {
            action_hash: other_hash,
            ..f.body()
        },
        DpopProofBody {
            capability_id: "another".into(),
            ..f.body()
        },
        DpopProofBody {
            schema: "chio.dpop_proof.v2".into(),
            ..f.body()
        },
    ] {
        f.before_crypto(
            &encode(&sign(&f.subject, body)),
            &f.subject.public_key(),
            Binding,
        );
    }
}

#[test]
fn argument_key_order_does_not_change_the_action_hash() {
    let mut f = Fixture::new();
    let body = f.body();
    assert_eq!(
        body.action_hash,
        sha256_hex(br#"{"offset":0,"path":"file"}"#)
    );
    let wire = encode(&sign(&f.subject, body));
    f.arguments = json!({"offset":0,"path":"file"});
    f.verify(&wire, NOW, &mut store(1))
        .expect("same canonical arguments");
}

#[test]
fn proof_for_another_replay_authority_is_refused() {
    let f = Fixture::new();
    for replay_authority in [
        ProofReplayAuthority {
            destination_store_uuid: "9e48078a-6b03-451d-bed6-9da4ad982ddb".into(),
            ..authority()
        },
        ProofReplayAuthority {
            dpop_authority_id: "hosted".into(),
            ..authority()
        },
        ProofReplayAuthority {
            expectation_id: "other".into(),
            ..authority()
        },
        ProofReplayAuthority {
            proof_ttl_secs: 299,
            ..authority()
        },
        ProofReplayAuthority {
            max_clock_skew_secs: 29,
            ..authority()
        },
    ] {
        let body = DpopProofBody {
            replay_authority,
            ..f.body()
        };
        f.before_crypto(
            &encode(&sign(&f.subject, body)),
            &f.subject.public_key(),
            Binding,
        );
    }
}

#[test]
fn expired_and_future_proofs_are_refused() {
    let f = Fixture::new();
    for time in [NOW - 301, NOW + 31, u64::MAX] {
        f.before_crypto(&f.proof(NONCE, time), &f.subject.public_key(), Stale);
    }
    // At the top of the native integer range the future-skew check alone
    // would accept this timestamp. Expiry arithmetic must still refuse it.
    assert_eq!(
        super::proof_expiry(u64::MAX, u64::MAX, &f.policy),
        Err(Stale)
    );
    for time in [NOW - 300, NOW + 30] {
        f.verify(&f.proof(NONCE, time), NOW, &mut store(1))
            .expect("inclusive freshness boundary");
    }
}

#[test]
fn proof_issued_at_or_before_policy_start_is_refused() {
    let f = Fixture::new();
    let mut nonces = store(1);
    for issued in [START - 1, START] {
        assert_eq!(
            f.verify(&f.proof(NONCE, issued), START + 1, &mut nonces)
                .unwrap_err(),
            Stale
        );
    }
    f.verify(&f.proof(NONCE, START + 1), START + 1, &mut nonces)
        .expect("after startup");
}

#[test]
fn clock_failure_and_rollback_cannot_revive_a_pruned_nonce() {
    let f = Fixture::new();
    assert_eq!(
        SubjectProofPolicy::new(authority(), &FixedClock::new(u64::MAX)).unwrap_err(),
        Clock
    );
    let mut nonces = store(1);
    let old = f.proof(NONCE, NOW);
    for now in [START - 1, u64::MAX] {
        assert_eq!(f.verify(&old, now, &mut nonces).unwrap_err(), Clock);
    }
    f.verify(&old, NOW, &mut nonces).expect("first proof");
    let later = f.proof("bbbbbbbbbbbbbbbb", NOW + 301);
    f.verify(&later, NOW + 301, &mut nonces)
        .expect("reclaimed slot");
    assert_eq!(f.verify(&old, NOW, &mut nonces).unwrap_err(), Clock);
    assert_eq!(
        f.verify(&later, NOW + 301, &mut nonces).unwrap_err(),
        Replayed
    );
}

#[test]
fn full_nonce_store_fails_closed_without_evicting() {
    let f = Fixture::new();
    let mut nonces = store(2);
    let first = f.proof(NONCE, NOW);
    let second = f.proof("bbbbbbbbbbbbbbbb", NOW);
    let third = f.proof("cccccccccccccccc", NOW);
    for wire in [&first, &second] {
        f.verify(wire, NOW, &mut nonces).expect("available slot");
    }
    assert_eq!(f.verify(&third, NOW, &mut nonces).unwrap_err(), StoreFull);
    for wire in [&first, &second] {
        assert_eq!(f.verify(wire, NOW, &mut nonces).unwrap_err(), Replayed);
    }
    assert_eq!(nonces.len(), 2);
}

#[test]
fn expired_nonces_make_room() {
    let f = Fixture::new();
    let mut nonces = store(1);
    let first = f.proof(NONCE, NOW);
    let next = f.proof("bbbbbbbbbbbbbbbb", NOW + 300);
    f.verify(&first, NOW, &mut nonces).expect("first use");
    assert_eq!(
        f.verify(&first, NOW + 300, &mut nonces).unwrap_err(),
        Replayed
    );
    assert_eq!(
        f.verify(&next, NOW + 300, &mut nonces).unwrap_err(),
        StoreFull
    );
    f.verify(&next, NOW + 301, &mut nonces)
        .expect("reclaimed after inclusive expiry");
    assert_eq!(nonces.len(), 1);
}

#[test]
fn forged_or_unbound_proofs_take_no_nonce_slot() {
    let f = Fixture::new();
    let mut nonces = store(1);
    let unbound = encode(&sign(
        &f.subject,
        DpopProofBody {
            tool_name: "other".into(),
            ..f.body()
        },
    ));
    let forged = encode(&sign(&Keypair::generate(), f.body()));
    for (wire, error) in [(unbound, Binding), (forged, Signature)] {
        assert_eq!(f.verify(&wire, NOW, &mut nonces).unwrap_err(), error);
        assert!(nonces.is_empty());
    }
    f.verify(&f.proof(NONCE, NOW), NOW, &mut nonces)
        .expect("nonce still available");
}

#[test]
fn policy_refuses_ttl_over_300_skew_over_30_and_empty_ids() {
    let clock = FixedClock::new(START);
    for invalid in [
        ProofReplayAuthority {
            proof_ttl_secs: 301,
            ..authority()
        },
        ProofReplayAuthority {
            max_clock_skew_secs: 31,
            ..authority()
        },
        ProofReplayAuthority {
            destination_store_uuid: String::new(),
            ..authority()
        },
        ProofReplayAuthority {
            dpop_authority_id: String::new(),
            ..authority()
        },
        ProofReplayAuthority {
            expectation_id: String::new(),
            ..authority()
        },
        ProofReplayAuthority {
            expectation_id: " padded".into(),
            ..authority()
        },
        ProofReplayAuthority {
            dpop_authority_id: "bad\nid".into(),
            ..authority()
        },
    ] {
        assert_eq!(
            SubjectProofPolicy::new(invalid, &clock).unwrap_err(),
            Policy
        );
    }
    for invalid in [0, 65_537] {
        assert!(matches!(PortableNonceStore::new(invalid), Err(Policy)));
    }
    assert!(store(65_536).is_empty());
}

// Construct a noncanonical final sextet by setting an unused low bit.
// The valid JSON remains identical for a decoder that ignores trailing bits.
fn with_trailing_bits(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut wire = Base64UrlUnpadded::encode_string(bytes);
    assert_ne!(wire.len() % 4, 0);
    let last = wire.pop().expect("final sextet");
    let index = ALPHABET
        .iter()
        .position(|byte| char::from(*byte) == last)
        .expect("base64url");
    assert_eq!(index & 1, 0);
    wire.push(char::from(ALPHABET[index | 1]));
    wire
}

#[test]
fn malformed_caller_proof_is_refused_without_panicking() {
    let f = Fixture::new();
    let key = f.subject.public_key();
    let reject = |wire: &str| f.before_crypto(wire, &key, Malformed);
    let proof = sign(
        &f.subject,
        DpopProofBody {
            nonce: "~".repeat(16),
            ..f.body()
        },
    );
    let wire = encode(&proof);
    f.verify(&wire, NOW, &mut store(1))
        .expect("canonical control");
    reject(&format!("{wire}="));
    let standard = wire.replace('-', "+").replace('_', "/");
    assert_ne!(standard, wire);
    reject(&standard);
    reject(&"A".repeat(MAX_CALLER_PROOF_TEXT_BYTES + 1));
    let mut bytes = canonical_json_bytes(&proof).expect("canonical JSON");
    if bytes.len().is_multiple_of(3) {
        bytes.push(b' ');
    }
    reject(&with_trailing_bits(&bytes));
    bytes.resize(MAX_CALLER_PROOF_BYTES + 1, b' ');
    let oversized = Base64UrlUnpadded::encode_string(&bytes);
    assert!(oversized.len() <= MAX_CALLER_PROOF_TEXT_BYTES);
    reject(&oversized);

    // Serde's struct visitors can also accept positional arrays. Neither
    // the envelope nor its nested signed records may have that wire form.
    let value = serde_json::to_value(&proof).expect("proof JSON");
    let body = &value["body"];
    let domain = &body["replay_authority"];
    let mut positional_authority = value.clone();
    positional_authority["body"]["replay_authority"] = json!([
        domain["destination_store_uuid"],
        domain["dpop_authority_id"],
        domain["expectation_id"],
        domain["proof_ttl_secs"],
        domain["max_clock_skew_secs"]
    ]);
    let mut positional_body = value.clone();
    positional_body["body"] = json!([
        body["schema"],
        domain,
        body["capability_id"],
        body["tool_server"],
        body["tool_name"],
        body["action_hash"],
        body["nonce"],
        body["issued_at"],
        body["agent_key_id"]
    ]);
    for malformed in [
        json!([body, value["signature"]]),
        positional_body,
        positional_authority,
    ] {
        reject(&Base64UrlUnpadded::encode_string(
            &canonical_json_bytes(&malformed).expect("positional JSON"),
        ));
    }

    let text = serde_json::to_string(&proof).expect("proof JSON");
    for json in [
        "not JSON".to_string(),
        text.replacen(
            r#""issued_at":500"#,
            r#""issued_at":500,"issued_at":500"#,
            1,
        ),
        text.replacen(r#""issued_at":500"#, r#""issued_at":5e2"#, 1),
        text.replacen('{', r#"{"unexpected":true,"#, 1),
        text.replacen(r#""body":{"#, r#""body":{"unexpected":true,"#, 1),
        text.replacen(
            r#""replay_authority":{"#,
            r#""replay_authority":{"unexpected":true,"#,
            1,
        ),
        text.replacen(r#""agent_key_id":"#, r#""agent_key":"#, 1),
    ] {
        assert_ne!(json, text);
        reject(&Base64UrlUnpadded::encode_string(json.as_bytes()));
    }
    for nonce in [
        "a".repeat(15),
        "a".repeat(129),
        "a ".repeat(8),
        "é".repeat(16),
        "a\n".repeat(8),
    ] {
        reject(&encode(&DpopProof {
            body: DpopProofBody {
                nonce,
                ..proof.body.clone()
            },
            ..proof.clone()
        }));
    }
    for action_hash in [
        "A".repeat(64),
        "0".repeat(63),
        "0".repeat(65),
        "g".repeat(64),
    ] {
        reject(&encode(&DpopProof {
            body: DpopProofBody {
                action_hash,
                ..proof.body.clone()
            },
            ..proof.clone()
        }));
    }
}

#[test]
fn arbitrary_caller_proof_strings_fail_without_panicking() {
    use proptest::{
        arbitrary::any,
        prop_assert_eq,
        test_runner::{Config, TestRunner},
    };
    let f = Fixture::new();
    let mut runner = TestRunner::new(Config::with_cases(64));
    runner
        .run(&any::<String>(), |wire| {
            let mut nonces = store(1);
            prop_assert_eq!(f.verify(&wire, NOW, &mut nonces).unwrap_err(), Malformed);
            prop_assert_eq!(nonces.len(), 0);
            Ok(())
        })
        .expect("arbitrary proof text");
}

#[test]
fn portable_dpop_body_matches_the_frozen_schema() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../../spec/schemas/chio-wire/v1/kernel/dpop-proof-body.schema.json"
    ))
    .expect("DPoP schema");
    let body = serde_json::to_value(Fixture::new().body()).expect("portable body");
    let check = |object: &Value, description: &Value| {
        let actual: BTreeSet<_> = object
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let required: BTreeSet<_> = description["required"]
            .as_array()
            .expect("required array")
            .iter()
            .map(|name| name.as_str().expect("member name"))
            .collect();
        assert_eq!(actual, required);
    };
    assert_eq!(body["schema"], schema["properties"]["schema"]["const"]);
    check(
        &body["replay_authority"],
        &schema["properties"]["replay_authority"],
    );
    check(&body, &schema);
}
