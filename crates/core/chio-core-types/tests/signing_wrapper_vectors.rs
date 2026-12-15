//! Signing-wrapper and committed-receipt vectors: their generator, its drift check and the
//! tests that read both files.
//!
//! The generator writes `tests/bindings/vectors/signing/wrapper/v1.json` and
//! `tests/bindings/vectors/receipt/committed/v1.json`:
//!
//! ```text
//! cargo test -p chio-core-types --test signing_wrapper_vectors -- --ignored --exact regenerate_signing_wrapper_vectors
//! ```
//!
//! `cargo xtask gen signed-fixtures` runs that step, and its `--check` mode runs this target
//! without `--ignored`, where `vector_files_match_the_generator` fails on any drift.
//!
//! Every signature is ML-DSA-87 under one key, expanded from the Receipt-role seed of the first
//! vendor in the loopback role-seed fixture. Signing is hedged, so signature bytes differ on
//! every run. Everything else is a pure function of this file and the crate: the key, its id,
//! bodies, wrappers, receipt ids, salts and commitments are byte-stable. The check regenerates
//! that content and compares it byte for byte. It does not compare signature bytes: it verifies
//! each committed signature over the generator's signing input. Regeneration keeps a committed
//! signature that still verifies over the same input, so a rerun leaves both files unchanged.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chio_core_types::canonical::canonical_json_bytes;
use chio_core_types::crypto::{
    verify_wrapped_bytes, Keypair, PublicKey, Signature, SigningWrapper, SIGNING_WRAPPER_LEN,
    SIGNING_WRAPPER_PREFIX,
};
use chio_core_types::receipt::commitment::{
    commit, CommitmentDomain, ContentPreimage, ReceiptCommitment, Salt, CHAIN_DIGEST_DOMAIN,
    CONTENT_COMMITMENT_DOMAIN, CONTENT_SALT_REF, DELEGATION_SUBJECT_COMMITMENT_DOMAIN,
    DELEGATION_TENANT_COMMITMENT_DOMAIN, PARAMETERS_COMMITMENT_DOMAIN, PARAMS_SALT_REF, SALT_LEN,
};
use chio_core_types::root_authority::SaltRef;
use chio_core_types::{
    registered_wrapper_schema, sha256_hex, CanonicalBytes, Error, KNOWN_SIGNED_ARTIFACT_SCHEMAS,
};
use serde_json::{json, Map, Value};

const WRAPPER_PATH: &str = "tests/bindings/vectors/signing/wrapper/v1.json";
const COMMITTED_PATH: &str = "tests/bindings/vectors/receipt/committed/v1.json";
const ROLE_SEEDS_PATH: &str = "crates/trust/chio-attest-loopback/fixtures/test-role-seeds.json";
const ROLE_SEEDS_SCHEMA: &str = "chio.attest-loopback.role-seeds.v1";
const SEED_SOURCE: &str =
    "crates/trust/chio-attest-loopback/fixtures/test-role-seeds.json vendors[0].receiptSeedHex";
const GENERATED_BY: &str = "crates/core/chio-core-types/tests/signing_wrapper_vectors.rs";
const REGENERATE: &str = "cargo test -p chio-core-types --test signing_wrapper_vectors -- --ignored --exact regenerate_signing_wrapper_vectors";
const CHECK: &str = "cargo test -p chio-core-types --test signing_wrapper_vectors";

const ALGORITHM: &str = "ml-dsa-87";
const RECEIPT_SCHEMA: &str = "chio.receipt.v1";
const CAPABILITY_SCHEMA: &str = "chio.capability.v1";
const DISCLOSURE_SCHEMA: &str = "chio.receipt-disclosure.v1";
const UNREGISTERED_FIXTURE_ID: &str = "chio.unregistered-fixture.v1";
const SIGNATURE_SCHEMA_IDS: [&str; 6] = [
    RECEIPT_SCHEMA,
    CAPABILITY_SCHEMA,
    "chio.delegation-link.v1",
    "chio.root-policy.v1",
    "chio.revocation-request.v1",
    "chio.settlement-closure.v1",
];

const SIGNATURE_BODY: &str = r#"{"fixture":"signing-wrapper","n":1}"#;
const SIGNATURE_BODY_ONE_BIT: &str = r#"{"fixture":"signing-wrapper","n":0}"#;
const WRAPPER_CASE_BODY: &str = r#"{"a":1}"#;

const SIGNATURE_REJECTED: &str = "signature_rejected";
const UNREGISTERED_SCHEMA_ID: &str = "unregistered_schema_id";

const CONTEXT_DIGEST_DOMAIN: &[u8] = b"chio.delegation-context.v1\0";
const ROOT_POLICY_DIGEST_DOMAIN: &[u8] = b"chio.root-policy.v1\0";
const PROVIDER_IDENTITY_DIGEST_DOMAIN: &[u8] = b"chio.enterprise-provider-identity.v1\0";
const SIGNING_NONCE_KEY: &str = "chio_receipt_signing_nonce";
const FIXTURE_TIMESTAMP: u64 = 1_792_234_800;
const SUBJECT_VALUE: &str = "00u1fixturesubject";
const TENANT_VALUE: &str = "tenant-fixture";

/// Synthetic fixture salts, one repeated byte per salt_ref.
const FIXTURE_SALTS: [(&str, u8); 4] = [
    (PARAMS_SALT_REF, 0x10),
    (CONTENT_SALT_REF, 0x11),
    ("anchor.sub", 0x12),
    ("anchor.tenant", 0x13),
];

const FORBIDDEN_RECEIPT_MEMBERS: [&str; 2] = ["redaction_mode", "content_hash"];
const FORBIDDEN_ACTION_MEMBERS: [&str; 2] = ["parameters", "parameter_hash"];

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(relative)
}

fn read_text(relative: &str) -> String {
    std::fs::read_to_string(repo_path(relative)).expect("vector file reads")
}

fn read_json(relative: &str) -> Value {
    serde_json::from_str(&read_text(relative)).expect("vector file parses")
}

fn canonical(text: &str) -> CanonicalBytes {
    let value: Value = serde_json::from_str(text).expect("canonical body parses");
    let canonical = CanonicalBytes::from_value(&value).expect("canonical body canonicalizes");
    assert_eq!(
        canonical.as_bytes(),
        text.as_bytes(),
        "vector body is canonical"
    );
    canonical
}

fn cases<'a>(doc: &'a Value, member: &str) -> &'a [Value] {
    doc[member].as_array().expect("case array")
}

fn text<'a>(value: &'a Value, member: &str) -> &'a str {
    value[member].as_str().expect("string member")
}

// ---------------------------------------------------------------------------
// Fixture key and signatures
// ---------------------------------------------------------------------------

/// The one fixture key, expanded from the loopback role-seed fixture.
struct FixtureKey {
    keypair: Keypair,
    public: PublicKey,
    seed_hex: String,
}

impl FixtureKey {
    fn load() -> Self {
        let seeds = read_json(ROLE_SEEDS_PATH);
        assert_eq!(seeds["schema"], ROLE_SEEDS_SCHEMA);
        let seed_hex = text(&seeds["vendors"][0], "receiptSeedHex").to_owned();
        let mut seed = [0_u8; 32];
        hex::decode_to_slice(&seed_hex, &mut seed).expect("seed is 32 bytes of hex");
        let keypair = Keypair::from_seed(&seed);
        let public = keypair.public_key();
        Self {
            keypair,
            public,
            seed_hex,
        }
    }

    fn key_id(&self) -> String {
        self.public.id().to_hex()
    }

    fn summary(&self) -> Value {
        json!({
            "key_id": self.key_id(),
            "public_key": self.public.to_text(),
            "seed_hex": self.seed_hex,
            "seed_source": SEED_SOURCE,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Keep every committed signature that still verifies; sign the rest afresh.
    Regenerate,
    /// Keep every committed signature that still verifies; refuse to sign.
    Check,
}

/// Signatures for the generator's signing inputs. A committed signature that verifies over
/// the input under the fixture key is reused; hedged signing never reproduces its bytes. A
/// fresh signature joins the pool, so every case with the same signing input shares one.
struct SignaturePool<'a> {
    key: &'a FixtureKey,
    committed: RefCell<Vec<Signature>>,
    mode: Mode,
}

impl<'a> SignaturePool<'a> {
    fn new(key: &'a FixtureKey, previous: &[Value], mode: Mode) -> Self {
        let mut texts = BTreeSet::new();
        let mut committed = Vec::new();
        for document in previous {
            collect_signatures(document, &mut texts, &mut committed);
        }
        Self {
            key,
            committed: RefCell::new(committed),
            mode,
        }
    }

    fn sign(&self, schema_id: &str, body: &CanonicalBytes, what: &str) -> String {
        if let Some(signature) = self.committed.borrow().iter().find(|signature| {
            verify_wrapped_bytes(&self.key.public, schema_id, body, signature).is_ok()
        }) {
            return signature.to_text();
        }
        assert!(
            self.mode == Mode::Regenerate,
            "{what}: no committed signature verifies over the generator's {schema_id} signing input; run {REGENERATE}"
        );
        let signature = self
            .key
            .keypair
            .sign_wrapped(schema_id, body)
            .expect("fixture key signs a registered wrapper");
        let text = signature.to_text();
        self.committed.borrow_mut().push(signature);
        text
    }
}

fn collect_signatures(value: &Value, seen: &mut BTreeSet<String>, out: &mut Vec<Signature>) {
    match value {
        Value::Object(map) => {
            for (key, member) in map {
                if let (true, Some(text)) = (key == "signature", member.as_str()) {
                    if let Ok(signature) = Signature::from_text(text) {
                        if seen.insert(text.to_owned()) {
                            out.push(signature);
                        }
                    }
                }
                collect_signatures(member, seen, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_signatures(item, seen, out);
            }
        }
        _ => {}
    }
}

fn generator_member() -> Value {
    json!({
        "check": CHECK,
        "regenerate": REGENERATE,
        "signatures": "ML-DSA-87 signing is hedged, so signature bytes differ on every run. The check verifies each signature over the generator's signing input instead of comparing bytes; regeneration keeps a committed signature that still verifies.",
        "xtask": "cargo xtask gen signed-fixtures",
    })
}

/// Recursively orders every object by key, so the file layout does not depend on how
/// `serde_json` stores maps.
fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let entries: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(key, item)| (key, sorted(item)))
                .collect();
            Value::Object(entries.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

fn render(value: Value) -> String {
    let mut out = serde_json::to_string_pretty(&sorted(value)).expect("vector document renders");
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// Signing-wrapper vectors
// ---------------------------------------------------------------------------

struct SignatureSpec {
    id: String,
    description: String,
    signed_schema_id: &'static str,
    signed_body: &'static str,
    verify_schema_id: &'static str,
    body: &'static str,
    expected_error: Option<&'static str>,
}

fn signature_specs() -> Vec<SignatureSpec> {
    let mut specs: Vec<SignatureSpec> = SIGNATURE_SCHEMA_IDS
        .iter()
        .map(|schema_id| SignatureSpec {
            id: format!("{ALGORITHM}/{schema_id}/valid"),
            description: format!(
                "ML-DSA-87 signature over the {schema_id} wrapper verifies under the same schema id."
            ),
            signed_schema_id: schema_id,
            signed_body: SIGNATURE_BODY,
            verify_schema_id: schema_id,
            body: SIGNATURE_BODY,
            expected_error: None,
        })
        .collect();
    specs.push(SignatureSpec {
        id: format!("{ALGORITHM}/schema-id-substitution"),
        description: "Signed as chio.capability.v1 and verified as chio.receipt.v1; the verifier takes the schema id from its context.".to_owned(),
        signed_schema_id: CAPABILITY_SCHEMA,
        signed_body: SIGNATURE_BODY,
        verify_schema_id: RECEIPT_SCHEMA,
        body: SIGNATURE_BODY,
        expected_error: Some(SIGNATURE_REJECTED),
    });
    specs.push(SignatureSpec {
        id: format!("{ALGORITHM}/one-bit-body-change"),
        description: "Body changed in one bit after signing.".to_owned(),
        signed_schema_id: RECEIPT_SCHEMA,
        signed_body: SIGNATURE_BODY,
        verify_schema_id: RECEIPT_SCHEMA,
        body: SIGNATURE_BODY_ONE_BIT,
        expected_error: Some(SIGNATURE_REJECTED),
    });
    specs.push(SignatureSpec {
        id: format!("{ALGORITHM}/unregistered-schema-id"),
        description: "Verification under an id outside the registry refuses before any cryptographic check. Signing refuses that id too, so the signature is the chio.receipt.v1 signature over the same body.".to_owned(),
        signed_schema_id: RECEIPT_SCHEMA,
        signed_body: SIGNATURE_BODY,
        verify_schema_id: UNREGISTERED_FIXTURE_ID,
        body: SIGNATURE_BODY,
        expected_error: Some(UNREGISTERED_SCHEMA_ID),
    });
    specs
}

fn build_wrapper_document(key: &FixtureKey, pool: &SignaturePool<'_>) -> Value {
    assert!(!registered_wrapper_schema(UNREGISTERED_FIXTURE_ID));
    let body = canonical(WRAPPER_CASE_BODY);
    let ids: BTreeSet<&str> = KNOWN_SIGNED_ARTIFACT_SCHEMAS
        .iter()
        .copied()
        .filter(|id| registered_wrapper_schema(id))
        .collect();
    let mut wrapper_cases: Vec<Value> = ids
        .iter()
        .map(|id| {
            let wrapper = SigningWrapper::new(id, &body).expect("registered id wraps");
            json!({
                "canonical_body": WRAPPER_CASE_BODY,
                "id": id,
                "schema_id": id,
                "wrapper_hex": hex::encode(wrapper.as_bytes()),
            })
        })
        .collect();
    wrapper_cases.push(json!({
        "canonical_body": WRAPPER_CASE_BODY,
        "id": "unregistered-schema-id",
        "schema_id": UNREGISTERED_FIXTURE_ID,
        "wrapper_hex": Value::Null,
    }));

    let signature_cases: Vec<Value> = signature_specs()
        .into_iter()
        .map(|spec| {
            let signature = pool.sign(
                spec.signed_schema_id,
                &canonical(spec.signed_body),
                &spec.id,
            );
            let mut case = json!({
                "algorithm": ALGORITHM,
                "canonical_body": spec.body,
                "description": spec.description,
                "expected_verify": spec.expected_error.is_none(),
                "id": spec.id,
                "key_id": key.key_id(),
                "public_key": key.public.to_text(),
                "signature": signature,
                "signed_schema_id": spec.signed_schema_id,
                "verify_schema_id": spec.verify_schema_id,
            });
            if let (Some(error), Some(object)) = (spec.expected_error, case.as_object_mut()) {
                object.insert("expected_error".to_owned(), json!(error));
            }
            case
        })
        .collect();

    let document = json!({
        "fixture_material": "Every key and body in this file is a fixed test fixture. Never use this key outside test vectors.",
        "generated_by": GENERATED_BY,
        "generator": generator_member(),
        "prefix_hex": hex::encode(SIGNING_WRAPPER_PREFIX),
        "signature_cases": signature_cases,
        "signature_suite": "ML-DSA-87 (FIPS 204, hedged) over the 152 wrapper bytes. Keys are pk1. text, key ids are 64 lowercase hex, signatures are sig1. text.",
        "signer": key.summary(),
        "version": 1,
        "wrapper_cases": wrapper_cases,
        "wrapper_layout": "chio.signing-wrapper.v2 || 0x00 || SHA-512(utf8(schema_id)) || SHA-512(canonical_body), 152 bytes",
    });
    check_signature_cases(&document);
    document
}

fn error_code(error: &Error) -> &'static str {
    match error {
        Error::SignatureRejected => SIGNATURE_REJECTED,
        Error::UnregisteredSchemaId(_) => UNREGISTERED_SCHEMA_ID,
        other => panic!("unexpected verification error {other:?}"),
    }
}

/// Every signature case verifies, or refuses with its recorded error.
fn check_signature_cases(document: &Value) -> usize {
    let mut checked = 0;
    for case in cases(document, "signature_cases") {
        assert_eq!(text(case, "algorithm"), ALGORITHM, "{}", case["id"]);
        let key = PublicKey::from_text(text(case, "public_key")).expect("pk1 key parses");
        assert_eq!(key.id().to_hex(), text(case, "key_id"), "{}", case["id"]);
        let signature = Signature::from_text(text(case, "signature")).expect("sig1 parses");
        let body = canonical(text(case, "canonical_body"));
        let verdict = verify_wrapped_bytes(&key, text(case, "verify_schema_id"), &body, &signature);
        assert_eq!(
            verdict.is_ok(),
            case["expected_verify"]
                .as_bool()
                .expect("boolean expectation"),
            "{}: {verdict:?}",
            case["id"]
        );
        let error = verdict.as_ref().err().map(error_code);
        assert_eq!(
            error,
            case.get("expected_error").and_then(Value::as_str),
            "{}",
            case["id"]
        );
        checked += 1;
    }
    checked
}

// ---------------------------------------------------------------------------
// Committed-receipt vectors
// ---------------------------------------------------------------------------

fn salt(salt_ref: &str) -> Salt {
    let byte = FIXTURE_SALTS
        .iter()
        .find(|(name, _)| *name == salt_ref)
        .map(|(_, byte)| *byte)
        .expect("fixture salt_ref");
    Salt::from_bytes([byte; SALT_LEN])
}

fn salt_text(salt: &Salt) -> String {
    serde_json::to_value(salt)
        .expect("salt encodes")
        .as_str()
        .expect("salt encodes as a string")
        .to_owned()
}

/// Unpadded base64url with the `b64u:` tag, for salts of any length.
fn b64u(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::from("b64u:");
    for chunk in bytes.chunks(3) {
        let group = chunk.iter().enumerate().fold(0_u32, |acc, (index, byte)| {
            acc | (u32::from(*byte) << (16 - 8 * index))
        });
        for index in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((group >> (18 - 6 * index)) & 63) as usize],
            ));
        }
    }
    out
}

fn commitment_domain(salt_ref: &str) -> Option<CommitmentDomain<'static>> {
    match salt_ref {
        PARAMS_SALT_REF => Some(CommitmentDomain::Parameters),
        CONTENT_SALT_REF => Some(CommitmentDomain::Content),
        "anchor.sub" => Some(CommitmentDomain::DelegationSubject),
        "anchor.tenant" => Some(CommitmentDomain::DelegationTenant),
        _ => None,
    }
}

fn domain_text(domain: &[u8]) -> String {
    let name = domain.strip_suffix(b"\0").expect("domain ends in NUL");
    format!("{}\\0", std::str::from_utf8(name).expect("ASCII domain"))
}

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(data))
}

fn domain_digest(domain: &[u8], body: &Value) -> String {
    let mut bytes = domain.to_vec();
    bytes.extend(canonical_json_bytes(body).expect("digest body canonicalizes"));
    digest(&bytes)
}

fn commitment(domain: CommitmentDomain<'_>, salt_ref: &str, salt: &Salt, preimage: &[u8]) -> Value {
    let salt_ref = SaltRef::new(salt_ref).expect("fixture salt_ref");
    serde_json::to_value(ReceiptCommitment::compute(domain, salt_ref, salt, preimage))
        .expect("commitment encodes")
}

fn parameters() -> Value {
    json!({"mode": "read", "path": "/workspace/docs/roadmap.md"})
}

fn denied_parameters() -> Value {
    json!({"mode": "read", "path": "/etc/shadow"})
}

fn value_output() -> Value {
    json!({"lines": 42, "text": "Roadmap"})
}

/// Synthetic enterprise provider record identity projection; the delegation context pins its
/// digest the way a root policy rule does.
fn provider_identity() -> Value {
    json!({
        "audiences": [],
        "issuer": "https://idp.fixture.example",
        "jwks_url": "https://idp.fixture.example/oauth2/v1/keys",
        "kind": "oidc_jwks",
        "provider_id": "fixture-provider",
        "schema": "chio.enterprise-provider-identity.v1",
        "subject_mapping": {"principal_source": "sub", "tenant_id_field": "iss"},
        "trust_material_ref": "fixture-trust-material",
    })
}

fn stream_preimage(chunks: &[Value]) -> Vec<u8> {
    let digests: Vec<[u8; 32]> = chunks
        .iter()
        .map(|chunk| {
            let mut digest = [0_u8; 32];
            let canonical = canonical_json_bytes(chunk).expect("chunk canonicalizes");
            hex::decode_to_slice(sha256_hex(&canonical), &mut digest).expect("digest hex");
            digest
        })
        .collect();
    ContentPreimage::Stream(&digests)
        .to_bytes()
        .expect("stream preimage")
}

fn base_body(
    key_id: &str,
    parameters: &Value,
    content_preimage: &[u8],
    decision: Value,
) -> Map<String, Value> {
    let parameters_canonical = canonical_json_bytes(parameters).expect("parameters canonicalize");
    let body = json!({
        "action": {
            "parameter_commitment": commitment(CommitmentDomain::Parameters, PARAMS_SALT_REF, &salt(PARAMS_SALT_REF), &parameters_canonical),
        },
        "boundary_class": "prevent",
        "capability_id": "cap-fixture-001",
        "content_commitment": commitment(CommitmentDomain::Content, CONTENT_SALT_REF, &salt(CONTENT_SALT_REF), content_preimage),
        "decision": decision,
        "disclosure": {"parameter_inline_fields": [], "result_inline_fields": []},
        "evidence": [{"details": "path checked", "guard_name": "ForbiddenPathGuard", "verdict": true}],
        "metadata": {"surface": "committed-receipt-vectors"},
        "policy_hash": "policy-fixture-v1",
        "receipt_kind": "mediated_decision",
        "signer": key_id,
        "timestamp": FIXTURE_TIMESTAMP,
        "tool_name": "file_read",
        "tool_origin": "caller_executed",
        "tool_server": "srv-files",
        "trust_level": "mediated",
    });
    body.as_object()
        .cloned()
        .expect("receipt body is an object")
}

/// The receipt fields the id covers: everything but `id` and `signature`, without nulls.
fn id_input(receipt: &Map<String, Value>) -> Value {
    Value::Object(
        receipt
            .iter()
            .filter(|(key, value)| !matches!(key.as_str(), "id" | "signature") && !value.is_null())
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

fn receipt_id(receipt: &Map<String, Value>) -> String {
    sha256_hex(&canonical_json_bytes(&id_input(receipt)).expect("id input canonicalizes"))
}

fn signing_body(receipt: &Map<String, Value>) -> Value {
    json!({"body": id_input(receipt), "id": receipt["id"]})
}

/// Bind the signing nonce, compute the id and sign the wrapper of the signing body under
/// `schema_id`, in the order PROTOCOL section 6 gives.
fn finalize_receipt(
    pool: &SignaturePool<'_>,
    body: Map<String, Value>,
    schema_id: &str,
    what: &str,
) -> Value {
    let mut receipt = body;
    let pre_nonce_id = receipt_id(&receipt);
    let metadata = receipt
        .entry("metadata")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("metadata is an object");
    metadata.insert(SIGNING_NONCE_KEY.to_owned(), json!(pre_nonce_id));
    let id = receipt_id(&receipt);
    receipt.insert("id".to_owned(), json!(id));
    let signing = CanonicalBytes::from_value(&signing_body(&receipt)).expect("signing body");
    let signature = pool.sign(schema_id, &signing, what);
    receipt.insert("signature".to_owned(), json!(signature));
    Value::Object(receipt)
}

fn delegation_context(exchange_key: &str) -> Value {
    json!({
        "anchor": {
            "alg": "RS256",
            "artifact_digest": digest(b"fixture:id-jag-compact-jws"),
            "artifact_retained": false,
            "claims": {"client_id": "mcp-client-fixture", "scope": ["files.read"]},
            "issuer": "https://idp.fixture.example",
            "kid": "k-fixture-1",
            "kind": "oauth_id_jag",
            "provider_identity_digest": domain_digest(PROVIDER_IDENTITY_DIGEST_DOMAIN, &provider_identity()),
            "provider_record_id": "fixture-provider",
            "replay_key_digest": digest(b"fixture:replay-key"),
            "subject": {
                "commit": commit(CommitmentDomain::DelegationSubject, &salt("anchor.sub"), SUBJECT_VALUE.as_bytes()).to_string(),
                "salt_ref": "anchor.sub",
            },
            "tenant": {
                "commit": commit(CommitmentDomain::DelegationTenant, &salt("anchor.tenant"), TENANT_VALUE.as_bytes()).to_string(),
                "salt_ref": "anchor.tenant",
            },
            "token_exp": 1_792_235_090,
            "token_iat": 1_792_234_790,
        },
        "effective_root_scope_hash": digest(b"fixture:effective-root-scope"),
        "exchange": {
            "exchange_key": exchange_key,
            "exchanged_at": 1_792_234_795,
            "holder": "edge_session",
            "request_digest": digest(b"fixture:exchange-request"),
        },
        "root_policy_rule_id": "fixture-rule",
        "schema": "chio.delegation-context.v1",
    })
}

fn opening(salt_ref: &str, salt: String, payload: Value) -> Value {
    json!({"payload": payload, "salt": salt, "salt_ref": salt_ref})
}

fn ok(overrides: &[(&str, Value)]) -> Value {
    let mut expected = json!({
        "content": "verified",
        "disclosure_valid": true,
        "parameters": "verified",
        "receipt_valid": true,
        "signature_valid": true,
    });
    for (key, value) in overrides {
        expected[*key] = value.clone();
    }
    expected
}

struct CommittedCase<'a> {
    id: &'a str,
    description: &'a str,
    receipt: &'a Value,
    openings: Vec<Value>,
    parameters_canonical: &'a [u8],
    content_preimage: &'a [u8],
    expected: Value,
    context: Option<&'a Value>,
}

impl CommittedCase<'_> {
    fn into_value(self) -> Value {
        let mut case = json!({
            "description": self.description,
            "disclosure": {
                "openings": self.openings,
                "receipt_id": self.receipt["id"],
                "schema": DISCLOSURE_SCHEMA,
            },
            "expected": self.expected,
            "id": self.id,
            "preimages": {
                "content_preimage_hex": hex::encode(self.content_preimage),
                "parameters_canonical": std::str::from_utf8(self.parameters_canonical).expect("UTF-8 parameters"),
            },
            "receipt": self.receipt,
        });
        if let (Some(context), Some(object)) = (self.context, case.as_object_mut()) {
            object.insert("delegation_context".to_owned(), context.clone());
        }
        case
    }
}

fn build_committed_document(key: &FixtureKey, pool: &SignaturePool<'_>) -> Value {
    let key_id = key.key_id();
    let s = |salt_ref: &str| salt_text(&salt(salt_ref));
    let allow = json!({"verdict": "allow"});
    let deny =
        json!({"guard": "ForbiddenPathGuard", "reason": "path is forbidden", "verdict": "deny"});
    let params_canonical = canonical_json_bytes(&parameters()).expect("parameters canonicalize");
    let value_preimage = ContentPreimage::Value(&value_output())
        .to_bytes()
        .expect("value preimage");
    let empty_preimage = ContentPreimage::Empty.to_bytes().expect("empty preimage");
    assert_eq!(b64u(salt(PARAMS_SALT_REF).as_bytes()), s(PARAMS_SALT_REF));
    let mut cases = Vec::new();

    let value_body = base_body(&key_id, &parameters(), &value_preimage, allow.clone());
    let value_receipt = finalize_receipt(pool, value_body.clone(), RECEIPT_SCHEMA, "value_output");
    let value_openings = vec![
        opening(PARAMS_SALT_REF, s(PARAMS_SALT_REF), parameters()),
        opening(CONTENT_SALT_REF, s(CONTENT_SALT_REF), value_output()),
    ];
    let salt_only_openings = || {
        vec![
            opening(PARAMS_SALT_REF, s(PARAMS_SALT_REF), parameters()),
            opening(CONTENT_SALT_REF, s(CONTENT_SALT_REF), Value::Null),
        ]
    };
    cases.push(
        CommittedCase {
            id: "value_output",
            description:
                "Allow receipt over a value output; both commitments open with the fixture salts.",
            receipt: &value_receipt,
            openings: value_openings.clone(),
            parameters_canonical: &params_canonical,
            content_preimage: &value_preimage,
            expected: ok(&[]),
            context: None,
        }
        .into_value(),
    );

    let empty_receipt = finalize_receipt(
        pool,
        base_body(&key_id, &parameters(), &empty_preimage, allow.clone()),
        RECEIPT_SCHEMA,
        "empty_output",
    );
    cases.push(CommittedCase {
        id: "empty_output",
        description: "Empty output: the content preimage is the zero-length byte string. The opening carries the salt only; the verifier derives the preimage from its own copy of the output.",
        receipt: &empty_receipt,
        openings: salt_only_openings(),
        parameters_canonical: &params_canonical,
        content_preimage: &empty_preimage,
        expected: ok(&[]),
        context: None,
    }.into_value());

    let stream_bytes = stream_preimage(&[json!({"delta": "Road"}), json!({"delta": "map"})]);
    let stream_receipt = finalize_receipt(
        pool,
        base_body(&key_id, &parameters(), &stream_bytes, allow.clone()),
        RECEIPT_SCHEMA,
        "stream_output",
    );
    cases.push(CommittedCase {
        id: "stream_output",
        description: "Stream output: the content preimage is the concatenation of the lowercase hex SHA-256 of each canonical chunk. No per-chunk digest appears in the receipt.",
        receipt: &stream_receipt,
        openings: salt_only_openings(),
        parameters_canonical: &params_canonical,
        content_preimage: &stream_bytes,
        expected: ok(&[]),
        context: None,
    }.into_value());

    let no_chunks = stream_preimage(&[]);
    assert_eq!(
        no_chunks, empty_preimage,
        "a stream with no chunks has the empty preimage"
    );
    let empty_stream_receipt = finalize_receipt(
        pool,
        base_body(&key_id, &parameters(), &no_chunks, allow.clone()),
        RECEIPT_SCHEMA,
        "stream_output_no_chunks",
    );
    cases.push(CommittedCase {
        id: "stream_output_no_chunks",
        description: "Stream output with no chunks: the content preimage is the zero-length byte string, the same as an empty output.",
        receipt: &empty_stream_receipt,
        openings: salt_only_openings(),
        parameters_canonical: &params_canonical,
        content_preimage: &no_chunks,
        expected: ok(&[]),
        context: None,
    }.into_value());

    let deny_canonical = canonical_json_bytes(&denied_parameters()).expect("denied parameters");
    let deny_receipt = finalize_receipt(
        pool,
        base_body(&key_id, &denied_parameters(), &empty_preimage, deny),
        RECEIPT_SCHEMA,
        "deny_receipt",
    );
    cases.push(CommittedCase {
        id: "deny_receipt",
        description: "Deny receipt: parameters are committed, the content commitment covers the empty output (zero-length preimage).",
        receipt: &deny_receipt,
        openings: vec![
            opening(PARAMS_SALT_REF, s(PARAMS_SALT_REF), denied_parameters()),
            opening(CONTENT_SALT_REF, s(CONTENT_SALT_REF), Value::Null),
        ],
        parameters_canonical: &deny_canonical,
        content_preimage: &empty_preimage,
        expected: ok(&[]),
        context: None,
    }.into_value());

    let context = delegation_context(&key.public.to_text());
    let root_token = json!({"fixture": "root-capability-placeholder", "id": "cap-fixture-root"});
    let root_policy = json!({"policy_id": "fixture-policy", "schema": "chio.root-policy.v1"});
    let authority = json!({
        "chain_depth": 0,
        "chain_digest": domain_digest(CHAIN_DIGEST_DOMAIN, &json!([root_token])),
        "holder": "edge_session",
        "root_anchor": {
            "anchored_at": 1_792_234_795,
            "assertion_exp": 1_792_235_090,
            "context_digest": domain_digest(CONTEXT_DIGEST_DOMAIN, &context),
            "kind": "oauth_id_jag",
            "root_policy_digest": domain_digest(ROOT_POLICY_DIGEST_DOMAIN, &root_policy),
        },
    });
    let mut authority_body = value_body;
    authority_body.insert("authority".to_owned(), authority);
    authority_body.insert("capability_id".to_owned(), json!("cap-fixture-root"));
    let authority_receipt = finalize_receipt(
        pool,
        authority_body.clone(),
        RECEIPT_SCHEMA,
        "authority_chain_depth_0",
    );
    let mut authority_openings = value_openings.clone();
    authority_openings.push(opening("anchor.sub", s("anchor.sub"), json!(SUBJECT_VALUE)));
    authority_openings.push(opening(
        "anchor.tenant",
        s("anchor.tenant"),
        json!(TENANT_VALUE),
    ));
    cases.push(CommittedCase {
        id: "authority_chain_depth_0",
        description: "Receipt with an authority block at chain_depth 0 and no tenant_id; the delegation context recomputes context_digest and its subject and tenant commitments open. chain_digest and root_policy_digest are computed over fixture placeholders and are not checked here.",
        receipt: &authority_receipt,
        openings: authority_openings.clone(),
        parameters_canonical: &params_canonical,
        content_preimage: &value_preimage,
        expected: ok(&[("anchor_subject", json!("verified")), ("anchor_tenant", json!("verified"))]),
        context: Some(&context),
    }.into_value());

    let mut tenant_body = authority_body;
    tenant_body.insert("tenant_id".to_owned(), json!(TENANT_VALUE));
    let tenant_receipt = finalize_receipt(
        pool,
        tenant_body,
        RECEIPT_SCHEMA,
        "tenant_id_with_authority",
    );
    cases.push(CommittedCase {
        id: "tenant_id_with_authority",
        description: "Receipt carrying both tenant_id and an authority block. Signing must refuse it; this fixture is signed anyway so a verifier shows the rule independently of the signature.",
        receipt: &tenant_receipt,
        openings: authority_openings,
        parameters_canonical: &params_canonical,
        content_preimage: &value_preimage,
        expected: ok(&[
            ("receipt_valid", json!(false)),
            ("anchor_subject", json!("verified")),
            ("anchor_tenant", json!("verified")),
        ]),
        context: Some(&context),
    }.into_value());

    let mut flipped = *salt(PARAMS_SALT_REF).as_bytes();
    flipped[0] ^= 1;
    cases.push(
        CommittedCase {
            id: "salt_one_bit_change",
            description: "The parameters opening carries the fixture salt with one bit flipped.",
            receipt: &value_receipt,
            openings: vec![
                opening(
                    PARAMS_SALT_REF,
                    salt_text(&Salt::from_bytes(flipped)),
                    parameters(),
                ),
                opening(CONTENT_SALT_REF, s(CONTENT_SALT_REF), value_output()),
            ],
            parameters_canonical: &params_canonical,
            content_preimage: &value_preimage,
            expected: ok(&[
                ("disclosure_valid", json!(false)),
                ("parameters", json!("rejected")),
            ]),
            context: None,
        }
        .into_value(),
    );

    let tampered_output = json!({"lines": 43, "text": "Roadmap"});
    let tampered_preimage = canonical_json_bytes(&tampered_output).expect("tampered output");
    let differing_bits: u32 = tampered_preimage
        .iter()
        .zip(&value_preimage)
        .map(|(left, right)| (left ^ right).count_ones())
        .sum();
    assert_eq!(tampered_preimage.len(), value_preimage.len());
    assert_eq!(
        differing_bits, 1,
        "payload tamper differs in exactly one bit"
    );
    cases.push(
        CommittedCase {
            id: "payload_one_bit_change",
            description:
                "The content opening's payload differs from the committed output in one bit.",
            receipt: &value_receipt,
            openings: vec![
                opening(PARAMS_SALT_REF, s(PARAMS_SALT_REF), parameters()),
                opening(CONTENT_SALT_REF, s(CONTENT_SALT_REF), tampered_output),
            ],
            parameters_canonical: &params_canonical,
            content_preimage: &tampered_preimage,
            expected: ok(&[
                ("content", json!("rejected")),
                ("disclosure_valid", json!(false)),
            ]),
            context: None,
        }
        .into_value(),
    );

    cases.push(CommittedCase {
        id: "parameters_opening_for_content",
        description: "The parameters opening (salt and payload) is presented under salt_ref content and checked against the content commitment.",
        receipt: &value_receipt,
        openings: vec![opening(CONTENT_SALT_REF, s(PARAMS_SALT_REF), parameters())],
        parameters_canonical: &params_canonical,
        content_preimage: &params_canonical,
        expected: ok(&[
            ("content", json!("rejected")),
            ("disclosure_valid", json!(false)),
            ("parameters", json!("unverifiable")),
        ]),
        context: None,
    }.into_value());

    let mut swapped_body = base_body(&key_id, &parameters(), &value_preimage, allow.clone());
    swapped_body.insert(
        "content_commitment".to_owned(),
        commitment(
            CommitmentDomain::Parameters,
            CONTENT_SALT_REF,
            &salt(CONTENT_SALT_REF),
            &value_preimage,
        ),
    );
    let swapped_receipt = finalize_receipt(
        pool,
        swapped_body,
        RECEIPT_SCHEMA,
        "content_commitment_under_parameters_domain",
    );
    cases.push(CommittedCase {
        id: "content_commitment_under_parameters_domain",
        description: "The content commitment was computed with the parameters domain. The opening is correct, and the verifier rejects it because the domain comes from the commitment position, never from the opening.",
        receipt: &swapped_receipt,
        openings: value_openings.clone(),
        parameters_canonical: &params_canonical,
        content_preimage: &value_preimage,
        expected: ok(&[("content", json!("rejected")), ("disclosure_valid", json!(false))]),
        context: None,
    }.into_value());

    let structural = || {
        ok(&[
            ("content", json!("rejected")),
            ("disclosure_valid", json!(false)),
            ("parameters", json!("rejected")),
        ])
    };
    cases.push(
        CommittedCase {
            id: "salt_31_bytes",
            description:
                "The parameters opening carries a 31-byte salt; salts are exactly 32 bytes.",
            receipt: &value_receipt,
            openings: vec![
                opening(
                    PARAMS_SALT_REF,
                    b64u(&salt(PARAMS_SALT_REF).as_bytes()[..31]),
                    parameters(),
                ),
                opening(CONTENT_SALT_REF, s(CONTENT_SALT_REF), value_output()),
            ],
            parameters_canonical: &params_canonical,
            content_preimage: &value_preimage,
            expected: structural(),
            context: None,
        }
        .into_value(),
    );

    cases.push(CommittedCase {
        id: "salt_padded_b64u",
        description: "The parameters opening carries the right salt with base64url padding; the encoding is unpadded.",
        receipt: &value_receipt,
        openings: vec![
            opening(PARAMS_SALT_REF, format!("{}=", s(PARAMS_SALT_REF)), parameters()),
            opening(CONTENT_SALT_REF, s(CONTENT_SALT_REF), value_output()),
        ],
        parameters_canonical: &params_canonical,
        content_preimage: &value_preimage,
        expected: structural(),
        context: None,
    }.into_value());

    let params_salt_text = s(PARAMS_SALT_REF);
    let noncanonical_tail = format!("{}B", &params_salt_text[..params_salt_text.len() - 1]);
    assert_ne!(noncanonical_tail, params_salt_text);
    assert!(serde_json::from_value::<Salt>(json!(noncanonical_tail)).is_err());
    cases.push(CommittedCase {
        id: "salt_noncanonical_tail",
        description: "The parameters opening carries a salt whose last character has nonzero trailing bits; exactly one string encodes each salt.",
        receipt: &value_receipt,
        openings: vec![
            opening(PARAMS_SALT_REF, noncanonical_tail, parameters()),
            opening(CONTENT_SALT_REF, s(CONTENT_SALT_REF), value_output()),
        ],
        parameters_canonical: &params_canonical,
        content_preimage: &value_preimage,
        expected: structural(),
        context: None,
    }.into_value());

    let mut reused_body = base_body(&key_id, &parameters(), &value_preimage, allow);
    reused_body.insert(
        "content_commitment".to_owned(),
        commitment(
            CommitmentDomain::Content,
            CONTENT_SALT_REF,
            &salt(PARAMS_SALT_REF),
            &value_preimage,
        ),
    );
    let reused_receipt = finalize_receipt(
        pool,
        reused_body,
        RECEIPT_SCHEMA,
        "salt_reused_across_fields",
    );
    cases.push(CommittedCase {
        id: "salt_reused_across_fields",
        description: "The producer used one salt for both the parameters and the content commitment. A verifier rejects an opening document that repeats a salt across salt_refs, so every opened field is rejected and the receipt is marked as tampered disclosure.",
        receipt: &reused_receipt,
        openings: vec![
            opening(PARAMS_SALT_REF, s(PARAMS_SALT_REF), parameters()),
            opening(CONTENT_SALT_REF, s(PARAMS_SALT_REF), value_output()),
        ],
        parameters_canonical: &params_canonical,
        content_preimage: &value_preimage,
        expected: structural(),
        context: None,
    }.into_value());

    let mut subject_as_tenant = value_openings.clone();
    subject_as_tenant.push(opening(
        "anchor.tenant",
        s("anchor.sub"),
        json!(SUBJECT_VALUE),
    ));
    cases.push(CommittedCase {
        id: "subject_opening_as_tenant",
        description: "The subject opening (salt and value) is presented as the tenant opening; the tenant commitment uses its own domain and salt.",
        receipt: &authority_receipt,
        openings: subject_as_tenant,
        parameters_canonical: &params_canonical,
        content_preimage: &value_preimage,
        expected: ok(&[
            ("anchor_subject", json!("unverifiable")),
            ("anchor_tenant", json!("rejected")),
            ("disclosure_valid", json!(false)),
        ]),
        context: Some(&context),
    }.into_value());

    let mut subject_value_as_tenant = value_openings.clone();
    subject_value_as_tenant.push(opening("anchor.sub", s("anchor.sub"), json!(SUBJECT_VALUE)));
    subject_value_as_tenant.push(opening(
        "anchor.tenant",
        s("anchor.tenant"),
        json!(SUBJECT_VALUE),
    ));
    cases.push(
        CommittedCase {
            id: "subject_value_as_tenant",
            description: "The tenant opening carries the tenant salt with the subject value.",
            receipt: &authority_receipt,
            openings: subject_value_as_tenant,
            parameters_canonical: &params_canonical,
            content_preimage: &value_preimage,
            expected: ok(&[
                ("anchor_subject", json!("verified")),
                ("anchor_tenant", json!("rejected")),
                ("disclosure_valid", json!(false)),
            ]),
            context: Some(&context),
        }
        .into_value(),
    );

    cases.push(
        CommittedCase {
            id: "content_opening_absent",
            description:
                "Only the parameters opening is disclosed; the content commitment stays hiding.",
            receipt: &value_receipt,
            openings: vec![opening(PARAMS_SALT_REF, s(PARAMS_SALT_REF), parameters())],
            parameters_canonical: &params_canonical,
            content_preimage: &value_preimage,
            expected: ok(&[("content", json!("unverifiable"))]),
            context: None,
        }
        .into_value(),
    );

    let other_schema_receipt = finalize_receipt(
        pool,
        base_body(
            &key_id,
            &parameters(),
            &value_preimage,
            json!({"verdict": "allow"}),
        ),
        CAPABILITY_SCHEMA,
        "receipt_signed_under_other_schema_id",
    );
    cases.push(CommittedCase {
        id: "receipt_signed_under_other_schema_id",
        description: "The kernel signed the wrapper of the canonical ChioReceiptSigningBody under chio.capability.v1 instead of chio.receipt.v1; a receipt verifier takes the schema id from its context.",
        receipt: &other_schema_receipt,
        openings: value_openings,
        parameters_canonical: &params_canonical,
        content_preimage: &value_preimage,
        expected: ok(&[("receipt_valid", json!(false)), ("signature_valid", json!(false))]),
        context: None,
    }.into_value());

    let fixture_salts: Map<String, Value> = FIXTURE_SALTS
        .iter()
        .map(|(salt_ref, _)| {
            let salt_hex = hex::encode(salt(salt_ref).as_bytes());
            ((*salt_ref).to_owned(), json!(salt_hex))
        })
        .collect();
    let document = json!({
        "cases": cases,
        "commitment_domains": {
            "anchor.sub": domain_text(DELEGATION_SUBJECT_COMMITMENT_DOMAIN),
            "anchor.tenant": domain_text(DELEGATION_TENANT_COMMITMENT_DOMAIN),
            "content": domain_text(CONTENT_COMMITMENT_DOMAIN),
            "params": domain_text(PARAMETERS_COMMITMENT_DOMAIN),
        },
        "fixture_material": "Every key, salt and body in this file is a fixed test fixture. Production salts are 32 fresh bytes per receipt per field.",
        "fixture_provider_identity": provider_identity(),
        "fixture_salts": fixture_salts,
        "generated_by": GENERATED_BY,
        "generator": generator_member(),
        "kernel_signer": key.summary(),
        "version": 1,
    });
    check_committed_cases(&document, &key.public);
    document
}

/// Reference verifier for one committed-receipt case: the receipt id, the kernel signature
/// under `chio.receipt.v1`, the receipt structure, and every disclosed opening.
fn verify_committed_case(case: &Value, kernel: &PublicKey) -> Value {
    let receipt = case["receipt"].as_object().expect("receipt object");
    let disclosure = &case["disclosure"];
    let preimages = &case["preimages"];
    let context = case.get("delegation_context");

    let id_ok = receipt["id"].as_str() == Some(receipt_id(receipt).as_str());
    let signer_ok = receipt["signer"].as_str() == Some(kernel.id().to_hex().as_str());
    let signing = CanonicalBytes::from_value(&signing_body(receipt)).expect("signing body");
    let signature_valid = id_ok
        && signer_ok
        && receipt["signature"]
            .as_str()
            .and_then(|text| Signature::from_text(text).ok())
            .is_some_and(|signature| {
                verify_wrapped_bytes(kernel, RECEIPT_SCHEMA, &signing, &signature).is_ok()
            });

    let mut structure_ok = !FORBIDDEN_RECEIPT_MEMBERS
        .iter()
        .any(|member| receipt.contains_key(*member))
        && !FORBIDDEN_ACTION_MEMBERS
            .iter()
            .any(|member| receipt["action"].get(*member).is_some());
    if let Some(authority) = receipt.get("authority") {
        let digest_ok = context.is_some_and(|context| {
            authority["root_anchor"]["context_digest"].as_str()
                == Some(domain_digest(CONTEXT_DIGEST_DOMAIN, context).as_str())
        });
        structure_ok = structure_ok && !receipt.contains_key("tenant_id") && digest_ok;
    }

    let openings = disclosure["openings"].as_array().expect("openings");
    let mut disclosure_valid =
        disclosure["schema"] == DISCLOSURE_SCHEMA && disclosure["receipt_id"] == receipt["id"];
    let mut salts = BTreeSet::new();
    let mut refs = BTreeSet::new();
    let mut by_ref: BTreeMap<&str, (Salt, &Value)> = BTreeMap::new();
    for entry in openings {
        let decoded = serde_json::from_value::<Salt>(entry["salt"].clone()).ok();
        let salt_ref = entry["salt_ref"]
            .as_str()
            .filter(|salt_ref| commitment_domain(salt_ref).is_some());
        match (decoded, salt_ref) {
            (Some(decoded), Some(salt_ref)) => {
                disclosure_valid &= salts.insert(*decoded.as_bytes());
                disclosure_valid &= refs.insert(salt_ref);
                by_ref.insert(salt_ref, (decoded, &entry["payload"]));
            }
            _ => disclosure_valid = false,
        }
    }
    let field = |salt_ref: &str, committed: &str, preimage: Option<&[u8]>| -> &'static str {
        if !openings
            .iter()
            .any(|entry| entry["salt_ref"].as_str() == Some(salt_ref))
        {
            return "unverifiable";
        }
        let (Some(domain), Some((opened, _)), Some(preimage), true) = (
            commitment_domain(salt_ref),
            by_ref.get(salt_ref),
            preimage,
            disclosure_valid,
        ) else {
            return "rejected";
        };
        if commit(domain, opened, preimage).to_string() == committed {
            "verified"
        } else {
            "rejected"
        }
    };

    let content_preimage =
        hex::decode(text(preimages, "content_preimage_hex")).expect("content preimage hex");
    let mut result = json!({
        "content": field(
            CONTENT_SALT_REF,
            text(&receipt["content_commitment"], "value"),
            Some(&content_preimage),
        ),
        "parameters": field(
            PARAMS_SALT_REF,
            text(&receipt["action"]["parameter_commitment"], "value"),
            Some(text(preimages, "parameters_canonical").as_bytes()),
        ),
        "receipt_valid": signature_valid && structure_ok,
        "signature_valid": signature_valid,
    });
    if let Some(context) = context {
        for (salt_ref, member, key) in [
            ("anchor.sub", "subject", "anchor_subject"),
            ("anchor.tenant", "tenant", "anchor_tenant"),
        ] {
            let preimage = by_ref
                .get(salt_ref)
                .and_then(|(_, payload)| payload.as_str())
                .map(str::as_bytes);
            result[key] = json!(field(
                salt_ref,
                text(&context["anchor"][member], "commit"),
                preimage
            ));
        }
    }
    // A rejected field is tampered disclosure: the document is invalid as a whole.
    let rejected = result
        .as_object()
        .is_some_and(|object| object.values().any(|value| value == "rejected"));
    result["disclosure_valid"] = json!(disclosure_valid && !rejected);
    result
}

fn check_committed_cases(document: &Value, kernel: &PublicKey) -> usize {
    let mut checked = 0;
    for case in cases(document, "cases") {
        let receipt = &case["receipt"];
        for member in FORBIDDEN_RECEIPT_MEMBERS {
            assert!(
                receipt.get(member).is_none(),
                "{} carries {member}",
                case["id"]
            );
        }
        assert_eq!(
            verify_committed_case(case, kernel),
            case["expected"],
            "{}",
            case["id"]
        );
        checked += 1;
    }
    checked
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

/// Both vector files, rendered in `[WRAPPER_PATH, COMMITTED_PATH]` order.
fn build(mode: Mode, previous: &[Value]) -> [String; 2] {
    let key = FixtureKey::load();
    let pool = SignaturePool::new(&key, previous, mode);
    [
        render(build_wrapper_document(&key, &pool)),
        render(build_committed_document(&key, &pool)),
    ]
}

fn assert_same(path: &str, generated: &str, committed: &str) {
    if generated == committed {
        return;
    }
    let line = generated
        .lines()
        .zip(committed.lines())
        .position(|(left, right)| left != right)
        .map_or_else(
            || "at the end of the shorter file".to_owned(),
            |index| format!("at line {}", index + 1),
        );
    panic!("{path} differs from the generator {line}; run {REGENERATE}");
}

#[test]
fn vector_files_match_the_generator() {
    let committed = [read_text(WRAPPER_PATH), read_text(COMMITTED_PATH)];
    let previous: Vec<Value> = committed
        .iter()
        .map(|text| serde_json::from_str(text).expect("vector file parses"))
        .collect();
    let generated = build(Mode::Check, &previous);
    for ((path, generated), committed) in [WRAPPER_PATH, COMMITTED_PATH]
        .iter()
        .zip(&generated)
        .zip(&committed)
    {
        assert_same(path, generated, committed);
    }
}

#[test]
#[ignore = "rewrites the signing-wrapper and committed-receipt vector files"]
fn regenerate_signing_wrapper_vectors() {
    let previous: Vec<Value> = [WRAPPER_PATH, COMMITTED_PATH]
        .iter()
        .filter_map(|path| std::fs::read_to_string(repo_path(path)).ok())
        .filter_map(|text| serde_json::from_str(&text).ok())
        .collect();
    let generated = build(Mode::Regenerate, &previous);
    for (path, text) in [WRAPPER_PATH, COMMITTED_PATH].iter().zip(&generated) {
        std::fs::write(repo_path(path), text).expect("vector file writes");
    }
}

// ---------------------------------------------------------------------------
// Consumers
// ---------------------------------------------------------------------------

fn wrapper_vectors() -> Value {
    read_json(WRAPPER_PATH)
}

#[test]
fn prefix_matches_the_wrapper_constant() {
    let doc = wrapper_vectors();
    assert_eq!(
        text(&doc, "prefix_hex"),
        hex::encode(SIGNING_WRAPPER_PREFIX)
    );
}

#[test]
fn wrapper_cases_match_or_refuse_by_registration() {
    let doc = wrapper_vectors();
    let mut refused = 0;
    for case in cases(&doc, "wrapper_cases") {
        let schema_id = text(case, "schema_id");
        let body = canonical(text(case, "canonical_body"));
        if registered_wrapper_schema(schema_id) {
            let wrapper = SigningWrapper::new(schema_id, &body).unwrap();
            assert_eq!(wrapper.as_bytes().len(), SIGNING_WRAPPER_LEN);
            assert_eq!(
                hex::encode(wrapper.as_bytes()),
                text(case, "wrapper_hex"),
                "{schema_id}"
            );
        } else {
            assert!(case["wrapper_hex"].is_null(), "{schema_id}");
            assert!(
                matches!(SigningWrapper::new(schema_id, &body), Err(Error::UnregisteredSchemaId(ref id)) if id == schema_id),
                "{schema_id}"
            );
            refused += 1;
        }
    }
    assert_eq!(refused, 1);
}

#[test]
fn every_known_id_has_a_wrapper_case() {
    let doc = wrapper_vectors();
    let covered: BTreeSet<&str> = cases(&doc, "wrapper_cases")
        .iter()
        .map(|case| text(case, "schema_id"))
        .collect();
    let missing: Vec<&str> = KNOWN_SIGNED_ARTIFACT_SCHEMAS
        .iter()
        .copied()
        .filter(|id| registered_wrapper_schema(id) && !covered.contains(id))
        .collect();
    assert!(
        missing.is_empty(),
        "signable known ids without a wrapper case: {missing:?}"
    );
}

#[test]
fn signature_cases_verify_exactly_as_expected() {
    let doc = wrapper_vectors();
    assert_eq!(check_signature_cases(&doc), signature_specs().len());
    let outcomes: BTreeSet<Option<&str>> = cases(&doc, "signature_cases")
        .iter()
        .map(|case| case.get("expected_error").and_then(Value::as_str))
        .collect();
    assert_eq!(
        outcomes,
        BTreeSet::from([None, Some(SIGNATURE_REJECTED), Some(UNREGISTERED_SCHEMA_ID)])
    );
}

#[test]
fn committed_receipt_cases_verify_exactly_as_expected() {
    let doc = read_json(COMMITTED_PATH);
    let kernel = PublicKey::from_text(text(&doc["kernel_signer"], "public_key")).unwrap();
    assert_eq!(check_committed_cases(&doc, &kernel), 19);
}

#[test]
fn fixture_signer_comes_from_the_role_seed_fixture() {
    let key = FixtureKey::load();
    let wrapper = wrapper_vectors();
    let committed = read_json(COMMITTED_PATH);
    assert_eq!(wrapper["signer"], key.summary());
    assert_eq!(committed["kernel_signer"], key.summary());
    for case in cases(&wrapper, "signature_cases") {
        assert_eq!(
            text(case, "public_key"),
            key.public.to_text(),
            "{}",
            case["id"]
        );
        assert_eq!(text(case, "key_id"), key.key_id(), "{}", case["id"]);
    }
    for case in cases(&committed, "cases") {
        assert_eq!(
            text(&case["receipt"], "signer"),
            key.key_id(),
            "{}",
            case["id"]
        );
    }
    assert!(matches!(
        key.keypair
            .sign_wrapped(UNREGISTERED_FIXTURE_ID, &canonical(SIGNATURE_BODY)),
        Err(Error::UnregisteredSchemaId(ref id)) if id == UNREGISTERED_FIXTURE_ID
    ));
}
