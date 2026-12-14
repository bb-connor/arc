//! Project the browser demo receipt and the capability and Merkle fuzz seeds
//! from the receipt and capability binding vectors. Update the matching
//! digest rows in `fuzz/corpus_metadata.toml`.
//!
//! Each seed is a vector case copied unchanged, except the tenant receipt,
//! which re-signs the allow receipt body with a tenant id under the vectors'
//! kernel key.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_core_types::canonical::UntrustedJsonText;
use chio_core_types::crypto::{ensure_schema_role, AuthorityRole, Keypair, RoleSigner, Signer};
use chio_core_types::receipt::body::{ChioReceipt, CHIO_RECEIPT_SCHEMA};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{display_path, support::digest_to_hex, workspace_root, XtaskError};

const RECEIPT_VECTORS: &str = "tests/bindings/vectors/receipt/v1.json";
const CAPABILITY_VECTORS: &str = "tests/bindings/vectors/capability/v1.json";
const DEMO_RECEIPT: &str = "docs/demo/fixtures/allow-receipt.json";
const CORPUS_METADATA: &str = "fuzz/corpus_metadata.toml";
const CAPABILITY_RECEIPT_CORPUS: &str = "fuzz/corpus/capability_receipt";
const MERKLE_CHECKPOINT_CORPUS: &str = "fuzz/corpus/fuzz_merkle_checkpoint";
const VECTOR_KERNEL_SEED: [u8; 32] = [7; 32];
const SEED_TENANT_ID: &str = "tenant-fuzz";

const RECEIPT_SEED_CASES: [&str; 4] = [
    "allow_receipt",
    "deny_receipt",
    "signed_receipt_with_invalid_parameter_hash",
    "tampered_receipt_signature",
];

const CAPABILITY_SEED_CASES: [&str; 5] = [
    "valid_delegated_capability",
    "expired_capability",
    "not_yet_valid_capability",
    "tampered_capability_signature",
    "broken_delegation_chain_signature",
];

/// Regenerate (or, with `check_only`, compare) every projected seed and its
/// corpus metadata digest.
pub fn run(check_only: bool) -> Result<(), XtaskError> {
    let root = workspace_root()?;
    let receipts = load_cases(&root.join(RECEIPT_VECTORS))?;
    let capabilities = load_cases(&root.join(CAPABILITY_VECTORS))?;
    let allow = find_case(&receipts, "allow_receipt")?;

    let mut outputs: Vec<(PathBuf, String)> = Vec::new();
    outputs.push((root.join(DEMO_RECEIPT), pretty(&demo_receipt(allow)?)?));
    let corpus = root.join(CAPABILITY_RECEIPT_CORPUS);
    for id in RECEIPT_SEED_CASES {
        outputs.push((
            corpus.join(format!("binding-{id}.json")),
            pretty(find_case(&receipts, id)?)?,
        ));
    }
    for id in CAPABILITY_SEED_CASES {
        outputs.push((
            corpus.join(format!("binding-{id}.json")),
            pretty(find_case(&capabilities, id)?)?,
        ));
    }
    let allow_receipt = receipt_of(allow)?;
    outputs.push((
        corpus.join("tenant-receipt.json"),
        pretty(&serde_json::to_value(tenant_receipt(&allow_receipt)?).map_err(json_error)?)?,
    ));
    let evidence_row = format!(
        "{{\"seq\":1,\"receipt\":{}}}\n",
        serde_json::to_string(&allow_receipt).map_err(json_error)?
    );
    outputs.push((corpus.join("minimal-receipts.ndjson"), evidence_row.clone()));
    outputs.push((
        root.join(MERKLE_CHECKPOINT_CORPUS)
            .join("minimal-receipts.ndjson"),
        evidence_row,
    ));

    let metadata_path = root.join(CORPUS_METADATA);
    let mut metadata = read(&metadata_path)?;
    for (path, contents) in &outputs {
        if let Ok(relative) = path.strip_prefix(&root) {
            if relative.starts_with("fuzz/corpus") {
                metadata = with_seed_digest(&metadata, &relative.to_string_lossy(), contents)?;
            }
        }
    }
    outputs.push((metadata_path, metadata));

    let mut stale = Vec::new();
    for (path, contents) in &outputs {
        if path.exists() && read(path)? == *contents {
            continue;
        }
        if check_only {
            stale.push(display_path(path));
        } else {
            fs::write(path, contents).map_err(|err| XtaskError::Io(display_path(path), err))?;
            println!("wrote {}", display_path(path));
        }
    }
    if stale.is_empty() {
        Ok(())
    } else {
        Err(XtaskError::Drift(format!(
            "stale vector seeds: {}",
            stale.join(", ")
        )))
    }
}

fn demo_receipt(case: &Value) -> Result<Value, XtaskError> {
    let field = |name: &str| {
        case.get(name)
            .cloned()
            .ok_or_else(|| XtaskError::Validation(format!("allow_receipt case has no {name}")))
    };
    let expected = field("expected")?;
    Ok(json!({
        "description": field("description")?,
        "expected": {
            "decision": expected.get("decision").cloned().unwrap_or(Value::Null),
            "parameter_hash_valid": expected.get("parameter_hash_valid").cloned().unwrap_or(Value::Null),
            "signature_valid": expected.get("signature_valid").cloned().unwrap_or(Value::Null),
        },
        "receipt": field("receipt")?,
        "source": RECEIPT_VECTORS,
        "source_case_id": "allow_receipt",
        "verify_only": field("verify_only")?,
    }))
}

// The binding fixture producer pins this key independently of the input JSON.
// The tenant projection uses the same Receipt authority as the original.
fn vector_receipt_signer() -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&VECTOR_KERNEL_SEED)),
    )
}

fn tenant_receipt(allow: &ChioReceipt) -> Result<ChioReceipt, XtaskError> {
    let mut body = allow.body();
    body.tenant_id = Some(SEED_TENANT_ID.to_owned());
    ChioReceipt::sign(body, &vector_receipt_signer())
        .map_err(|err| XtaskError::Validation(format!("tenant receipt signing failed: {err}")))
}

fn receipt_of(case: &Value) -> Result<ChioReceipt, XtaskError> {
    let receipt = case
        .get("receipt")
        .cloned()
        .ok_or_else(|| XtaskError::Validation("allow_receipt case has no receipt".to_owned()))?;
    let text = serde_json::to_string(&receipt).map_err(json_error)?;
    let receipt: ChioReceipt = UntrustedJsonText::new(&text)
        .decode_signed()
        .map_err(|err| XtaskError::Validation(format!("allow_receipt does not decode: {err}")))?;
    let signer = vector_receipt_signer();
    let pin = ensure_schema_role(CHIO_RECEIPT_SCHEMA, signer.role())
        .and_then(|()| signer.public_key())
        .map_err(|err| XtaskError::Validation(format!("receipt vector authority: {err}")))?;
    match receipt.verify_signature(&pin) {
        Ok(true) => Ok(receipt),
        _ => Err(XtaskError::Validation(
            "allow_receipt signature does not verify".to_owned(),
        )),
    }
}

/// Replace the `sha256` of the `[[seed]]` entry whose `path` is `seed_path`,
/// keeping each line's key alignment.
fn with_seed_digest(metadata: &str, seed_path: &str, contents: &str) -> Result<String, XtaskError> {
    let quoted_path = format!("\"{seed_path}\"");
    let mut lines: Vec<String> = metadata.lines().map(str::to_owned).collect();
    let index = lines
        .iter()
        .position(|line| {
            line.split_once('=')
                .is_some_and(|(key, value)| key.trim() == "path" && value.trim() == quoted_path)
        })
        .ok_or_else(|| {
            XtaskError::Drift(format!("{CORPUS_METADATA} has no entry for {seed_path}"))
        })?;
    let digest_line = lines
        .get_mut(index + 1)
        .filter(|line| {
            line.split_once('=')
                .is_some_and(|(key, _)| key.trim() == "sha256")
        })
        .ok_or_else(|| {
            XtaskError::Drift(format!(
                "{CORPUS_METADATA} entry for {seed_path} has no sha256 line"
            ))
        })?;
    let key = digest_line
        .split_once('=')
        .map(|(key, _)| key.to_owned())
        .unwrap_or_default();
    *digest_line = format!(
        "{key}= \"{}\"",
        digest_to_hex(&Sha256::digest(contents.as_bytes()))
    );
    let mut out = lines.join("\n");
    if metadata.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn load_cases(path: &Path) -> Result<Vec<Value>, XtaskError> {
    let value: Value = serde_json::from_str(&read(path)?)
        .map_err(|err| XtaskError::Json(display_path(path), err))?;
    value
        .get("cases")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| XtaskError::Validation(format!("{} has no cases", display_path(path))))
}

fn find_case<'a>(cases: &'a [Value], id: &str) -> Result<&'a Value, XtaskError> {
    cases
        .iter()
        .find(|case| case.get("id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| XtaskError::Validation(format!("vector case {id} is missing")))
}

fn pretty(value: &Value) -> Result<String, XtaskError> {
    let mut text = serde_json::to_string_pretty(value).map_err(json_error)?;
    text.push('\n');
    Ok(text)
}

fn read(path: &Path) -> Result<String, XtaskError> {
    fs::read_to_string(path).map_err(|err| XtaskError::Io(display_path(path), err))
}

fn json_error(err: serde_json::Error) -> XtaskError {
    XtaskError::Json("vector seed".to_owned(), err)
}

#[cfg(test)]
mod tests {
    use super::{
        receipt_of, tenant_receipt, vector_receipt_signer, with_seed_digest, AuthorityRole,
        ChioReceipt, Keypair, RoleSigner, Signer, XtaskError, SEED_TENANT_ID, VECTOR_KERNEL_SEED,
    };
    use chio_core_types::crypto::sha256_hex;
    use chio_core_types::receipt::{
        body::ChioReceiptBody,
        decision::{Decision, ToolCallAction},
        kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
    };
    use serde_json::json;
    use std::sync::Arc;

    fn signed_allow(seed: [u8; 32]) -> ChioReceipt {
        let key = Keypair::from_seed(&seed);
        let body = ChioReceiptBody {
            id: String::new(),
            timestamp: 1_710_000_000,
            capability_id: "fixture-capability".into(),
            tool_server: "files".into(),
            tool_name: "read".into(),
            action: ToolCallAction::from_parameters(json!({"name": "example.txt"}))
                .unwrap_or_else(|err| panic!("{err}")),
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: sha256_hex(b"example"),
            policy_hash: sha256_hex(b"fixture policy"),
            evidence: Vec::new(),
            metadata: None,
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer: key.public_key().id(),
            subject: None,
        };
        ChioReceipt::sign(
            body,
            &RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)),
        )
        .unwrap_or_else(|err| panic!("{err}"))
    }

    #[test]
    fn receipt_projection_verifies_and_resigns_under_the_pinned_receipt_key() {
        let authority = vector_receipt_signer();
        assert_eq!(authority.role(), AuthorityRole::Receipt);
        let pin = authority.public_key().unwrap_or_else(|err| panic!("{err}"));
        let case = json!({"receipt": signed_allow(VECTOR_KERNEL_SEED)});
        let original = receipt_of(&case).unwrap_or_else(|err| panic!("{err}"));
        let projected = tenant_receipt(&original).unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(projected.tenant_id.as_deref(), Some(SEED_TENANT_ID));
        assert_eq!(projected.signer, pin.id());
        assert!(projected
            .verify_signature(&pin)
            .unwrap_or_else(|err| panic!("{err}")));
    }

    #[test]
    fn receipt_projection_rejects_another_valid_signer_and_changed_body() {
        let other_seed = [8; 32];
        let foreign = signed_allow(other_seed);
        assert!(foreign
            .verify_signature(&Keypair::from_seed(&other_seed).public_key())
            .unwrap_or_else(|err| panic!("{err}")));
        let mut changed = signed_allow(VECTOR_KERNEL_SEED);
        changed.tool_name.push_str("-changed");
        for receipt in [foreign, changed] {
            assert!(matches!(
                receipt_of(&json!({"receipt": receipt})),
                Err(XtaskError::Validation(reason)) if reason == "allow_receipt signature does not verify"
            ));
        }
    }

    #[test]
    fn receipt_seed_digest_updates_distinguish_the_two_corpus_paths() {
        let receipt = "fuzz/corpus/capability_receipt/minimal-receipts.ndjson";
        let checkpoint = "fuzz/corpus/fuzz_merkle_checkpoint/minimal-receipts.ndjson";
        let first = format!("[[seed]]\npath = \"{receipt}\"\nsha256 = \"00\"\n");
        let second = format!("[[seed]]\npath = \"{checkpoint}\"\nsha256 = \"11\"\n");
        let metadata = format!("{first}\n{second}");
        let updated =
            with_seed_digest(&metadata, receipt, "abc").unwrap_or_else(|err| panic!("{err}"));
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let updated_first = first.replace("00", digest);
        assert_eq!(updated, format!("{updated_first}\n{second}"));
        let both =
            with_seed_digest(&updated, checkpoint, "abc").unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            both,
            format!("{updated_first}\n{}", second.replace("11", digest))
        );
    }

    #[test]
    fn seed_digest_rewrite_keeps_alignment_and_touches_only_its_entry() {
        let metadata = "[[seed]]\npath      = \"fuzz/corpus/a/x.json\"\nsha256    = \"00\"\n\n[[seed]]\npath = \"fuzz/corpus/b/y.json\"\nsha256 = \"11\"\n";
        let rewritten = with_seed_digest(metadata, "fuzz/corpus/b/y.json", "abc")
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            rewritten,
            "[[seed]]\npath      = \"fuzz/corpus/a/x.json\"\nsha256    = \"00\"\n\n[[seed]]\npath = \"fuzz/corpus/b/y.json\"\nsha256 = \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"\n"
        );
        assert!(with_seed_digest(metadata, "fuzz/corpus/c/z.json", "abc").is_err());
    }
}
