//! Re-signing and digest rebinding for runtime-security proof fixtures.

use super::*;

/// Every fixture signer: the committed fixtures sign only with keys whose
/// seed is one byte repeated.
fn fixture_signers() -> Vec<Keypair> {
    (0..=u8::MAX)
        .map(|byte| Keypair::from_seed(&[byte; 32]))
        .collect()
}

/// Passes after which re-signing and digest rebinding must have settled.
const MAX_RESIGN_PASSES: usize = 8;

/// Re-signs every swarm-authority, export-envelope and evidence-role artifact under `out`
/// through the signing wrapper with the seed key its signer identity names,
/// nested ones first. A stale signature on an artifact both verifiers read
/// (task graph, route plan, join receipt) takes the swarm-authority domain
/// in `swarm-authority/` fixtures and the runtime-security domain elsewhere.
/// Every digest string that named a rewritten file, by file bytes or by
/// canonical JSON, moves to the rewritten one until nothing changes.
pub(super) fn normalize_fixture_signatures(out: &Path) -> Result<(), CliError> {
    if !out.is_dir() {
        return Ok(());
    }
    let signers = fixture_signers();
    let json_paths: Vec<PathBuf> = crate::input::collection::paths(out)?
        .into_iter()
        .filter(|path| path.extension().and_then(|extension| extension.to_str()) == Some("json"))
        .collect();
    let mut moved: BTreeMap<String, String> = BTreeMap::new();
    for _ in 0..MAX_RESIGN_PASSES {
        let mut changed = false;
        for path in &json_paths {
            let original = read_json_value(path)?;
            let mut value = original.clone();
            sign_fixture_values(&mut value, &signers, path)?;
            rebind_digests(&mut value, &moved);
            if value != original {
                let previous_file = sha256_file(path)?;
                write_json_line_file(path, &value)?;
                record_move(&mut moved, previous_file, sha256_file(path)?);
                record_move(
                    &mut moved,
                    canonical_sha256(&original)?,
                    canonical_sha256(&value)?,
                );
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
    }
    Err(CliError::cli_other_error(format!(
        "fixture signatures under {} did not settle in {MAX_RESIGN_PASSES} passes",
        out.display()
    )))
}

fn canonical_sha256(value: &serde_json::Value) -> Result<String, CliError> {
    let canonical = chio_core_types::canonical_json_bytes(value).map_err(|error| {
        CliError::cli_other_error(format!("fixture canonicalization failed: {error}"))
    })?;
    Ok(chio_core::sha256_hex(&canonical))
}

/// Maps `previous` and every digest that already led to it onto `current`.
/// A digest already mapped keeps its first target, so a file whose bytes are
/// its canonical JSON follows its file digest.
fn record_move(moved: &mut BTreeMap<String, String>, previous: String, current: String) {
    if previous == current || moved.contains_key(&previous) {
        return;
    }
    for target in moved.values_mut() {
        if *target == previous {
            target.clone_from(&current);
        }
    }
    moved.insert(previous, current);
}

fn rebind_digests(value: &mut serde_json::Value, moved: &BTreeMap<String, String>) {
    match value {
        serde_json::Value::String(text) => {
            if let Some(current) = moved.get(text.as_str()) {
                text.clone_from(current);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                rebind_digests(item, moved);
            }
        }
        serde_json::Value::Object(object) => {
            for child in object.values_mut() {
                rebind_digests(child, moved);
            }
        }
        _ => {}
    }
}

/// `value` re-signed through the signing wrapper when it carries a signed
/// evidence role `schema` and a bare hex `signature` that a fixture key made
/// over its other members, wrapped or not. A signature no fixture key made
/// stays as it is. `None` otherwise.
fn evidence_role_signed(
    value: &serde_json::Value,
    signers: &[Keypair],
) -> Result<Option<serde_json::Value>, String> {
    let Some(schema) = value.get("schema").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    if !chio_transaction_passport::SIGNED_EVIDENCE_ROLE_SCHEMAS.contains(&schema) {
        return Ok(None);
    }
    let Some(Ok(signature)) = value
        .get("signature")
        .and_then(serde_json::Value::as_str)
        .map(chio_core::Signature::from_text)
    else {
        return Ok(None);
    };
    let mut payload = value.clone();
    if let Some(object) = payload.as_object_mut() {
        object.remove("signature");
    }
    let Some(key) = signers.iter().find(|key| {
        let public_key = key.public_key();
        chio_core_types::crypto::verify_wrapped(&public_key, schema, &payload, &signature).is_ok()
    }) else {
        return Ok(None);
    };
    let signature =
        fixture_wrapped_signature(key, schema, &payload).map_err(|error| error.to_string())?;
    let mut signed = value.clone();
    signed["signature"] = serde_json::Value::String(signature.to_text());
    Ok(Some(signed))
}

fn sign_fixture_values(
    value: &mut serde_json::Value,
    signers: &[Keypair],
    path: &Path,
) -> Result<(), CliError> {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                sign_fixture_values(item, signers, path)?;
            }
        }
        serde_json::Value::Object(object) => {
            for child in object.values_mut() {
                sign_fixture_values(child, signers, path)?;
            }
        }
        _ => return Ok(()),
    }
    let fail = |error: String| {
        CliError::cli_other_error(format!(
            "fixture {} signing failed: {error}",
            path.display()
        ))
    };
    // The runtime-security profile is removed (#2054); only swarm,
    // export-envelope and evidence-role artifacts are re-signed.
    if let Some(swarm) = swarm_signed(value, signers).map_err(fail)? {
        *value = swarm;
    } else if let Some(signed) = export_envelope_signed(value, signers).map_err(fail)? {
        *value = signed;
    } else if let Some(signed) = evidence_role_signed(value, signers).map_err(fail)? {
        *value = signed;
    }
    Ok(())
}

/// Envelope members that name the signer key.
const ENVELOPE_SIGNER_KEYS: &[&str] = &["signerKey", "signer_key"];
/// Payload members that name the signer key when the envelope does not.
const PAYLOAD_SIGNER_KEYS: &[&str] = &["chio_public_key", "chioPublicKey"];

/// `value` signed as a payload envelope: one payload object whose `schema`
/// is a registered wrapper id, a `signature`, and at most a signer key
/// member, signed over the payload under that id. `None` when `value` is not
/// such an envelope.
fn export_envelope_signed(
    value: &serde_json::Value,
    signers: &[Keypair],
) -> Result<Option<serde_json::Value>, String> {
    let Some(object) = value.as_object() else {
        return Ok(None);
    };
    if !object.contains_key("signature") {
        return Ok(None);
    }
    let mut payload = None;
    for (name, member) in object {
        if name == "signature" || ENVELOPE_SIGNER_KEYS.contains(&name.as_str()) {
            continue;
        }
        if payload.is_some() {
            return Ok(None);
        }
        payload = Some(member);
    }
    let Some(payload) = payload else {
        return Ok(None);
    };
    let Some(schema) = payload.get("schema").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    if !chio_core_types::KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&schema) {
        return Ok(None);
    }
    let Some(signer) = ENVELOPE_SIGNER_KEYS
        .iter()
        .find_map(|name| object.get(*name))
        .or_else(|| {
            PAYLOAD_SIGNER_KEYS
                .iter()
                .find_map(|name| payload.get(*name))
        })
    else {
        return Ok(None);
    };
    let signer_key: chio_core_types::PublicKey = crate::input::project(signer.clone())
        .map_err(|error| format!("envelope signer key invalid: {error}"))?;
    let key = signers
        .iter()
        .find(|key| key.public_key() == signer_key)
        .ok_or_else(|| {
            format!(
                "no fixture key for envelope signer {}",
                signer_key.to_text()
            )
        })?;
    let canonical = chio_core_types::CanonicalBytes::from_serializable(payload)
        .map_err(|error| error.to_string())?;
    let signature = key
        .sign_wrapped(schema, &canonical)
        .map_err(|error| error.to_string())?;
    let mut signed = value.clone();
    signed["signature"] = serde_json::Value::String(signature.to_text());
    Ok(Some(signed))
}

fn swarm_artifact<T: serde::de::DeserializeOwned>(value: &serde_json::Value) -> Option<T> {
    crate::input::project(value.clone()).ok()
}

/// Swarm artifacts sign under the Swarm role; the first fixture key the
/// artifact's signer identity accepts signs it.
fn sign_with_any<T>(
    signers: &[Keypair],
    label: &str,
    sign: impl Fn(
        &chio_core_types::crypto::RoleSigner,
    ) -> Result<T, chio_swarm_authority::SwarmAuthorityError>,
) -> Result<T, String> {
    signers
        .iter()
        .find_map(|key| {
            let signer = chio_core_types::crypto::RoleSigner::new(
                chio_core_types::crypto::AuthorityRole::Swarm,
                std::sync::Arc::new(key.clone()),
            );
            sign(&signer).ok()
        })
        .ok_or_else(|| format!("no fixture key signs this {label}"))
}

/// `value` signed as a swarm-authority artifact, or `None` when it is not
/// one.
fn swarm_signed(
    value: &serde_json::Value,
    signers: &[Keypair],
) -> Result<Option<serde_json::Value>, String> {
    use chio_swarm_authority as swarm;
    let Some(schema) = value.get("schema").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    let signature = match schema {
        swarm::CHIO_SWARM_TASK_GRAPH_SCHEMA => {
            let Some(graph) = swarm_artifact::<swarm::SwarmTaskGraph>(value) else {
                return Ok(None);
            };
            sign_with_any(signers, "task graph", |key| {
                swarm::sign_swarm_task_graph(&graph, key)
            })?
        }
        swarm::CHIO_SWARM_ROUTE_PLAN_RECEIPT_SCHEMA => {
            let Some(plan) = swarm_artifact::<swarm::SwarmRoutePlanReceipt>(value) else {
                return Ok(None);
            };
            sign_with_any(signers, "route plan", |key| {
                swarm::sign_swarm_route_plan_receipt(&plan, key)
            })?
        }
        swarm::CHIO_SWARM_JOIN_RECEIPT_SCHEMA => {
            let Some(receipt) = swarm_artifact::<swarm::SwarmJoinReceipt>(value) else {
                return Ok(None);
            };
            sign_with_any(signers, "join receipt", |key| {
                swarm::sign_swarm_join_receipt(&receipt, key)
            })?
        }
        swarm::CHIO_SWARM_CONTINUATION_TOKEN_SCHEMA => {
            let Some(token) = swarm_artifact::<swarm::SwarmContinuationToken>(value) else {
                return Ok(None);
            };
            sign_with_any(signers, "continuation token", |key| {
                swarm::sign_swarm_continuation_token(&token, key)
            })?
        }
        swarm::CHIO_SWARM_REVOCATION_EPOCH_SCHEMA => {
            let Some(epoch) = swarm_artifact::<swarm::SwarmRevocationEpoch>(value) else {
                return Ok(None);
            };
            sign_with_any(signers, "revocation epoch", |key| {
                swarm::sign_swarm_revocation_epoch(&epoch, key)
            })?
        }
        swarm::CHIO_SWARM_TERMINAL_GRAPH_RECEIPT_SCHEMA => {
            let Some(receipt) = swarm_artifact::<swarm::SwarmTerminalGraphReceipt>(value) else {
                return Ok(None);
            };
            sign_with_any(signers, "terminal graph receipt", |key| {
                swarm::sign_swarm_terminal_graph_receipt(&receipt, key)
            })?
        }
        swarm::CHIO_SWARM_DELEGATION_WITNESS_CHAIN_SCHEMA => {
            let Some(mut chain) = swarm_artifact::<swarm::SwarmDelegationWitnessChain>(value)
            else {
                return Ok(None);
            };
            for index in 0..chain.hops.len() {
                let Some(hop) = chain.hops.get(index).cloned() else {
                    continue;
                };
                let signature = sign_with_any(signers, "witness hop", |key| {
                    swarm::sign_swarm_delegation_witness_hop(&chain, &hop, key)
                })?;
                if let Some(hop) = chain.hops.get_mut(index) {
                    hop.witness_signature = signature;
                }
            }
            return serde_json::to_value(&chain)
                .map(Some)
                .map_err(|error| error.to_string());
        }
        _ => return Ok(None),
    };
    let mut signed = value.clone();
    signed["signature"] = serde_json::Value::String(signature);
    Ok(Some(signed))
}
