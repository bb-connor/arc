use super::support::*;
use chio_test_support::prelude::*;
use std::collections::BTreeSet;
use std::path::Path;

#[test]
fn proof_fixture_list_reports_proof_fixtures() {
    let output = chio(&["proof", "fixture", "list", "--json"]);

    assert_success(&output);
    let stdout = stdout(output);
    let report: serde_json::Value =
        serde_json::from_str(&stdout).test_expect("fixture list report parses");
    let fixture_ids = report["fixtures"]
        .as_array()
        .test_expect("fixtures array")
        .iter()
        .map(|fixture| fixture["id"].as_str().test_expect("fixture id").to_string())
        .collect::<BTreeSet<_>>();

    for expected_fixture_id in [
        "single-call-authority",
        "minimal-passport-valid",
        "runtime-side-effecting-call",
        "runtime-attack-simulation-confused-deputy-route-metadata",
        "runtime-attack-simulation-replayed-continuation-token",
        "runtime-attack-simulation-stale-revocation-epoch",
        "runtime-attack-simulation-policy-hot-reload-widening",
        "runtime-attack-simulation-advisory-evidence-laundering",
        "runtime-attack-simulation-external-payment-success-laundering",
        "runtime-attack-simulation-route-plan-registry-downgrade",
        "runtime-attack-simulation-tool-server-bypass-without-kernel-allow",
        "runtime-attack-simulation-missing-denial-receipt",
        "runtime-attack-simulation-sandbox-profile-mismatch",
        "runtime-chaos-revocation-oracle-unavailable",
        "runtime-chaos-receipt-log-unavailable",
        "runtime-chaos-policy-reload-during-dispatch",
        "runtime-chaos-duplicate-nonce-race",
        "runtime-chaos-tool-restart-lost-lease-cache",
        "runtime-chaos-registry-split-brain",
        "runtime-chaos-clock-skew-expiry-bypass",
        "runtime-chaos-sandbox-profile-drift",
        "workflow-preflight-valid",
        "workflow-preflight-broader-child-scope",
        "workflow-preflight-planning-artifact-claims-authority",
        "recursive-runtime-swarm",
        "recursive-runtime-swarm-stale-continuation",
        "recursive-runtime-swarm-budget-allocations-exceed-pool",
        "recursive-runtime-swarm-graph-cycle",
        "recursive-runtime-swarm-join-parent-set-mismatch",
        "recursive-runtime-swarm-replayed-continuation-nonce",
        "recursive-runtime-swarm-revoked-task",
        "recursive-runtime-swarm-stale-route-plan",
        "recursive-runtime-swarm-max-depth-exceeded",
        "recursive-runtime-swarm-witness-child-scope-mismatch",
        "disclosure-lineage-ledger",
        "public-settlement-offline-finality",
        "public-settlement-finality-below-threshold",
        "public-settlement-observed-execution-outside-window",
        "public-settlement-missing-commerce-order-binding",
        "public-settlement-order-evidence-mismatch",
        "public-settlement-missing-oracle-evidence",
        "public-settlement-refunded-posture-without-reversal",
        "public-settlement-deployment-provenance-mismatch",
        "public-settlement-advisory-witness",
        "public-settlement-missing-independent-head",
        "public-settlement-independent-head-block-hash-mismatch",
        "public-settlement-wrong-chain-id",
        "minimal-passport-evidence-graph-digest-mismatch",
        "minimal-passport-policy-digest-mismatch",
        "minimal-passport-unknown-schema",
        "runtime-missing-execution-lease",
        "runtime-expired-execution-lease",
        "runtime-advisory-used-as-authorization",
        "runtime-ack-outside-lease",
        "runtime-missing-terminal-receipt",
        "runtime-reused-nonce",
        "runtime-sandbox-mismatch",
        "runtime-stale-revocation",
        "disclosure-lineage-missing-ledger-entry",
        "disclosure-lineage-unknown-lineage-root",
        "disclosure-lineage-excess-disclosed-field",
        "disclosure-lineage-forbidden-disclosed-field",
        "disclosure-lineage-privacy-profile-not-bound-to-transaction",
        "disclosure-lineage-unsupported-edge-kind",
        "disclosure-lineage-missing-parent",
        "disclosure-lineage-node-digest-mismatch",
        "disclosure-lineage-depth-regression",
        "disclosure-lineage-frontier-mismatch",
        "disclosure-lineage-checkpoint-mismatch",
        "disclosure-lineage-evidence-below-floor",
    ] {
        assert!(
            fixture_ids.contains(expected_fixture_id),
            "missing proof fixture id: {expected_fixture_id}"
        );
    }
    for removed_fixture_id in [
        "commerce-transaction-passport",
        "commerce-offline-psp",
        "disclosure-and-agent-web-envelope",
        "agent-web-interop",
        "enterprise-autonomous-commerce",
        "trust-market-context",
    ] {
        assert!(
            !fixture_ids.contains(removed_fixture_id),
            "removed proof fixture id is still listed: {removed_fixture_id}"
        );
    }
}

#[test]
fn proof_room_negative_fixture_failure_codes_are_dotted() {
    let root = workspace_root().join("fixtures/proof-room");
    let mut bad_codes = Vec::new();
    collect_non_dotted_failure_codes(&root, &mut bad_codes)
        .test_expect("proof-room fixture tree can be scanned");

    assert!(
        bad_codes.is_empty(),
        "expected dotted fixture failure codes, found {} examples: {}",
        bad_codes.len(),
        bad_codes
            .iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ")
    );
}

#[test]
fn proof_room_risk_negative_failure_codes_cover_launch_gates() {
    let root = workspace_root().join("fixtures/proof-room");
    let mut codes = BTreeSet::new();
    collect_fixture_failure_codes(&root, &mut codes)
        .test_expect("proof-room fixture tree can be scanned");

    for expected in [
        "proof-room.negative.risk-reserve-state-missing",
        "proof-room.negative.risk-coverage-currency-mismatch",
        "proof-room.negative.risk-coverage-subject-mismatch",
        "proof-room.negative.risk-reserve-double-consumption",
        "proof-room.negative.risk-market-slash-requires-sanction-bridge",
        "proof-room.negative.risk-open-appeal-blocks-reserve-action",
        "proof-room.negative.risk-payout-preobserved-instruction",
        "proof-room.negative.risk-payout-settlement-mismatch",
        "proof-room.negative.risk-actuarial-backtest-breach",
    ] {
        assert!(
            codes.contains(expected),
            "missing launch risk failure code {expected}"
        );
    }
}

fn collect_non_dotted_failure_codes(
    path: &Path,
    bad_codes: &mut Vec<String>,
) -> std::io::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            collect_non_dotted_failure_codes(&entry?.path(), bad_codes)?;
        }
        return Ok(());
    }
    if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
        return Ok(());
    }
    let bytes = std::fs::read(path)?;
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(());
    };
    collect_non_dotted_failure_codes_in_value(path, &value, bad_codes);
    Ok(())
}

fn collect_fixture_failure_codes(path: &Path, codes: &mut BTreeSet<String>) -> std::io::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            collect_fixture_failure_codes(&entry?.path(), codes)?;
        }
        return Ok(());
    }
    if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
        return Ok(());
    }
    let bytes = std::fs::read(path)?;
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(());
    };
    collect_fixture_failure_codes_in_value(&value, codes);
    Ok(())
}

fn collect_non_dotted_failure_codes_in_value(
    path: &Path,
    value: &serde_json::Value,
    bad_codes: &mut Vec<String>,
) {
    match value {
        serde_json::Value::Object(object) => {
            for key in ["expected_failure_code", "observed_failure_code"] {
                if let Some(code) = object.get(key).and_then(|value| value.as_str()) {
                    if !is_dotted_fixture_failure_code(code) {
                        bad_codes.push(format!("{} {key}={code}", path.display()));
                    }
                }
            }
            for value in object.values() {
                collect_non_dotted_failure_codes_in_value(path, value, bad_codes);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                collect_non_dotted_failure_codes_in_value(path, value, bad_codes);
            }
        }
        _ => {}
    }
}

fn collect_fixture_failure_codes_in_value(value: &serde_json::Value, codes: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(object) => {
            for key in ["expected_failure_code", "observed_failure_code"] {
                if let Some(code) = object.get(key).and_then(|value| value.as_str()) {
                    codes.insert(code.to_string());
                }
            }
            for value in object.values() {
                collect_fixture_failure_codes_in_value(value, codes);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                collect_fixture_failure_codes_in_value(value, codes);
            }
        }
        _ => {}
    }
}

fn is_dotted_fixture_failure_code(code: &str) -> bool {
    let base = code.split(':').next().unwrap_or(code);
    !base.is_empty()
        && base.contains('.')
        && !base.chars().any(char::is_whitespace)
        && base.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '.' | '-' | '_')
        })
}

fn collect_risk_reports_missing_financial_invariants(
    path: &Path,
    missing_reports: &mut Vec<String>,
) -> std::io::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            collect_risk_reports_missing_financial_invariants(&entry?.path(), missing_reports)?;
        }
        return Ok(());
    }
    if path.file_name().and_then(|file_name| file_name.to_str())
        != Some("risk-comptroller-report.json")
        && !path
            .file_name()
            .and_then(|file_name| file_name.to_str())
            .is_some_and(|file_name| {
                file_name.starts_with("risk-comptroller-report-") && file_name.ends_with(".json")
            })
    {
        return Ok(());
    }
    let bytes = std::fs::read(path)?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).test_expect("risk comptroller report parses");
    if value.get("premium").is_none() || value.get("capital_decomposition").is_none() {
        missing_reports.push(path.display().to_string());
    }
    Ok(())
}

#[test]
fn proof_fixture_generate_reports_verifiable_single_call_authority_entrypoint() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_path = tempdir.path().join("single-call-authority");
    let out_dir = utf8_path(&out_path);

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "single-call-authority",
        "--out",
        out_dir.as_str(),
        "--json",
    ]);

    assert_success(&output);
    let generate_stdout = stdout(output);
    let report: serde_json::Value =
        serde_json::from_str(&generate_stdout).test_expect("fixture generate report parses");
    let verify_path = report["verify_path"]
        .as_str()
        .test_expect("fixture generate report includes verify path");
    let bundle = out_path.join("proof-room-bundle");
    let signature: serde_json::Value = serde_json::from_slice(
        &std::fs::read(bundle.join("bundle-signature.dsse.json"))
            .test_expect("read generated bundle signature"),
    )
    .test_expect("generated bundle signature parses");
    assert_eq!(
        signature["payloadRef"]["sha256"].as_str(),
        Some(sha256_file(&bundle.join("manifest.json")).as_str())
    );
    let verifier_report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(bundle.join("verifier/report.json"))
            .test_expect("read generated verifier report"),
    )
    .test_expect("generated verifier report parses");
    assert_eq!(
        verifier_report["transparencyState"], "not_present",
        "generated fixture transaction report must expose transparency state"
    );
    let top_level_report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(out_path.join("verifier-report.json"))
            .test_expect("read generated top-level verifier report"),
    )
    .test_expect("generated top-level verifier report parses");
    assert_eq!(
        top_level_report["transparencyState"], "not_present",
        "generated top-level transaction report must expose transparency state"
    );
    let verify_output = chio(&["proof", "verify", verify_path]);

    assert_success(&verify_output);
}

#[test]
fn proof_fixture_generate_reports_verifiable_recursive_runtime_swarm_stage_entrypoint() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_path = tempdir.path().join("recursive-runtime-swarm");
    let out_dir = utf8_path(&out_path);

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "recursive-runtime-swarm",
        "--out",
        out_dir.as_str(),
        "--json",
    ]);

    assert_success(&output);
    let generate_stdout = stdout(output);
    let report: serde_json::Value =
        serde_json::from_str(&generate_stdout).test_expect("fixture generate report parses");
    assert_eq!(
        report["fixture_id"].as_str(),
        Some("recursive-runtime-swarm")
    );
    let verify_path = report["verify_path"]
        .as_str()
        .test_expect("fixture generate report includes verify path");
    let bundle = out_path.join("proof-room-bundle");
    assert!(out_path.join("proof-room-bundle/manifest.json").exists());
    assert!(out_path
        .join("proof-room-bundle/bundle-signature.dsse.json")
        .exists());
    assert!(out_path
        .join("proof-room-bundle/verifier/report.json")
        .exists());
    assert!(out_path
        .join("proof-room-bundle/runtime-proof-parity-report.json")
        .exists());
    let parity_report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(out_path.join("proof-room-bundle/runtime-proof-parity-report.json"))
            .test_expect("read generated runtime parity report"),
    )
    .test_expect("generated runtime parity report parses");
    for field in [
        "staticProofPackageSha256",
        "runtimeProofPackageSha256",
        "staticVerifierReportSha256",
        "runtimeVerifierReportSha256",
    ] {
        let digest = parity_report[field]
            .as_str()
            .test_expect("runtime parity report digest is a string");
        assert_ne!(digest, "a".repeat(64));
        assert_ne!(digest, "b".repeat(64));
        assert_ne!(digest, "c".repeat(64));
        assert_ne!(digest, "d".repeat(64));
    }
    let evidence_graph: serde_json::Value = serde_json::from_slice(
        &std::fs::read(bundle.join("evidence-graph.json"))
            .test_expect("read generated evidence graph"),
    )
    .test_expect("generated evidence graph parses");
    for schema in [
        "chio.runtime.proof-parity-report.v1",
        "chio.runtime.proof-regeneration-report.v1",
        "chio.runtime.proof-regeneration-input.v1",
        "chio.runtime.evidence-manifest.v1",
        "chio.runtime.workflow-run-report.v1",
    ] {
        let artifact = assert_graph_node_hashes_bundle_artifact(&bundle, &evidence_graph, schema);
        assert_eq!(
            artifact["schema"].as_str(),
            Some(schema),
            "runtime artifact schema mismatch for {schema}"
        );
        assert_eq!(
            artifact["runId"].as_str(),
            Some("runtime-loopback-1"),
            "runtime artifact run id mismatch for {schema}"
        );
    }
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(out_path.join("proof-room-bundle/manifest.json"))
            .test_expect("read generated Proof Room manifest"),
    )
    .test_expect("generated Proof Room manifest parses");
    assert_eq!(
        manifest["fixture_id"].as_str(),
        Some("recursive-runtime-swarm")
    );
    assert_eq!(
        manifest["source_command"].as_str(),
        Some("chio proof fixture generate recursive-runtime-swarm")
    );

    let verify_output = chio(&[
        "proof",
        "verify",
        verify_path,
        "--require",
        "delegation",
        "--require",
        "runtime-parity",
    ]);

    assert_success(&verify_output);
    let verify_stdout = stdout(verify_output);
    assert!(verify_stdout.contains("\"claim.swarm.task_graph_bound\""));
    assert!(verify_stdout.contains("\"runtime_proof_parity_report\""));
    assert!(verify_stdout.contains("\"runId\":\"runtime-loopback-1\""));
}

#[test]
fn proof_verify_runtime_parity_rejects_tampered_regeneration_report() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_path = tempdir.path().join("recursive-runtime-swarm");
    let out_dir = utf8_path(&out_path);

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "recursive-runtime-swarm",
        "--out",
        out_dir.as_str(),
        "--json",
    ]);
    assert_success(&output);

    let bundle = out_path.join("proof-room-bundle");
    let report_path = bundle.join("proof-regeneration-report.json");
    let mut report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report_path).test_expect("read proof report"))
            .test_expect("proof report parses");
    report["checks"]
        .as_array_mut()
        .test_expect("proof report checks array")
        .push(serde_json::Value::String(
            "runtime_regeneration.tampered".to_string(),
        ));
    write_json(&report_path, &report);
    refresh_transaction_artifact_digest(&bundle, "proof-regeneration-report.json");
    refresh_manifest_artifact_ref(&bundle, "proof-regeneration-report.json");
    refresh_manifest_artifact_ref(&bundle, "roots/evidence-graph.json");
    refresh_manifest_artifact_ref(&bundle, "roots/transaction-passport.json");
    refresh_bundle_signature_with_seed(&bundle, COLLECT_SIGNATURE_SEED);

    let verify_output = chio(&[
        "proof",
        "verify",
        utf8_path(&bundle).as_str(),
        "--require",
        "delegation",
        "--require",
        "runtime-parity",
    ]);

    assert_failure(
        &verify_output,
        "runtime proof regeneration report hash mismatch",
    );
}

#[test]
fn proof_fixture_generate_copies_domain_passport_fixture() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_path = tempdir.path().join("public-settlement-offline-finality");
    let out_dir = utf8_path(&out_path);

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "public-settlement-offline-finality",
        "--out",
        out_dir.as_str(),
        "--json",
    ]);

    assert_success(&output);
    assert!(out_path.join("transaction-passport.json").exists());
    assert!(out_path.join("evidence-graph.json").exists());
    assert!(out_path.join("settlement-proof-bundle.json").exists());
    assert!(out_path.join("anchor-proof-bundle.json").exists());
    let stdout = stdout(output);
    assert!(stdout.contains("\"fixture_id\":\"public-settlement-offline-finality\""));
    let report: serde_json::Value =
        serde_json::from_str(&stdout).test_expect("fixture generate report parses");
    let verifier_report_path = out_path.join("verifier/report.json");
    let verifier_report_path_string = verifier_report_path.to_string_lossy().into_owned();
    assert_eq!(
        report["verifier_report_path"].as_str(),
        Some(verifier_report_path_string.as_str())
    );
    let verifier_report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&verifier_report_path).test_expect("read report"))
            .test_expect("verifier report parses");
    assert_eq!(
        verifier_report["schema"],
        "chio.transaction.verifier-report.v1"
    );

    let serve_output = chio(&[
        "proof",
        "serve",
        out_dir.as_str(),
        "--listen",
        "127.0.0.1:0",
        "--dry-run",
        "--json",
    ]);
    assert_success(&serve_output);
    let serve_report: serde_json::Value =
        serde_json::from_slice(&serve_output.stdout).test_expect("serve report parses");
    assert_eq!(
        serve_report
            .get("verifier_parity")
            .and_then(serde_json::Value::as_str),
        Some("verified")
    );
}

#[test]
fn proof_fixture_generate_reports_negative_fixture_expected_failure() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_path = tempdir.path().join("policy-digest-mismatch");
    let out_dir = utf8_path(&out_path);

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "minimal-passport-policy-digest-mismatch",
        "--out",
        out_dir.as_str(),
        "--json",
    ]);

    assert_success(&output);
    let stdout = stdout(output);
    let report: serde_json::Value =
        serde_json::from_str(&stdout).test_expect("fixture generate report parses");
    assert_eq!(report["expected_verdict"], "failed");
    assert!(report["expected_failure"]
        .as_str()
        .test_expect("fixture generate report includes expected failure")
        .contains("proof-room.negative.verifier-policy-digest-mismatch"));
    let verify_path = report["verify_path"]
        .as_str()
        .test_expect("fixture generate report includes verify path");
    let verify_output = chio(&["proof", "verify", verify_path]);

    assert_failure(&verify_output, "verifier policy digest mismatch");
}

#[test]
fn proof_fixture_root_catalog_uses_registered_schema() {
    let catalog_path = workspace_root().join("fixtures/proof-room/catalog.json");
    let catalog: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&catalog_path).test_expect("read fixture catalog"))
            .test_expect("fixture catalog parses");
    let schema = "chio.proof-room.fixture-root-catalog.v1";

    assert_eq!(catalog["schema"], schema);
    assert!(
        chio_core_types::is_supported_signed_artifact_schema(schema),
        "fixture root catalog schema must be registry-backed"
    );
    assert_json_schema_accepts(
        "spec/schemas/chio-proof-room/v1/fixture-root-catalog.schema.json",
        &catalog,
    );
}

#[test]
fn proof_fixture_generate_uses_installed_fixture_root() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let installed_root = tempdir.path().join("installed-proof-room");
    let installed_fixture = installed_root.join("minimal-passport/valid");
    let source = workspace_root().join("fixtures/proof-room/minimal-passport/valid");
    copy_dir_all(&source, &installed_fixture).test_expect("copy installed fixture");
    std::fs::write(
        installed_root.join("catalog.json"),
        serde_json::json!({
            "schema": "chio.proof-room.fixture-root-catalog.v1",
            "fixtures": [
                {
                    "id": "minimal-passport-valid",
                    "kind": "transaction-passport",
                    "path": "minimal-passport/valid",
                    "description": "Installed minimal passport fixture"
                }
            ]
        })
        .to_string(),
    )
    .test_expect("write installed fixture catalog");
    std::fs::write(
        installed_fixture.join("installed-root-marker.txt"),
        "installed fixture root\n",
    )
    .test_expect("write installed marker");
    let out_path = tempdir.path().join("generated-minimal-passport");

    let output = chio_command()
        .env("CHIO_PROOF_FIXTURE_ROOT", &installed_root)
        .arg("proof")
        .arg("fixture")
        .arg("generate")
        .arg("minimal-passport-valid")
        .arg("--out")
        .arg(&out_path)
        .output()
        .test_expect("chio command runs");

    assert_success(&output);
    assert!(out_path.join("transaction-passport.json").exists());
    assert!(out_path.join("installed-root-marker.txt").exists());
}

#[test]
fn proof_fixture_list_uses_installed_fixture_catalog() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let installed_root = tempdir.path().join("installed-proof-room");
    std::fs::create_dir_all(&installed_root).test_expect("create installed fixture root");
    std::fs::write(
        installed_root.join("catalog.json"),
        serde_json::json!({
            "schema": "chio.proof-room.fixture-root-catalog.v1",
            "fixtures": [
                {
                    "id": "packaged-minimal-passport",
                    "kind": "transaction-passport",
                    "path": "minimal-passport/valid",
                    "description": "Packaged minimal passport fixture"
                }
            ]
        })
        .to_string(),
    )
    .test_expect("write installed fixture catalog");

    let output = chio_command()
        .env("CHIO_PROOF_FIXTURE_ROOT", &installed_root)
        .arg("proof")
        .arg("fixture")
        .arg("list")
        .arg("--json")
        .output()
        .test_expect("chio command runs");

    assert_success(&output);
    let stdout = stdout(output);
    let report: serde_json::Value =
        serde_json::from_str(&stdout).test_expect("fixture list report parses");
    let fixture_ids: BTreeSet<_> = report["fixtures"]
        .as_array()
        .test_expect("fixture list includes fixtures")
        .iter()
        .map(|fixture| {
            fixture["id"]
                .as_str()
                .test_expect("fixture id is a string")
                .to_string()
        })
        .collect();
    assert!(fixture_ids.contains("packaged-minimal-passport"));
}

#[test]
fn proof_fixture_list_rejects_configured_fixture_root_without_catalog() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let installed_root = tempdir.path().join("installed-proof-room");
    std::fs::create_dir_all(&installed_root).test_expect("create installed fixture root");

    let output = chio_command()
        .env("CHIO_PROOF_FIXTURE_ROOT", &installed_root)
        .arg("proof")
        .arg("fixture")
        .arg("list")
        .arg("--json")
        .output()
        .test_expect("chio command runs");

    assert_failure(&output, "proof fixture catalog missing");
}

#[test]
fn proof_fixture_generate_uses_installed_fixture_catalog() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let installed_root = tempdir.path().join("installed-proof-room");
    let installed_fixture = installed_root.join("minimal-passport/valid");
    let source = workspace_root().join("fixtures/proof-room/minimal-passport/valid");
    copy_dir_all(&source, &installed_fixture).test_expect("copy installed fixture");
    std::fs::write(
        installed_root.join("catalog.json"),
        serde_json::json!({
            "schema": "chio.proof-room.fixture-root-catalog.v1",
            "fixtures": [
                {
                    "id": "packaged-minimal-passport",
                    "kind": "transaction-passport",
                    "path": "minimal-passport/valid",
                    "description": "Packaged minimal passport fixture"
                }
            ]
        })
        .to_string(),
    )
    .test_expect("write installed fixture catalog");
    let out_path = tempdir.path().join("generated-minimal-passport");

    let output = chio_command()
        .env("CHIO_PROOF_FIXTURE_ROOT", &installed_root)
        .arg("proof")
        .arg("fixture")
        .arg("generate")
        .arg("packaged-minimal-passport")
        .arg("--out")
        .arg(&out_path)
        .arg("--json")
        .output()
        .test_expect("chio command runs");

    assert_success(&output);
    assert!(out_path.join("transaction-passport.json").exists());
    let stdout = stdout(output);
    assert!(stdout.contains("\"fixture_id\":\"packaged-minimal-passport\""));
}

#[test]
fn proof_fixture_generate_rejects_negative_fixture_expected_failure_mismatch() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let installed_root = tempdir.path().join("installed-proof-room");
    let installed_fixture = installed_root.join("minimal-passport/invalid-policy-digest-mismatch");
    let installed_metadata = installed_root.join("minimal-passport/negatives");
    let source = workspace_root()
        .join("fixtures/proof-room/minimal-passport/invalid-policy-digest-mismatch");
    copy_dir_all(&source, &installed_fixture).test_expect("copy installed negative fixture");
    std::fs::create_dir_all(&installed_metadata).test_expect("create negative metadata directory");
    std::fs::write(
        installed_metadata.join("invalid-policy-digest-mismatch.json"),
        serde_json::json!({
            "schema": "chio.transaction.negative-fixture.v1",
            "id": "invalid-policy-digest-mismatch",
            "claim_ref": "claim.transaction.policy_digest_bound",
            "base_fixture": "fixtures/proof-room/minimal-passport/valid/transaction-passport.json",
            "case": "PolicyDigestMismatch",
            "expected_failure_code": "expected failure that does not occur"
        })
        .to_string(),
    )
    .test_expect("write installed negative metadata");
    std::fs::write(
        installed_root.join("catalog.json"),
        serde_json::json!({
            "schema": "chio.proof-room.fixture-root-catalog.v1",
            "fixtures": [
                {
                    "id": "packaged-policy-digest-mismatch",
                    "kind": "negative-transaction-passport",
                    "path": "minimal-passport/invalid-policy-digest-mismatch",
                    "description": "Packaged policy digest mismatch fixture"
                }
            ]
        })
        .to_string(),
    )
    .test_expect("write installed fixture catalog");
    let out_path = tempdir.path().join("generated-policy-digest-mismatch");

    let output = chio_command()
        .env("CHIO_PROOF_FIXTURE_ROOT", &installed_root)
        .arg("proof")
        .arg("fixture")
        .arg("generate")
        .arg("packaged-policy-digest-mismatch")
        .arg("--out")
        .arg(&out_path)
        .arg("--json")
        .output()
        .test_expect("chio command runs");

    assert_failure(
        &output,
        "negative proof fixture failed for the wrong reason",
    );
    assert_failure(&output, "expected failure that does not occur");
}

#[test]
fn proof_fixture_generate_rejects_negative_fixture_failure_prefix() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let installed_root = tempdir.path().join("installed-proof-room");
    let installed_fixture = installed_root.join("public-settlement/wrong-chain-id");
    let installed_metadata = installed_root.join("public-settlement/negatives");
    let source = workspace_root().join("fixtures/proof-room/public-settlement/wrong-chain-id");
    copy_dir_all(&source, &installed_fixture).test_expect("copy installed negative fixture");
    std::fs::create_dir_all(&installed_metadata).test_expect("create negative metadata directory");
    std::fs::write(
        installed_metadata.join("wrong-chain-id.json"),
        serde_json::json!({
            "schema": "chio.public-settlement.negative-fixture.v1",
            "id": "wrong-chain-id",
            "claim_ref": "claim.public_settlement.chain_context_verified",
            "base_fixture": "fixtures/proof-room/public-settlement/valid-offline-finality/settlement-proof-bundle.json",
            "case": "WrongChainId",
            "expected_failure_code": "proof-room.negative.settlement-chain-id"
        })
        .to_string(),
    )
    .test_expect("write installed negative metadata");
    std::fs::write(
        installed_root.join("catalog.json"),
        serde_json::json!({
            "schema": "chio.proof-room.fixture-root-catalog.v1",
            "fixtures": [
                {
                    "id": "public-settlement-wrong-chain-id",
                    "kind": "negative-transaction-passport",
                    "path": "public-settlement/wrong-chain-id",
                    "description": "Packaged public settlement chain id mismatch fixture"
                }
            ]
        })
        .to_string(),
    )
    .test_expect("write installed fixture catalog");
    let out_path = tempdir.path().join("generated-settlement-mismatch");

    let output = chio_command()
        .env("CHIO_PROOF_FIXTURE_ROOT", &installed_root)
        .arg("proof")
        .arg("fixture")
        .arg("generate")
        .arg("public-settlement-wrong-chain-id")
        .arg("--out")
        .arg(&out_path)
        .arg("--json")
        .output()
        .test_expect("chio command runs");

    assert_failure(
        &output,
        "negative proof fixture failed for the wrong reason",
    );
    assert_failure(&output, "proof-room.negative.settlement-chain-id-mismatch");
}

#[test]
fn proof_fixture_generate_rejects_installed_catalog_path_escape() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let installed_root = tempdir.path().join("installed-proof-room");
    let outside_fixture = tempdir.path().join("outside-fixture");
    let source = workspace_root().join("fixtures/proof-room/minimal-passport/valid");
    copy_dir_all(&source, &outside_fixture).test_expect("copy outside fixture");
    std::fs::create_dir_all(&installed_root).test_expect("create installed fixture root");
    std::fs::write(
        installed_root.join("catalog.json"),
        serde_json::json!({
            "schema": "chio.proof-room.fixture-root-catalog.v1",
            "fixtures": [
                {
                    "id": "escaped-minimal-passport",
                    "kind": "transaction-passport",
                    "path": "../outside-fixture",
                    "description": "Escaped packaged fixture path"
                }
            ]
        })
        .to_string(),
    )
    .test_expect("write installed fixture catalog");
    let out_path = tempdir.path().join("generated-escaped-fixture");

    let output = chio_command()
        .env("CHIO_PROOF_FIXTURE_ROOT", &installed_root)
        .arg("proof")
        .arg("fixture")
        .arg("generate")
        .arg("escaped-minimal-passport")
        .arg("--out")
        .arg(&out_path)
        .output()
        .test_expect("chio command runs");

    assert_failure(&output, "installed proof fixture path escapes root");
    assert!(!out_path.exists());
}

#[test]
fn proof_fixture_generate_rejects_existing_output_directory() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_dir = utf8_path(tempdir.path());

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "single-call-authority",
        "--out",
        out_dir.as_str(),
    ]);

    assert_failure(&output, "proof output directory already exists");
}

#[test]
fn proof_fixture_generate_reports_runnable_workflow_preflight_plan() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_path = tempdir.path().join("workflow-preflight-valid");
    let out_dir = utf8_path(&out_path);

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "workflow-preflight-valid",
        "--out",
        out_dir.as_str(),
        "--json",
    ]);

    assert_success(&output);
    let stdout = stdout(output);
    let report: serde_json::Value =
        serde_json::from_str(&stdout).test_expect("fixture generate report parses");
    let preflight_plan_path = report["preflight_plan_path"]
        .as_str()
        .test_expect("fixture generate report includes preflight plan path");
    let preflight_output = chio(&["workflow", "preflight", "--plan", preflight_plan_path]);

    assert_success(&preflight_output);
}

#[test]
fn proof_fixture_generate_reports_runnable_workflow_preflight_denial() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_path = tempdir
        .path()
        .join("workflow-preflight-planning-artifact-claims-authority");
    let out_dir = utf8_path(&out_path);

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "workflow-preflight-planning-artifact-claims-authority",
        "--out",
        out_dir.as_str(),
        "--json",
    ]);

    assert_success(&output);
    let stdout = stdout(output);
    let report: serde_json::Value =
        serde_json::from_str(&stdout).test_expect("fixture generate report parses");
    assert_eq!(report["expected_verdict"], "failed");
    assert!(report["expected_failure"]
        .as_str()
        .test_expect("fixture generate report includes expected failure")
        .contains("cannot satisfy live authority claims"));
    let preflight_plan_path = report["preflight_plan_path"]
        .as_str()
        .test_expect("fixture generate report includes preflight plan path");
    let preflight_output = chio(&["workflow", "preflight", "--plan", preflight_plan_path]);

    assert_failure(&preflight_output, "cannot satisfy live authority claims");
}

#[test]
fn proof_fixture_generate_reports_runnable_workflow_preflight_scope_denial() {
    let tempdir = tempfile::tempdir().test_expect("tempdir");
    let out_path = tempdir
        .path()
        .join("workflow-preflight-broader-child-scope");
    let out_dir = utf8_path(&out_path);

    let output = chio(&[
        "proof",
        "fixture",
        "generate",
        "workflow-preflight-broader-child-scope",
        "--out",
        out_dir.as_str(),
        "--json",
    ]);

    assert_success(&output);
    let stdout = stdout(output);
    let report: serde_json::Value =
        serde_json::from_str(&stdout).test_expect("fixture generate report parses");
    assert_eq!(report["expected_verdict"], "failed");
    assert!(report["expected_failure"]
        .as_str()
        .test_expect("fixture generate report includes expected failure")
        .contains("outside parent scope"));
    let preflight_plan_path = report["preflight_plan_path"]
        .as_str()
        .test_expect("fixture generate report includes preflight plan path");
    let preflight_output = chio(&["workflow", "preflight", "--plan", preflight_plan_path]);

    assert_failure(&preflight_output, "outside parent scope");
}

#[test]
fn proof_fixture_generate_copies_runnable_negative_passport_fixtures() {
    for (fixture_id, expected_file, expected_failure) in [
        (
            "minimal-passport-evidence-graph-digest-mismatch",
            "verifier-policy.json",
            "evidence graph digest mismatch",
        ),
        (
            "minimal-passport-policy-digest-mismatch",
            "verifier-policy.json",
            "verifier policy digest mismatch",
        ),
        (
            "minimal-passport-unknown-schema",
            "transaction-passport.json",
            "unsupported transaction passport schema",
        ),
        (
            "minimal-passport-stale-capability",
            "capability-proof.json",
            "capability proof expired before evidence graph issuance",
        ),
        (
            "runtime-missing-execution-lease",
            "tool-server-ack.json",
            "missing execution lease",
        ),
        (
            "runtime-expired-execution-lease",
            "execution-lease.json",
            "execution lease expired before issuance",
        ),
        (
            "runtime-advisory-used-as-authorization",
            "execution-lease.json",
            "advisory evidence cannot authorize runtime execution",
        ),
        (
            "runtime-ack-outside-lease",
            "tool-server-ack.json",
            "acknowledgement outside execution lease",
        ),
        (
            "runtime-missing-terminal-receipt",
            "evidence-graph.json",
            "missing terminal receipt for execution lease",
        ),
        (
            "runtime-reused-nonce",
            "evidence-graph.json",
            "reused nonce",
        ),
        (
            "runtime-sandbox-mismatch",
            "sandbox-attestation.json",
            "sandbox tool binding mismatch",
        ),
        (
            "runtime-stale-revocation",
            "revocation-freshness-proof.json",
            "revocation freshness stale",
        ),
        (
            "recursive-runtime-swarm-stale-continuation",
            "continuation-child-a.json",
            "swarm continuation token is stale",
        ),
        (
            "recursive-runtime-swarm-budget-allocations-exceed-pool",
            "budget-pool.json",
            "swarm budget allocations exceed pool total",
        ),
        (
            "recursive-runtime-swarm-graph-cycle",
            "task-graph.json",
            "swarm task graph cycle at task-child-a",
        ),
        (
            "recursive-runtime-swarm-join-parent-set-mismatch",
            "join-receipt.json",
            "swarm join receipt parent set mismatch",
        ),
        (
            "recursive-runtime-swarm-replayed-continuation-nonce",
            "continuation-child-b.json",
            "swarm continuation nonce replay",
        ),
        (
            "recursive-runtime-swarm-revoked-task",
            "revocation-epoch.json",
            "swarm task is revoked",
        ),
        (
            "recursive-runtime-swarm-stale-route-plan",
            "route-child-a.json",
            "swarm route-plan receipt is stale",
        ),
        (
            "recursive-runtime-swarm-max-depth-exceeded",
            "task-graph.json",
            "swarm task exceeds max depth",
        ),
        (
            "recursive-runtime-swarm-route-plan-mismatch",
            "route-child-a.json",
            "swarm route-plan selected route bridge mismatch",
        ),
        (
            "recursive-runtime-swarm-egress-constraint-unsupported",
            "route-child-a.json",
            "unsupported swarm route-plan egress constraint",
        ),
        (
            "recursive-runtime-swarm-witness-child-scope-mismatch",
            "witness-child-a.json",
            "swarm witness child scope mismatch",
        ),
        (
            "public-settlement-wrong-chain-id",
            "settlement-proof-bundle.json",
            "settlement chain id mismatch",
        ),
        (
            "public-settlement-finality-below-threshold",
            "settlement-proof-bundle.json",
            "settlement finality below threshold",
        ),
        (
            "public-settlement-observed-execution-outside-window",
            "settlement-proof-bundle.json",
            "observed execution timestamp falls outside dispatch execution window",
        ),
        (
            "public-settlement-missing-commerce-order-binding",
            "settlement-proof-bundle.json",
            "missing field",
        ),
        (
            "public-settlement-order-evidence-mismatch",
            "settlement-proof-bundle.json",
            "public settlement commerce order evidence mismatch",
        ),
        (
            "public-settlement-missing-oracle-evidence",
            "settlement-proof-bundle.json",
            "receipt requires oracle_evidence for FX-sensitive settlement paths",
        ),
        (
            "public-settlement-refunded-posture-without-reversal",
            "settlement-proof-bundle.json",
            "refunded dispute posture requires reversed or timed out settlement",
        ),
        (
            "public-settlement-deployment-provenance-mismatch",
            "settlement-proof-bundle.json",
            "public settlement deployment contract package mismatch",
        ),
        (
            "public-settlement-advisory-witness",
            "settlement-proof-bundle.json",
            "public settlement witness mode advisory",
        ),
        (
            "public-settlement-missing-independent-head",
            "settlement-proof-bundle.json",
            "public settlement independent head missing",
        ),
        (
            "public-settlement-independent-head-block-hash-mismatch",
            "settlement-proof-bundle.json",
            "public settlement independent head block hash mismatch",
        ),
        (
            "disclosure-lineage-missing-ledger-entry",
            "leakage-ledger.json",
            "disclosed field absent from leakage ledger",
        ),
        (
            "disclosure-lineage-unknown-lineage-root",
            "signed-lineage-subgraph.json",
            "unknown lineage root receipt",
        ),
        (
            "disclosure-lineage-excess-disclosed-field",
            "crypto-context-report.json",
            "crypto context report excess disclosed field",
        ),
        (
            "disclosure-lineage-unsupported-edge-kind",
            "signed-lineage-subgraph.json",
            "unsupported lineage edge kind",
        ),
        (
            "disclosure-lineage-missing-parent",
            "signed-lineage-subgraph.json",
            "unknown lineage edge source",
        ),
        (
            "disclosure-lineage-node-digest-mismatch",
            "signed-lineage-subgraph.json",
            "lineage node artifact digest mismatch",
        ),
        (
            "disclosure-lineage-depth-regression",
            "signed-lineage-subgraph.json",
            "lineage node depth not greater than parent",
        ),
        (
            "disclosure-lineage-frontier-mismatch",
            "signed-lineage-subgraph.json",
            "lineage frontier digest mismatch",
        ),
        (
            "disclosure-lineage-checkpoint-mismatch",
            "signed-lineage-subgraph.json",
            "lineage checkpoint inclusion digest mismatch",
        ),
        (
            "disclosure-lineage-evidence-below-floor",
            "signed-lineage-subgraph.json",
            "lineage node evidence class below floor",
        ),
    ] {
        let tempdir = tempfile::tempdir().test_expect("tempdir");
        let out_path = tempdir.path().join(fixture_id);
        let out_dir = utf8_path(&out_path);

        let output = chio(&[
            "proof",
            "fixture",
            "generate",
            fixture_id,
            "--out",
            out_dir.as_str(),
            "--json",
        ]);

        assert_success(&output);
        assert!(out_path.join("transaction-passport.json").exists());
        assert!(out_path.join(expected_file).exists());
        let stdout = stdout(output);
        assert!(stdout.contains(&format!("\"fixture_id\":\"{fixture_id}\"")));

        let mut verify_command = chio_command();
        if fixture_id == "public-settlement-missing-independent-head" {
            verify_command.env_remove("CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON");
            verify_command.env_remove("CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL");
        } else if fixture_id == "public-settlement-independent-head-block-hash-mismatch" {
            verify_command.env(
                "CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON",
                "{\"chain_id\":\"eip155:8453\",\"observed_block_number\":12345678,\"observed_block_hash\":\"0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\",\"latest_block_number\":12345701}",
            );
            verify_command.env_remove("CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL");
        }
        let verify_output = verify_command
            .args(["proof", "verify", out_dir.as_str()])
            .output()
            .test_expect("chio command runs");
        assert_failure(&verify_output, expected_failure);
    }
}
