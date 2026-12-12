use super::*;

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
    let installed_fixture = installed_root.join("commerce-payments/payment-wrong-merchant");
    let installed_metadata = installed_root.join("commerce-payments/negatives");
    let source =
        workspace_root().join("fixtures/proof-room/commerce-payments/payment-wrong-merchant");
    copy_dir_all(&source, &installed_fixture).test_expect("copy installed negative fixture");
    std::fs::create_dir_all(&installed_metadata).test_expect("create negative metadata directory");
    std::fs::write(
        installed_metadata.join("payment-wrong-merchant.json"),
        serde_json::json!({
            "schema": "chio.commerce.negative-fixture.v1",
            "id": "payment-wrong-merchant",
            "claim_ref": "claim.commerce.payment_lifecycle_bound",
            "base_fixture": "fixtures/proof-room/commerce-payments/offline-psp-valid/transaction-passport.json",
            "case": "PaymentWrongMerchant",
            "expected_failure_code": "proof-room.negative.payment-merchant"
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
                    "id": "commerce-payment-wrong-merchant",
                    "kind": "negative-transaction-passport",
                    "path": "commerce-payments/payment-wrong-merchant",
                    "description": "Packaged commerce payment mismatch fixture"
                }
            ]
        })
        .to_string(),
    )
    .test_expect("write installed fixture catalog");
    let out_path = tempdir.path().join("generated-commerce-mismatch");

    let output = chio_command()
        .env("CHIO_PROOF_FIXTURE_ROOT", &installed_root)
        .arg("proof")
        .arg("fixture")
        .arg("generate")
        .arg("commerce-payment-wrong-merchant")
        .arg("--out")
        .arg(&out_path)
        .arg("--json")
        .output()
        .test_expect("chio command runs");

    assert_failure(
        &output,
        "negative proof fixture failed for the wrong reason",
    );
    assert_failure(&output, "proof-room.negative.payment-merchant-mismatch");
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
