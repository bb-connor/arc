use super::*;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(serde::Serialize)]
struct ProofExplainReport {
    schema: &'static str,
    claim_id: String,
    status: &'static str,
    bundle: String,
    passport_path: String,
    verifier_report_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verifier_error: Option<String>,
    #[serde(rename = "failureCode", skip_serializing_if = "Option::is_none")]
    failure_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checker: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    caveat: Option<String>,
    evidence_paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    receipt_coverage: Vec<serde_json::Value>,
}

pub(super) fn explain_proof_claim(
    bundle: &Path,
    claim_id: &str,
    json_output: bool,
) -> Result<(), CliError> {
    let archive_root = archive::extract_proof_archive(bundle)?;
    let input_path = match archive_root.as_ref() {
        Some(archive_root) => archive_root.path(),
        None => bundle,
    };
    let original_passport_path = resolve_proof_passport_path(input_path)?;
    let (_snapshot, captured_input) = room::capture_input(input_path)?;
    let input_path = captured_input.as_path();
    verify_proof_room_bundle_if_present(input_path)?;
    let passport_path = resolve_proof_passport_path(input_path)?;
    let manifest_claim = load_manifest_claim(input_path, claim_id)?;
    let receipt_coverage = load_explain_receipt_coverage(input_path, claim_id)?;
    let manifest_metadata = manifest_claim_metadata(manifest_claim.as_ref());
    let verification = verify_transaction_passport_file(&passport_path);
    let (status, verifier_report_id, verifier_error, failure_code, evidence_paths) =
        match verification {
            Ok(report) => {
                ensure_explain_claim_known(manifest_claim.as_ref(), &report, claim_id)?;
                let verified = proof_claim_verified(&report, manifest_claim.as_ref(), claim_id);
                (
                    if verified { "verified" } else { "not_verified" },
                    report
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string),
                    None,
                    None,
                    proof_claim_evidence_paths(&report, &passport_path, manifest_claim.as_ref()),
                )
            }
            Err(error) => {
                ensure_failed_explain_claim_known(manifest_claim.as_ref(), claim_id)?;
                (
                    "failed",
                    None,
                    Some(error.to_string()),
                    cli_error_failure_code(&error),
                    proof_claim_failure_evidence_paths(&passport_path, manifest_claim.as_ref()),
                )
            }
        };
    let evidence_paths =
        present_evidence_paths(evidence_paths, &passport_path, &original_passport_path);
    let explain_report = ProofExplainReport {
        schema: "chio.proof.explain-report.v1",
        claim_id: claim_id.to_string(),
        status,
        bundle: bundle.to_string_lossy().into_owned(),
        passport_path: original_passport_path.to_string_lossy().into_owned(),
        verifier_report_id,
        verifier_error,
        failure_code,
        checker: manifest_metadata.checker,
        proof_level: manifest_metadata.proof_level,
        caveat: manifest_metadata.caveat,
        evidence_paths,
        receipt_coverage,
    };
    write_explain_report(&explain_report, json_output)
}

fn write_explain_report(report: &ProofExplainReport, json_output: bool) -> Result<(), CliError> {
    let mut stdout = std::io::stdout();
    if json_output {
        serde_json::to_writer(&mut stdout, report)?;
        stdout.write_all(b"\n")?;
    } else {
        writeln!(stdout, "claim: {}", report.claim_id)?;
        writeln!(stdout, "status: {}", report.status)?;
        if let Some(error) = &report.verifier_error {
            writeln!(stdout, "verifier-error: {error}")?;
        }
        if let Some(failure_code) = &report.failure_code {
            writeln!(stdout, "failure-code: {failure_code}")?;
        }
        if let Some(checker) = &report.checker {
            writeln!(stdout, "checker: {checker}")?;
        }
        if let Some(proof_level) = &report.proof_level {
            writeln!(stdout, "proof-level: {proof_level}")?;
        }
        if let Some(caveat) = &report.caveat {
            writeln!(stdout, "caveat: {caveat}")?;
        }
        for path in &report.evidence_paths {
            writeln!(stdout, "evidence: {path}")?;
        }
        for coverage in &report.receipt_coverage {
            write_receipt_coverage_line(&mut stdout, coverage)?;
        }
    }
    Ok(())
}

fn cli_error_failure_code(error: &CliError) -> Option<String> {
    match error {
        CliError::Chio(error) => Some(error.code().as_str().to_string()),
        _ => None,
    }
}

struct ManifestClaimMetadata {
    checker: Option<String>,
    proof_level: Option<String>,
    caveat: Option<String>,
}

fn manifest_claim_metadata(
    manifest_claim: Option<&ProofBundleManifestClaim>,
) -> ManifestClaimMetadata {
    let Some(claim) = manifest_claim else {
        return ManifestClaimMetadata {
            checker: None,
            proof_level: None,
            caveat: None,
        };
    };

    ManifestClaimMetadata {
        checker: non_empty_manifest_string(claim.checker.clone()),
        proof_level: non_empty_manifest_string(claim.proof_level.clone()),
        caveat: non_empty_manifest_string(claim.caveat.clone()),
    }
}

fn non_empty_manifest_string(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

fn write_receipt_coverage_line(
    stdout: &mut impl Write,
    coverage: &serde_json::Value,
) -> Result<(), CliError> {
    let Some(category) = coverage.get("category").and_then(serde_json::Value::as_str) else {
        return Ok(());
    };
    let status = coverage
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    match coverage
        .get("terminal_status")
        .and_then(serde_json::Value::as_str)
    {
        Some(terminal_status) => {
            writeln!(stdout, "coverage: {category} {status} {terminal_status}")?;
        }
        None => {
            writeln!(stdout, "coverage: {category} {status}")?;
        }
    }
    if let Some(reason) = coverage
        .get("exclusion_reason")
        .and_then(serde_json::Value::as_str)
    {
        writeln!(stdout, "coverage-reason: {reason}")?;
    }
    Ok(())
}

fn load_explain_receipt_coverage(
    bundle: &Path,
    claim_id: &str,
) -> Result<Vec<serde_json::Value>, CliError> {
    if claim_id != "claim.proof_room.receipt_coverage_matrix_bound" {
        return Ok(Vec::new());
    }
    let Some(manifest_path) = proof_room_manifest_path(bundle) else {
        return Ok(Vec::new());
    };
    let manifest_bytes = crate::input::read(manifest_path)?;
    let manifest: serde_json::Value = crate::input::json(&manifest_bytes)?;
    Ok(manifest
        .get("receipt_coverage")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default())
}

fn proof_room_manifest_path(bundle: &Path) -> Option<PathBuf> {
    proof_room_bundle_manifest_path_for_input(bundle)
}

fn proof_claim_evidence_paths(
    report: &serde_json::Value,
    passport_path: &Path,
    manifest_claim: Option<&ProofBundleManifestClaim>,
) -> Vec<String> {
    if let Some(claim) = manifest_claim {
        let mut paths = manifest_claim_evidence_paths(claim);
        push_passport_support_evidence_paths(passport_path, &mut paths);
        return paths;
    }

    let mut paths = Vec::new();
    let passport_evidence_path = report
        .get("passport_path")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| passport_path.to_string_lossy().into_owned());
    paths.push(passport_evidence_path);
    push_passport_support_evidence_paths(passport_path, &mut paths);
    paths
}

fn proof_claim_failure_evidence_paths(
    passport_path: &Path,
    manifest_claim: Option<&ProofBundleManifestClaim>,
) -> Vec<String> {
    if let Some(claim) = manifest_claim {
        let mut paths = manifest_claim_evidence_paths(claim);
        push_passport_support_evidence_paths(passport_path, &mut paths);
        return paths;
    }

    let mut paths = vec![passport_path.to_string_lossy().into_owned()];
    push_passport_support_evidence_paths(passport_path, &mut paths);
    paths
}

fn report_verifies_claim(report: &serde_json::Value, claim_id: &str) -> bool {
    verified_claims_array(report)
        .is_some_and(|claims| claims.iter().any(|claim| claim.as_str() == Some(claim_id)))
}

fn manifest_claim_evidence_paths(claim: &ProofBundleManifestClaim) -> Vec<String> {
    let mut paths = claim.required_artifacts.clone();
    for source_ref in &claim.source_refs {
        if !paths.iter().any(|path| path == source_ref) {
            paths.push(source_ref.clone());
        }
    }
    paths
}

fn ensure_explain_claim_known(
    manifest_claim: Option<&ProofBundleManifestClaim>,
    report: &serde_json::Value,
    claim_id: &str,
) -> Result<(), CliError> {
    if manifest_claim.is_some()
        || claim_id == "claim.transaction.passport_root_verified"
        || report_mentions_claim(report, claim_id)
    {
        return Ok(());
    }

    Err(unknown_proof_claim(claim_id))
}

fn ensure_failed_explain_claim_known(
    manifest_claim: Option<&ProofBundleManifestClaim>,
    claim_id: &str,
) -> Result<(), CliError> {
    if manifest_claim.is_some()
        || claim_id == "claim.transaction.passport_root_verified"
        || VERIFIER_CLAIM_PREFIXES
            .iter()
            .any(|prefix| claim_id.starts_with(prefix))
    {
        return Ok(());
    }

    Err(unknown_proof_claim(claim_id))
}

fn unknown_proof_claim(claim_id: &str) -> CliError {
    CliError::cli_other_error(format!("unknown proof claim: {claim_id}"))
}

fn report_mentions_claim(report: &serde_json::Value, claim_id: &str) -> bool {
    report_verifies_claim(report, claim_id)
        || claim_results_mention_claim(report, claim_id)
        || report
            .get("family_reports")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|family_reports| {
                family_reports
                    .iter()
                    .any(|family_report| report_mentions_claim(family_report, claim_id))
            })
}

fn claim_results_mention_claim(report: &serde_json::Value, claim_id: &str) -> bool {
    report
        .get("claimResults")
        .or_else(|| report.get("claim_results"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|results| {
            results.iter().any(|result| {
                result
                    .get("claim_id")
                    .or_else(|| result.get("claimId"))
                    .and_then(serde_json::Value::as_str)
                    == Some(claim_id)
            })
        })
}

fn push_passport_support_evidence_paths(passport_path: &Path, paths: &mut Vec<String>) {
    if let Ok(passport_bytes) = crate::input::read(passport_path) {
        if let Ok(passport) = crate::input::json::<
            chio_control_plane::transaction_passport::TransactionPassport,
        >(&passport_bytes)
        {
            push_bundle_relative_evidence_path(passport_path, paths, &passport.evidence_graph_path);
            push_bundle_relative_evidence_path(
                passport_path,
                paths,
                &passport.verifier_policy_path,
            );
        }
    }
}

fn push_bundle_relative_evidence_path(
    passport_path: &Path,
    paths: &mut Vec<String>,
    relative: &str,
) {
    let path = passport_path
        .parent()
        .map(|parent| parent.join(relative))
        .unwrap_or_else(|| PathBuf::from(relative))
        .to_string_lossy()
        .into_owned();
    if !paths.iter().any(|existing| existing == &path) {
        paths.push(path);
    }
}

fn proof_claim_verified(
    report: &serde_json::Value,
    manifest_claim: Option<&ProofBundleManifestClaim>,
    claim_id: &str,
) -> bool {
    if report.get("verdict").and_then(serde_json::Value::as_str) != Some("verified") {
        return false;
    }
    if verified_claims_array(report)
        .is_some_and(|claims| claims.iter().any(|claim| claim.as_str() == Some(claim_id)))
    {
        return true;
    }
    if let Some(claim) = manifest_claim {
        return claim.result == "verified";
    }
    claim_id == "claim.transaction.passport_root_verified"
}

// Path presentation never reopens the mutable source after capture.
fn present_evidence_paths(paths: Vec<String>, captured: &Path, original: &Path) -> Vec<String> {
    let Some(captured_parent) = captured.parent() else {
        return paths;
    };
    let Some(original_parent) = original.parent() else {
        return paths;
    };
    paths
        .into_iter()
        .map(|path| {
            Path::new(&path)
                .strip_prefix(captured_parent)
                .map(|relative| {
                    original_parent
                        .join(relative)
                        .to_string_lossy()
                        .into_owned()
                })
                .unwrap_or(path)
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod capture_tests {
    use super::*;
    #[test]
    fn presentation_uses_original_paths_without_rereading_original_documents() {
        let source = tempfile::tempdir().unwrap();
        let original = source.path().join("transaction-passport.json");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../fixtures/proof-room/minimal-passport/valid/transaction-passport.json");
        std::fs::write(&original, std::fs::read(fixture).unwrap()).unwrap();
        let snapshot = crate::input::snapshot::Snapshot::capture(source.path()).unwrap();
        let captured = snapshot.path().join("transaction-passport.json");
        std::fs::write(&original, b"substituted invalid document").unwrap();
        let paths = proof_claim_failure_evidence_paths(&captured, None);
        let presented = present_evidence_paths(paths, &captured, &original);
        assert!(presented.len() >= 3);
        assert!(presented
            .iter()
            .any(|path| path.ends_with("evidence-graph.json")));
        assert!(presented
            .iter()
            .all(|path| !Path::new(path).starts_with(snapshot.path())));
        assert!(presented
            .iter()
            .all(|path| Path::new(path).starts_with(source.path())));
    }
}
