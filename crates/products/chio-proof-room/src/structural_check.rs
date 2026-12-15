//! The one shape for a family report whose checks are structural only.
//!
//! The disclosure lineage verifier checks shape and bindings; no signature
//! or proof is verified (w2-trust.md:236-237). Its report must never read
//! `verified`, so every surface (proof-room server, bundle, fixtures and
//! `chio proof verify`) labels it with [`label_structural_check`] and merges
//! family reports with [`merged_verdict`].

/// Verdict and state of a report whose checks are structural only.
pub const STRUCTURAL_CHECK_VERDICT: &str = "structural_check_passed";
/// The claims a structural-only report checked. They are never listed under
/// `verified_claims`.
pub const STRUCTURALLY_CHECKED_CLAIMS: &str = "structurally_checked_claims";
/// The `claimResults` status of a structurally checked claim.
pub const STRUCTURALLY_CHECKED_STATUS: &str = "structurally_checked";

/// A structural check report that could not be labelled.
#[derive(Debug, thiserror::Error)]
pub enum StructuralCheckReportError {
    /// The report did not encode as JSON.
    #[error("structural check report did not encode: {0}")]
    Encode(#[from] serde_json::Error),
    /// The report is not a JSON object.
    #[error("structural check report is not a JSON object")]
    NotObject,
}

/// Encode a structural-only family report and label it with
/// [`label_structural_check`].
pub fn structural_family_report<T: serde::Serialize>(
    report: &T,
) -> Result<serde_json::Value, StructuralCheckReportError> {
    let mut report = serde_json::to_value(report)?;
    label_structural_check(&mut report)?;
    Ok(report)
}

/// Relabel a family report whose checks are structural only: its claims move
/// from `verified_claims` to [`STRUCTURALLY_CHECKED_CLAIMS`], its verdict
/// becomes [`STRUCTURAL_CHECK_VERDICT`], `check` is `structural` and
/// `cryptographically_verified` is false.
pub fn label_structural_check(
    report: &mut serde_json::Value,
) -> Result<(), StructuralCheckReportError> {
    let Some(object) = report.as_object_mut() else {
        return Err(StructuralCheckReportError::NotObject);
    };
    let claims = object
        .remove("verified_claims")
        .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
    object.insert(STRUCTURALLY_CHECKED_CLAIMS.to_string(), claims);
    object.insert(
        "verdict".to_string(),
        serde_json::Value::String(STRUCTURAL_CHECK_VERDICT.to_string()),
    );
    if object.contains_key("state") {
        object.insert(
            "state".to_string(),
            serde_json::Value::String(STRUCTURAL_CHECK_VERDICT.to_string()),
        );
    }
    object.insert(
        "check".to_string(),
        serde_json::Value::String("structural".to_string()),
    );
    object.insert(
        "cryptographically_verified".to_string(),
        serde_json::Value::Bool(false),
    );
    Ok(())
}

/// Whether `report` is a structural-only report.
#[must_use]
pub fn is_structural_check(report: &serde_json::Value) -> bool {
    report.get("verdict").and_then(serde_json::Value::as_str) == Some(STRUCTURAL_CHECK_VERDICT)
}

/// The claims `report` checked structurally.
pub fn structurally_checked_claims(report: &serde_json::Value) -> impl Iterator<Item = &str> {
    report
        .get(STRUCTURALLY_CHECKED_CLAIMS)
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
}

/// Whether a family report passed: verified, or structurally checked, with
/// any `accepted` and `state` fields agreeing. Some family reports omit
/// `accepted` and `state`; present, they must be affirmative. Anything else
/// fails closed.
#[must_use]
pub fn family_report_passed(report: &serde_json::Value) -> bool {
    let verdict = report.get("verdict").and_then(serde_json::Value::as_str);
    let passing_verdict = match verdict {
        Some("verified") => "verified",
        Some(STRUCTURAL_CHECK_VERDICT) => STRUCTURAL_CHECK_VERDICT,
        _ => return false,
    };
    let accepted_ok = match report.get("accepted") {
        Some(value) => value.as_bool() == Some(true),
        None => true,
    };
    let state_ok = match report.get("state") {
        Some(value) => value.as_str() == Some(passing_verdict),
        None => true,
    };
    accepted_ok && state_ok
}

/// The `(verdict, accepted, state)` of a merged report: rejected unless every
/// family passed, and [`STRUCTURAL_CHECK_VERDICT`] when any family or any
/// claim was checked structurally only.
#[must_use]
pub fn merged_verdict(
    family_reports: &[serde_json::Value],
    any_structurally_checked_claim: bool,
) -> (&'static str, bool, &'static str) {
    if !family_reports.iter().all(family_report_passed) {
        ("rejected", false, "rejected")
    } else if any_structurally_checked_claim || family_reports.iter().any(is_structural_check) {
        (STRUCTURAL_CHECK_VERDICT, true, STRUCTURAL_CHECK_VERDICT)
    } else {
        ("verified", true, "verified")
    }
}

/// The `claimResults` entry of a structurally checked claim.
#[must_use]
pub fn structurally_checked_claim_result(
    claim_id: &str,
    verifier_module: &str,
) -> serde_json::Value {
    serde_json::json!({
        "claim_id": claim_id,
        "status": STRUCTURALLY_CHECKED_STATUS,
        "verifier_module": verifier_module,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lineage_report() -> serde_json::Value {
        serde_json::json!({
            "schema": "chio.disclosure.lineage-verifier-report.v1",
            "verdict": "verified",
            "verified_claims": ["claim.disclosure.lineage_bound"],
        })
    }

    #[test]
    fn labelled_report_never_reads_verified() {
        let mut report = lineage_report();
        assert!(label_structural_check(&mut report).is_ok());
        assert_eq!(report["verdict"], STRUCTURAL_CHECK_VERDICT);
        assert_eq!(report["check"], "structural");
        assert_eq!(report["cryptographically_verified"], false);
        assert!(report.get("verified_claims").is_none());
        assert_eq!(
            structurally_checked_claims(&report).collect::<Vec<_>>(),
            vec!["claim.disclosure.lineage_bound"]
        );
        assert!(is_structural_check(&report));
        assert!(family_report_passed(&report));
    }

    #[test]
    fn labelling_a_non_object_refuses() {
        let mut report = serde_json::json!(["verified"]);
        assert!(label_structural_check(&mut report).is_err());
    }

    #[test]
    fn labelling_rewrites_a_present_state() {
        let mut report = lineage_report();
        report["state"] = serde_json::json!("verified");
        report["accepted"] = serde_json::json!(true);
        assert!(label_structural_check(&mut report).is_ok());
        assert_eq!(report["state"], STRUCTURAL_CHECK_VERDICT);
        assert!(family_report_passed(&report));
    }

    #[test]
    fn merged_verdict_is_structural_when_any_family_is() {
        let verified = serde_json::json!({"verdict": "verified"});
        let mut structural = lineage_report();
        assert!(label_structural_check(&mut structural).is_ok());
        assert_eq!(
            merged_verdict(std::slice::from_ref(&verified), false),
            ("verified", true, "verified")
        );
        assert_eq!(
            merged_verdict(&[verified.clone(), structural], false),
            (STRUCTURAL_CHECK_VERDICT, true, STRUCTURAL_CHECK_VERDICT)
        );
        assert_eq!(
            merged_verdict(std::slice::from_ref(&verified), true),
            (STRUCTURAL_CHECK_VERDICT, true, STRUCTURAL_CHECK_VERDICT)
        );
    }

    #[test]
    fn merged_verdict_rejects_any_failed_or_inconsistent_family() {
        let verified = serde_json::json!({"verdict": "verified"});
        for failed in [
            serde_json::json!({"verdict": "rejected"}),
            serde_json::json!({"verdict": "verified", "accepted": false}),
            serde_json::json!({"verdict": "verified", "state": STRUCTURAL_CHECK_VERDICT}),
            serde_json::json!({"verdict": STRUCTURAL_CHECK_VERDICT, "state": "verified"}),
            serde_json::json!({}),
        ] {
            assert_eq!(
                merged_verdict(&[verified.clone(), failed], false),
                ("rejected", false, "rejected")
            );
        }
    }
}
