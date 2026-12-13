//! Compare independent fixture custody with an opaque submission before lookup.

use super::*;
use crate::admission_operation::OriginalToolEnrollment;

fn verify_again(
    original: &KernelAuthoritySnapshot,
    token: &CapabilityToken,
) -> TestResult<VerifiedCapability> {
    verify_capability_full(
        token,
        original,
        &FixedClock::new(111),
        &CapabilityNegotiation::v1_default(),
        &|id: &KeyId| original.trusted_scope_hash(id),
        &mut NoopBudgetRegistry,
    )
    .map_err(|_| "independent full verification failed".into())
}

struct Comparison {
    submitted: OriginalToolEnrollment,
    expected: Fixture,
    issuer: PublicKey,
}

impl Comparison {
    fn new() -> TestResult<Self> {
        let expected = Fixture::new()?;
        // Rebuild the submission from the signed input, independently of the
        // fixture's stored binding, retained bytes and full verification.
        let request = expected.request.clone();
        let original = Arc::clone(&expected.original);
        let verified = verify_again(&original, &request.capability)?;
        let (binding, retained) = enroll(&original, &request, "tenant-a")?;
        let submitted =
            OriginalToolEnrollment::capture(&binding, original, &verified, &request, &retained)?;
        let comparison = Self {
            submitted,
            expected,
            issuer: key(13).public_key(),
        };
        comparison.corroborate()?;
        Ok(comparison)
    }

    fn corroborate(&self) -> Result<(), AdmissionOperationStoreError> {
        let expected = &self.expected;
        self.submitted.corroborate_test_original(
            &expected.binding,
            &expected.original,
            &expected.admission,
            &self.issuer,
            &expected.retained,
            &expected.request,
        )
    }
}

#[test]
fn corroboration_requires_the_same_snapshot_allocation_even_with_identical_keys() -> TestResult {
    let mut pair = Comparison::new()?;
    let lookalike = snapshot(11, 12, 13)?;
    assert!(!Arc::ptr_eq(&pair.expected.original, &lookalike));
    let (binding, retained) = enroll(&lookalike, &pair.expected.request, "tenant-a")?;
    assert_eq!(binding, pair.expected.binding);
    assert_eq!(
        retained.canonical_bytes(),
        pair.expected.retained.canonical_bytes()
    );
    assert!(same_key(
        lookalike.dispatch_key(),
        pair.expected.original.dispatch_key()
    ));
    let verified = verify_again(&lookalike, &pair.expected.request.capability)?;
    assert!(verified.same_verified_body(&pair.expected.admission));
    pair.expected.original = lookalike;
    assert!(pair.corroborate().is_err());
    Ok(())
}

#[test]
fn corroboration_checks_the_independent_issuer_and_verified_body() -> TestResult {
    let mut pair = Comparison::new()?;
    pair.issuer = key(16).public_key();
    assert!(pair.corroborate().is_err());
    pair.issuer = key(13).public_key();
    pair.corroborate()?;

    let mut body = pair.expected.request.capability.body();
    body.expires_at -= 1;
    let other = CapabilityToken::sign(body, pair.expected.original.authorities().capability())?;
    let verified = verify_again(&pair.expected.original, &other)?;
    assert_eq!(verified.id(), pair.expected.admission.id());
    assert!(!verified.same_verified_body(&pair.expected.admission));
    pair.expected.admission = verified;
    assert!(pair.corroborate().is_err());
    Ok(())
}

#[test]
fn corroboration_checks_the_outer_signature_independently_of_the_verified_body() -> TestResult {
    let mut pair = Comparison::new()?;
    let mut body = pair.expected.request.capability.body();
    body.expires_at -= 1;
    let other = CapabilityToken::sign(body, pair.expected.original.authorities().capability())?;
    pair.expected.request.capability.signature = other.signature;
    assert!(pair
        .expected
        .admission
        .matches_verified_token_body(&pair.expected.request.capability));
    assert!(pair.corroborate().is_err());
    Ok(())
}

#[test]
fn corroboration_compares_attempt_fields_omitted_from_retention() -> TestResult {
    let mut pair = Comparison::new()?;
    let kernel = approval_kernel(sha256_hex(b"tool-policy"))?;
    let mut approved = Fixture::with_snapshot(kernel.authority_snapshot())?;
    let _validated = approve_attempt(&kernel, &mut approved, "other-attempt")?;
    let vote = approved.request.approval_token.ok_or("missing test vote")?;
    pair.expected.request.approval_token = Some(vote);
    pair.expected
        .retained
        .validate_request_material(&pair.expected.request)?;
    assert!(pair.corroborate().is_err());
    Ok(())
}

#[test]
fn corroboration_checks_retained_bytes_despite_matching_request_and_binding() -> TestResult {
    let mut pair = Comparison::new()?;
    let expected = &mut pair.expected;
    let mut wire: serde_json::Value = serde_json::from_slice(expected.retained.canonical_bytes())?;
    // Attempt metadata is excluded from the immutable request hash.
    wire["admitted_receipt_metadata"] = serde_json::json!({"native_launch": {"id": "other"}});
    let changed =
        RetainedToolAdmissionRequestV1::from_canonical_bytes(&canonical_json_bytes(&wire)?)?;
    changed.validate_request_material(&expected.request)?;
    changed.validate_binding(&expected.binding)?;
    assert_ne!(
        changed.canonical_bytes(),
        expected.retained.canonical_bytes()
    );
    expected.retained = changed;
    assert!(pair.corroborate().is_err());
    Ok(())
}

#[test]
fn corroboration_checks_the_tenant_even_when_retained_bytes_are_identical() -> TestResult {
    let mut pair = Comparison::new()?;
    let expected = &mut pair.expected;
    let (binding, retained) = enroll(&expected.original, &expected.request, "tenant-b")?;
    assert_eq!(
        retained.canonical_bytes(),
        expected.retained.canonical_bytes()
    );
    assert_ne!(binding, expected.binding);
    expected.binding = binding;
    assert!(pair.corroborate().is_err());
    Ok(())
}
