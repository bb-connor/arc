// Threat test for threat ID `tee_quote_forgery`.
//
// Threat: tee_quote_forgery (TEE quote forgery or misbinding).
// Surfaces: hosted_mcp, native_chio.
//
// Coverage strategy: import the production
// `chio_tee_frame::schema::{sign_frame_body, verify_tenant_sig}`
// functions directly. Build a `chio_tee_frame::UnsignedFrame` and sign
// its canonical-JSON payload with a known tenant CaptureFrame key. Then
// exercise four forgery / misbinding deny branches:
//
//   1. Verifier-key swap. Present the genuinely-signed frame to a
//      verifier holding a different tenant public key. The
//      production `verify_tenant_sig` MUST return
//      `SchemaError::TenantSigVerification`.
//   2. Tampered body. Mutate `request_blob_sha256` after signing.
//      The canonical-JSON payload no longer matches the signature
//      and `verify_tenant_sig` MUST reject with
//      `SchemaError::TenantSigVerification`.
//   3. Forged signature. Replace `tenant_sig` with the genuine
//      signature's bytes inverted. `verify_tenant_sig` MUST reject with
//      `SchemaError::TenantSigVerification`.
//   4. Cross-TEE misbinding (rebinding attack). Take a frame
//      genuinely signed for one tee_id and swap the tee_id to a
//      different TEE while keeping the original signature. The
//      attacker is replaying a valid quote against the wrong TEE
//      principal; canonical-JSON includes tee_id, so the signature
//      no longer verifies under the genuine public key and
//      `verify_tenant_sig` MUST reject with
//      `SchemaError::TenantSigVerification`. This is a distinct
//      production deny path from #2 (request_blob_sha256) because
//      it pins the threat-row's "or misbinding" sub-vector
//      separately from generic body tampering.
//
// This row directly proves the TEE-frame tenant-signature boundary. The
// platform quote verifiers for TDX, SEV-SNP, and Nitro are separate
// production controls whose test files are pinned below; their bypass
// mutations are not covered by this row.
//
// Production call sites:
//   `crates/trust/chio-tee-frame/src/schema.rs` (`sign_frame_body`,
//   `verify_tenant_sig`).

use std::path::PathBuf;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, Signature};
use chio_tee_frame::frame::{
    FrameInputs, Otel, Provenance, UnsignedFrame, UnverifiedFrame, Upstream, UpstreamSystem,
    Verdict,
};
use chio_tee_frame::schema::{sign_frame_body, verify_tenant_sig, SchemaError};

use crate::common::role_signer;

const VALIDATOR_EVIDENCE_FILES: &[(&str, Option<&str>)] = &[
    (
        "crates/trust/chio-attest-verify/tests/cross_backend_conformance.rs",
        Some("nitro_backend_rejects_tdx_and_sev_snp_fixtures"),
    ),
    (
        "crates/trust/chio-attest-verify/tests/expect_report_data.rs",
        Some("tdx_verifier_rejects_when_only_upper_half_of_report_data_is_tampered"),
    ),
    (
        "crates/trust/chio-attest-verify/tests/tdx_integration.rs",
        Some("negative_fixtures_reject_with_expected_reason"),
    ),
    (
        "crates/trust/chio-attest-verify/tests/sev_snp_integration.rs",
        Some("negative_fixtures_reject_with_expected_reason"),
    ),
    (
        "crates/trust/chio-attest-verify/tests/nitro_unit.rs",
        Some("nitro_verifier_rejects_signature_mismatch"),
    ),
    (
        "crates/trust/chio-attest-verify/tests/nitro_root_rotation.rs",
        Some("root_rotation_rejects_fixtures_anchored_at_old_root"),
    ),
];

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(relative)
}

fn frame_inputs() -> FrameInputs {
    FrameInputs {
        event_id: "01H7ZZZZZZZZZZZZZZZZZZZZZZ".to_string(),
        ts: "2026-05-08T00:00:00.000Z".to_string(),
        tee_id: "tee-prod-1".to_string(),
        upstream: Upstream {
            system: UpstreamSystem::Openai,
            operation: "responses.create".to_string(),
            api_version: "2026-05-01".to_string(),
        },
        invocation: serde_json::json!({"tool":"x"}),
        provenance: Provenance {
            otel: Otel {
                trace_id: "0".repeat(32),
                span_id: "0".repeat(16),
            },
            supply_chain: None,
        },
        request_blob_sha256: "a".repeat(64),
        response_blob_sha256: "b".repeat(64),
        redaction_pass_id: "test-redactors@1.0.0".to_string(),
        verdict: Verdict::Allow,
        deny_reason: None,
        would_have_blocked: false,
    }
}

/// The fixture frame signed by the legitimate tenant under the
/// CaptureFrame role, and that tenant's key.
fn signed_frame() -> (UnverifiedFrame, Keypair) {
    let tenant = Keypair::from_seed(&[0x42u8; 32]);
    let unsigned = match UnsignedFrame::build(frame_inputs()) {
        Ok(unsigned) => unsigned,
        Err(err) => panic!("UnsignedFrame::build: {err}"),
    };
    match sign_frame_body(unsigned, &role_signer(&tenant, AuthorityRole::CaptureFrame)) {
        Ok(frame) => (frame, tenant),
        Err(err) => panic!("sign_frame_body: {err}"),
    }
}

/// Verify `frame` for the host-chosen `tenant`, pinned as its only
/// CaptureFrame key.
fn verify_for(frame: UnverifiedFrame, tenant: &Keypair) -> Result<(), SchemaError> {
    let keys =
        match DisjointRoleKeys::from_pins([(AuthorityRole::CaptureFrame, tenant.public_key())]) {
            Ok(keys) => keys,
            Err(err) => panic!("tenant pin must enroll: {err}"),
        };
    verify_tenant_sig(frame, tenant.public_key().id(), &keys).map(|_| ())
}

#[test]
fn threat_tee_quote_forgery_wrong_tenant_key_rejected() {
    // covers: tee_quote_forgery
    //
    // Attacker scenario: the frame is genuinely signed by the legitimate
    // tenant key, but a misbinding causes the verifier to use a
    // different tenant's public key (e.g. tenant_id swap). The
    // production verify_tenant_sig MUST reject.
    let (frame, genuine) = signed_frame();
    let attacker = Keypair::from_seed(&[0xAAu8; 32]);
    assert_ne!(genuine.public_key().id(), attacker.public_key().id());

    let err = match verify_for(frame, &attacker) {
        Ok(()) => panic!(
            "verify_tenant_sig MUST reject when the tenant public key does \
             not match the signing key (misbinding); got Ok"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(err, SchemaError::TenantSigVerification(_)),
        "expected SchemaError::TenantSigVerification on key mismatch, got {err:?}"
    );
}

#[test]
fn threat_tee_quote_forgery_tampered_body_rejected() {
    // covers: tee_quote_forgery
    //
    // Attacker scenario: an attacker post-signing alters the request
    // blob hash to claim a different attestation payload. The
    // canonical-JSON signing payload no longer matches the signature.
    let (mut frame, tenant) = signed_frame();
    frame.request_blob_sha256 = "c".repeat(64);

    let err = match verify_for(frame, &tenant) {
        Ok(()) => panic!(
            "verify_tenant_sig MUST reject when the request_blob_sha256 \
             field has been tampered with after signing; got Ok"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(err, SchemaError::TenantSigVerification(_)),
        "expected SchemaError::TenantSigVerification on tampered body, got {err:?}"
    );
}

#[test]
fn threat_tee_quote_forgery_forged_signature_rejected() {
    // covers: tee_quote_forgery
    //
    // Attacker scenario: an attacker substitutes a signature-sized blob
    // of their choosing for `tenant_sig`. The signature surface MUST
    // reject because no signature over the canonical-JSON body can match
    // a forged byte sequence under the genuine tenant's public key.
    let (mut forged, tenant) = signed_frame();
    let inverted: Vec<u8> = forged.tenant_sig.as_bytes().iter().map(|b| !b).collect();
    forged.tenant_sig = match Signature::from_bytes(&inverted) {
        Ok(signature) => signature,
        Err(err) => panic!("forged signature bytes must decode: {err}"),
    };

    let err = match verify_for(forged, &tenant) {
        Ok(()) => panic!("verify_tenant_sig MUST reject a forged signature; got Ok"),
        Err(err) => err,
    };
    assert!(
        matches!(err, SchemaError::TenantSigVerification(_)),
        "expected SchemaError::TenantSigVerification on forged sig, got {err:?}"
    );
}

#[test]
fn threat_tee_quote_forgery_cross_tee_misbinding_rejected() {
    // covers: tee_quote_forgery (misbinding sub-vector)
    //
    // Attacker scenario: a quote genuinely signed for tee-prod-1 is
    // replayed against a session that claims tee-prod-2. The
    // attacker swaps the `tee_id` field after signing while keeping
    // the original `tenant_sig`. Because canonical-JSON includes
    // tee_id, the signing payload no longer matches the signature
    // under the genuine tenant public key; `verify_tenant_sig` MUST
    // reject. This pins the threat-row's "or misbinding" half of
    // its name as a distinct deny path from #2 (request_blob_sha256
    // tampering, which is a generic body-tamper case rather than a
    // cross-TEE binding violation).
    let (mut frame, tenant) = signed_frame();
    assert_eq!(
        frame.tee_id, "tee-prod-1",
        "test fixture invariant: signed_frame() must build a tee-prod-1 frame so the misbinding swap produces a distinct canonical-JSON payload"
    );
    frame.tee_id = "tee-prod-2".to_string();

    let err = match verify_for(frame, &tenant) {
        Ok(()) => panic!(
            "verify_tenant_sig MUST reject when tee_id has been rebound \
             after signing (cross-TEE misbinding); got Ok"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(err, SchemaError::TenantSigVerification(_)),
        "expected SchemaError::TenantSigVerification on tee_id rebinding, got {err:?}"
    );
}

#[test]
fn threat_tee_quote_forgery_validator_evidence_files_remain_in_tree() {
    // covers: tee_quote_forgery
    //
    // Defense-in-depth pin: the threat-model JSON's `covered_by_tests`
    // array names the Nitro / TDX / SEV-SNP integration suites and
    // the kernel self-quote gate fixture as the production-test
    // surfaces for this threat. The conformance test arms above only
    // exercise the chio-tee-frame tenant-signature surface; this
    // test asserts the cited validator-side evidence files remain
    // in-tree so a regression that deletes or guts them trips this
    // gate before the threat-row evidence claims `caught: 4` again.
    for (evidence, needle) in VALIDATOR_EVIDENCE_FILES {
        let path = repo_path(evidence);
        assert!(
            path.is_file(),
            "TEE quote-validator evidence file {} must remain in-tree \
             (cited by spec/security/chio-threat-model.v1.json \
             tee_quote_forgery covered_by_tests)",
            path.display()
        );
        if let Some(needle) = needle {
            let raw = match std::fs::read_to_string(&path) {
                Ok(raw) => raw,
                Err(err) => panic!("read {}: {err}", path.display()),
            };
            assert!(
                raw.contains(needle),
                "{} must mention named fixture {needle:?} so the \
                 self-quote gate evidence stays pinned",
                path.display()
            );
        }
    }
}

#[test]
fn threat_tee_quote_forgery_genuine_frame_round_trips() {
    // covers: tee_quote_forgery
    //
    // Sanity arm: a frame correctly signed by the legitimate tenant
    // key passes verify_tenant_sig under that same key. Guards against
    // a deny path that over-rejects valid evidence.
    let (frame, tenant) = signed_frame();
    if let Err(err) = verify_for(frame, &tenant) {
        panic!(
            "legitimate signed frame MUST validate (otherwise the deny \
             guard is over-rejecting); got {err:?}"
        );
    }
}
