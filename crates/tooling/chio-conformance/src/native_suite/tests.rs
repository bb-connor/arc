use super::*;

fn receipt_pins(pin: &chio_core::crypto::PublicKey) -> TrustedKernelKeys {
    TrustedKernelKeys::new(
        [pin.clone()],
        &DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin.clone())]).expect("pin"),
    )
    .expect("receipt pins")
}

fn decode_and_project(
    captured: &CapturedTrace,
) -> (
    chio_trace_validate::ValidatedTrace,
    chio_trace_validate::RevocationProjection,
) {
    let observations =
        chio_trace_validate::decode_observations(&captured.bytes).expect("decode trace");
    let projection = chio_trace_validate::project_revocation_trace(
        &observations,
        &receipt_pins(&captured.receipt_pin),
    )
    .expect("project trace");
    (observations, projection)
}

#[test]
fn native_trace_observations_are_unsigned_and_non_vacuous() {
    let captured = capture_native_revocation_trace(Arc::new(Keypair::generate())).expect("trace");
    let (observations, projection) = decode_and_project(&captured);
    assert!(observations.observations()[0]
        .body
        .trace_id
        .starts_with("runtime:"));
    let chio_trace_validate::ObservationEvent::Revoke {
        capability_id: revoked_ancestor,
        ..
    } = &observations.observations()[1].body.event
    else {
        panic!("second observation is not a revocation");
    };
    let chio_trace_validate::ObservationEvent::Evaluate {
        receipt,
        revocation_subject_ids,
        revocation_source_id,
        ..
    } = &observations.observations()[2].body.event
    else {
        panic!("third observation is not an evaluation");
    };
    assert_ne!(&receipt.capability_id, revoked_ancestor);
    assert_eq!(
        revocation_subject_ids,
        &[receipt.capability_id.clone(), revoked_ancestor.clone()]
    );
    assert_eq!(revocation_source_id.as_ref(), Some(revoked_ancestor));

    assert_eq!(projection.action_coverage().revoke, 1);
    assert_eq!(projection.action_coverage().evaluate, 2);
    assert_eq!(projection.action_coverage().post_revocation_evaluate, 1);
    assert_eq!(projection.invariant_witnesses().attenuated_admission, 2);
}

#[test]
fn runtime_trace_refuses_a_dropped_admission_callback() {
    let Err(error) = capture_runtime_revocation_trace_with_store(
        Arc::new(Keypair::generate()),
        "native-dropped-admission-calibration",
        false,
        true,
        TraceRevocationTarget::DelegationAncestor,
        RuntimeTraceMutation::None,
    ) else {
        panic!("dropped admission callback must reject finalization");
    };
    assert!(
        error.to_string().contains("no matching admission callback"),
        "unexpected recorder error: {error}"
    );
}

#[test]
fn blind_store_capture_retains_the_prior_direct_revocation() {
    let captured = capture_runtime_revocation_trace_with_store(
        Arc::new(Keypair::generate()),
        "native-blind-store-calibration-test",
        true,
        false,
        TraceRevocationTarget::PresentedCapability,
        RuntimeTraceMutation::None,
    )
    .expect("capture blind-store trace");
    let (_, projection) = decode_and_project(&captured);
    assert!(projection.events().iter().any(|event| matches!(
        &event.action,
        chio_trace_validate::ProjectedAction::Evaluate {
            verdict,
            seen_epoch,
            ..
        } if verdict == "allow" && *seen_epoch > 0
    )));
}

#[test]
fn runtime_trace_mutations_reach_the_formal_projection() {
    for (context, mutation) in [
        (
            "native-monotone-calibration-test",
            RuntimeTraceMutation::DuplicateReceiptTime,
        ),
        (
            "native-attenuation-calibration-test",
            RuntimeTraceMutation::DepthAboveLimit,
        ),
        (
            "native-freshness-calibration-test",
            RuntimeTraceMutation::FutureRevocationEpoch,
        ),
    ] {
        let captured = capture_runtime_revocation_trace_with_store(
            Arc::new(Keypair::generate()),
            context,
            false,
            false,
            TraceRevocationTarget::DelegationAncestor,
            mutation,
        )
        .expect("capture calibrated runtime trace");
        let (_, projection) = decode_and_project(&captured);
        assert_eq!(projection.events().len(), 3);

        match mutation {
            RuntimeTraceMutation::DuplicateReceiptTime => {
                let times = projection
                    .events()
                    .iter()
                    .filter_map(|event| match &event.action {
                        chio_trace_validate::ProjectedAction::Evaluate { receipt_time, .. } => {
                            Some(*receipt_time)
                        }
                        chio_trace_validate::ProjectedAction::Revoke { .. } => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(times, [1, 1]);
            }
            RuntimeTraceMutation::DepthAboveLimit => {
                assert_eq!(projection.depth_max(), 4);
                assert!(projection.events().iter().any(|event| matches!(
                    &event.action,
                    chio_trace_validate::ProjectedAction::Evaluate {
                        delegation_depth: 5,
                        ..
                    }
                )));
            }
            RuntimeTraceMutation::FutureRevocationEpoch => {
                assert!(projection.events().iter().any(|event| matches!(
                    &event.action,
                    chio_trace_validate::ProjectedAction::Revoke { epoch: 4 }
                )));
            }
            RuntimeTraceMutation::None => unreachable!(),
        }
    }
}

#[test]
fn load_native_scenarios_reads_checked_in_suite() {
    let repo_root = crate::default_repo_root();
    let scenarios =
        load_native_scenarios_from_dir(repo_root.join("tests/conformance/native/scenarios"))
            .expect("load native scenarios");
    assert_eq!(scenarios.len(), 6);
    assert!(scenarios
        .iter()
        .any(|scenario| { scenario.category == NativeScenarioCategory::CapabilityValidation }));
    assert!(scenarios.iter().any(|scenario| {
        scenario.category == NativeScenarioCategory::GovernedTransactionEnforcement
    }));
}

#[test]
fn load_native_scenarios_rejects_missing_directory() {
    let missing = std::env::temp_dir().join(format!(
        "chio-conformance-native-missing-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&missing);

    match load_native_scenarios_from_dir(&missing) {
        Ok(scenarios) => panic!("missing native scenario directory should fail: {scenarios:?}"),
        Err(error) => assert!(error.to_string().contains("directory")),
    }
}

#[test]
fn load_native_scenarios_rejects_empty_directory() {
    let dir = std::env::temp_dir().join(format!(
        "chio-conformance-native-empty-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create empty native scenario dir");

    match load_native_scenarios_from_dir(&dir) {
        Ok(scenarios) => panic!("empty native scenario directory should fail: {scenarios:?}"),
        Err(error) => assert!(error.to_string().contains("empty")),
    }

    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn load_native_scenarios_rejects_symlinked_json_file() {
    let dir = std::env::temp_dir().join(format!(
        "chio-conformance-native-symlink-{}",
        std::process::id()
    ));
    let outside = std::env::temp_dir().join(format!(
        "chio-conformance-native-symlink-outside-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&dir).expect("create native scenario dir");
    fs::create_dir_all(&outside).expect("create outside dir");
    fs::write(
        outside.join("escape.json"),
        r#"{
              "id": "escape",
              "title": "Escape",
              "category": "capability_validation",
              "driver": "artifact",
              "fixture": "valid-capability",
              "specVersion": "1.0",
              "assertions": []
            }"#,
    )
    .expect("write outside scenario");
    std::os::unix::fs::symlink(outside.join("escape.json"), dir.join("escape.json"))
        .expect("create scenario symlink");

    match load_native_scenarios_from_dir(&dir) {
        Ok(scenarios) => panic!("symlinked native scenario should fail: {scenarios:?}"),
        Err(error) => assert!(error.to_string().contains("symlink")),
    }

    let _ = fs::remove_dir_all(dir);
    let _ = fs::remove_dir_all(outside);
}

#[test]
fn native_fixture_responses_include_governed_receipt_metadata() {
    let request = build_governed_request();
    let messages = fixture_messages_for_request(&request);
    let (_, receipt) = terminal_response(&messages).expect("terminal response");
    assert!(receipt_verifies_under_pin(receipt));
    // Verification takes the harness pin, never a key the receipt names.
    assert!(!matches!(
        receipt.verify_signature(&authority_keypair().public_key()),
        Ok(true)
    ));
    assert!(receipt
        .metadata
        .as_ref()
        .and_then(|value| value.get("governed_transaction"))
        .is_some());
}

#[test]
fn native_dpop_refuses_subject_and_action_substitution() -> Result<(), NativeSuiteError> {
    let mut fixture = build_fixture("valid_dpop")?;
    let assertion = NativeAssertionSpec {
        name: "valid DPoP proof".into(),
        kind: NativeAssertionKind::DpopProofValid,
        expected_bool: Some(true),
        expected_string: None,
    };
    assert_eq!(
        evaluate_artifact_assertion(&assertion, &fixture)?.status,
        NativeStatus::Pass
    );
    let mut case = fixture.dpop_case()?;
    let now = dpop_fixture_time()?;

    // A matching, issuer-signed capability and proof for another subject
    // still lack the independently configured Subject pin.
    let other = capability_subject_keypair();
    let other_cap = build_dpop_capability(&other, now)?;
    let mut body = case.proof.body.clone();
    body.agent_key_id = other.public_key().id();
    let other_proof = sign_dpop_proof(
        body,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(other)),
    )?;
    case.proof = &other_proof;
    assert!(!case.is_valid_at(now)?);
    case.capability = &other_cap;
    assert!(!case.is_valid_at(now)?);

    let mut case = fixture.dpop_case()?;
    case.expected_tool_name = "refund";
    assert!(!case.is_valid_at(now)?);
    let mut case = fixture.dpop_case()?;
    case.expected_tool_server = "other";
    assert!(!case.is_valid_at(now)?);

    if let NativeFixture::Dpop {
        expected_arguments, ..
    } = &mut fixture
    {
        *expected_arguments = serde_json::json!({"amount": 26, "currency": "USD"});
    }
    assert_eq!(
        evaluate_artifact_assertion(&assertion, &fixture)?.status,
        NativeStatus::Fail
    );
    Ok(())
}

#[test]
fn native_dpop_checks_the_issuer_signature_and_capability_window() -> Result<(), NativeSuiteError> {
    let fixture = build_fixture("valid_dpop")?;
    let mut case = fixture.dpop_case()?;
    let now = dpop_fixture_time()?;
    assert!(case.is_valid_at(now)?);
    let mut body = case.capability.body();
    let other_issuer = delegated_subject_keypair();
    body.issuer = other_issuer.public_key().id();
    let foreign = CapabilityToken::sign(
        body,
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(other_issuer)),
    )?;
    case.capability = &foreign;
    assert!(!case.is_valid_at(now)?);

    let mut case = fixture.dpop_case()?;
    let mut tampered = case.capability.clone();
    tampered.expires_at += 1;
    case.capability = &tampered;
    assert!(!case.is_valid_at(now)?);

    // Keep the proof fresh so only the token's half-open window can reject.
    let issuer = RoleSigner::new(AuthorityRole::Capability, Arc::new(authority_keypair()));
    for (issued_at, expires_at) in [(now - 1, now), (now + 1, now + 60)] {
        let mut case = fixture.dpop_case()?;
        let mut body = case.capability.body();
        body.issued_at = issued_at;
        body.expires_at = expires_at;
        let invalid = CapabilityToken::sign(body, &issuer)?;
        case.capability = &invalid;
        assert!(!case.is_valid_at(now)?);
    }
    Ok(())
}

#[test]
fn native_dpop_checks_the_replay_domain_and_proof_deadline() -> Result<(), NativeSuiteError> {
    let fixture = build_fixture("valid_dpop")?;
    let mut case = fixture.dpop_case()?;
    let now = dpop_fixture_time()?;
    let deadline = case.proof.body.issued_at + case.authority.proof_ttl_secs();
    assert!(case.is_valid_at(deadline)?);
    assert!(case.capability.is_valid_at(deadline + 1));
    assert!(!case.is_valid_at(deadline + 1)?);

    let mut body = case.proof.body.clone();
    body.replay_authority.dpop_authority_id = "other-authority".into();
    let foreign = sign_dpop_proof(
        body,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(dpop_subject_keypair())),
    )?;
    case.proof = &foreign;
    assert!(!case.is_valid_at(now)?);
    Ok(())
}

#[test]
fn every_trace_of_a_run_signs_under_the_written_receipt_key() {
    let receipt_key = Arc::new(Keypair::generate());
    let main = capture_native_revocation_trace(receipt_key.clone()).expect("trace");
    let negative = capture_runtime_revocation_trace_with_store(
        receipt_key.clone(),
        "native-shared-receipt-key-test",
        false,
        false,
        TraceRevocationTarget::DelegationAncestor,
        RuntimeTraceMutation::DuplicateReceiptTime,
    )
    .expect("negative trace");
    assert_eq!(main.receipt_pin, receipt_key.public_key());
    assert_eq!(negative.receipt_pin, receipt_key.public_key());
    decode_and_project(&main);
    decode_and_project(&negative);
}

#[test]
fn trace_receipt_key_output_is_required_with_the_trace_and_fails_closed() {
    let output_dir = tempfile::tempdir().expect("temp dir");
    let mut options = default_native_run_options();
    options.scenarios_dir = output_dir.path().join("no-scenarios");
    options.trace_output = Some(output_dir.path().join("trace.ndjson"));
    options.trace_negative_output = Some(output_dir.path().join("negative.ndjson"));
    options.trace_monotone_negative_output = Some(output_dir.path().join("monotone.ndjson"));
    options.trace_attenuation_negative_output = Some(output_dir.path().join("attenuation.ndjson"));
    options.trace_freshness_negative_output = Some(output_dir.path().join("freshness.ndjson"));
    std::fs::create_dir_all(&options.scenarios_dir).expect("scenarios dir");
    options.results_output = output_dir.path().join("results.json");
    options.report_output = output_dir.path().join("report.md");
    assert!(matches!(
        run_native_conformance_suite(&options),
        Err(NativeSuiteError::IncompleteTraceOutput)
    ));

    // A key path under a regular file cannot be written: the run fails and
    // writes no trace.
    let blocker = output_dir.path().join("blocker");
    std::fs::write(&blocker, b"").expect("blocker file");
    options.trace_receipt_key_output = Some(blocker.join("receipt-key.txt"));
    assert!(run_native_conformance_suite(&options).is_err());
    assert!(!output_dir.path().join("trace.ndjson").exists());
}
