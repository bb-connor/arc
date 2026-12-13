use super::*;
use chio_kernel::dpop::DpopError;

const SHARED_NONCE: &str = "shared-replay-nonce";
const CONTENDER_NONCE: &str = "capacity-contender";

fn source(
    fixture: &Fixture,
    count: usize,
    per_capability: usize,
    bytes: usize,
    legacy: bool,
) -> AnchoredTestResult<Source> {
    let raw = Arc::new(
        DpopNonceStore::new_with_identity_byte_capacity(
            count,
            per_capability,
            bytes,
            Duration::from_secs(3600),
        )
        .expect("positive replay store test capacities"),
    );
    if legacy {
        assert!(raw.check_and_insert(SHARED_NONCE, "original-capability")?);
    }
    let snapshot = raw.preview_unsealed(&DpopReplaySourceBinding {
        dpop_authority_id: identifier("authority", AUTHORITY_ID),
        destination_authority_id: identifier("destination", &fixture.fence.store_uuid),
    })?;
    Ok(Source::attach(
        raw,
        identifier("instance", snapshot.instance_id()),
        &fixture.store,
    ))
}

#[test]
fn fresh_v2_domain_is_separate_from_preserved_full_legacy_inventory() -> AnchoredTestResult {
    let fixture = fixture_real_time();
    let source = source(&fixture, 1, 1, 16 * 1024 * 1024, true)?;
    let domain = activate(&fixture, &source)?;
    let (operation, lease, credential) = setup(
        &fixture,
        &domain,
        "v2-new-domain",
        SHARED_NONCE,
        DpopReplayClaimPhase::Dispatch,
    )?;
    let expires = credential.valid_through_unix_secs()? + 1;
    let intent = candidate(
        &operation,
        "claim",
        credential,
        DpopReplayClaimPhase::Dispatch,
    )?;
    fixture
        .store
        .claim_dpop_replay(&operation, &lease, &intent, now_ms())?;
    assert_eq!(counts(&fixture), [1, 3, 1]);
    assert!(source
        .raw
        .check_and_insert("any", "original-capability")
        .is_err());
    let (other, lease, credential) = setup(
        &fixture,
        &domain,
        "capacity-contender",
        CONTENDER_NONCE,
        DpopReplayClaimPhase::Dispatch,
    )?;
    let intent = candidate(&other, "claim", credential, DpopReplayClaimPhase::Dispatch)?;
    let error = fixture
        .store
        .claim_dpop_replay(&other, &lease, &intent, now_ms())
        .expect_err("live v2 capacity exhausted");
    assert!(error.to_string().contains("capacity exhausted"), "{error}");
    let _clock = chio_test_support::clock::scope_unix_secs(expires);
    let (fresh, lease, credential) = setup(
        &fixture,
        &domain,
        "fresh-proof",
        CONTENDER_NONCE,
        DpopReplayClaimPhase::Dispatch,
    )?;
    let intent = candidate(&fresh, "claim", credential, DpopReplayClaimPhase::Dispatch)?;
    fixture
        .store
        .claim_dpop_replay(&fresh, &lease, &intent, now_ms())?;
    assert_eq!(counts(&fixture), [1, 3, 1]);
    Ok(())
}

#[test]
fn per_capability_and_identity_byte_limits_deny_without_new_history() -> AnchoredTestResult {
    for bytes in [1, 16 * 1024 * 1024] {
        let fixture = fixture_real_time();
        let source = source(&fixture, 8, 1, bytes, false)?;
        let domain = activate(&fixture, &source)?;
        let (operation, lease, credential) = setup(
            &fixture,
            &domain,
            "capacity-first",
            "capacity-first-nonce",
            DpopReplayClaimPhase::Dispatch,
        )?;
        let intent = candidate(
            &operation,
            "claim",
            credential,
            DpopReplayClaimPhase::Dispatch,
        )?;
        if bytes > 1 {
            fixture
                .store
                .claim_dpop_replay(&operation, &lease, &intent, now_ms())?;
        }
        let (other, lease, credential) = setup(
            &fixture,
            &domain,
            "capacity-next",
            "capacity-next-nonce",
            DpopReplayClaimPhase::Dispatch,
        )?;
        let intent = candidate(&other, "claim", credential, DpopReplayClaimPhase::Dispatch)?;
        let before = global_count(&fixture);
        let error = fixture
            .store
            .claim_dpop_replay(&other, &lease, &intent, now_ms())
            .expect_err("bounded capacity");
        assert!(error.to_string().contains("capacity exhausted"), "{error}");
        assert_eq!(global_count(&fixture), before);
    }
    Ok(())
}

#[test]
fn maximum_utf8_and_control_nonces_fit_bounded_canonical_history_without_normalization(
) -> AnchoredTestResult {
    let fixture = fixture_real_time();
    let source = Source::new(&fixture, true)?;
    let nonces = ["\u{1}".repeat(4096), "é".repeat(2048)];
    for nonce in &nonces {
        assert_eq!(nonce.len(), 4096);
        assert!(source.raw.check_and_insert(nonce, "original-capability")?);
    }
    let before = source.raw.identity_byte_utilization()?;
    for oversized in ["x".repeat(4097), format!("{}x", nonces[1])] {
        assert_eq!(oversized.len(), 4097);
        assert!(matches!(
            source
                .raw
                .check_and_insert(&oversized, "original-capability"),
            Err(KernelError::Dpop(DpopError::IdentityLimit))
        ));
    }
    assert_eq!(source.raw.identity_byte_utilization()?, before);

    // A real sealed import retains both historical markers. No activation,
    // operation claim, fresh proof or hand-built authority is needed.
    let expected = pin(&fixture, &source)?;
    let imported = import(&fixture, &source, &expected)?;
    assert!(imported.imported_inactive());
    assert_eq!(counts(&fixture), [2, 2, 1]);
    let stored = load(&fixture)?.ok_or("missing imported inventory")?;
    assert_eq!(stored, imported);
    let markers = stored.snapshot().markers();
    assert_eq!(markers.len(), nonces.len());
    for (marker, nonce) in markers.iter().zip(&nonces) {
        assert_eq!(marker.capability_id, "original-capability");
        assert_eq!(marker.nonce.as_bytes(), nonce.as_bytes());
    }
    assert_eq!(
        stored.snapshot().canonical_bytes()?,
        expected.snapshot().canonical_bytes()?
    );
    Ok(())
}

#[test]
fn nul_source_history_roundtrips_but_cannot_enter_the_sqlite_migration_namespace(
) -> AnchoredTestResult {
    let fixture = fixture_real_time();
    let source = Source::new(&fixture, true)?;
    let nonce = "\0".repeat(4096);
    assert!(source.raw.check_and_insert(&nonce, "original-capability")?);
    let snapshot = source.raw.preview_unsealed(&DpopReplaySourceBinding {
        dpop_authority_id: identifier("authority", AUTHORITY_ID),
        destination_authority_id: identifier("destination", &fixture.fence.store_uuid),
    })?;
    let bytes = snapshot.canonical_bytes()?;
    let decoded = DpopReplaySourceSnapshot::from_canonical_bytes(&bytes)?;
    assert_eq!(decoded, snapshot);
    assert_eq!(decoded.markers().len(), 1);
    assert_eq!(decoded.markers()[0].nonce.as_bytes(), nonce.as_bytes());
    let before = global_count(&fixture);
    let error = pin(&fixture, &source).expect_err("migration forbids NUL identities");
    assert!(
        error.to_string().contains("marker identity contains NUL"),
        "{error}"
    );
    assert_eq!(global_count(&fixture), before);
    assert_eq!(counts(&fixture), [0, 0, 0]);
    Ok(())
}

#[test]
fn claim_history_decoder_preserves_exact_nonce_bytes_without_granting_custody() -> AnchoredTestResult
{
    use chio_core::canonical::UntrustedJsonText;

    let fixture = fixture_real_time();
    let source = Source::new(&fixture, true)?;
    let domain = activate(&fixture, &source)?;
    let (operation, lease, credential) = setup(
        &fixture,
        &domain,
        "bounded-history",
        "bounded-history-nonce",
        DpopReplayClaimPhase::Dispatch,
    )?;
    let intent = candidate(
        &operation,
        "claim",
        credential,
        DpopReplayClaimPhase::Dispatch,
    )?;
    let (operation, _) = fixture
        .store
        .claim_dpop_replay(&operation, &lease, &intent, now_ms())?;
    let (_, history) = fixture
        .store
        .load_dpop_replay_claim_history(
            operation.binding().operation_id(),
            &fixture.fence,
            now_ms(),
        )?
        .ok_or("history absent")?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].intent, intent);

    // Exercise the read-only history encoding on a copy of an actual readback.
    // The changed copies are unverified data and never reach a claim API.
    let before = global_count(&fixture);
    let mut wire = serde_json::to_value(&history[0])?;
    for nonce in ["\0".repeat(4096), "é".repeat(2048)] {
        wire["intent"]["credential"]["nonce"] = nonce.clone().into();
        let bytes = canonical_json_bytes(&wire)?;
        let decoded: DpopReplayClaimHistoryV1 =
            UntrustedJsonText::from_wire(&bytes, 65_536)?.decode_canonical()?;
        assert_eq!(
            decoded.intent.credential().nonce().as_bytes(),
            nonce.as_bytes()
        );
        assert_eq!(canonical_json_bytes(&decoded)?, bytes);

        wire["intent"]["credential"]["nonce"] = format!("{nonce}x").into();
        let bytes = canonical_json_bytes(&wire)?;
        assert!(UntrustedJsonText::from_wire(&bytes, 65_536)?
            .decode_canonical::<DpopReplayClaimHistoryV1>()
            .is_err());
    }
    assert_eq!(global_count(&fixture), before);
    Ok(())
}

#[test]
fn fresh_admission_refuses_historical_nonce_shapes_before_any_store_write() -> AnchoredTestResult {
    let fixture = fixture_real_time();
    let source = Source::new(&fixture, true)?;
    let domain = activate(&fixture, &source)?;
    let before = global_count(&fixture);
    for nonce in [
        "\0".repeat(4096),
        "\u{1}".repeat(4096),
        "é".repeat(2048),
        "x".repeat(129),
    ] {
        let error = setup(
            &fixture,
            &domain,
            "invalid-fresh",
            &nonce,
            DpopReplayClaimPhase::Dispatch,
        )
        .err()
        .ok_or("fresh proof accepted an invalid nonce")?;
        assert!(
            matches!(
                error.downcast_ref::<KernelError>(),
                Some(KernelError::Dpop(DpopError::Malformed(_)))
            ),
            "{error}"
        );
        assert_eq!(global_count(&fixture), before);
    }
    let error = setup(
        &fixture,
        &domain,
        "oversized",
        &"x".repeat(4097),
        DpopReplayClaimPhase::Dispatch,
    )
    .err()
    .ok_or("fresh proof accepted an oversized nonce")?;
    assert!(
        matches!(
            error.downcast_ref::<KernelError>(),
            Some(KernelError::Dpop(DpopError::IdentityLimit))
        ),
        "{error}"
    );
    assert_eq!(global_count(&fixture), before);
    Ok(())
}
