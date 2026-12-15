//! Issuer operations bind their actual private key to the admitted head and
//! live set before their surrounding file transaction persists any result.

use super::*;
use crate::passport_verifier::test_fixtures::fixture_issuer_keys;
use chio_credentials::{
    Oid4vciTokenResponse, CHIO_PASSPORT_SD_JWT_VC_CREDENTIAL_CONFIGURATION_ID,
    CHIO_PASSPORT_SD_JWT_VC_FORMAT, OID4VCI_PRE_AUTHORIZED_GRANT_TYPE,
};

/// The loader refusal for an issuer whose authority is SQLite custody.
const SQLITE_RAW_KEY_UNAVAILABLE: &str =
    "SQLite authority custody does not export a raw signing key";

/// The enrolled generation-1 Capability head of the issuer authority.
const HEAD_SEED: u8 = 0x62;
/// The enrolled successor a rotation activates.
const SUCCESSOR_SEED: u8 = 0x63;
/// A Capability key the enrollment never selects as its head.
const UNADMITTED_SEED: u8 = 0x64;

struct IssuerFixture {
    _directory: tempfile::TempDir,
    _issuers: PinnedPassportIssuers,
    _kernel: crate::issuance::test_authority_head::TestKernelInstallation,
    chain: crate::issuance::test_authority_head::TestAuthorityChain,
    state: TrustServiceState,
    offers: PathBuf,
    passport: chio_credentials::AgentPassport,
    credential_offer: PassportIssuanceOfferRecord,
    credential_token: String,
    waiting_code: String,
    actual: PublicKey,
    admitted: PublicKey,
}

impl IssuerFixture {
    /// With `unadmitted`, the actual signer is a key the enrolled head is
    /// not: recovery cannot install it and the signer source refuses it.
    fn new(unadmitted: bool) -> Result<Self, Box<dyn std::error::Error>> {
        use crate::issuance::test_authority_head::{install_chain_authority, TestAuthorityChain};
        let directory = chio_test_support::private_tempdir()?;
        let authority_path = directory.path().join("custodian.sqlite3");
        let offers = directory.path().join("offers.json");
        let mut state = metrics_state("service-secret");
        state.finding_challenge_clock = chio_test_support::clock::clock();
        state.config.advertise_url = Some(ADVERTISE_URL.to_string());
        state.config.passport_issuance_offers_file = Some(offers.clone());
        let issuers = pin_passport_fixture_issuers(&mut state)?;
        let at = chio_test_support::clock::unix_seconds();
        let chain = TestAuthorityChain::new("issuer-binding", &[HEAD_SEED, SUCCESSOR_SEED], at, None)?;
        let kernel = install_chain_authority(
            &mut state.config,
            &authority_path,
            &chain,
            Arc::clone(&state.finding_challenge_clock),
        )?;
        state.finding_challenge_clock = state.config.authority_clock();
        let admitted = crate::test_keys::public_key(HEAD_SEED);
        // Offers are built with a metadata signer named outright: SQLite
        // custody exports no raw signing key to any loader.
        let metadata = crate::trust_control::config_and_public::passport_credential_issuer_with(
            &state.config,
            |_| Ok(crate::test_keys::keypair(HEAD_SEED)),
        )?;
        let now = chio_test_support::clock::unix_seconds();
        let passport = issuable_passport(now)?;
        let mut registry = PassportIssuanceOfferRegistry::default();
        let credential_offer = registry.issue_offer(
            &metadata,
            passport.clone(),
            Some(CHIO_PASSPORT_SD_JWT_VC_CREDENTIAL_CONFIGURATION_ID),
            3_600,
            now,
            &fixture_issuer_keys(),
        )?;
        let credential_token = registry
            .redeem_pre_authorized_code(
                &metadata,
                &Oid4vciTokenRequest {
                    grant_type: OID4VCI_PRE_AUTHORIZED_GRANT_TYPE.to_string(),
                    pre_authorized_code: credential_offer.offer.pre_authorized_code()?.to_string(),
                },
                now,
                3_600,
                &fixture_issuer_keys(),
            )?
            .access_token;
        let waiting = registry.issue_offer(
            &metadata,
            passport.clone(),
            Some(CHIO_PASSPORT_SD_JWT_VC_CREDENTIAL_CONFIGURATION_ID),
            3_600,
            now,
            &fixture_issuer_keys(),
        )?;
        let waiting_code = waiting.offer.pre_authorized_code()?.to_string();
        registry.save_for_issuance(&offers)?;
        let actual = if unadmitted {
            let host = state
                .config
                .sqlite_authority
                .as_ref()
                .ok_or("missing SQLite authority host")?;
            // Offline recovery cannot move the admitted head to another key.
            let custodian = host.open_existing()?;
            assert!(matches!(
                custodian.recover_authority(),
                Err(chio_kernel::AuthorityStoreError::Fence(message))
                    if message == "authority recovery is disabled"
            ));
            // A backend for a key other than the enrolled head is refused
            // by the signer source before any signing lease exists.
            let enrollment = chain.enrollment();
            let publication = chio_store_sqlite::authority::AuthorityPublication::new(
                &enrollment,
                admitted.id(),
                std::num::NonZeroU64::MIN,
            )?;
            let foreign = crate::issuance::test_authority_head::TestAuthorityHead::new(
                publication,
                Some(Arc::new(crate::test_keys::keypair(UNADMITTED_SEED))),
                false,
            );
            let head = chio_store_sqlite::authority::AuthorityHeadSource::observe_head(
                foreign.as_ref(),
            )?;
            assert!(matches!(
                chio_store_sqlite::authority::AuthoritySigningLease::acquire(
                    head,
                    foreign.as_ref()
                ),
                Err(chio_kernel::AuthorityStoreError::Fence(message))
                    if message == "authority signing backend unavailable"
            ));
            assert_eq!(
                foreign
                    .counts
                    .signer_requests
                    .load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            crate::test_keys::public_key(UNADMITTED_SEED)
        } else {
            admitted.clone()
        };
        // Neither issuer loader exports a raw key from SQLite custody.
        for refused in [
            resolve_oid4vp_verifier_signing_key(&state.config).map(|_| ()),
            crate::trust_control::config_and_public::resolve_public_registry_signing_key(
                &state.config,
                &state.finding_challenge_clock,
            )
            .map(|_| ()),
        ] {
            let error = refused.err().ok_or("SQLite custody exported a raw signing key")?;
            assert!(
                error.to_string().contains(SQLITE_RAW_KEY_UNAVAILABLE),
                "{error}"
            );
        }
        let status =
            crate::trust_control::report_validation::load_authority_status_for_state(&state)
                .map_err(|response| {
                    format!("fixture admitted read refused: {}", response.status())
                })?;
        assert_eq!(
            status.public_key.as_deref(),
            Some(admitted.to_text().as_str())
        );
        assert_eq!(status.trusted_public_keys, vec![admitted.to_text()]);
        if unadmitted {
            assert_ne!(actual, admitted);
        }
        Ok(Self {
            _directory: directory,
            _issuers: issuers,
            _kernel: kernel,
            chain,
            state,
            offers,
            passport,
            credential_offer,
            credential_token,
            waiting_code,
            actual,
            admitted,
        })
    }

    fn headers(token: &str) -> Result<HeaderMap, Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}"))?,
        );
        Ok(headers)
    }

    async fn create(&self) -> Response {
        handle_create_passport_issuance_offer(
            State(self.state.clone()),
            Self::headers("service-secret").test_unwrap(),
            Json(CreatePassportIssuanceOfferRequest {
                passport: self.passport.clone(),
                ttl_seconds: 3_600,
                credential_configuration_id: Some(
                    CHIO_PASSPORT_SD_JWT_VC_CREDENTIAL_CONFIGURATION_ID.to_string(),
                ),
            }),
        )
        .await
    }

    async fn token(&self) -> Response {
        handle_redeem_passport_issuance_token(
            State(self.state.clone()),
            Json(Oid4vciTokenRequest {
                grant_type: OID4VCI_PRE_AUTHORIZED_GRANT_TYPE.to_string(),
                pre_authorized_code: self.waiting_code.clone(),
            }),
        )
        .await
    }

    async fn credential(&self) -> Response {
        handle_redeem_passport_issuance_credential(
            State(self.state.clone()),
            Self::headers(&self.credential_token).test_unwrap(),
            Json(Oid4vciCredentialRequest {
                credential_configuration_id: Some(
                    CHIO_PASSPORT_SD_JWT_VC_CREDENTIAL_CONFIGURATION_ID.to_string(),
                ),
                format: Some(CHIO_PASSPORT_SD_JWT_VC_FORMAT.to_string()),
                subject: self.credential_offer.passport.subject.clone(),
            }),
        )
        .await
    }

    /// SQLite custody exports no raw issuer key, so every issuer operation
    /// refuses before its registry transaction persists anything.
    async fn assert_refused(&self, response: Response, before: &[u8]) -> TestResult {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "admitted head {} excludes selected {}, but issuer returned {}: {}",
            self.admitted.to_text(),
            self.actual.to_text(),
            status,
            String::from_utf8_lossy(&body)
        );
        let value: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(
            value,
            serde_json::json!({ "error": SQLITE_RAW_KEY_UNAVAILABLE })
        );
        assert_eq!(std::fs::read(&self.offers)?, before);
        Ok(())
    }
}

#[tokio::test]
async fn an_unadmitted_actual_signer_cannot_create_a_portable_offer() -> TestResult {
    let fixture = IssuerFixture::new(true)?;
    let before = std::fs::read(&fixture.offers)?;
    fixture
        .assert_refused(fixture.create().await, &before)
        .await
}

#[tokio::test]
async fn an_unadmitted_actual_signer_cannot_redeem_a_code() -> TestResult {
    let fixture = IssuerFixture::new(true)?;
    let before = std::fs::read(&fixture.offers)?;
    fixture.assert_refused(fixture.token().await, &before).await
}

#[tokio::test]
async fn an_unadmitted_actual_signer_cannot_issue_a_portable_credential() -> TestResult {
    let fixture = IssuerFixture::new(true)?;
    let before = std::fs::read(&fixture.offers)?;
    fixture
        .assert_refused(fixture.credential().await, &before)
        .await
}

#[tokio::test]
async fn current_custodian_portable_credential_is_refused_until_cr1() -> TestResult {
    let fixture = IssuerFixture::new(false)?;
    assert_eq!(fixture.create().await.status(), StatusCode::OK);
    let response = fixture.token().await;
    assert_eq!(response.status(), StatusCode::OK);
    let _: Oid4vciTokenResponse =
        serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 1024 * 1024).await?)?;
    let response = fixture.credential().await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    let text = String::from_utf8(body.to_vec())?;
    assert!(
        text.contains(crate::passport_verifier::PORTABLE_PASSPORT_ISSUANCE_UNAVAILABLE),
        "{text}"
    );
    Ok(())
}

#[tokio::test]
async fn a_rotation_after_provisional_credential_construction_refuses_without_consuming_entitlement(
) -> TestResult {
    let fixture = IssuerFixture::new(false)?;
    let original = std::fs::read(&fixture.offers)?;
    let host = Arc::clone(
        fixture
            .state
            .config
            .sqlite_authority
            .as_ref()
            .ok_or("missing SQLite authority host")?,
    );
    let chain = fixture.chain.clone();
    let (reached, reached_rx) = std::sync::mpsc::channel();
    let (release_tx, release) = std::sync::mpsc::channel();
    let _observation = crate::trust_control::passport_handlers::observe_provisional_issuer_once(
        &fixture.offers,
        move |selected| {
            reached.send(selected.clone()).map_err(|_| {
                plain_http_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "construction observer disconnected",
                )
            })?;
            release.recv_timeout(Duration::from_secs(30)).map_err(|_| {
                plain_http_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "construction observer timed out",
                )
            })?;
            Ok(())
        },
    )?;
    let offers = fixture.offers.clone();
    let token = fixture.credential_token.clone();
    let rotation = std::thread::spawn(move || {
        let outcome = (|| -> Result<(Vec<u8>, bool, PublicKey, PublicKey, PublicKey), String> {
            let constructed_signer = reached_rx
                .recv_timeout(Duration::from_secs(30))
                .map_err(|error| error.to_string())?;
            let before = std::fs::read(&offers).map_err(|error| error.to_string())?;
            let registry =
                PassportIssuanceOfferRegistry::load(&offers).map_err(|error| error.to_string())?;
            let entitled = registry
                .validate_credential_entitlement(
                    ADVERTISE_URL,
                    &token,
                    chio_test_support::clock::unix_seconds(),
                )
                .is_ok();
            let authority = host.open_existing().map_err(|error| error.to_string())?;
            let selected = authority
                .status()
                .map_err(|error| error.to_string())?
                .public_key;
            let rotated = chain
                .rotate(&authority, SUCCESSOR_SEED, None)
                .map_err(|error| error.to_string())?
                .public_key;
            Ok((before, entitled, selected, rotated, constructed_signer))
        })();
        let _ = release_tx.send(());
        outcome
    });
    let response = tokio::time::timeout(Duration::from_secs(35), fixture.credential()).await?;
    let (paused_bytes, entitled_at_pause, selected_at_pause, rotated, constructed_signer) =
        rotation.join().map_err(|_| "rotation worker panicked")??;
    assert_eq!(
        constructed_signer, fixture.actual,
        "real credential construction completed with a different signer"
    );
    assert_eq!(selected_at_pause, fixture.actual);
    assert_ne!(rotated, fixture.actual);
    assert!(
        entitled_at_pause,
        "credential was consumed before the post-construction guard"
    );
    assert_eq!(
        paused_bytes, original,
        "provisional callback persisted before its authority post-check"
    );
    fixture.assert_refused(response, &original).await?;
    let status =
        crate::trust_control::report_validation::load_authority_status_for_state(&fixture.state)
            .map_err(|response| format!("rotated status refused: {}", response.status()))?;
    assert_eq!(
        status.public_key.as_deref(),
        Some(rotated.to_text().as_str())
    );
    let reopened = PassportIssuanceOfferRegistry::load(&fixture.offers)?;
    assert!(reopened
        .validate_credential_entitlement(
            ADVERTISE_URL,
            &fixture.credential_token,
            chio_test_support::clock::unix_seconds()
        )
        .is_ok());
    Ok(())
}
