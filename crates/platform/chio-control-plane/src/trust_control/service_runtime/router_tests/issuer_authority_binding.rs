//! Issuer operations bind their actual private key to the admitted head and
//! live set before their surrounding file transaction persists any result.

use super::*;
use crate::passport_verifier::test_fixtures::fixture_issuer_keys;
use chio_credentials::{
    CHIO_PASSPORT_SD_JWT_VC_CREDENTIAL_CONFIGURATION_ID, CHIO_PASSPORT_SD_JWT_VC_FORMAT,
    OID4VCI_PRE_AUTHORIZED_GRANT_TYPE,
};

/// The loader refusal for an issuer whose authority is SQLite custody.
const SQLITE_RAW_KEY_UNAVAILABLE: &str =
    "SQLite authority custody does not export a raw signing key";

/// The enrolled generation-1 Capability head of the issuer authority.
const HEAD_SEED: u8 = 0x62;
/// A second enrolled Capability key the chain pins.
const SUCCESSOR_SEED: u8 = 0x63;
/// A Capability key the enrollment does not pin.
const UNENROLLED_SEED: u8 = 0x64;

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
    admitted: PublicKey,
}

impl IssuerFixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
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
        let chain =
            TestAuthorityChain::new("issuer-binding", &[HEAD_SEED, SUCCESSOR_SEED], at, None)?;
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
        // Neither issuer loader exports a raw key from SQLite custody.
        for refused in [
            resolve_oid4vp_verifier_signing_key(&state.config).map(|_| ()),
            crate::trust_control::config_and_public::resolve_public_registry_signing_key(
                &state.config,
                &state.finding_challenge_clock,
            )
            .map(|_| ()),
        ] {
            let error = refused
                .err()
                .ok_or("SQLite custody exported a raw signing key")?;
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
            "SQLite custody of admitted head {} exported a raw signer; issuer returned {}: {}",
            self.admitted.to_text(),
            status,
            String::from_utf8_lossy(&body)
        );
        let value: serde_json::Value = serde_json::from_slice(&body)?;
        // The loader's CliError reaches the body through its registry display.
        let refusal = CliError::cli_other_error(SQLITE_RAW_KEY_UNAVAILABLE).to_string();
        assert_eq!(value, serde_json::json!({ "error": refusal }));
        assert_eq!(std::fs::read(&self.offers)?, before);
        Ok(())
    }
}

#[tokio::test]
async fn an_unenrolled_signer_cannot_issue() -> TestResult {
    use chio_store_sqlite::authority::{
        AuthorityHeadSource, AuthorityPublication, AuthoritySignerSource, AuthoritySigningLease,
        SqliteCapabilityAuthority,
    };
    let fixture = IssuerFixture::new()?;
    let host = fixture
        .state
        .config
        .sqlite_authority
        .as_ref()
        .ok_or("missing SQLite authority host")?;
    // Offline recovery cannot move the admitted head to another key.
    assert!(matches!(
        host.open_existing()?.recover_authority(),
        Err(chio_kernel::AuthorityStoreError::Fence(message))
            if message == "authority recovery is disabled"
    ));
    // A signer source whose backend is a key the enrollment does not pin is
    // refused before any signing lease exists.
    let enrollment = fixture.chain.enrollment();
    let publication = AuthorityPublication::new(
        &enrollment,
        fixture.admitted.id(),
        std::num::NonZeroU64::MIN,
    )?;
    let unenrolled = crate::issuance::test_authority_head::TestAuthorityHead::new(
        publication,
        Some(Arc::new(crate::test_keys::keypair(UNENROLLED_SEED))),
        false,
    );
    assert!(matches!(
        AuthoritySigningLease::acquire(unenrolled.observe_head()?, unenrolled.as_ref()),
        Err(chio_kernel::AuthorityStoreError::Fence(message))
            if message == "authority signing backend unavailable"
    ));
    assert_eq!(
        unenrolled
            .counts
            .signer_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    // The issuing catalog refuses to open under that signer source, so no
    // issuance can sign with the unenrolled key.
    let signers: Arc<dyn AuthoritySignerSource> = unenrolled.clone();
    assert!(matches!(
        SqliteCapabilityAuthority::open_issuer(
            host.path(),
            host.clock(),
            host.policy(),
            enrollment,
            signers,
        ),
        Err(chio_kernel::AuthorityStoreError::Fence(message))
            if message == "authority signing backend unavailable"
    ));
    let status =
        crate::trust_control::report_validation::load_authority_status_for_state(&fixture.state)
            .map_err(|response| format!("admitted read refused: {}", response.status()))?;
    assert_eq!(status.trusted_public_keys, vec![fixture.admitted.to_text()]);
    Ok(())
}

#[tokio::test]
async fn current_custodian_portable_credential_is_refused_until_cr1() -> TestResult {
    let fixture = IssuerFixture::new()?;
    let before = std::fs::read(&fixture.offers)?;
    // SQLite custody exports no raw signer, so offer creation, code
    // redemption and credential issuance all refuse without persisting.
    fixture
        .assert_refused(fixture.create().await, &before)
        .await?;
    fixture
        .assert_refused(fixture.token().await, &before)
        .await?;
    fixture
        .assert_refused(fixture.credential().await, &before)
        .await
}

#[tokio::test]
async fn portable_credential_refuses_before_provisional_construction_without_consuming_entitlement(
) -> TestResult {
    let fixture = IssuerFixture::new()?;
    let original = std::fs::read(&fixture.offers)?;
    let constructed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = Arc::clone(&constructed);
    let _observation = crate::trust_control::passport_handlers::observe_provisional_issuer_once(
        &fixture.offers,
        move |_| {
            observed.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        },
    )?;
    let response = tokio::time::timeout(Duration::from_secs(35), fixture.credential()).await?;
    fixture.assert_refused(response, &original).await?;
    assert!(
        !constructed.load(std::sync::atomic::Ordering::SeqCst),
        "a provisional credential was constructed without a raw signer"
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
