//! Offer creation, pre-authorized code redemption and credential redemption
//! each read the whole offers file, change it and write it back. One that
//! starts while another sits between its read and its write must read what
//! that write left, so a code or access token is consumed once and no change
//! is lost.
//!
//! Until CR-1 SQLite custody exports no raw signing key, so on these
//! fixtures every redemption and offer creation refuses once it has read the
//! offers file. The lock, admission and no-change properties before that
//! refusal run un-ignored; the outcomes that need a successful issuance run
//! in the `_route_success` tests behind the CR-1 gate.

use super::*;
use crate::passport_verifier::{
    PassportIssuanceOfferRecord, PassportIssuanceOfferRegistry, PassportIssuanceOfferState,
    RegistryUpdateError,
};

#[path = "enterprise_provider_races.rs"]
mod enterprise_provider_races;

const HANG_GUARD: Duration = Duration::from_secs(30);
const PAUSE_BOUND: Duration = HANG_GUARD;
use crate::passport_verifier::test_fixtures::fixture_issuer_keys;
use crate::signed_input::read_pause::ReadPause;
use chio_credentials::{
    CHIO_PASSPORT_OID4VCI_CREDENTIAL_CONFIGURATION_ID, CHIO_PASSPORT_OID4VCI_FORMAT,
};
use futures_util::FutureExt;
use std::future::Future;

/// A redemption held inside its offers file transaction. It holds its lane
/// permit and the file's writer lock and waits on its read of the file,
/// before any issuer metadata or signing key lookup, so the hold is reached
/// on SQLite custody before CR-1 too.
struct PausedRedemption {
    pause: ReadPause,
    redemption: tokio::task::JoinHandle<Response>,
}

impl PausedRedemption {
    /// Spawns `redemption` and returns once it has locked `offers` and waits
    /// on its read.
    async fn start(
        offers: &Path,
        redemption: impl Future<Output = Response> + Send + 'static,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (pause, mut opened) = ReadPause::install(offers, PAUSE_BOUND)?;
        let redemption = tokio::spawn(redemption);
        tokio::time::timeout(HANG_GUARD, opened.recv())
            .await?
            .ok_or("the redemption ended before it read the offers file")?;
        Ok(Self { pause, redemption })
    }

    /// Lets the redemption read the offers file and returns its response.
    async fn finish(self) -> Result<Response, Box<dyn std::error::Error>> {
        self.pause.release();
        Ok(tokio::time::timeout(HANG_GUARD, self.redemption).await??)
    }

    /// Drops the request's async handler while its blocking transaction stays
    /// held, and returns the pause that still holds it.
    async fn cancel(self) -> Result<ReadPause, Box<dyn std::error::Error>> {
        self.redemption.abort();
        let cancelled = tokio::time::timeout(HANG_GUARD, self.redemption)
            .await?
            .err()
            .ok_or("the aborted request still answered")?;
        if !cancelled.is_cancelled() {
            return Err(format!("the aborted request failed instead: {cancelled}").into());
        }
        Ok(self.pause)
    }
}

/// The exact refusal of every redemption and offer creation that needs the
/// issuer signing key on SQLite custody until CR-1.
fn raw_key_refusal() -> serde_json::Value {
    serde_json::json!({
        "error": CliError::cli_other_error(SQLITE_RAW_KEY_UNAVAILABLE.to_string()).to_string()
    })
}

/// Accepts a route's answer as issued or as exactly the CR-1 refusal, and
/// returns the issued body.
async fn issued_or_raw_key_refused(
    response: Response,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let (status, text) = status_and_text(response).await?;
    if status == StatusCode::OK {
        return Ok(Some(text));
    }
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text)?,
        raw_key_refusal()
    );
    Ok(None)
}

/// Accepts a refusal as `status` with `error` once the issuer key is
/// reachable, or as exactly the CR-1 refusal before that.
async fn refused_or_raw_key_refused(
    response: Response,
    status: StatusCode,
    error: &str,
) -> TestResult {
    let (actual, text) = status_and_text(response).await?;
    let body = serde_json::from_str::<serde_json::Value>(&text)?;
    if actual == StatusCode::CONFLICT && body == raw_key_refusal() {
        return Ok(());
    }
    assert_eq!(actual, status, "{text}");
    assert_eq!(body, serde_json::json!({ "error": error }));
    Ok(())
}

fn assert_registry_busy(path: &Path) {
    assert!(matches!(
        crate::signed_input::lock_registry(path),
        Err(RegistryUpdateError::Busy)
    ));
}

async fn assert_error(response: Response, status: StatusCode, error: &str) -> TestResult {
    let (actual_status, text) = status_and_text(response).await?;
    assert_eq!(actual_status, status, "{text}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text)?,
        serde_json::json!({"error": error})
    );
    Ok(())
}

async fn assert_busy(response: Response) -> TestResult {
    assert_error(
        response,
        StatusCode::SERVICE_UNAVAILABLE,
        &CliError::from(RegistryUpdateError::Busy).to_string(),
    )
    .await
}

/// Offers issued by the provisioned authority, written as the service's
/// offers file.
struct OffersFile {
    path: PathBuf,
    metadata: Oid4vciCredentialIssuerMetadata,
    registry: PassportIssuanceOfferRegistry,
    issued_at: u64,
}

impl OffersFile {
    fn new(fixture: &PublicAuthorityFixture) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            path: fixture
                .state
                .config
                .passport_issuance_offers_file
                .clone()
                .ok_or("offers file not configured")?,
            // The provisioned authority's own key, named outright: SQLite
            // custody exports no raw signing key to any loader until CR-1.
            metadata: crate::trust_control::config_and_public::passport_credential_issuer_with(
                &fixture.state.config,
                |_| Ok(crate::test_keys::keypair(AUTHORITY_SEED)),
            )?,
            registry: PassportIssuanceOfferRegistry::default(),
            issued_at: chio_test_support::clock::unix_seconds(),
        })
    }

    /// Issues one offer and returns it with the wallet's request to redeem
    /// its pre-authorized code.
    fn offer(
        &mut self,
    ) -> Result<(PassportIssuanceOfferRecord, Oid4vciTokenRequest), Box<dyn std::error::Error>>
    {
        let record = self.registry.issue_offer(
            &self.metadata,
            issuable_passport(self.issued_at)?,
            None,
            3_600,
            self.issued_at,
            &fixture_issuer_keys(),
        )?;
        let request = Oid4vciTokenRequest {
            grant_type: chio_credentials::OID4VCI_PRE_AUTHORIZED_GRANT_TYPE.to_string(),
            pre_authorized_code: record.offer.pre_authorized_code()?.to_string(),
        };
        Ok((record, request))
    }

    /// Redeems a code in place and returns its access token.
    fn redeem(
        &mut self,
        request: &Oid4vciTokenRequest,
    ) -> Result<String, Box<dyn std::error::Error>> {
        Ok(self
            .registry
            .redeem_pre_authorized_code(
                &self.metadata,
                request,
                self.issued_at,
                300,
                &fixture_issuer_keys(),
            )?
            .access_token)
    }

    fn write(&self) -> TestResult {
        std::fs::write(&self.path, canonical_json_bytes(&self.registry)?)?;
        Ok(())
    }
}

fn credential_request(record: &PassportIssuanceOfferRecord) -> Oid4vciCredentialRequest {
    Oid4vciCredentialRequest {
        credential_configuration_id: Some(
            CHIO_PASSPORT_OID4VCI_CREDENTIAL_CONFIGURATION_ID.to_string(),
        ),
        format: Some(CHIO_PASSPORT_OID4VCI_FORMAT.to_string()),
        subject: record.offer.chio_offer_context.as_ref().map_or_else(
            || record.passport.subject.clone(),
            |context| context.subject.clone(),
        ),
    }
}

fn bearer(token: &str) -> Result<HeaderMap, Box<dyn std::error::Error>> {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}"))?,
    );
    Ok(headers)
}

fn redeem_credential(
    state: &TrustServiceState,
    access_token: &str,
    record: &PassportIssuanceOfferRecord,
) -> Result<impl Future<Output = Response>, Box<dyn std::error::Error>> {
    Ok(handle_redeem_passport_issuance_credential(
        State(state.clone()),
        bearer(access_token)?,
        Json(credential_request(record)),
    ))
}

async fn status_and_text(
    response: Response,
) -> Result<(StatusCode, String), Box<dyn std::error::Error>> {
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn persisted_offers(
    path: &Path,
) -> Result<PassportIssuanceOfferRegistry, Box<dyn std::error::Error>> {
    Ok(PassportIssuanceOfferRegistry::load(path)?)
}

fn redeem_code(
    state: &TrustServiceState,
    request: &Oid4vciTokenRequest,
) -> impl Future<Output = Response> {
    handle_redeem_passport_issuance_token(State(state.clone()), Json(request.clone()))
}

#[tokio::test(flavor = "current_thread")]
async fn one_pre_authorized_code_redeemed_during_a_paused_redemption_is_refused_busy() -> TestResult
{
    let (fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (_, request) = offers.offer()?;
    offers.write()?;
    let before = std::fs::read(&offers.path)?;

    let paused =
        PausedRedemption::start(&offers.path, redeem_code(&fixture.state, &request)).await?;
    assert_registry_busy(&offers.path);
    assert_busy(redeem_code(&fixture.state, &request).await).await?;
    assert_eq!(std::fs::read(&offers.path)?, before);
    if issued_or_raw_key_refused(paused.finish().await?)
        .await?
        .is_none()
    {
        // A refused redemption consumes nothing: the code is still unredeemed.
        assert_eq!(std::fs::read(&offers.path)?, before);
        assert_eq!(
            issued_or_raw_key_refused(redeem_code(&fixture.state, &request).await).await?,
            None
        );
        assert_eq!(std::fs::read(&offers.path)?, before);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "cr-1: SQLite custody exports no raw signing key"]
async fn one_pre_authorized_code_redeemed_during_a_paused_redemption_issues_one_credential_route_success(
) -> TestResult {
    let (fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (record, request) = offers.offer()?;
    offers.write()?;

    let paused =
        PausedRedemption::start(&offers.path, redeem_code(&fixture.state, &request)).await?;
    // The concurrent redemption's busy refusal is asserted un-ignored.
    let _concurrent = redeem_code(&fixture.state, &request).await;
    let token = issued_token(paused.finish().await?).await?;
    let persisted = persisted_offers(&offers.path)?;
    let winner = persisted
        .offers
        .get(&record.offer_id)
        .ok_or("winner disappeared")?;
    assert_eq!(winner.state, PassportIssuanceOfferState::TokenIssued);
    assert_eq!(
        winner.access_token.as_deref(),
        Some(token.access_token.as_str())
    );
    assert_error(
        redeem_code(&fixture.state, &request).await,
        StatusCode::BAD_REQUEST,
        &CliError::cli_other_error("pre-authorized code has already been redeemed").to_string(),
    )
    .await?;
    let response = redeem_credential(&fixture.state, &token.access_token, &record)?.await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!persisted_offers(&offers.path)?
        .offers
        .contains_key(&record.offer_id));
    assert_error(
        redeem_credential(&fixture.state, &token.access_token, &record)?.await,
        StatusCode::UNAUTHORIZED,
        &CliError::cli_other_error("access token is not present in the issuance registry")
            .to_string(),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn a_credential_redeemed_during_a_paused_code_redemption_is_refused_busy() -> TestResult {
    let (fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (entitled, entitled_code) = offers.offer()?;
    let access_token = offers.redeem(&entitled_code)?;
    let (_, waiting_code) = offers.offer()?;
    offers.write()?;
    let before = std::fs::read(&offers.path)?;

    let paused =
        PausedRedemption::start(&offers.path, redeem_code(&fixture.state, &waiting_code)).await?;
    assert_registry_busy(&offers.path);
    assert_busy(redeem_credential(&fixture.state, &access_token, &entitled)?.await).await?;
    assert_eq!(std::fs::read(&offers.path)?, before);
    if issued_or_raw_key_refused(paused.finish().await?)
        .await?
        .is_none()
    {
        assert_eq!(std::fs::read(&offers.path)?, before);
    }
    let credential = redeem_credential(&fixture.state, &access_token, &entitled)?.await;
    if issued_or_raw_key_refused(credential).await?.is_none() {
        // A refused credential redemption keeps its entitlement.
        let persisted = persisted_offers(&offers.path)?;
        let entitled = persisted
            .offers
            .get(&entitled.offer_id)
            .ok_or("a refused credential redemption dropped its offer")?;
        assert_eq!(entitled.state, PassportIssuanceOfferState::TokenIssued);
        assert_eq!(
            entitled.access_token.as_deref(),
            Some(access_token.as_str())
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "cr-1: SQLite custody exports no raw signing key"]
async fn a_credential_redeemed_during_a_paused_code_redemption_is_issued_once_route_success(
) -> TestResult {
    let (fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (entitled, entitled_code) = offers.offer()?;
    let access_token = offers.redeem(&entitled_code)?;
    let (waiting, waiting_code) = offers.offer()?;
    offers.write()?;

    let paused =
        PausedRedemption::start(&offers.path, redeem_code(&fixture.state, &waiting_code)).await?;
    // The concurrent redemption's busy refusal is asserted un-ignored.
    let _concurrent = redeem_credential(&fixture.state, &access_token, &entitled)?.await;
    let token = issued_token(paused.finish().await?).await?;
    let credential = redeem_credential(&fixture.state, &access_token, &entitled)?.await;
    let (status, body) = status_and_text(credential).await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_error(
        redeem_credential(&fixture.state, &access_token, &entitled)?.await,
        StatusCode::UNAUTHORIZED,
        &CliError::cli_other_error("access token is not present in the issuance registry")
            .to_string(),
    )
    .await?;
    let persisted = persisted_offers(&offers.path)?;
    assert!(!persisted.offers.contains_key(&entitled.offer_id));
    let waiting = persisted
        .offers
        .get(&waiting.offer_id)
        .ok_or("the redeemed offer is missing from the offers file")?;
    assert_eq!(waiting.state, PassportIssuanceOfferState::TokenIssued);
    assert_eq!(
        waiting.access_token.as_deref(),
        Some(token.access_token.as_str())
    );
    Ok(())
}

fn create_offer(
    state: &TrustServiceState,
    issued_at: u64,
) -> Result<impl Future<Output = Response>, Box<dyn std::error::Error>> {
    Ok(handle_create_passport_issuance_offer(
        State(state.clone()),
        bearer("service-secret")?,
        Json(CreatePassportIssuanceOfferRequest {
            passport: issuable_passport(issued_at)?,
            ttl_seconds: 3_600,
            credential_configuration_id: None,
        }),
    ))
}

#[tokio::test(flavor = "current_thread")]
async fn an_offer_created_during_a_paused_code_redemption_is_refused_busy() -> TestResult {
    let (fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (_, waiting_code) = offers.offer()?;
    offers.write()?;
    let before = std::fs::read(&offers.path)?;

    let paused =
        PausedRedemption::start(&offers.path, redeem_code(&fixture.state, &waiting_code)).await?;
    let created = create_offer(&fixture.state, offers.issued_at)?;
    assert_registry_busy(&offers.path);
    assert_busy(created.await).await?;
    assert_eq!(std::fs::read(&offers.path)?, before);
    if issued_or_raw_key_refused(paused.finish().await?)
        .await?
        .is_none()
    {
        assert_eq!(std::fs::read(&offers.path)?, before);
    }
    let created = create_offer(&fixture.state, offers.issued_at)?.await;
    if issued_or_raw_key_refused(created).await?.is_none() {
        // A refused offer creation writes nothing.
        assert_eq!(
            persisted_offers(&offers.path)?.offers.len(),
            1,
            "a refused offer creation changed the offers file"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "cr-1: SQLite custody exports no raw signing key"]
async fn an_offer_created_during_a_paused_code_redemption_is_kept_route_success() -> TestResult {
    let (fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (waiting, waiting_code) = offers.offer()?;
    offers.write()?;

    let paused =
        PausedRedemption::start(&offers.path, redeem_code(&fixture.state, &waiting_code)).await?;
    // The concurrent creation's busy refusal is asserted un-ignored.
    let _concurrent = create_offer(&fixture.state, offers.issued_at)?.await;
    let token = issued_token(paused.finish().await?).await?;
    let created = create_offer(&fixture.state, offers.issued_at)?.await;
    let (status, body) = status_and_text(created).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let created: PassportIssuanceOfferRecord = serde_json::from_str(&body)?;

    let persisted = persisted_offers(&offers.path)?;
    assert!(
        persisted.offers.contains_key(&created.offer_id),
        "the offer created while a code redemption was in flight was lost"
    );
    let waiting = persisted
        .offers
        .get(&waiting.offer_id)
        .ok_or("the redeemed offer is missing from the offers file")?;
    assert_eq!(waiting.state, PassportIssuanceOfferState::TokenIssued);
    assert_eq!(
        waiting.access_token.as_deref(),
        Some(token.access_token.as_str())
    );
    Ok(())
}

async fn issued_token(
    response: Response,
) -> Result<chio_credentials::Oid4vciTokenResponse, Box<dyn std::error::Error>> {
    let (status, body) = status_and_text(response).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(serde_json::from_str(&body)?)
}

/// The pinned Subject signer of every registry policy in these tests.
fn policy_pins() -> std::sync::Arc<chio_core::crypto::DisjointRoleKeys> {
    std::sync::Arc::new(crate::test_keys::pins(&[(
        chio_core::crypto::AuthorityRole::Subject,
        41,
    )]))
}

fn policy(policy_id: &str) -> Result<SignedPassportVerifierPolicy, Box<dyn std::error::Error>> {
    let now = chio_test_support::clock::unix_seconds();
    Ok(chio_credentials::create_signed_passport_verifier_policy(
        &crate::test_keys::role_signer(41, chio_core::crypto::AuthorityRole::Subject),
        policy_id,
        "verifier",
        now,
        now + 3_600,
        chio_credentials::PassportVerifierPolicy::default(),
    )?)
}

#[tokio::test(flavor = "current_thread")]
async fn an_unrelated_policy_upsert_cannot_restore_a_deleted_policy() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    let removed = policy("removed")?;
    let added = policy("unrelated")?;
    let mut initial = VerifierPolicyRegistry::default();
    initial.upsert(removed, policy_pins().as_ref())?;
    let bytes = canonical_json_bytes(&initial)?;
    let mut state = metrics_state("service-secret");
    state.config.verifier_policies_file = Some(path.clone());
    state.trusted_passport_verifier_policy_keys = Some(policy_pins());
    std::fs::write(&path, &bytes)?;
    let (pause, mut opened) =
        crate::signed_input::read_pause::ReadPause::install(&path, HANG_GUARD)?;
    let upsert = tokio::task::spawn_blocking({
        let state = state.clone();
        let added = added.clone();
        let runtime = tokio::runtime::Handle::current();
        move || {
            runtime.block_on(handle_upsert_verifier_policy(
                State(state),
                AxumPath("unrelated".to_string()),
                bearer("service-secret").test_unwrap(),
                Json(added),
            ))
        }
    });
    tokio::time::timeout(HANG_GUARD, opened.recv())
        .await?
        .ok_or("registry read did not enter pause")?;
    let deletion = handle_delete_verifier_policy(
        State(state.clone()),
        AxumPath("removed".to_string()),
        bearer("service-secret")?,
    )
    .await;
    assert_registry_busy(&path);
    assert_busy(deletion).await?;
    assert_eq!(std::fs::read(&path)?, bytes);
    pause.release();
    let response = tokio::time::timeout(HANG_GUARD, upsert).await??;
    assert_eq!(response.status(), StatusCode::OK);
    let response = handle_delete_verifier_policy(
        State(state),
        AxumPath("removed".to_string()),
        bearer("service-secret")?,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let reopened = VerifierPolicyRegistry::load(&path)?;
    assert!(
        reopened.get("removed").is_none(),
        "an unrelated update restored a committed policy deletion"
    );
    assert_eq!(reopened.get("unrelated"), Some(&added));
    Ok(())
}

#[tokio::test]
async fn invalid_entitlement_preserves_401_body_and_reads_before_creating_a_signer() -> TestResult {
    let (mut fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (record, _) = offers.offer()?;
    offers.write()?;
    let missing_seed = fixture.directory.path().join("not-created.seed");
    fixture.state.config.authority_db_path = None;
    fixture.state.config.authority_seed_path = Some(missing_seed.clone());
    let before = std::fs::read(&offers.path)?;
    let response = redeem_credential(&fixture.state, "not-entitled", &record)?.await;
    let (status, text) = status_and_text(response).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let expected = offers
        .registry
        .validate_credential_entitlement(ADVERTISE_URL, "not-entitled", offers.issued_at)
        .err()
        .ok_or("fixture token unexpectedly entitled")?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text)?,
        serde_json::json!({"error": expected.to_string()})
    );
    assert!(
        !missing_seed.exists(),
        "an unentitled request created signing material"
    );
    assert_eq!(std::fs::read(&offers.path)?, before);
    Ok(())
}

#[tokio::test]
async fn invalid_policy_preserves_the_original_400_body_and_leaves_bytes_unchanged() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    let mut state = metrics_state("service-secret");
    state.config.verifier_policies_file = Some(path.clone());
    state.trusted_passport_verifier_policy_keys = Some(policy_pins());
    let mut registry = VerifierPolicyRegistry::default();
    registry.upsert(policy("kept")?, policy_pins().as_ref())?;
    std::fs::write(&path, canonical_json_bytes(&registry)?)?;
    let before = std::fs::read(&path)?;
    let mut document = policy("invalid")?;
    document.body.verifier = "substituted-verifier".to_string();
    let expected = crate::passport_verifier::verify_trusted_passport_verifier_policy(
        &document,
        policy_pins().as_ref(),
    )
    .err()
    .ok_or("tampered policy was valid")?;
    let response = handle_upsert_verifier_policy(
        State(state.clone()),
        AxumPath("invalid".to_string()),
        bearer("service-secret")?,
        Json(document),
    )
    .await;
    let (status, text) = status_and_text(response).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text)?,
        serde_json::json!({"error": expected.to_string()})
    );
    assert_eq!(std::fs::read(&path)?, before);
    let response = handle_upsert_verifier_policy(
        State(state),
        AxumPath("next".to_string()),
        bearer("service-secret")?,
        Json(policy("next")?),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(VerifierPolicyRegistry::load(&path)?.get("next").is_some());
    Ok(())
}

/// Unrelated operator writes retain admission while two public token
/// operations hold the service's public issuance budget.
#[tokio::test(flavor = "current_thread")]
async fn public_token_work_cannot_starve_unrelated_operator_mutation() -> TestResult {
    let (first, _first_db) = PublicAuthorityFixture::provisioned()?;
    let (mut second, _second_db) = PublicAuthorityFixture::provisioned()?;
    // These two independently configured files share one service's public
    // budget; an operator clone shares only its own separate budget.
    second.state.public_passport_issuance_lane = first.state.public_passport_issuance_lane.clone();
    let mut first_offers = OffersFile::new(&first)?;
    let (_, first_code) = first_offers.offer()?;
    first_offers.write()?;
    let mut second_offers = OffersFile::new(&second)?;
    let (_, second_code) = second_offers.offer()?;
    second_offers.write()?;
    let first_paused =
        PausedRedemption::start(&first_offers.path, redeem_code(&first.state, &first_code)).await?;
    let second_paused = PausedRedemption::start(
        &second_offers.path,
        redeem_code(&second.state, &second_code),
    )
    .await?;
    assert_eq!(
        first
            .state
            .public_passport_issuance_lane
            .available_permits(),
        0
    );
    assert_eq!(
        first.state.operator_registry_write_lane.available_permits(),
        2
    );
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("operator-policies.json");
    let mut operator = first.state.clone();
    operator.config.verifier_policies_file = Some(path.clone());
    operator.trusted_passport_verifier_policy_keys = Some(policy_pins());
    let document = policy("operator")?;
    let response = handle_upsert_verifier_policy(
        State(operator.clone()),
        AxumPath("operator".to_string()),
        bearer("service-secret")?,
        Json(document.clone()),
    )
    .await;
    let (status, text) = status_and_text(response).await?;
    let statuses = directory.path().join("operator-passport-statuses.json");
    let passport = issuable_passport(first_offers.issued_at)?;
    let record = PassportStatusRegistry::update(&statuses, |registry| {
        registry.publish(
            &passport,
            first_offers.issued_at,
            Default::default(),
            &fixture_issuer_keys(),
        )
    })?;
    operator.config.passport_statuses_file = Some(statuses.clone());
    let revoked = handle_revoke_passport_status(
        State(operator),
        AxumPath(record.passport_id.clone()),
        bearer("service-secret")?,
        Json(PassportStatusRevocationRequest {
            reason: Some("compromised".to_string()),
            revoked_at: Some(first_offers.issued_at),
        }),
    )
    .await;
    let (revocation_status, revocation_text) = status_and_text(revoked).await?;
    issued_or_raw_key_refused(first_paused.finish().await?).await?;
    issued_or_raw_key_refused(second_paused.finish().await?).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "public token work denied an unrelated operator mutation: {text}"
    );
    assert_eq!(revocation_status, StatusCode::OK, "{revocation_text}");
    assert_eq!(
        PassportStatusRegistry::load(&statuses)?
            .get(&record.passport_id)
            .map(|record| record.status),
        Some(chio_credentials::PassportLifecycleState::Revoked)
    );
    assert_eq!(
        VerifierPolicyRegistry::load(&path)?.get("operator"),
        Some(&document)
    );
    Ok(())
}

/// A service whose public issuance lane admits one request.
fn single_permit_fixture(
) -> Result<(PublicAuthorityFixture, PathBuf, BlockingLane), Box<dyn std::error::Error>> {
    let (mut fixture, authority_db) = PublicAuthorityFixture::provisioned()?;
    fixture.state.public_passport_issuance_lane = BlockingLane::new("public_passport_issuance", 1);
    let lane = fixture.state.public_passport_issuance_lane.clone();
    Ok((fixture, authority_db, lane))
}

/// Releases a cancelled request's held transaction and waits until it has
/// returned its permit and the offers file's writer lock.
async fn release_cancelled(pause: ReadPause, lane: &BlockingLane, offers: &Path) -> TestResult {
    pause.release();
    tokio::time::timeout(HANG_GUARD, lane.wait_for_free_permit()).await?;
    drop(crate::signed_input::lock_registry(offers).map_err(CliError::from)?);
    Ok(())
}

/// Dropping the async handler cannot drop the blocking transaction's lock or
/// admission. The pause is inside the real fresh mutation transaction.
#[tokio::test(flavor = "current_thread")]
async fn cancelled_token_redemption_keeps_its_permit() -> TestResult {
    let (fixture, _authority_db, lane) = single_permit_fixture()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (_, request) = offers.offer()?;
    offers.write()?;
    let before = std::fs::read(&offers.path)?;
    let paused =
        PausedRedemption::start(&offers.path, redeem_code(&fixture.state, &request)).await?;
    assert_registry_busy(&offers.path);
    assert_eq!(std::fs::read(&offers.path)?, before);
    let pause = paused.cancel().await?;
    assert_eq!(lane.available_permits(), 0);
    assert_registry_busy(&offers.path);
    let refused = redeem_code(&fixture.state, &request)
        .now_or_never()
        .ok_or("saturated token request queued")?;
    assert_error(
        refused,
        StatusCode::SERVICE_UNAVAILABLE,
        "registry writes are at capacity; nothing was changed, retry",
    )
    .await?;
    // Malformed unauthenticated input retains its historical 400 even while
    // the public lane and this file's lock are occupied.
    let malformed = Oid4vciTokenRequest {
        grant_type: request.grant_type.clone(),
        pre_authorized_code: String::new(),
    };
    let expected =
        CliError::from(malformed.validate().err().ok_or("empty code was valid")?).to_string();
    assert_error(
        redeem_code(&fixture.state, &malformed).await,
        StatusCode::BAD_REQUEST,
        &expected,
    )
    .await?;
    assert_eq!(std::fs::read(&offers.path)?, before);

    release_cancelled(pause, &lane, &offers.path).await?;
    assert_eq!(lane.available_permits(), 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "cr-1: SQLite custody exports no raw signing key"]
async fn cancelled_token_redemption_keeps_its_permit_and_still_consumes_the_code_route_success(
) -> TestResult {
    let (fixture, _authority_db, lane) = single_permit_fixture()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (record, request) = offers.offer()?;
    offers.write()?;
    let paused =
        PausedRedemption::start(&offers.path, redeem_code(&fixture.state, &request)).await?;
    let pause = paused.cancel().await?;
    release_cancelled(pause, &lane, &offers.path).await?;

    let reopened = persisted_offers(&offers.path)?;
    let consumed = reopened
        .offers
        .get(&record.offer_id)
        .ok_or("consumed code was lost")?;
    assert_eq!(consumed.state, PassportIssuanceOfferState::TokenIssued);
    let token = consumed
        .access_token
        .as_deref()
        .ok_or("cancelled redemption did not persist its token")?;
    assert_error(
        redeem_code(&fixture.state, &request).await,
        StatusCode::BAD_REQUEST,
        &CliError::cli_other_error("pre-authorized code has already been redeemed").to_string(),
    )
    .await?;
    let credential = redeem_credential(&fixture.state, token, &record)?.await;
    assert_eq!(credential.status(), StatusCode::OK);
    assert!(!persisted_offers(&offers.path)?
        .offers
        .contains_key(&record.offer_id));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_credential_redemption_keeps_its_permit() -> TestResult {
    let (fixture, _authority_db, lane) = single_permit_fixture()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (record, code) = offers.offer()?;
    let token = offers.redeem(&code)?;
    offers.write()?;
    let before = std::fs::read(&offers.path)?;
    let paused = PausedRedemption::start(
        &offers.path,
        handle_redeem_passport_issuance_credential(
            State(fixture.state.clone()),
            bearer(&token)?,
            Json(credential_request(&record)),
        ),
    )
    .await?;
    assert_registry_busy(&offers.path);
    assert_eq!(std::fs::read(&offers.path)?, before);
    let pause = paused.cancel().await?;
    assert_eq!(lane.available_permits(), 0);
    assert_registry_busy(&offers.path);
    let refused = redeem_credential(&fixture.state, &token, &record)?
        .now_or_never()
        .ok_or("saturated credential request queued")?;
    assert_error(
        refused,
        StatusCode::SERVICE_UNAVAILABLE,
        "registry writes are at capacity; nothing was changed, retry",
    )
    .await?;
    assert_eq!(std::fs::read(&offers.path)?, before);

    release_cancelled(pause, &lane, &offers.path).await?;
    assert_eq!(lane.available_permits(), 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "cr-1: SQLite custody exports no raw signing key"]
async fn cancelled_credential_redemption_keeps_its_permit_and_still_consumes_the_token_route_success(
) -> TestResult {
    let (fixture, _authority_db, lane) = single_permit_fixture()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (record, code) = offers.offer()?;
    let token = offers.redeem(&code)?;
    let (next, next_code) = offers.offer()?;
    offers.write()?;
    let paused = PausedRedemption::start(
        &offers.path,
        handle_redeem_passport_issuance_credential(
            State(fixture.state.clone()),
            bearer(&token)?,
            Json(credential_request(&record)),
        ),
    )
    .await?;
    let pause = paused.cancel().await?;
    release_cancelled(pause, &lane, &offers.path).await?;

    assert!(!persisted_offers(&offers.path)?
        .offers
        .contains_key(&record.offer_id));
    assert_error(
        redeem_credential(&fixture.state, &token, &record)?.await,
        StatusCode::UNAUTHORIZED,
        &CliError::cli_other_error("access token is not present in the issuance registry")
            .to_string(),
    )
    .await?;
    let next_token = issued_token(redeem_code(&fixture.state, &next_code).await).await?;
    let reopened = persisted_offers(&offers.path)?;
    assert_eq!(
        reopened
            .offers
            .get(&next.offer_id)
            .and_then(|record| record.access_token.as_deref()),
        Some(next_token.access_token.as_str())
    );
    Ok(())
}

/// Publishes the offered passport as active and points the service at that
/// lifecycle registry, returning the registry path and the passport id.
fn publish_offered_passport(
    fixture: &mut PublicAuthorityFixture,
    offers: &OffersFile,
) -> Result<(PathBuf, String), Box<dyn std::error::Error>> {
    let statuses = fixture.directory.path().join("passport-statuses.json");
    let passport = issuable_passport(offers.issued_at)?;
    let record = PassportStatusRegistry::update(&statuses, |registry| {
        registry.publish(
            &passport,
            offers.issued_at,
            chio_credentials::PassportStatusDistribution {
                resolve_urls: vec![format!("{ADVERTISE_URL}/v1/passport/statuses/resolve")],
                cache_ttl_secs: Some(300),
            },
            &fixture_issuer_keys(),
        )
    })?;
    fixture.state.config.passport_statuses_file = Some(statuses.clone());
    Ok((statuses, record.passport_id))
}

fn assert_registry_active(statuses: &Path, passport_id: &str, at: u64) -> TestResult {
    assert_eq!(
        PassportStatusRegistry::load(statuses)?
            .resolve_at(passport_id, at)
            .state,
        chio_credentials::PassportLifecycleState::Active
    );
    Ok(())
}

/// The offered passport, published active in the lifecycle registry, which
/// the revocation oracle alone can revoke.
struct OracleRevocation {
    statuses: PathBuf,
    passport_id: String,
}

impl OracleRevocation {
    fn publish(
        fixture: &mut PublicAuthorityFixture,
        offers: &OffersFile,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (statuses, passport_id) = publish_offered_passport(fixture, offers)?;
        Ok(Self {
            statuses,
            passport_id,
        })
    }

    /// Revokes the passport in the oracle only; the registry still says active.
    fn revoke(&self, issued_at: u64) -> TestResult {
        chio_revocation_oracle::SqliteRevocationOracle::open(
            &crate::passport_revocation::passport_revocation_oracle_path(&self.statuses)?,
        )?
        .revoke(
            chio_revocation_oracle::passport_revocation_key(&self.passport_id),
            issued_at * 1_000,
        )?;
        assert_registry_active(&self.statuses, &self.passport_id, issued_at)
    }

    fn refusal(&self) -> String {
        CliError::policy_error(format!(
            "passport `{}` is revoked in the passport revocation oracle",
            self.passport_id
        ))
        .to_string()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_passport_revoked_only_in_the_oracle_is_refused_a_credential() -> TestResult {
    let (mut fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let passport = OracleRevocation::publish(&mut fixture, &offers)?;
    let (refused, refused_code) = offers.offer()?;
    let refused_token = offers.redeem(&refused_code)?;
    offers.write()?;
    passport.revoke(offers.issued_at)?;

    let before = std::fs::read(&offers.path)?;
    refused_or_raw_key_refused(
        redeem_credential(&fixture.state, &refused_token, &refused)?.await,
        StatusCode::BAD_REQUEST,
        &passport.refusal(),
    )
    .await?;
    assert_eq!(std::fs::read(&offers.path)?, before);
    assert_eq!(
        persisted_offers(&offers.path)?
            .offers
            .get(&refused.offer_id)
            .map(|record| record.state),
        Some(PassportIssuanceOfferState::TokenIssued)
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "cr-1: SQLite custody exports no raw signing key"]
async fn a_passport_revoked_only_in_the_oracle_is_refused_a_credential_route_success() -> TestResult
{
    let (mut fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let passport = OracleRevocation::publish(&mut fixture, &offers)?;
    let (issued, issued_code) = offers.offer()?;
    let issued_token = offers.redeem(&issued_code)?;
    let (refused, refused_code) = offers.offer()?;
    let refused_token = offers.redeem(&refused_code)?;
    offers.write()?;
    // The same passport is issued before the oracle revokes it.
    let (status, body) =
        status_and_text(redeem_credential(&fixture.state, &issued_token, &issued)?.await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    passport.revoke(offers.issued_at)?;
    assert_error(
        redeem_credential(&fixture.state, &refused_token, &refused)?.await,
        StatusCode::BAD_REQUEST,
        &passport.refusal(),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_passport_revocation_oracle_refuses_a_credential() -> TestResult {
    let (mut fixture, _authority_db) = PublicAuthorityFixture::provisioned()?;
    let mut offers = OffersFile::new(&fixture)?;
    let (statuses, passport_id) = publish_offered_passport(&mut fixture, &offers)?;
    let (record, code) = offers.offer()?;
    let token = offers.redeem(&code)?;
    offers.write()?;
    let oracle = crate::passport_revocation::passport_revocation_oracle_path(&statuses)?;
    std::fs::create_dir(&oracle)?;
    let unavailable = chio_revocation_oracle::SqliteRevocationOracle::open(&oracle)
        .err()
        .ok_or("a directory opened as the passport revocation oracle")?;

    let before = std::fs::read(&offers.path)?;
    refused_or_raw_key_refused(
        redeem_credential(&fixture.state, &token, &record)?.await,
        StatusCode::BAD_REQUEST,
        &CliError::policy_error(format!(
            "passport revocation oracle unavailable: {unavailable}"
        ))
        .to_string(),
    )
    .await?;
    assert_eq!(std::fs::read(&offers.path)?, before);
    assert_registry_active(&statuses, &passport_id, offers.issued_at)?;
    Ok(())
}
