use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::oid4vp_issuer_fetch_tests::{
    config_with, direct_post_form, portable_holder_keys, portable_response, register_request,
    response_parts, state_with, BASE_UNIX_SECS,
};
use super::*;

use axum::extract::{Form, State};
use axum::http::HeaderValue;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeySet, RoleSigner};
use chio_credentials::{
    build_agent_passport, create_passport_presentation_challenge_with_reference, credential_digest,
    issue_reputation_credential, passport_artifact_id, present_agent_passport,
    respond_to_passport_presentation_challenge, AgentPassport, AttestationWindow,
    ChioCredentialEvidence, PassportPresentationChallengeArgs, PassportPresentationOptions,
    PassportPresentationResponse, PassportVerifierPolicy,
};
use chio_revocation_oracle::{
    credential_revocation_key, passport_revocation_key, EpochRoot, RevocationKey, SignedEpochRoot,
    SqliteRevocationOracle,
};
use chio_security_types::clock::{Clock, ClockError, ClockReading, MonotonicInstant, UnixMillis};
use chio_test_support::prelude::*;

use crate::passport_revocation::passport_revocation_oracle_path;
use crate::passport_revocation_feed::{
    passport_revocation_leaves_page, sign_passport_revocation_root, PassportRevocationLeavesPage,
};
use crate::passport_revocation_mirror::{
    partner_revocation_mirror_path, PartnerRevocationError, PartnerRevocationMirror,
};
use crate::revocation_partner::{RevocationPartner, REVOCATION_PARTNER_REGISTRY_SCHEMA};

const ADVERTISE_URL: &str = "https://verifier.example";
const PARTNER: &str = "acme";
const OTHER_PARTNER: &str = "globex";
const OTHER_ISSUER: &str = "https://trust.globex.example";
const NOW_MS: u64 = BASE_UNIX_SECS * 1_000;
const VALID_FROM: u64 = 1_700_000_000;
const VALID_UNTIL: u64 = 2_100_000_000;
const PRESENTED_AT: u64 = BASE_UNIX_SECS - 5;
const TTL_SECONDS: u64 = 60;

/// A clock the tests and the sync seam move by hand.
struct StepClock(AtomicU64);

impl StepClock {
    fn at(unix_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(unix_ms)))
    }

    fn set(&self, unix_ms: u64) {
        self.0.store(unix_ms, Ordering::SeqCst);
    }

    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }

    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl Clock for StepClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        Ok(ClockReading::new(
            UnixMillis::new(self.now_ms()),
            MonotonicInstant::from_nanos(0),
        ))
    }
}

/// A partner's published feed: its own lifecycle registry and oracle.
struct PartnerFeed {
    registry: std::path::PathBuf,
    oracle: SqliteRevocationOracle,
    authority: Keypair,
}

impl PartnerFeed {
    fn new(dir: &std::path::Path, name: &str, authority: Keypair) -> Self {
        let registry = dir.join(format!("{name}-passport-statuses.json"));
        let oracle =
            SqliteRevocationOracle::open(&passport_revocation_oracle_path(&registry).test_unwrap())
                .test_unwrap();
        Self {
            registry,
            oracle,
            authority,
        }
    }

    fn revoke(&self, key: RevocationKey, at_ms: u64) {
        self.oracle.revoke(key, at_ms).test_unwrap();
    }

    fn publish(&self, at_ms: u64) -> (SignedEpochRoot, PassportRevocationLeavesPage) {
        let signed = sign_passport_revocation_root(
            &self.oracle,
            &self.registry,
            self.authority.clone(),
            at_ms,
        )
        .test_unwrap();
        let page = passport_revocation_leaves_page(&self.oracle, &self.registry, 0).test_unwrap();
        (signed, page)
    }
}

/// A sync seam that moves the door's clock as a slow network would, then
/// applies whatever the partner has published, or fails like an unreachable
/// partner.
struct ScriptedSync {
    clock: Arc<StepClock>,
    advance_ms: u64,
    published: Mutex<BTreeMap<String, (SignedEpochRoot, PassportRevocationLeavesPage)>>,
    during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    calls: AtomicUsize,
}

impl ScriptedSync {
    fn new(clock: Arc<StepClock>, advance_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            clock,
            advance_ms,
            published: Mutex::new(BTreeMap::new()),
            during: Mutex::new(None),
            calls: AtomicUsize::new(0),
        })
    }

    /// Runs `event` inside the next sync, as a change that lands while the
    /// door waits on the network.
    fn during(&self, event: impl FnOnce() + Send + 'static) {
        *self.during.lock().test_unwrap() = Some(Box::new(event));
    }

    fn publish(&self, partner_id: &str, feed: (SignedEpochRoot, PassportRevocationLeavesPage)) {
        self.published
            .lock()
            .test_unwrap()
            .insert(partner_id.to_owned(), feed);
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl PartnerMirrorSync for ScriptedSync {
    fn sync(
        &self,
        mirror: Arc<PartnerRevocationMirror>,
        partner: &RevocationPartner,
        _clock: Arc<dyn Clock>,
    ) -> Result<EpochRoot, PartnerRevocationError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.clock.advance(self.advance_ms);
        if let Some(event) = self.during.lock().test_unwrap().take() {
            event();
        }
        let published = self
            .published
            .lock()
            .test_unwrap()
            .get(&partner.partner_id)
            .cloned();
        let Some((signed, page)) = published else {
            return Err(PartnerRevocationError::Fetch(
                partner.partner_id.clone(),
                "partner unreachable".to_owned(),
            ));
        };
        mirror.apply(partner, &signed, &page.leaves, self.clock.now_ms())
    }
}

/// A verifier whose first revocation partner is its own advertised issuer,
/// so every door can present a passport that partner signed.
struct Door {
    dir: tempfile::TempDir,
    config: TrustServiceConfig,
    clock: Arc<StepClock>,
    sync: Arc<ScriptedSync>,
    authority: Keypair,
    holder: Keypair,
    partners: Vec<serde_json::Value>,
    feed: PartnerFeed,
    /// Every key that issued a credential in one of this door's passports,
    /// pinned for Capability when the holder builds a presentation.
    credential_issuers: Mutex<Vec<PublicKey>>,
    /// Entries of the door's trusted-partner-issuer pin file.
    pinned_partners: Vec<serde_json::Value>,
    /// A Capability key the door's lineage retains only for verification,
    /// as after a rotation.
    retired: Keypair,
    /// The kernel the issuance source observes; dropping it withdraws the
    /// Capability lineage.
    kernel: Option<chio_kernel::ChioKernel>,
}

/// A test kernel whose Capability slot is `slot`, which trusts `external` as
/// a configured external Capability issuer when given, and retains `retired`
/// for verification only, as after a rotation.
fn lineage_kernel(
    slot: &Keypair,
    external: Option<&PublicKey>,
    retired: &PublicKey,
    clock: Arc<dyn Clock>,
) -> (chio_kernel::ChioKernel, Arc<chio_kernel::KernelAuthorities>) {
    let mut material = crate::kernel_builder::tests::inputs_with_capability(
        Keypair::from_seed(&[41; 32]),
        slot.clone(),
    )
    .test_unwrap();
    if let Some(external) = external {
        material.capability_issuers = KeySet::from_untrusted_keys([external.clone()]).test_unwrap();
    }
    material.verify_only_keys = BTreeMap::from([(
        AuthorityRole::Capability,
        KeySet::from_untrusted_keys([retired.clone()]).test_unwrap(),
    )]);
    let slots = Arc::clone(&material.authorities);
    let kernel = crate::build_kernel_with_clock(
        crate::kernel_builder::tests::policy_fixture(),
        material,
        clock,
    )
    .test_unwrap();
    (kernel, slots)
}

/// A verify-only issuance source: the kernel slot is the fixed test key, the
/// door authority `own` is a configured external issuer, and `retired` is
/// retained. Its signer selection always refuses.
fn issuance_lineage(
    own: &PublicKey,
    retired: &PublicKey,
    clock: Arc<dyn Clock>,
) -> (
    chio_kernel::ChioKernel,
    Arc<crate::issuance::CapabilityIssuanceSource>,
) {
    let (kernel, _) = lineage_kernel(&Keypair::from_seed(&[43; 32]), Some(own), retired, clock);
    let source = Arc::new(crate::issuance::CapabilityIssuanceSource::new(
        &kernel,
        || Err(chio_kernel::KernelError::UntrustedIssuer),
    ));
    (kernel, source)
}

impl Door {
    fn new(sync_advance_ms: u64) -> Self {
        let dir = tempfile::tempdir().test_unwrap();
        let mut config = config_with(
            ADVERTISE_URL,
            &dir.path().join("authority.seed"),
            &dir.path().join("verifier.sqlite3"),
        );
        let authority = resolve_oid4vp_verifier_signing_key(&config).test_unwrap();
        let registry = dir.path().join("revocation-partners.json");
        config.revocation_partners_file = Some(registry);
        let clock = StepClock::at(NOW_MS);
        let sync = ScriptedSync::new(Arc::clone(&clock), sync_advance_ms);
        let feed = PartnerFeed::new(dir.path(), PARTNER, authority.clone());
        let retired = Keypair::generate();
        let (kernel, source) = issuance_lineage(
            &authority.public_key(),
            &retired.public_key(),
            clock.clone(),
        );
        config.capability_issuance = Some(source);
        let mut door = Self {
            dir,
            config,
            clock,
            sync,
            authority: authority.clone(),
            holder: Keypair::generate(),
            partners: Vec::new(),
            feed,
            credential_issuers: Mutex::new(Vec::new()),
            pinned_partners: Vec::new(),
            retired,
            kernel: Some(kernel),
        };
        door.add_partner(
            PARTNER,
            ADVERTISE_URL,
            &authority,
            &[&authority],
            TTL_SECONDS,
        );
        door
    }

    /// Pins `issuers` for `partner_id` in the door's trusted-partner-issuer
    /// file, so the challenge doors accept credentials they issued.
    fn pin_partner_issuers(&mut self, partner_id: &str, issuers: &[&Keypair]) {
        self.pinned_partners.push(serde_json::json!({
            "partnerId": partner_id,
            "issuerPublicKeys": issuers
                .iter()
                .map(|key| key.public_key().to_text())
                .collect::<Vec<_>>(),
        }));
        let path = self.dir.path().join("trusted-partner-issuers.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({ "partners": self.pinned_partners }))
                .test_unwrap(),
        )
        .test_unwrap();
        self.config.trusted_partner_issuers_file = Some(path);
    }

    fn registry(&self) -> std::path::PathBuf {
        self.config.revocation_partners_file.clone().test_unwrap()
    }

    fn add_partner(
        &mut self,
        partner_id: &str,
        issuer: &str,
        authority: &Keypair,
        issuer_keys: &[&Keypair],
        ttl_seconds: u64,
    ) {
        self.partners.push(serde_json::json!({
            "partnerId": partner_id,
            "issuer": issuer,
            "authorityPublicKey": authority.public_key().to_text(),
            "issuerPublicKeys": issuer_keys
                .iter()
                .map(|key| key.public_key().id().to_hex())
                .collect::<Vec<_>>(),
            "revocationFreshnessTtlSeconds": ttl_seconds,
        }));
        let partners: serde_json::Map<String, serde_json::Value> = self
            .partners
            .iter()
            .map(|partner| {
                (
                    partner["partnerId"].as_str().test_unwrap().to_owned(),
                    partner.clone(),
                )
            })
            .collect();
        std::fs::write(
            self.registry(),
            serde_json::to_vec(&serde_json::json!({
                "schema": REVOCATION_PARTNER_REGISTRY_SCHEMA,
                "partners": partners,
            }))
            .test_unwrap(),
        )
        .test_unwrap();
    }

    fn partner(&self, partner_id: &str) -> RevocationPartner {
        let entry = self
            .partners
            .iter()
            .find(|partner| partner["partnerId"] == partner_id)
            .test_unwrap();
        serde_json::from_value(entry.clone()).test_unwrap()
    }

    /// Commits `feed` into the door's mirror of `partner_id` at `at_ms`.
    fn mirror(
        &self,
        partner_id: &str,
        feed: &(SignedEpochRoot, PassportRevocationLeavesPage),
        at_ms: u64,
    ) {
        PartnerRevocationMirror::open(
            &partner_revocation_mirror_path(&self.registry(), partner_id).test_unwrap(),
            partner_id,
        )
        .test_unwrap()
        .apply(&self.partner(partner_id), &feed.0, &feed.1.leaves, at_ms)
        .test_unwrap();
    }

    /// Replaces the verify-only issuance source with the real signing one:
    /// the door authority enrolled as the one-key head of a SQLite authority
    /// in the door's tempdir (no cluster), signing through the shared test
    /// head, over a kernel whose Capability slot is that key and which still
    /// retains the rotated key.
    fn enable_signing(&mut self) {
        use crate::issuance::test_authority_head::{single_key_enrollment, TestAuthorityHead};
        use crate::issuance::{CapabilityIssuanceSource, SqliteAuthorityHost};
        let (kernel, slots) = lineage_kernel(
            &self.authority,
            None,
            &self.retired.public_key(),
            self.clock.clone(),
        );
        let path = self.dir.path().join("authority.sqlite3");
        self.config.authority_db_path = Some(path.clone());
        let policy = self
            .config
            .authority_replication_clock_policy()
            .test_unwrap();
        let (enrollment, publication) = single_key_enrollment(
            "door-authority",
            &self.authority.public_key(),
            BASE_UNIX_SECS,
        )
        .test_unwrap();
        let owner =
            TestAuthorityHead::new(publication, Some(Arc::new(self.authority.clone())), false);
        let enrollment = Arc::new(enrollment.with_local_head(owner.clone()));
        let issuance = Arc::new(
            CapabilityIssuanceSource::new_sqlite(
                &kernel,
                |clock| SqliteAuthorityHost::issuer(path, clock, policy, enrollment, owner.clone()),
                move || Ok(Arc::clone(&slots)),
                None,
            )
            .test_unwrap(),
        );
        let host = issuance.sqlite_host().test_unwrap();
        chio_store_sqlite::authority::SqliteCapabilityAuthority::provision(
            host.path(),
            host.clock(),
            host.policy(),
            host.enrollment(),
            Some(owner),
        )
        .test_unwrap();
        self.config.sqlite_authority = Some(Arc::clone(host));
        self.config.capability_issuance = Some(issuance);
        self.kernel = Some(kernel);
    }

    fn state(&self) -> TrustServiceState {
        let mut state = state_with(self.config.clone(), self.clock.clone());
        if self.config.sqlite_authority.is_some() {
            // The signing host admits only its own clock view.
            state.finding_challenge_clock = self.config.authority_clock();
        }
        state.partner_revocation_door = Arc::new(PartnerRevocationDoor::with_sync(Arc::clone(
            &self.sync,
        )
            as Arc<dyn PartnerMirrorSync>));
        // As at startup: the pin file is loaded and validated once.
        state.trusted_partner_issuer_keys =
            load_trusted_partner_issuers(&self.config).test_unwrap();
        state
    }

    fn passport(&self, issuers: &[&Keypair]) -> AgentPassport {
        self.passport_until(issuers, VALID_UNTIL)
    }

    fn passport_until(&self, issuers: &[&Keypair], valid_until: u64) -> AgentPassport {
        let holder_did = chio_did::DidChio::for_public_key(&self.holder.public_key()).to_string();
        let mut known = self.credential_issuers.lock().test_unwrap();
        for issuer in issuers {
            if !known.contains(&issuer.public_key()) {
                known.push(issuer.public_key());
            }
        }
        let credentials = issuers
            .iter()
            .map(|issuer| issued_credential(issuer, &self.holder, valid_until))
            .collect();
        build_agent_passport(&holder_did, credentials).test_unwrap()
    }

    /// The holder's presentation of `passport` for `challenge` at `at`.
    fn presentation(
        &self,
        passport: &AgentPassport,
        challenge: &PassportPresentationChallenge,
        at: u64,
    ) -> PassportPresentationResponse {
        let issuers = self.credential_issuers.lock().test_unwrap().clone();
        let keys = DisjointRoleKeys::from_pins(
            issuers
                .into_iter()
                .map(|key| (AuthorityRole::Capability, key)),
        )
        .test_unwrap();
        respond_to_passport_presentation_challenge(
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(self.holder.clone())),
            passport,
            challenge,
            &keys,
            at,
        )
        .test_unwrap()
    }

    fn challenge(
        &self,
        challenge_id: Option<&str>,
        issued_at: u64,
        expires_at: u64,
    ) -> PassportPresentationChallenge {
        self.challenge_with_policy(
            challenge_id,
            issued_at,
            expires_at,
            PassportVerifierPolicy::default(),
        )
    }

    fn challenge_with_policy(
        &self,
        challenge_id: Option<&str>,
        issued_at: u64,
        expires_at: u64,
        policy: PassportVerifierPolicy,
    ) -> PassportPresentationChallenge {
        let challenge = create_passport_presentation_challenge_with_reference(
            PassportPresentationChallengeArgs {
                verifier: ADVERTISE_URL.to_owned(),
                challenge_id: challenge_id.map(str::to_owned),
                nonce: "partner-door-nonce".to_owned(),
                issued_at,
                expires_at,
                options: PassportPresentationOptions::default(),
                policy_ref: None,
                policy: Some(policy),
            },
        )
        .test_unwrap();
        PassportVerifierChallengeStore::open(
            configured_verifier_challenge_db_path(&self.config).test_unwrap(),
        )
        .test_unwrap()
        .register(&challenge)
        .test_unwrap();
        challenge
    }

    fn service_request(
        &self,
        passport: &AgentPassport,
        challenge: &PassportPresentationChallenge,
    ) -> VerifyPassportChallengeRequest {
        VerifyPassportChallengeRequest {
            presentation: self.presentation(passport, challenge, PRESENTED_AT),
            expected_challenge: Some(challenge.clone()),
        }
    }

    async fn service_door(&self, request: VerifyPassportChallengeRequest) -> Response {
        handle_verify_passport_challenge(State(self.state()), service_headers(), Json(request))
            .await
    }

    async fn public_door(
        &self,
        passport: &AgentPassport,
        challenge: &PassportPresentationChallenge,
    ) -> Response {
        let request = VerifyPassportChallengeRequest {
            presentation: self.presentation(passport, challenge, PRESENTED_AT),
            expected_challenge: None,
        };
        handle_public_verify_passport_challenge(State(self.state()), Json(request)).await
    }
}

fn federated_issue_request(
    door: &Door,
    passport: &AgentPassport,
    challenge: PassportPresentationChallenge,
) -> FederatedIssueRequest {
    FederatedIssueRequest {
        presentation: door.presentation(passport, &challenge, PRESENTED_AT),
        expected_challenge: challenge,
        capability: crate::policy::DefaultCapability {
            scope: chio_core::capability::scope::ChioScope::default(),
            ttl: 60,
        },
        admission_policy: None,
        enterprise_identity: None,
        delegation_policy: None,
        upstream_capability_id: None,
    }
}

impl Door {
    async fn federated_issue_route(&self, request: FederatedIssueRequest) -> Response {
        handle_federated_issue(State(self.state()), service_headers(), Json(request)).await
    }

    /// Service state whose issuance check reads the fixture clock through the
    /// receipt store, so a capability issued at the fixture instant validates.
    fn issuing_state(&self) -> TrustServiceState {
        let mut state = self.state();
        state.receipt_store = Some(Arc::new(
            SqliteReceiptStore::open_with_clock(
                self.dir.path().join("receipts.sqlite3"),
                Arc::clone(&state.finding_challenge_clock),
                state.config.receipt_trust.clone(),
            )
            .test_unwrap(),
        ));
        state
    }
}

fn issued_credential(
    issuer: &Keypair,
    holder: &Keypair,
    valid_until: u64,
) -> chio_credentials::ReputationCredential {
    issue_reputation_credential(
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer.clone())),
        chio_reputation::compute_local_scorecard(
            &holder.public_key().id().to_hex(),
            VALID_FROM,
            &chio_reputation::LocalReputationCorpus::default(),
            &chio_reputation::ReputationConfig::default(),
        ),
        ChioCredentialEvidence {
            query: AttestationWindow {
                since: None,
                until: VALID_FROM,
            },
            receipt_count: 0,
            receipt_ids: Vec::new(),
            checkpoint_roots: Vec::new(),
            receipt_log_urls: Vec::new(),
            lineage_records: 0,
            uncheckpointed_receipts: 0,
            runtime_attestation: None,
        },
        VALID_FROM,
        valid_until,
    )
    .test_unwrap()
}

fn service_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token"));
    headers
}

fn refusal(error: PartnerRevocationError) -> serde_json::Value {
    serde_json::json!({ "error": CliError::policy_error(error.to_string()).to_string() })
}

fn revoked(partner_id: &str, subject: &str) -> serde_json::Value {
    refusal(PartnerRevocationError::Revoked {
        partner_id: partner_id.to_owned(),
        subject: subject.to_owned(),
    })
}

async fn assert_refused(response: Response, expected: serde_json::Value) {
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).test_unwrap(),
        expected
    );
}

async fn assert_admitted(response: Response) {
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A door whose partner has revoked `passport` by passport id, mirrored and
/// fresh at [`NOW_MS`].
/// The Capability pin a passport the door's authority issued verifies under.
fn door_issuer_keys(door: &Door) -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([(AuthorityRole::Capability, door.authority.public_key())])
        .test_unwrap()
}

fn door_with_revoked_passport() -> (Door, AgentPassport) {
    let door = Door::new(0);
    let passport = door.passport(&[&door.authority]);
    door.feed.revoke(
        passport_revocation_key(&passport_artifact_id(&passport).test_unwrap()),
        NOW_MS - 1_000,
    );
    door.mirror(PARTNER, &door.feed.publish(NOW_MS), NOW_MS);
    (door, passport)
}

#[tokio::test]
async fn the_service_challenge_door_refuses_a_partner_revoked_passport() {
    let (door, passport) = door_with_revoked_passport();
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let response = door
        .service_door(door.service_request(&passport, &challenge))
        .await;
    let passport_id = passport_artifact_id(&passport).test_unwrap();
    assert_refused(response, revoked(PARTNER, &passport_id)).await;
}

#[tokio::test]
async fn the_public_challenge_door_refuses_a_partner_revoked_passport() {
    let (door, passport) = door_with_revoked_passport();
    let challenge = door.challenge(Some("partner-door-challenge"), VALID_FROM, VALID_UNTIL);
    let response = door.public_door(&passport, &challenge).await;
    let passport_id = passport_artifact_id(&passport).test_unwrap();
    assert_refused(response, revoked(PARTNER, &passport_id)).await;
}

#[tokio::test]
async fn the_oid4vp_door_refuses_a_partner_revoked_passport() {
    let (door, passport) = door_with_revoked_passport();
    let (_, form) = oid4vp_submission(&door, &passport);
    let response = handle_public_submit_oid4vp_response(State(door.state()), Form(form)).await;
    let passport_id = passport_artifact_id(&passport).test_unwrap();
    assert_refused(response, revoked(PARTNER, &passport_id)).await;
}

#[tokio::test]
async fn the_federated_issue_door_refuses_a_partner_revoked_passport() {
    let (door, passport) = door_with_revoked_passport();
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let request = federated_issue_request(&door, &passport, challenge);
    let response = door.federated_issue_route(request).await;
    let passport_id = passport_artifact_id(&passport).test_unwrap();
    assert_refused(response, revoked(PARTNER, &passport_id)).await;
}

#[tokio::test]
async fn the_native_door_refuses_a_filtered_view_of_a_partner_revoked_passport() {
    let mut door = Door::new(0);
    let outsider = Keypair::generate();
    door.pin_partner_issuers("outsider", &[&outsider]);
    let passport = door.passport(&[&door.authority, &outsider]);
    let partner_credential = passport
        .credentials
        .iter()
        .find(|credential| {
            credential.unsigned.issuer
                == chio_did::DidChio::for_public_key(&door.authority.public_key()).to_string()
        })
        .test_unwrap();
    let digest = credential_digest(partner_credential).test_unwrap();
    door.feed
        .revoke(credential_revocation_key(&digest), NOW_MS - 1_000);
    door.mirror(PARTNER, &door.feed.publish(NOW_MS), NOW_MS);

    let filtered = present_agent_passport(
        &passport,
        &PassportPresentationOptions {
            issuer_allowlist: [partner_credential.unsigned.issuer.clone()]
                .into_iter()
                .collect(),
            max_credentials: None,
        },
    )
    .test_unwrap();
    assert_ne!(
        passport_artifact_id(&filtered).test_unwrap(),
        passport_artifact_id(&passport).test_unwrap()
    );
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let response = door
        .service_door(door.service_request(&filtered, &challenge))
        .await;
    assert_refused(response, revoked(PARTNER, &digest)).await;
}

#[tokio::test]
async fn the_native_door_matches_a_passport_issued_under_a_rotated_partner_key() {
    let mut door = Door::new(0);
    let retired = Keypair::generate();
    door.partners.clear();
    let authority = door.authority.clone();
    door.add_partner(
        PARTNER,
        ADVERTISE_URL,
        &authority,
        &[&authority, &retired],
        TTL_SECONDS,
    );
    let passport = door.passport(&[&retired]);
    let digest = credential_digest(&passport.credentials[0]).test_unwrap();
    door.feed
        .revoke(credential_revocation_key(&digest), NOW_MS - 1_000);
    door.mirror(PARTNER, &door.feed.publish(NOW_MS), NOW_MS);

    // The rotated key is not pinned yet: refused before the partner door.
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    assert_bad_request(
        door.service_door(door.service_request(&passport, &challenge))
            .await,
        PASSPORT_FOREIGN_ISSUER,
    )
    .await;

    door.pin_partner_issuers(PARTNER, &[&retired]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let response = door
        .service_door(door.service_request(&passport, &challenge))
        .await;
    assert_refused(response, revoked(PARTNER, &digest)).await;
}

#[tokio::test]
async fn a_challenge_that_expires_during_the_partner_sync_is_refused_and_not_consumed() {
    let mut door = Door::new(30_000);
    door.partners.clear();
    let authority = door.authority.clone();
    door.add_partner(PARTNER, ADVERTISE_URL, &authority, &[&authority], 120);
    door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(None, BASE_UNIX_SECS - 10, BASE_UNIX_SECS + 10);

    let response = door
        .service_door(door.service_request(&passport, &challenge))
        .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(door.sync.calls(), 1);

    door.clock.set(NOW_MS);
    let retry = door
        .service_door(door.service_request(&passport, &challenge))
        .await;
    assert_admitted(retry).await;
    assert_eq!(
        door.sync.calls(),
        1,
        "the synced mirror is fresh at the retry"
    );
}

#[tokio::test]
async fn a_public_challenge_that_expires_during_the_partner_sync_is_refused_and_not_consumed() {
    let mut door = Door::new(30_000);
    door.partners.clear();
    let authority = door.authority.clone();
    door.add_partner(PARTNER, ADVERTISE_URL, &authority, &[&authority], 120);
    door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(
        Some("expiring-public-challenge"),
        BASE_UNIX_SECS - 10,
        BASE_UNIX_SECS + 10,
    );

    let response = door.public_door(&passport, &challenge).await;
    let (status, body) = response_parts(response).await;
    assert!(status.is_client_error(), "{status} {body}");
    assert_eq!(door.sync.calls(), 1);

    door.clock.set(NOW_MS);
    let (_, retry) = response_parts(door.public_door(&passport, &challenge).await).await;
    assert!(retry.contains("has already expired"), "{retry}");
}

#[tokio::test]
async fn every_matched_mirror_is_rechecked_at_the_acceptance_instant() {
    let mut door = Door::new(61_000);
    let other = Keypair::generate();
    door.add_partner(OTHER_PARTNER, OTHER_ISSUER, &other, &[&other], TTL_SECONDS);
    door.pin_partner_issuers(OTHER_PARTNER, &[&other]);
    door.mirror(PARTNER, &door.feed.publish(NOW_MS), NOW_MS);
    let other_feed = PartnerFeed::new(door.dir.path(), OTHER_PARTNER, other.clone());
    door.sync
        .publish(OTHER_PARTNER, other_feed.publish(NOW_MS + 61_000));
    let passport = door.passport(&[&door.authority, &other]);

    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let response = door
        .service_door(door.service_request(&passport, &challenge))
        .await;
    assert_eq!(door.sync.calls(), 1);
    assert_refused(
        response,
        refusal(PartnerRevocationError::StaleRoot {
            partner_id: PARTNER.to_owned(),
            issued_at_unix_ms: NOW_MS,
            now_unix_ms: NOW_MS + 61_000,
            ttl_ms: TTL_SECONDS * 1_000,
        }),
    )
    .await;
}

#[tokio::test]
async fn the_door_denies_a_partner_revocation_once_the_mirror_window_lapses() {
    let door = Door::new(0);
    door.mirror(PARTNER, &door.feed.publish(NOW_MS), NOW_MS);
    door.clock.set(NOW_MS + TTL_SECONDS * 1_000 + 1);
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let response = door
        .service_door(door.service_request(&passport, &challenge))
        .await;
    assert_eq!(door.sync.calls(), 1);
    assert_refused(
        response,
        refusal(PartnerRevocationError::Fetch(
            PARTNER.to_owned(),
            "partner unreachable".to_owned(),
        )),
    )
    .await;
}

#[tokio::test]
async fn the_door_fails_closed_when_a_stale_partner_cannot_sync() {
    let door = Door::new(0);
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let response = door
        .service_door(door.service_request(&passport, &challenge))
        .await;
    assert_refused(
        response,
        refusal(PartnerRevocationError::Fetch(
            PARTNER.to_owned(),
            "partner unreachable".to_owned(),
        )),
    )
    .await;
}

#[tokio::test]
async fn the_door_passes_issuers_outside_the_registry_and_services_without_one() {
    let mut door = Door::new(0);
    let outsider = Keypair::generate();
    door.pin_partner_issuers("outsider", &[&outsider]);
    let passport = door.passport(&[&outsider]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    assert_admitted(
        door.service_door(door.service_request(&passport, &challenge))
            .await,
    )
    .await;
    assert_eq!(door.sync.calls(), 0);

    let mut unconfigured = Door::new(0);
    unconfigured.config.revocation_partners_file = None;
    let passport = unconfigured.passport(&[&unconfigured.authority]);
    let challenge = unconfigured.challenge(None, VALID_FROM, VALID_UNTIL);
    assert_admitted(
        unconfigured
            .service_door(unconfigured.service_request(&passport, &challenge))
            .await,
    )
    .await;
    assert_eq!(unconfigured.sync.calls(), 0);
}

#[tokio::test]
async fn the_door_rereads_the_registry_and_refuses_an_invalid_or_missing_one() {
    let door = Door::new(0);
    door.mirror(PARTNER, &door.feed.publish(NOW_MS), NOW_MS);
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);

    std::fs::write(
        door.registry(),
        b"{\"schema\":\"chio.revocation-partner-registry.v0\"}",
    )
    .test_unwrap();
    let (status, body) = response_parts(
        door.service_door(door.service_request(&passport, &challenge))
            .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("revocation partner registry"), "{body}");

    std::fs::remove_file(door.registry()).test_unwrap();
    let (status, body) = response_parts(
        door.service_door(door.service_request(&passport, &challenge))
            .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("revocation partner registry"), "{body}");
    assert_eq!(door.sync.calls(), 0);
}

#[tokio::test]
async fn the_production_door_syncs_only_over_the_strict_transport() {
    let door = Door::new(0);
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let state = state_with(door.config.clone(), door.clock.clone());
    let response = handle_verify_passport_challenge(
        State(state),
        service_headers(),
        Json(door.service_request(&passport, &challenge)),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains(&format!("partner `{PARTNER}` revocation feed fetch failed")),
        "{body}"
    );
}

/// The OID4VP direct post of `door`'s holder presenting `passport` to a
/// fresh verifier request, with the holder's CR-1 binding and keys.
fn oid4vp_submission(
    door: &Door,
    passport: &AgentPassport,
) -> (Oid4vpRequestObject, Oid4vpDirectPostForm) {
    let holder = portable_holder_keys(&door.holder, passport, ADVERTISE_URL, BASE_UNIX_SECS);
    let request = register_request(&door.config, Vec::new(), BASE_UNIX_SECS);
    let response = portable_response(
        passport,
        ADVERTISE_URL,
        &door.authority,
        &holder,
        &request,
        BASE_UNIX_SECS,
    );
    (request, direct_post_form(response, &holder))
}

fn oid4vp_request_status(door: &Door, request: &Oid4vpRequestObject) -> String {
    Oid4vpVerifierTransactionStore::open(
        configured_verifier_challenge_db_path(&door.config).test_unwrap(),
    )
    .test_unwrap()
    .snapshot(&request.jti, BASE_UNIX_SECS)
    .test_unwrap()
    .transaction
    .status
    .label()
    .to_owned()
}

#[tokio::test]
async fn an_oid4vp_credential_that_expires_during_the_partner_sync_is_refused() {
    let door = Door::new(10_000);
    door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
    let passport = door.passport_until(&[&door.authority], BASE_UNIX_SECS + 5);
    let (request, form) = oid4vp_submission(&door, &passport);

    let response = handle_public_submit_oid4vp_response(State(door.state()), Form(form)).await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(door.sync.calls(), 1);
    assert_ne!(oid4vp_request_status(&door, &request), "consumed");
}

#[tokio::test]
async fn a_locally_revoked_oid4vp_passport_during_the_partner_sync_is_refused() {
    let mut door = Door::new(1_000);
    let statuses = door.dir.path().join("passport-statuses.json");
    door.config.passport_statuses_file = Some(statuses.clone());
    door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
    let passport = door.passport(&[&door.authority]);
    let record = PassportStatusRegistry::update(&statuses, |registry| {
        registry.publish(
            &passport,
            BASE_UNIX_SECS - 60,
            Default::default(),
            &door_issuer_keys(&door),
        )
    })
    .test_unwrap();
    let passport_id = record.passport_id.clone();
    door.sync.during(move || {
        crate::passport_revocation::revoke_passport_status(
            &statuses,
            &passport_id,
            Some("revoked while the door synced"),
            Some(BASE_UNIX_SECS - 30),
            BASE_UNIX_SECS,
        )
        .test_unwrap();
    });
    let (request, form) = oid4vp_submission(&door, &passport);

    let response = handle_public_submit_oid4vp_response(State(door.state()), Form(form)).await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("revoked"), "{body}");
    assert_eq!(door.sync.calls(), 1);
    assert_ne!(oid4vp_request_status(&door, &request), "consumed");
}

/// `door` with a receipt store at its acceptance clock, for the federated
/// lanes that read imported evidence or delegation lineage.
fn with_receipts(door: &mut Door) -> Arc<chio_store_sqlite::SqliteReceiptStore> {
    door.enable_signing();
    let path = door.dir.path().join("receipts.sqlite3");
    door.config.receipt_db_path = Some(path.clone());
    Arc::new(
        chio_store_sqlite::SqliteReceiptStore::open_with_clock(
            path,
            door.clock.clone() as Arc<dyn Clock>,
            door.config.receipt_trust.clone(),
        )
        .test_unwrap(),
    )
}

fn receipts_state(
    door: &Door,
    store: &Arc<chio_store_sqlite::SqliteReceiptStore>,
) -> TrustServiceState {
    let mut state = door.state();
    state.receipt_store = Some(Arc::clone(store));
    state
}

fn federated_request(
    door: &Door,
    passport: &AgentPassport,
    challenge: &PassportPresentationChallenge,
    ttl: u64,
    delegation_policy: Option<FederatedDelegationPolicyDocument>,
    upstream_capability_id: Option<String>,
) -> FederatedIssueRequest {
    FederatedIssueRequest {
        presentation: door.presentation(passport, challenge, PRESENTED_AT),
        expected_challenge: challenge.clone(),
        capability: crate::policy::DefaultCapability {
            scope: chio_core::capability::scope::ChioScope::default(),
            ttl,
        },
        admission_policy: None,
        enterprise_identity: None,
        delegation_policy,
        upstream_capability_id,
    }
}

/// A delegation policy signed by the door's own capability authority, live
/// from just before the acceptance clock until `expires_at`.
fn delegation_policy(
    door: &Door,
    expires_at: u64,
    parent_capability_id: Option<String>,
) -> FederatedDelegationPolicyDocument {
    let body = FederatedDelegationPolicyBody {
        schema: FEDERATED_DELEGATION_POLICY_SCHEMA.to_owned(),
        issuer: ADVERTISE_URL.to_owned(),
        partner: PARTNER.to_owned(),
        verifier: ADVERTISE_URL.to_owned(),
        signer_public_key: door.authority.public_key(),
        created_at: BASE_UNIX_SECS - 10,
        expires_at,
        ttl_seconds: 60,
        scope: chio_core::capability::scope::ChioScope::default(),
        purpose: None,
        parent_capability_id,
    };
    let signature = door
        .authority
        .sign_wrapped(
            FEDERATED_DELEGATION_POLICY_SCHEMA,
            &chio_core::canonical::CanonicalBytes::from_serializable(&body).test_unwrap(),
        )
        .test_unwrap();
    FederatedDelegationPolicyDocument { body, signature }
}

/// Imports an upstream evidence share, shared under the door's capability
/// authority, whose one capability, issued to the door's holder, expires at
/// `expires_at`, and returns that capability id.
fn import_parent(
    door: &Door,
    store: &chio_store_sqlite::SqliteReceiptStore,
    expires_at: u64,
) -> String {
    use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
    const UPSTREAM_SEED: u8 = 0x49;
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "upstream-parent".to_owned(),
            issuer: crate::test_keys::key_id(UPSTREAM_SEED),
            subject: door.holder.public_key().id(),
            scope: chio_core::capability::scope::ChioScope::default(),
            issued_at: BASE_UNIX_SECS - 100,
            expires_at,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &crate::test_keys::capability_signer(UPSTREAM_SEED),
    )
    .test_unwrap();
    let snapshot = chio_core::receipt::evidence::CapabilitySnapshot {
        capability_id: token.id.clone(),
        subject_key: token.subject.to_hex(),
        issuer_key: token.issuer.to_hex(),
        issued_at: token.issued_at,
        expires_at: token.expires_at,
        grants_json: serde_json::to_string(&token.scope).test_unwrap(),
        delegation_depth: 0,
        parent_capability_id: None,
        federated_parent_capability_id: None,
        provenance: chio_core::receipt::evidence::CapabilitySnapshotProvenance::SignedToken,
        signed_capability: Some(token.clone()),
    };
    store
        .import_federated_evidence_share(
            &chio_kernel::receipt_store::FederatedEvidenceShareImport {
                share_id: "upstream-share".to_owned(),
                manifest_hash: "manifest-upstream-share".to_owned(),
                exported_at: BASE_UNIX_SECS - 50,
                issuer: "https://upstream.example".to_owned(),
                partner: ADVERTISE_URL.to_owned(),
                signer_public_key: door.authority.public_key().to_text(),
                require_proofs: true,
                query_json: "{}".to_owned(),
                tool_receipts: Vec::new(),
                capability_lineage: vec![snapshot],
            },
        )
        .test_unwrap();
    token.id
}

fn active_challenge(door: &Door, challenge_id: &str) -> PassportPresentationChallenge {
    PassportVerifierChallengeStore::open(
        configured_verifier_challenge_db_path(&door.config).test_unwrap(),
    )
    .test_unwrap()
    .fetch_active(challenge_id, BASE_UNIX_SECS)
    .test_unwrap()
}

#[tokio::test]
async fn a_live_delegation_policy_issues_through_the_partner_door() {
    let mut door = Door::new(0);
    let store = with_receipts(&mut door);
    door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(Some("delegation-live"), VALID_FROM, VALID_UNTIL);
    let request = federated_request(
        &door,
        &passport,
        &challenge,
        5,
        Some(delegation_policy(&door, BASE_UNIX_SECS + 10, None)),
        None,
    );
    let response = handle_federated_issue(
        State(receipts_state(&door, &store)),
        service_headers(),
        Json(request),
    )
    .await;
    assert_admitted(response).await;
}

#[tokio::test]
async fn a_delegation_policy_that_expires_during_the_partner_sync_does_not_issue() {
    let mut door = Door::new(30_000);
    let store = with_receipts(&mut door);
    door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(Some("delegation-expiring"), VALID_FROM, VALID_UNTIL);
    let request = federated_request(
        &door,
        &passport,
        &challenge,
        5,
        Some(delegation_policy(&door, BASE_UNIX_SECS + 10, None)),
        None,
    );
    let response = handle_federated_issue(
        State(receipts_state(&door, &store)),
        service_headers(),
        Json(request),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).test_unwrap(),
        serde_json::json!({
            "error": "urn:chio:error:cli:other [cli:error]: federated delegation policy has expired (Preserve the original message and migrate the call site to a specific registry code when touched.)"
        })
    );
    assert_eq!(door.sync.calls(), 1);
    assert_eq!(active_challenge(&door, "delegation-expiring"), challenge);
}

/// A multi-hop federated request for a 5 second child of the imported parent
/// that expires at `parent_expires_at`, under a policy bound to that parent.
fn multi_hop_request(
    door: &Door,
    store: &chio_store_sqlite::SqliteReceiptStore,
    challenge: &PassportPresentationChallenge,
    parent_expires_at: u64,
) -> FederatedIssueRequest {
    let passport = door.passport(&[&door.authority]);
    let parent = import_parent(door, store, parent_expires_at);
    federated_request(
        door,
        &passport,
        challenge,
        5,
        Some(delegation_policy(
            door,
            BASE_UNIX_SECS + 1_000,
            Some(parent.clone()),
        )),
        Some(parent),
    )
}

#[tokio::test]
async fn a_live_parent_snapshot_issues_through_the_partner_door() {
    let mut door = Door::new(0);
    let store = with_receipts(&mut door);
    door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
    let challenge = door.challenge(Some("parent-live"), VALID_FROM, VALID_UNTIL);
    let request = multi_hop_request(&door, &store, &challenge, BASE_UNIX_SECS + 10);
    let response = handle_federated_issue(
        State(receipts_state(&door, &store)),
        service_headers(),
        Json(request),
    )
    .await;
    assert_admitted(response).await;
}

#[tokio::test]
async fn a_parent_snapshot_that_expires_during_the_partner_sync_does_not_consume_the_challenge() {
    let mut door = Door::new(30_000);
    let store = with_receipts(&mut door);
    door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
    let challenge = door.challenge(Some("parent-expiring"), VALID_FROM, VALID_UNTIL);
    let request = multi_hop_request(&door, &store, &challenge, BASE_UNIX_SECS + 10);
    let response = handle_federated_issue(
        State(receipts_state(&door, &store)),
        service_headers(),
        Json(request),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).test_unwrap(),
        serde_json::json!({
            "error": "urn:chio:error:cli:other [cli:error]: requested capability expires after the imported upstream capability validity window (Preserve the original message and migrate the call site to a specific registry code when touched.)"
        })
    );
    assert_eq!(door.sync.calls(), 1);
    assert_eq!(active_challenge(&door, "parent-expiring"), challenge);
}

#[tokio::test]
async fn the_extracted_federated_issue_refuses_a_partner_revoked_passport_like_the_route() {
    let (door, passport) = door_with_revoked_passport();
    let request = federated_issue_request(
        &door,
        &passport,
        door.challenge(None, VALID_FROM, VALID_UNTIL),
    );
    let refusal = execute_federated_issue(&door.state(), &request)
        .await
        .err()
        .test_unwrap();
    let passport_id = passport_artifact_id(&passport).test_unwrap();
    assert_refused(refusal, revoked(PARTNER, &passport_id)).await;
}

#[tokio::test]
async fn the_extracted_federated_issue_refuses_an_unenforceable_lifecycle_policy_like_the_route() {
    let door = Door::new(0);
    door.mirror(PARTNER, &door.feed.publish(NOW_MS), NOW_MS);
    let passport = door.passport(&[&door.authority]);
    let policy = PassportVerifierPolicy {
        require_active_lifecycle: true,
        ..PassportVerifierPolicy::default()
    };
    let route = door
        .federated_issue_route(federated_issue_request(
            &door,
            &passport,
            door.challenge_with_policy(Some("route"), VALID_FROM, VALID_UNTIL, policy.clone()),
        ))
        .await;
    let extracted = execute_federated_issue(
        &door.state(),
        &federated_issue_request(
            &door,
            &passport,
            door.challenge_with_policy(Some("extracted"), VALID_FROM, VALID_UNTIL, policy),
        ),
    )
    .await
    .err()
    .test_unwrap();
    let route = response_parts(route).await;
    assert_eq!(route.0, StatusCode::CONFLICT, "{}", route.1);
    assert_eq!(response_parts(extracted).await, route);
}

#[tokio::test]
async fn the_extracted_federated_issue_issues_like_the_route_and_consumes_each_challenge_once() {
    let mut door = Door::new(0);
    door.enable_signing();
    door.mirror(PARTNER, &door.feed.publish(NOW_MS), NOW_MS);
    let passport = door.passport(&[&door.authority]);
    let route_challenge = door.challenge(Some("route"), VALID_FROM, VALID_UNTIL);
    let extracted_challenge = door.challenge(Some("extracted"), VALID_FROM, VALID_UNTIL);

    let (status, body) = response_parts(
        handle_federated_issue(
            State(door.issuing_state()),
            service_headers(),
            Json(federated_issue_request(
                &door,
                &passport,
                route_challenge.clone(),
            )),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let routed: FederatedIssueResponse = serde_json::from_str(&body).test_unwrap();
    let extracted = execute_federated_issue(
        &door.issuing_state(),
        &federated_issue_request(&door, &passport, extracted_challenge.clone()),
    )
    .await
    .ok()
    .test_unwrap();

    assert_eq!(extracted.subject, routed.subject);
    assert_eq!(extracted.subject_public_key, routed.subject_public_key);
    assert!(extracted.verification.accepted);
    assert!(routed.verification.accepted);
    assert_eq!(extracted.capability.subject, routed.capability.subject);
    assert_eq!(extracted.capability.issuer, routed.capability.issuer);
    assert_eq!(
        serde_json::to_value(&extracted.capability.scope).test_unwrap(),
        serde_json::to_value(&routed.capability.scope).test_unwrap()
    );
    assert_eq!(extracted.capability.issued_at, routed.capability.issued_at);
    assert_eq!(
        extracted.capability.expires_at,
        routed.capability.expires_at
    );
    assert_ne!(extracted.capability.id, routed.capability.id);

    let route_replay = handle_federated_issue(
        State(door.issuing_state()),
        service_headers(),
        Json(federated_issue_request(
            &door,
            &passport,
            extracted_challenge,
        )),
    )
    .await;
    let extracted_replay = execute_federated_issue(
        &door.issuing_state(),
        &federated_issue_request(&door, &passport, route_challenge),
    )
    .await
    .err()
    .test_unwrap();
    for ((status, body), consumed) in [
        (response_parts(route_replay).await, "extracted"),
        (response_parts(extracted_replay).await, "route"),
    ] {
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body.contains(&format!("challenge `{consumed}` has already been consumed")),
            "{body}"
        );
    }
}

fn consumed(challenge_id: &str) -> serde_json::Value {
    serde_json::json!({
        "error": CliError::cli_other_error(format!(
            "challenge `{challenge_id}` has already been consumed"
        ))
        .to_string()
    })
}

fn federated_issue_of(
    challenge: &PassportPresentationChallenge,
    presentation: PassportPresentationResponse,
) -> FederatedIssueRequest {
    FederatedIssueRequest {
        presentation,
        expected_challenge: challenge.clone(),
        capability: crate::policy::DefaultCapability {
            scope: chio_core::capability::scope::ChioScope::default(),
            ttl: 60,
        },
        admission_policy: None,
        enterprise_identity: None,
        delegation_policy: None,
        upstream_capability_id: None,
    }
}

/// A door whose partner feed is published, with a receipt store at the door
/// clock, a passport it admits, and a registered challenge.
struct IssuingDoor {
    door: Door,
    receipts: Arc<chio_store_sqlite::SqliteReceiptStore>,
    passport: AgentPassport,
    challenge: PassportPresentationChallenge,
}

impl IssuingDoor {
    fn new(challenge_id: &str) -> Self {
        let mut door = Door::new(0);
        let receipts = with_receipts(&mut door);
        door.sync.publish(PARTNER, door.feed.publish(NOW_MS));
        let passport = door.passport(&[&door.authority]);
        let challenge = door.challenge(Some(challenge_id), VALID_FROM, VALID_UNTIL);
        Self {
            door,
            receipts,
            passport,
            challenge,
        }
    }

    fn submission(&self) -> VerifyPassportChallengeRequest {
        self.door.service_request(&self.passport, &self.challenge)
    }

    async fn submit(&self) -> Response {
        self.door.service_door(self.submission()).await
    }

    async fn issue(&self, presentation: PassportPresentationResponse) -> Response {
        handle_federated_issue(
            State(receipts_state(&self.door, &self.receipts)),
            service_headers(),
            Json(federated_issue_of(&self.challenge, presentation)),
        )
        .await
    }
}

#[tokio::test]
async fn a_submitted_challenge_issues_once_and_then_refuses_every_replay() {
    let issuing = IssuingDoor::new("submit-then-issue");
    let presentation = issuing.submission().presentation;
    assert_admitted(issuing.submit().await).await;

    assert_admitted(issuing.issue(presentation.clone()).await).await;

    assert_refused(
        issuing.issue(presentation).await,
        consumed("submit-then-issue"),
    )
    .await;
    assert_refused(issuing.submit().await, consumed("submit-then-issue")).await;
}

#[tokio::test]
async fn a_submitted_challenge_issues_only_for_the_submitted_presentation() {
    let issuing = IssuingDoor::new("submit-other-presentation");
    let presentation = issuing.submission().presentation;
    assert_admitted(issuing.submit().await).await;

    let other = issuing
        .door
        .presentation(&issuing.passport, &issuing.challenge, PRESENTED_AT - 1);
    assert_ne!(
        serde_json::to_value(&other).test_unwrap(),
        serde_json::to_value(&presentation).test_unwrap()
    );
    assert_refused(
        issuing.issue(other).await,
        consumed("submit-other-presentation"),
    )
    .await;

    assert_admitted(issuing.issue(presentation).await).await;
}

#[tokio::test]
async fn a_directly_issued_challenge_refuses_a_second_issue_and_a_later_submit() {
    let issuing = IssuingDoor::new("issue-without-submit");
    let presentation = issuing.submission().presentation;
    assert_admitted(issuing.issue(presentation.clone()).await).await;

    assert_refused(
        issuing.issue(presentation).await,
        consumed("issue-without-submit"),
    )
    .await;
    assert_refused(issuing.submit().await, consumed("issue-without-submit")).await;
}

/// The 400 body a named presentation refusal carries.
async fn assert_bad_request(response: Response, reason: &str) {
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).test_unwrap(),
        serde_json::json!({ "error": reason })
    );
}

/// An outsider with no pin is refused with the named 400 even when other
/// partners are pinned.
#[tokio::test]
async fn a_presentation_with_a_foreign_credential_issuer_is_refused() {
    let mut door = Door::new(0);
    let pinned = Keypair::generate();
    door.pin_partner_issuers(PARTNER, &[&pinned]);
    let foreign = Keypair::generate();
    let passport = door.passport(&[&door.authority, &pinned, &foreign]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    assert_bad_request(
        door.service_door(door.service_request(&passport, &challenge))
            .await,
        PASSPORT_FOREIGN_ISSUER,
    )
    .await;
    assert_eq!(door.sync.calls(), 0);
}

#[tokio::test]
async fn a_presentation_without_a_verifier_policy_is_refused() {
    let door = Door::new(0);
    let passport = door.passport(&[&door.authority]);
    let challenge =
        create_passport_presentation_challenge_with_reference(PassportPresentationChallengeArgs {
            verifier: ADVERTISE_URL.to_owned(),
            challenge_id: Some("no-policy".to_owned()),
            nonce: "partner-door-nonce".to_owned(),
            issued_at: VALID_FROM,
            expires_at: VALID_UNTIL,
            options: PassportPresentationOptions::default(),
            policy_ref: None,
            policy: None,
        })
        .test_unwrap();
    PassportVerifierChallengeStore::open(
        configured_verifier_challenge_db_path(&door.config).test_unwrap(),
    )
    .test_unwrap()
    .register(&challenge)
    .test_unwrap();
    assert_bad_request(
        door.service_door(door.service_request(&passport, &challenge))
            .await,
        PASSPORT_VERIFICATION_MISSING_POLICY,
    )
    .await;
    assert_eq!(door.sync.calls(), 0);
}

/// The trust service refuses to start on a pin file the loader refuses,
/// one case per loader error, each with its named error. A service with pins
/// but no Capability issuance authority refuses to start before reading them.
#[test]
fn startup_refuses_every_rejected_partner_issuer_pin_file() {
    use super::trusted_partner_issuers::{
        load_trusted_partner_issuer_keys, TrustedPartnerIssuersError as E,
        PARTNER_PINS_WITHOUT_ISSUANCE_AUTHORITY, TRUSTED_PARTNER_ISSUERS_MAX_BYTES,
    };
    let door = Door::new(0);
    let pins = door.dir.path().join("trusted-partner-issuers.json");
    let own = door
        .config
        .capability_issuance
        .as_ref()
        .test_unwrap()
        .verification_keys()
        .test_unwrap();
    let partner = Keypair::generate().public_key();
    let entry = |id: &str, keys: Vec<String>| serde_json::json!({ "partnerId": id, "issuerPublicKeys": keys });
    let file = |partners: Vec<serde_json::Value>| serde_json::json!({ "partners": partners });
    // Raw bodies the JSON value builder cannot express: a member given twice
    // with a valid last value, and a body over the reader bound.
    let duplicate_member = format!(
        "{{\"partners\":[],\"partners\":[{}]}}",
        entry(PARTNER, vec![partner.to_text()])
    );
    let mut oversized =
        serde_json::to_string(&file(vec![entry(PARTNER, vec![partner.to_text()])])).test_unwrap();
    oversized.push_str(&" ".repeat(TRUSTED_PARTNER_ISSUERS_MAX_BYTES));
    for (case, body) in [
        ("duplicate member", duplicate_member),
        ("oversized", oversized),
    ] {
        std::fs::write(&pins, body).test_unwrap();
        let error = load_trusted_partner_issuer_keys(&pins, &own)
            .err()
            .unwrap_or_else(|| panic!("{case}: the loader accepted the pin file"));
        assert!(matches!(error, E::Malformed(_)), "{case}: {error}");
    }
    type Case = (&'static str, Option<serde_json::Value>, fn(&E) -> bool);
    let cases: Vec<Case> = vec![
        ("unreadable", None, |e| matches!(e, E::Unreadable(_))),
        (
            "malformed",
            Some(serde_json::json!({ "partners": [], "extra": true })),
            |e| matches!(e, E::Malformed(_)),
        ),
        (
            "empty partner id",
            Some(file(vec![entry(" ", vec![partner.to_text()])])),
            |e| matches!(e, E::EmptyPartnerId),
        ),
        (
            "duplicate partner",
            Some(file(vec![
                entry(PARTNER, vec![partner.to_text()]),
                entry(PARTNER, vec![Keypair::generate().public_key().to_text()]),
            ])),
            |e| matches!(e, E::DuplicatePartner(id) if id == PARTNER),
        ),
        (
            "no issuer keys",
            Some(file(vec![entry(PARTNER, Vec::new())])),
            |e| matches!(e, E::InvalidIssuerKey { partner_id, .. } if partner_id == PARTNER),
        ),
        (
            "hex issuer key",
            Some(file(vec![entry(PARTNER, vec![partner.id().to_hex()])])),
            |e| matches!(e, E::InvalidIssuerKey { partner_id, .. } if partner_id == PARTNER),
        ),
        (
            "duplicate issuer key",
            Some(file(vec![
                entry(PARTNER, vec![partner.to_text()]),
                entry(OTHER_PARTNER, vec![partner.to_text()]),
            ])),
            |e| matches!(e, E::DuplicateIssuerKey { partner_id, .. } if partner_id == OTHER_PARTNER),
        ),
        (
            // The kernel slot from kernel_builder::tests::inputs (seed 43).
            "current own Capability head",
            Some(file(vec![entry(
                PARTNER,
                vec![Keypair::from_seed(&[43; 32]).public_key().to_text()],
            )])),
            |e| matches!(e, E::OwnAuthorityKey { partner_id, .. } if partner_id == PARTNER),
        ),
        (
            // The door authority is configured as an external Capability
            // issuer on the kernel, so it is operator-pinned own trust.
            "configured external capability issuer",
            Some(file(vec![entry(
                PARTNER,
                vec![door.authority.public_key().to_text()],
            )])),
            |e| matches!(e, E::OwnAuthorityKey { partner_id, .. } if partner_id == PARTNER),
        ),
        (
            "retained rotated own key",
            Some(file(vec![entry(
                PARTNER,
                vec![door.retired.public_key().to_text()],
            )])),
            |e| matches!(e, E::OwnAuthorityKey { partner_id, .. } if partner_id == PARTNER),
        ),
    ];
    for (case, body, named) in cases {
        match body {
            Some(body) => {
                std::fs::write(&pins, serde_json::to_vec(&body).test_unwrap()).test_unwrap();
            }
            None => {
                let _ = std::fs::remove_file(&pins);
            }
        }
        let error = load_trusted_partner_issuer_keys(&pins, &own)
            .err()
            .unwrap_or_else(|| panic!("{case}: the loader accepted the pin file"));
        assert!(named(&error), "{case}: {error}");
        let mut config = door.config.clone();
        config.trusted_partner_issuers_file = Some(pins.clone());
        let startup = load_trusted_partner_issuers(&config)
            .err()
            .unwrap_or_else(|| panic!("{case}: startup accepted the pin file"));
        assert_eq!(
            startup.to_string(),
            CliError::cli_other_error(error.to_string()).to_string(),
            "{case}"
        );
    }

    let mut config = door.config.clone();
    config.capability_issuance = None;
    config.trusted_partner_issuers_file = Some(pins);
    let startup = load_trusted_partner_issuers(&config)
        .err()
        .unwrap_or_else(|| panic!("startup accepted pins without an issuance authority"));
    assert_eq!(
        startup.to_string(),
        CliError::cli_other_error(PARTNER_PINS_WITHOUT_ISSUANCE_AUTHORITY).to_string()
    );
}

/// A credential under a Capability key the lineage retains after rotation
/// still verifies: the doors read the full own key set, not only the head.
#[tokio::test]
async fn a_credential_under_a_retained_rotated_own_key_is_accepted() {
    let mut door = Door::new(0);
    door.config.revocation_partners_file = None;
    let retired = door.retired.clone();
    let passport = door.passport(&[&retired]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    assert_admitted(
        door.service_door(door.service_request(&passport, &challenge))
            .await,
    )
    .await;
}

/// A withdrawn Capability lineage refuses with the named authority
/// unavailable error, both at startup and at the door, never as an
/// untrusted issuer.
#[tokio::test]
async fn an_unavailable_capability_lineage_refuses_by_name() {
    use super::trusted_partner_issuers::CAPABILITY_AUTHORITY_UNAVAILABLE;
    let mut door = Door::new(0);
    let partner = Keypair::generate();
    door.pin_partner_issuers(OTHER_PARTNER, &[&partner]);
    let state = door.state();
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    drop(door.kernel.take());

    let startup = load_trusted_partner_issuers(&door.config)
        .err()
        .unwrap_or_else(|| panic!("startup accepted a withdrawn lineage"));
    assert_eq!(
        startup.to_string(),
        CliError::cli_other_error(CAPABILITY_AUTHORITY_UNAVAILABLE).to_string()
    );

    let response = handle_verify_passport_challenge(
        State(state),
        service_headers(),
        Json(door.service_request(&passport, &challenge)),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).test_unwrap(),
        serde_json::json!({ "error": CAPABILITY_AUTHORITY_UNAVAILABLE })
    );
}

/// A service with no Capability issuance source refuses the presentation
/// doors with the same named 503 as an unavailable lineage.
#[tokio::test]
async fn a_service_without_capability_issuance_refuses_with_the_named_503() {
    use super::trusted_partner_issuers::CAPABILITY_AUTHORITY_UNAVAILABLE;
    let mut door = Door::new(0);
    door.config.capability_issuance = None;
    let passport = door.passport(&[&door.authority]);
    let challenge = door.challenge(None, VALID_FROM, VALID_UNTIL);
    let response = door
        .service_door(door.service_request(&passport, &challenge))
        .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).test_unwrap(),
        serde_json::json!({ "error": CAPABILITY_AUTHORITY_UNAVAILABLE })
    );
    assert_eq!(door.sync.calls(), 0);
}
