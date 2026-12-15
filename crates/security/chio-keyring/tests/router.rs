use chio_test_support::prelude::*;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chio_core_types::crypto::{verify_wrapped_bytes, SigningMessage, SigningWrapper};
use chio_core_types::{
    AuthorityRole, CanonicalBytes, Keypair, PublicKey, RoleSigner, Signer, SigningOutcome,
};
use chio_keyring::{
    AnchorId, ArtifactTimeAnchorKind, AuthorityId, BootstrapAuthorization, EventId, EventReason,
    KeyLogAuthorizations, KeyLogEventBody, KeyLogOperation, KeyLogPolicy, KeyLogPolicyConfig,
    KeyringSigningRouter, LogId, NewKeyProofOfPossession, OldKeyAuthorization, RecoveryPolicyId,
    SignedArtifactTimeAnchor, SignedKeyLogEvent, SigningTopology, SqliteKeyLogStore,
    SqlitePinnedKeyLogVerifier, WitnessId, WitnessRosterId, WitnessSignature,
    WitnessedRotationRuntime, ARTIFACT_TIME_ANCHOR_SCHEMA, KEY_LOG_EVENT_SCHEMA,
};

mod support;

use support::{cold_root, keypair, private_tempdir, role_signer, trusted_temp_path, LOG_ROLE};

const ARTIFACT_SCHEMA: &str = "chio.receipt.v1";

fn artifact_body(label: &str) -> CanonicalBytes {
    CanonicalBytes::from_serializable(&serde_json::json!({ "artifact": label })).test_unwrap()
}

fn artifact_wrapper(canonical: &CanonicalBytes) -> SigningWrapper {
    SigningWrapper::new(ARTIFACT_SCHEMA, canonical).test_unwrap()
}

struct FixedClock(u64);

impl chio_security_types::clock::Clock for FixedClock {
    fn read(
        &self,
    ) -> core::result::Result<
        chio_security_types::clock::ClockReading,
        chio_security_types::clock::ClockError,
    > {
        let value = self.0;
        chio_security_types::clock::Clock::read(
            &chio_security_types::clock::FixedClock::from_millis(value),
        )
    }
}

struct AcceptingEnterpriseReceiptSink;

impl chio_keyring::KeyEnterpriseReceiptSink for AcceptingEnterpriseReceiptSink {
    fn persist(
        &self,
        _receipt: &chio_keyring::SignedKeyEnterpriseReceipt,
    ) -> chio_keyring::Result<()> {
        Ok(())
    }
}

struct AcceptingActivationGuard;

impl chio_keyring::KeyLogActivationGuard for AcceptingActivationGuard {
    fn require_activation(&self) -> chio_keyring::Result<()> {
        Ok(())
    }
}

struct ReadyLog {
    store: Arc<SqliteKeyLogStore>,
    operator: Arc<RoleSigner>,
    old: Arc<Keypair>,
    new: Arc<Keypair>,
    artifact_time_signer: Arc<RoleSigner>,
    artifact_time_anchor_id: AnchorId,
    rotation: SignedKeyLogEvent,
    checkpoint_hash: chio_core_types::Hash,
    policy: KeyLogPolicy,
}

fn ready_log(path: &Path) -> ReadyLog {
    let bootstrap = keypair(1);
    let operator = Arc::new(role_signer(AuthorityRole::KeyLogOperator, 10));
    let old = keypair(2);
    let new = keypair(3);
    let witness_a = role_signer(AuthorityRole::KeyLogWitness, 20);
    let witness_b = role_signer(AuthorityRole::KeyLogWitness, 21);
    let witness_c = role_signer(AuthorityRole::KeyLogWitness, 22);
    let artifact_time_signer = Arc::new(role_signer(AuthorityRole::KeyLogTimeAnchor, 70));
    let artifact_time_anchor_id = AnchorId::new("timestamp.router.v1").test_unwrap();
    let log_id = LogId::new("log.router.test").test_unwrap();
    let authority_id = AuthorityId::new("authority.router.test").test_unwrap();
    let roster_id = WitnessRosterId::new("roster.router.v1").test_unwrap();
    let mut genesis_body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: log_id.clone(),
        sequence: 0,
        event_id: EventId::new("event.genesis").test_unwrap(),
        previous_event_hash: None,
        authority_id: authority_id.clone(),
        key_id: old.public_key().id(),
        public_key: old.public_key(),
        operation: KeyLogOperation::Genesis { role: LOG_ROLE },
        effective_at: 1_000,
        verify_until: None,
        reason: Some(EventReason::new("initial key").test_unwrap()),
        issued_at: 1_000,
    };
    let policy = chio_keyring::test_support::enrolled_genesis_policy(KeyLogPolicyConfig {
        role: LOG_ROLE,
        cold_root: cold_root(),
        log_id: log_id.clone(),
        authority_id: authority_id.clone(),
        bootstrap_key: bootstrap.public_key(),
        operator_key: operator.public_key().test_unwrap(),
        witness_roster_id: roster_id.clone(),
        witness_keys: BTreeMap::from([
            (
                WitnessId::new("witness.a").test_unwrap(),
                witness_a.public_key().test_unwrap(),
            ),
            (
                WitnessId::new("witness.b").test_unwrap(),
                witness_b.public_key().test_unwrap(),
            ),
            (
                WitnessId::new("witness.c").test_unwrap(),
                witness_c.public_key().test_unwrap(),
            ),
        ]),
        recovery_policy_id: RecoveryPolicyId::new("recovery.router.v1").test_unwrap(),
        recovery_keys: BTreeMap::new(),
        recovery_threshold: 0,
        max_checkpoint_future_skew: 100,
    }, &mut genesis_body)
    .test_unwrap()
    .with_artifact_time_roots(BTreeMap::from([(
        artifact_time_anchor_id.clone(),
        artifact_time_signer.public_key().test_unwrap(),
    )]))
    .test_unwrap();
    let log_id = policy.log_id().clone();
    let genesis = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::bootstrap(
            BootstrapAuthorization::sign(&genesis_body, &*bootstrap).test_unwrap(),
        ),
        body: genesis_body,
    };
    let rotation_body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id,
        sequence: 1,
        event_id: EventId::new("event.rotation.1").test_unwrap(),
        previous_event_hash: Some(genesis.event_hash().test_unwrap()),
        authority_id,
        key_id: new.public_key().id(),
        public_key: new.public_key(),
        operation: KeyLogOperation::Rotate {
            previous_key_id: genesis.body.key_id,
            witness_roster_id: roster_id,
            witness_roster_binding: policy.witness_roster_binding().test_unwrap(),
        },
        effective_at: 2_000,
        verify_until: Some(9_000),
        reason: Some(EventReason::new("rotation").test_unwrap()),
        issued_at: 2_000,
    };
    let rotation = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&rotation_body, &*old).test_unwrap(),
            NewKeyProofOfPossession::sign(&rotation_body, &*new).test_unwrap(),
        ),
        body: rotation_body,
    };
    let store = Arc::new(
        SqliteKeyLogStore::open_with_clock(
            path,
            policy.clone(),
            SigningTopology::LocalSingleWriter,
            Arc::new(FixedClock(3_010)),
        )
        .test_unwrap(),
    );
    let genesis_checkpoint = store.append_event(&genesis, &operator).test_unwrap();
    let checkpoint = store.append_event(&rotation, &operator).test_unwrap();
    let checkpoint_hash = checkpoint.checkpoint_hash().test_unwrap();
    for witnessed_checkpoint in [&genesis_checkpoint, &checkpoint] {
        let witnessed_checkpoint_hash = witnessed_checkpoint.checkpoint_hash().test_unwrap();
        for (id, witness) in [("witness.a", &witness_a), ("witness.b", &witness_b)] {
            let signature = WitnessSignature::sign(
                witnessed_checkpoint,
                WitnessId::new(id).test_unwrap(),
                witness,
            )
            .test_unwrap();
            store
                .store_witness_signature(&witnessed_checkpoint_hash, &signature)
                .test_unwrap();
        }
    }
    ReadyLog {
        store,
        operator,
        old,
        new,
        artifact_time_signer,
        artifact_time_anchor_id,
        rotation,
        checkpoint_hash,
        policy,
    }
}

#[test]
fn router_persists_epoch_evidence_cuts_over_atomically_and_reopens_exact_selector() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "router.sqlite");
    let ready = ready_log(&path);
    let router =
        KeyringSigningRouter::open(Arc::clone(&ready.store), ready.old.clone()).test_unwrap();
    let staged = router
        .stage_pending(ready.rotation.body.event_id.clone(), ready.new.clone())
        .test_unwrap();
    assert!(router
        .stage_pending(ready.rotation.body.event_id.clone(), ready.new.clone(),)
        .is_err());

    // A failed request drops its volatile lease; durable pending state remains
    // resumable without restarting the authority or admitting two owners.
    drop(staged);
    let mut staged = router
        .stage_pending(ready.rotation.body.event_id.clone(), ready.new.clone())
        .test_unwrap();

    let first = router
        .sign_canonical(0, ARTIFACT_SCHEMA, &serde_json::json!({"artifact": 1}))
        .test_unwrap();
    let first_retry = router
        .sign_canonical(0, ARTIFACT_SCHEMA, &serde_json::json!({"artifact": 1}))
        .test_unwrap();
    assert_eq!(first_retry, first);
    assert_eq!(first.signing_epoch, 0);
    assert_eq!(first.key_id, ready.old.public_key().id());
    let mut corrupted_evidence = first.clone();
    corrupted_evidence.artifact_signature = ready
        .old
        .sign_wrapped(ARTIFACT_SCHEMA, &artifact_body("corrupted evidence"))
        .test_unwrap();
    assert!(matches!(
        corrupted_evidence.verify(&ready.old.public_key()),
        Err(chio_keyring::KeyringError::InvalidSignature)
    ));
    assert!(matches!(
        router.sign_canonical(1, ARTIFACT_SCHEMA, &serde_json::json!({"artifact": 2})),
        Err(chio_keyring::KeyringError::StateInvariant(
            "stale signing epoch"
        ))
    ));

    router
        .activate_rotation(&mut staged, &ready.checkpoint_hash, &ready.operator)
        .test_unwrap();
    router
        .activate_rotation(&mut staged, &ready.checkpoint_hash, &ready.operator)
        .test_unwrap();
    assert!(matches!(
        router.sign_canonical(0, ARTIFACT_SCHEMA, &serde_json::json!({"artifact": 3})),
        Err(chio_keyring::KeyringError::StateInvariant(
            "stale signing epoch"
        ))
    ));
    let second = router
        .sign_canonical(1, ARTIFACT_SCHEMA, &serde_json::json!({"artifact": 4}))
        .test_unwrap();
    assert_eq!(second.signing_epoch, 1);
    assert_eq!(second.key_id, ready.new.public_key().id());
    assert_eq!(
        ready.store.load_artifact_signatures().test_unwrap().len(),
        2
    );
    drop(router);
    drop(ready.store);

    let reopened_store = Arc::new(SqliteKeyLogStore::open(&path, ready.policy).test_unwrap());
    assert!(KeyringSigningRouter::open(Arc::clone(&reopened_store), ready.old).is_err());
    KeyringSigningRouter::open(reopened_store, ready.new).test_unwrap();
}

/// Panics on an identity read once armed, while the selector write lock is held.
struct PanicOnArmedIdentityBackend {
    inner: Arc<Keypair>,
    armed: Arc<AtomicBool>,
}

impl Signer for PanicOnArmedIdentityBackend {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        if self.armed.load(Ordering::SeqCst) {
            panic!("staged identity read panicked");
        }
        Ok(self.inner.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        Signer::sign(&*self.inner, message)
    }
}

#[test]
fn keyring_public_key_errors_when_selector_lock_is_poisoned() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "router.sqlite");
    let ready = ready_log(&path);
    let router =
        KeyringSigningRouter::open(Arc::clone(&ready.store), ready.old.clone()).test_unwrap();
    let armed = Arc::new(AtomicBool::new(false));
    let mut staged = router
        .stage_pending(
            ready.rotation.body.event_id.clone(),
            Arc::new(PanicOnArmedIdentityBackend {
                inner: ready.new.clone(),
                armed: Arc::clone(&armed),
            }),
        )
        .test_unwrap();
    armed.store(true, Ordering::SeqCst);

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        router.activate_rotation(&mut staged, &ready.checkpoint_hash, &ready.operator)
    }));
    assert!(matches!(panicked, Err(payload)
        if payload.downcast_ref::<&str>().copied() == Some("staged identity read panicked")));

    assert!(matches!(
        router.active_public_key(),
        Err(chio_keyring::KeyringError::Synchronization)
    ));
    assert!(matches!(
        router.sign_canonical(0, ARTIFACT_SCHEMA, &serde_json::json!({"poisoned": true})),
        Err(chio_keyring::KeyringError::Synchronization)
    ));
}

struct PanicOnDropBackend(Arc<Keypair>);

impl Signer for PanicOnDropBackend {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        Ok(self.0.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        Signer::sign(&*self.0, message)
    }
}

impl Drop for PanicOnDropBackend {
    fn drop(&mut self) {
        panic!("retired backend drop panicked");
    }
}

#[test]
fn retired_backend_drop_panic_leaves_the_selector_usable() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "router.sqlite");
    let ready = ready_log(&path);
    let router = KeyringSigningRouter::open(
        Arc::clone(&ready.store),
        Arc::new(PanicOnDropBackend(ready.old.clone())),
    )
    .test_unwrap();
    let mut staged = router
        .stage_pending(ready.rotation.body.event_id.clone(), ready.new.clone())
        .test_unwrap();

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        router.activate_rotation(&mut staged, &ready.checkpoint_hash, &ready.operator)
    }));
    assert!(matches!(panicked, Err(payload)
        if payload.downcast_ref::<&str>().copied() == Some("retired backend drop panicked")));

    assert_eq!(
        router.active_public_key().test_unwrap(),
        ready.new.public_key()
    );
    let signed = router
        .sign_canonical(
            1,
            ARTIFACT_SCHEMA,
            &serde_json::json!({"artifact": "after-retired-drop"}),
        )
        .test_unwrap();
    assert_eq!(signed.signing_epoch, 1);
    assert_eq!(signed.key_id, ready.new.public_key().id());
}

#[test]
fn concurrent_duplicate_signing_returns_one_durable_artifact() {
    let directory = private_tempdir().test_unwrap();
    let ready = ready_log(&trusted_temp_path(&directory, "duplicate.sqlite"));
    let router = Arc::new(
        KeyringSigningRouter::open(Arc::clone(&ready.store), ready.old.clone()).test_unwrap(),
    );
    let barrier = Arc::new(std::sync::Barrier::new(16));
    let handles = (0..16)
        .map(|_| {
            let router = Arc::clone(&router);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                router
                    .sign_canonical(0, ARTIFACT_SCHEMA, &"duplicate artifact")
                    .test_unwrap()
            })
        })
        .collect::<Vec<_>>();
    let evidence = handles
        .into_iter()
        .map(|handle| handle.join().test_unwrap())
        .collect::<Vec<_>>();
    assert!(evidence.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(
        ready.store.load_artifact_signatures().test_unwrap().len(),
        1
    );
}

struct BlockingBackend {
    inner: Arc<Keypair>,
    started: SyncSender<()>,
    release: Mutex<Receiver<()>>,
    blocked_once: AtomicBool,
}

impl Signer for BlockingBackend {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        Ok(self.inner.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        if self.blocked_once.swap(true, Ordering::SeqCst) {
            return Signer::sign(&*self.inner, message);
        }
        self.started
            .send(())
            .map_err(|error| chio_core_types::Error::InvalidSignature(error.to_string()))?;
        self.release
            .lock()
            .map_err(|_| {
                chio_core_types::Error::InvalidSignature("release lock poisoned".to_string())
            })?
            .recv()
            .map_err(|error| chio_core_types::Error::InvalidSignature(error.to_string()))?;
        Signer::sign(&*self.inner, message)
    }
}

#[test]
fn activation_waits_until_inflight_signature_is_durably_anchored() {
    let directory = private_tempdir().test_unwrap();
    let ready = ready_log(&trusted_temp_path(&directory, "race.sqlite"));
    let (started_tx, started_rx) = sync_channel(0);
    let (release_tx, release_rx) = sync_channel(0);
    let blocking = BlockingBackend {
        inner: ready.old.clone(),
        started: started_tx,
        release: Mutex::new(release_rx),
        blocked_once: AtomicBool::new(false),
    };
    let router = Arc::new(
        KeyringSigningRouter::open(Arc::clone(&ready.store), Arc::new(blocking)).test_unwrap(),
    );
    let staged = router
        .stage_pending(ready.rotation.body.event_id.clone(), ready.new.clone())
        .test_unwrap();

    let signer = Arc::clone(&router);
    let sign_thread = std::thread::spawn(move || {
        signer.sign_canonical(0, ARTIFACT_SCHEMA, &serde_json::json!({"race": true}))
    });
    started_rx.recv().test_unwrap();

    let activator = Arc::clone(&router);
    let checkpoint_hash = ready.checkpoint_hash;
    let operator = ready.operator.clone();
    let (activated_tx, activated_rx) = sync_channel(1);
    let activation_thread = std::thread::spawn(move || {
        let mut staged = staged;
        let result = activator.activate_rotation(&mut staged, &checkpoint_hash, &operator);
        activated_tx.send(result).test_unwrap();
    });
    assert!(activated_rx
        .recv_timeout(Duration::from_millis(100))
        .is_err());

    release_tx.send(()).test_unwrap();
    let evidence = sign_thread.join().test_unwrap().test_unwrap();
    assert_eq!(evidence.signing_epoch, 0);
    activated_rx
        .recv_timeout(Duration::from_secs(2))
        .test_unwrap()
        .test_unwrap();
    activation_thread.join().test_unwrap();
    assert_eq!(
        ready.store.load_artifact_signatures().test_unwrap(),
        vec![evidence]
    );
    router
        .sign_canonical(1, ARTIFACT_SCHEMA, &serde_json::json!({"after": true}))
        .test_unwrap();
}

#[test]
fn failed_durable_anchor_never_returns_signature_evidence() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "failure.sqlite");
    let ready = ready_log(&path);
    let router = KeyringSigningRouter::open(Arc::clone(&ready.store), ready.old).test_unwrap();
    rusqlite::Connection::open(&path)
        .test_unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_artifact_anchor BEFORE INSERT ON key_artifact_signatures BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .test_unwrap();

    assert!(matches!(
        router.sign_canonical(0, ARTIFACT_SCHEMA, &serde_json::json!({"must": "persist"})),
        Err(chio_keyring::KeyringError::Storage(_))
    ));
    assert!(ready
        .store
        .load_artifact_signatures()
        .test_unwrap()
        .is_empty());
}

#[test]
fn enterprise_router_returns_one_identity_epoch_signature_and_anchor_result() {
    let directory = private_tempdir().test_unwrap();
    let ready = ready_log(&trusted_temp_path(&directory, "atomic-result.sqlite"));
    let expected_public_key = ready.old.public_key();
    let router = KeyringSigningRouter::open_enterprise(
        Arc::clone(&ready.store),
        ready.old.clone(),
        ready.artifact_time_anchor_id.clone(),
        Arc::clone(&ready.artifact_time_signer),
    )
    .test_unwrap();

    let canonical = artifact_body("authority artifact with embedded identity");
    let result = router
        .sign_wrapped_for_identity(&expected_public_key, ARTIFACT_SCHEMA, &canonical)
        .test_unwrap();
    assert_eq!(result.public_key, expected_public_key);
    assert_eq!(result.signing_epoch, 0);
    assert_eq!(result.signature, result.evidence.artifact_signature);
    verify_wrapped_bytes(
        &result.public_key,
        ARTIFACT_SCHEMA,
        &canonical,
        &result.signature,
    )
    .test_unwrap();
    assert!(result.time_anchor.is_some());
    assert!(matches!(
        router.sign_wrapped_for_identity(&ready.new.public_key(), ARTIFACT_SCHEMA, &canonical),
        Err(chio_keyring::KeyringError::StateInvariant(_))
    ));
}

#[test]
fn enterprise_time_anchor_keeps_pre_rotation_artifact_verifiable_after_reopen() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "historical-verification.sqlite");
    let ready = ready_log(&path);
    let old_public_key = ready.old.public_key();
    let policy = ready.policy.clone();
    let router = KeyringSigningRouter::open_enterprise(
        Arc::clone(&ready.store),
        ready.old.clone(),
        ready.artifact_time_anchor_id.clone(),
        Arc::clone(&ready.artifact_time_signer),
    )
    .test_unwrap();
    let canonical = artifact_body("artifact issued before witnessed rotation");
    let wrapper = artifact_wrapper(&canonical);
    let artifact = wrapper.as_bytes();
    let signed = router
        .sign_wrapped_with_identity(ARTIFACT_SCHEMA, &canonical)
        .test_unwrap();
    ready
        .store
        .activate_rotation(
            &ready.rotation.body.event_id,
            &ready.checkpoint_hash,
            &ready.operator,
        )
        .test_unwrap();

    assert_eq!(signed.signing_epoch, 0);
    assert_eq!(
        ready
            .store
            .load_state()
            .test_unwrap()
            .test_unwrap()
            .signing_epoch(),
        1
    );
    assert!(!ready
        .store
        .verify_artifact_with_trusted_time(artifact, &old_public_key, &signed.signature)
        .test_unwrap()
        .is_key_status_archive_verified());
    drop(router);
    drop(ready.store);

    let reopened = SqliteKeyLogStore::open(&path, policy).test_unwrap();
    let verification = reopened
        .verify_artifact_with_trusted_time(artifact, &old_public_key, &signed.signature)
        .test_unwrap();
    assert_eq!(verification.key().record().public_key, old_public_key);
}

#[test]
fn remote_verifier_accepts_pre_activation_anchor_and_rejects_post_activation_or_invented_context() {
    let directory = private_tempdir().test_unwrap();
    let ready = ready_log(&trusted_temp_path(
        &directory,
        "remote-artifact-source.sqlite",
    ));
    let old_key_id = ready.old.public_key().id();
    let router = KeyringSigningRouter::open_enterprise(
        Arc::clone(&ready.store),
        ready.old.clone(),
        ready.artifact_time_anchor_id.clone(),
        Arc::clone(&ready.artifact_time_signer),
    )
    .test_unwrap();
    let canonical = artifact_body("issuance response finalized before activation");
    let wrapper = artifact_wrapper(&canonical);
    let artifact = wrapper.as_bytes();
    let signed = router
        .sign_wrapped_with_identity(ARTIFACT_SCHEMA, &canonical)
        .test_unwrap();
    let pre_activation_anchor = signed.time_anchor.clone().test_unwrap();
    let state = ready
        .store
        .activate_rotation(
            &ready.rotation.body.event_id,
            &ready.checkpoint_hash,
            &ready.operator,
        )
        .test_unwrap();
    let deactivated_at = state
        .key(&old_key_id)
        .test_unwrap()
        .deactivated_at
        .test_unwrap();
    assert!(pre_activation_anchor.body.anchored_at < deactivated_at);

    let verifier = SqlitePinnedKeyLogVerifier::provision(
        trusted_temp_path(&directory, "remote-artifact-verifier.sqlite"),
        ready.policy.clone(),
        Arc::new(FixedClock(deactivated_at + 10)),
    )
    .test_unwrap();
    verifier
        .apply_sync(&ready.store.synchronization_response(None).test_unwrap())
        .test_unwrap();
    let verification = verifier
        .verify_artifact_signing_evidence(
            ARTIFACT_SCHEMA,
            artifact,
            &signed.evidence,
            &pre_activation_anchor,
        )
        .test_unwrap();
    assert_eq!(
        verification.key().record().public_key,
        ready.old.public_key()
    );
    assert!(!verification.is_key_status_archive_verified());

    let mut post_activation_body = pre_activation_anchor.body.clone();
    post_activation_body.anchored_at = deactivated_at;
    let post_activation_anchor =
        SignedArtifactTimeAnchor::sign(post_activation_body, &ready.artifact_time_signer)
            .test_unwrap();
    assert!(verifier
        .verify_artifact_signing_evidence(
            ARTIFACT_SCHEMA,
            artifact,
            &signed.evidence,
            &post_activation_anchor
        )
        .is_err());

    let mut invented_context_body = pre_activation_anchor.body;
    invented_context_body.anchor = ArtifactTimeAnchorKind::KeyLogCheckpoint {
        checkpoint_sequence: 999,
        checkpoint_hash: chio_core_types::sha256(b"invented checkpoint"),
    };
    let invented_context_anchor =
        SignedArtifactTimeAnchor::sign(invented_context_body, &ready.artifact_time_signer)
            .test_unwrap();
    assert!(verifier
        .verify_artifact_signing_evidence(
            ARTIFACT_SCHEMA,
            artifact,
            &signed.evidence,
            &invented_context_anchor
        )
        .is_err());
}

/// The `external` anchor kind is deleted. A stored anchor of that kind,
/// signed by the configured time-anchor key, is refused by the production
/// verifier (`verify_artifact_with_trusted_time`) and on reopen, because it
/// no longer decodes. The remote verifier takes only a decoded
/// `SignedArtifactTimeAnchor`, so the decode refusal covers it too.
#[test]
fn stored_external_time_anchor_is_refused_by_the_production_verifier() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "external-anchor.sqlite");
    let ready = ready_log(&path);
    let router = KeyringSigningRouter::open_enterprise(
        Arc::clone(&ready.store),
        ready.old.clone(),
        ready.artifact_time_anchor_id.clone(),
        Arc::clone(&ready.artifact_time_signer),
    )
    .test_unwrap();
    let canonical = artifact_body("artifact whose anchor is replaced");
    let wrapper = artifact_wrapper(&canonical);
    let artifact = wrapper.as_bytes();
    let signed = router
        .sign_wrapped_with_identity(ARTIFACT_SCHEMA, &canonical)
        .test_unwrap();
    let old_public_key = ready.old.public_key();
    let verification = ready
        .store
        .verify_artifact_with_trusted_time(artifact, &old_public_key, &signed.signature)
        .test_unwrap();
    assert_eq!(verification.key().record().public_key, old_public_key);
    assert!(!verification.is_key_status_archive_verified());

    // The same anchor with only its kind changed to `external`, re-signed
    // by the trusted time-anchor key.
    let genuine = signed.time_anchor.clone().test_unwrap();
    let mut body = serde_json::to_value(&genuine.body).test_unwrap();
    body["anchor"] = serde_json::json!({
        "type": "external",
        "commitment": chio_core_types::sha256(b"external commitment"),
    });
    let (outcome, _) = chio_core_types::sign_wrapped(
        &*ready.artifact_time_signer,
        ARTIFACT_TIME_ANCHOR_SCHEMA,
        &body,
    )
    .test_unwrap();
    let mut envelope = serde_json::to_value(&genuine).test_unwrap();
    envelope["body"] = body;
    envelope["signature"] = serde_json::to_value(&outcome.signature).test_unwrap();
    let external = chio_core_types::canonical_json_bytes(&envelope).test_unwrap();
    assert!(matches!(
        SignedArtifactTimeAnchor::from_canonical_bytes(&external),
        Err(chio_keyring::KeyringError::UntrustedInput(
            chio_core_types::canonical::UntrustedJsonError::Decode(_)
        ))
    ));

    // Storage written by something other than this store: the append-only
    // trigger is dropped and the row replaced.
    let connection = rusqlite::Connection::open(&path).test_unwrap();
    connection
        .execute_batch("DROP TRIGGER key_artifact_time_anchors_no_update;")
        .test_unwrap();
    let replaced = connection
        .execute(
            "UPDATE key_artifact_time_anchors SET canonical_anchor = ?1",
            [external],
        )
        .test_unwrap();
    assert_eq!(replaced, 1);
    drop(connection);

    assert!(ready
        .store
        .verify_artifact_with_trusted_time(artifact, &old_public_key, &signed.signature)
        .is_err());
    drop(router);
    drop(ready.store);
    assert!(SqliteKeyLogStore::open(&path, ready.policy).is_err());
}

#[test]
fn enterprise_router_rejects_unguarded_activation_and_standard_runtime() {
    let directory = private_tempdir().test_unwrap();
    let ready = ready_log(&trusted_temp_path(
        &directory,
        "enterprise-downgrade.sqlite",
    ));
    let router = Arc::new(
        KeyringSigningRouter::open_enterprise(
            Arc::clone(&ready.store),
            ready.old.clone(),
            ready.artifact_time_anchor_id.clone(),
            Arc::clone(&ready.artifact_time_signer),
        )
        .test_unwrap(),
    );

    assert!(WitnessedRotationRuntime::new(
        Arc::clone(&ready.store),
        Arc::clone(&router),
        Arc::clone(&ready.operator),
    )
    .is_err());

    let mut staged = router
        .stage_pending(ready.rotation.body.event_id.clone(), ready.new.clone())
        .test_unwrap();
    assert!(router
        .activate_rotation(&mut staged, &ready.checkpoint_hash, &ready.operator)
        .is_err());
    assert_eq!(router.signing_epoch().test_unwrap(), 0);
    assert_eq!(
        router.active_public_key().test_unwrap(),
        ready.old.public_key()
    );

    let standard_ready = ready_log(&trusted_temp_path(
        &directory,
        "standard-enterprise-upgrade.sqlite",
    ));
    let standard_router = Arc::new(
        KeyringSigningRouter::open(
            Arc::clone(&standard_ready.store),
            standard_ready.old.clone(),
        )
        .test_unwrap(),
    );
    assert!(WitnessedRotationRuntime::new_enterprise(
        Arc::clone(&standard_ready.store),
        standard_router,
        standard_ready.operator,
        Arc::new(AcceptingEnterpriseReceiptSink),
        Arc::new(AcceptingActivationGuard),
    )
    .is_err());
}

#[test]
fn enterprise_anchor_insert_failure_rolls_back_the_artifact_signature() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "anchor-rollback.sqlite");
    let ready = ready_log(&path);
    let router = KeyringSigningRouter::open_enterprise(
        Arc::clone(&ready.store),
        ready.old.clone(),
        ready.artifact_time_anchor_id.clone(),
        Arc::clone(&ready.artifact_time_signer),
    )
    .test_unwrap();
    rusqlite::Connection::open(&path)
        .test_unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_time_anchor BEFORE INSERT ON key_artifact_time_anchors BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .test_unwrap();

    assert!(matches!(
        router.sign_wrapped_with_identity(
            ARTIFACT_SCHEMA,
            &artifact_body("signature and anchor must commit together")
        ),
        Err(chio_keyring::KeyringError::Storage(_))
    ));
    assert!(ready
        .store
        .load_artifact_signatures()
        .test_unwrap()
        .is_empty());
    let anchor_count = rusqlite::Connection::open(&path)
        .test_unwrap()
        .query_row(
            "SELECT COUNT(*) FROM key_artifact_time_anchors",
            [],
            |row| row.get::<_, i64>(0),
        )
        .test_unwrap();
    assert_eq!(anchor_count, 0);
}

#[test]
fn enterprise_router_rejects_legacy_artifact_without_trusted_time() {
    let directory = private_tempdir().test_unwrap();
    let ready = ready_log(&trusted_temp_path(&directory, "legacy-artifact.sqlite"));
    let legacy =
        KeyringSigningRouter::open(Arc::clone(&ready.store), ready.old.clone()).test_unwrap();
    legacy
        .sign_wrapped_with_identity(
            ARTIFACT_SCHEMA,
            &artifact_body("artifact without a time anchor"),
        )
        .test_unwrap();
    drop(legacy);

    assert!(KeyringSigningRouter::open_enterprise(
        Arc::clone(&ready.store),
        ready.old.clone(),
        ready.artifact_time_anchor_id,
        ready.artifact_time_signer,
    )
    .is_err());
}
