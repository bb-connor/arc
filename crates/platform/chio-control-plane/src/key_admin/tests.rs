use std::os::unix::fs::PermissionsExt as _;

use chio_core_types::crypto::{AuthorityRole, Keypair, PublicKey};
use chio_core_types::Hash;
use chio_keyring::seed_file::SeedBinding;
use chio_keyring::{
    AuthorityId, EventId, KeyLogEventBody, KeyLogOperation, LogId, RecoveryAuthorizerId,
    KEY_LOG_EVENT_SCHEMA,
};

use super::authorize::slot_allowed;
use super::*;

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn private_dir() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn fact<'a>(report: &'a KeyAdminReport, name: &str) -> Option<&'a str> {
    report
        .facts()
        .iter()
        .find(|(fact, _)| *fact == name)
        .map(|(_, value)| value.as_str())
}

fn body(operation: KeyLogOperation, public_key: PublicKey) -> Result<KeyLogEventBody, CliError> {
    let keyring = |error: chio_keyring::KeyringError| CliError::cli_other_error(error.to_string());
    Ok(KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: LogId::new("log-a").map_err(keyring)?,
        sequence: 1,
        event_id: EventId::new("rotate.1").map_err(keyring)?,
        previous_event_hash: None,
        authority_id: AuthorityId::new("authority-a").map_err(keyring)?,
        key_id: public_key.id(),
        public_key,
        operation,
        effective_at: 10,
        verify_until: None,
        reason: None,
        issued_at: 10,
    })
}

fn prepared(body: KeyLogEventBody) -> Result<PreparedEvent, Box<dyn std::error::Error>> {
    Ok(PreparedEvent {
        schema: PREPARED_EVENT_SCHEMA.to_string(),
        role: AuthorityRole::Receipt,
        configuration_binding: Hash::from_bytes([7; 32]),
        event_body_hash: body.body_digest()?,
        body,
    })
}

#[test]
fn generate_writes_an_owner_only_seed_and_shows_only_public_facts() -> Outcome {
    let dir = private_dir()?;
    let out = dir.path().join("receipt.seed");
    let report = generate_seed_file(SeedBinding::Role(AuthorityRole::Receipt), &out)?;

    assert_eq!(std::fs::metadata(&out)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(fact(&report, "binding"), Some("receipt"));
    let shown = show_seed_file(&out)?;
    assert_eq!(fact(&shown, "key_id"), fact(&report, "key_id"));
    assert_eq!(fact(&shown, "public_key"), fact(&report, "public_key"));

    let text = report.render_text();
    assert!(text.ends_with("signed nothing\n"), "{text}");
    let seed_text = std::fs::read_to_string(&out)?;
    let seed_hex = seed_text
        .trim_end()
        .rsplit(' ')
        .next()
        .ok_or("seed line has no hex")?;
    assert!(!text.contains(seed_hex));
    assert!(!report.to_json().to_string().contains(seed_hex));
    assert_eq!(report.exit(), KeyAdminExit::Done);
    Ok(())
}

#[test]
fn generate_refuses_an_existing_file_and_leaves_it_unchanged() -> Outcome {
    let dir = private_dir()?;
    let out = dir.path().join("receipt.seed");
    std::fs::write(&out, b"keep")?;
    let error = generate_seed_file(SeedBinding::Role(AuthorityRole::Receipt), &out)
        .err()
        .ok_or("an existing file was overwritten")?;
    assert!(
        error.to_string().contains("refusing to overwrite"),
        "{error}"
    );
    assert_eq!(std::fs::read(&out)?, b"keep");
    Ok(())
}

#[test]
fn generate_creates_a_missing_parent_directory_owner_only() -> Outcome {
    let dir = private_dir()?;
    let keys = dir.path().join("keys");
    let out = keys.join("receipt.seed");
    generate_seed_file(SeedBinding::Role(AuthorityRole::Receipt), &out)?;
    assert_eq!(
        std::fs::metadata(&keys)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(std::fs::metadata(&out)?.permissions().mode() & 0o777, 0o600);
    Ok(())
}

#[test]
fn show_public_key_prints_its_key_id_and_no_role_without_a_log() -> Outcome {
    let public_key = Keypair::from_seed(&[3; 32]).public_key();
    let report = show_public_key(&public_key.to_text(), None)?;
    assert_eq!(
        fact(&report, "key_id"),
        Some(public_key.id().to_hex().as_str())
    );
    assert_eq!(fact(&report, "role"), None);
    assert!(report.signatures().is_empty());
    Ok(())
}

#[test]
fn each_operation_takes_only_its_own_slots() -> Outcome {
    use AuthorizeSlot::{ActiveKey, Bootstrap, NewKey, OldKey, Recovery};
    let key_id = Keypair::from_seed(&[4; 32]).public_key().id();
    let rotate = KeyLogOperation::Rotate {
        previous_key_id: key_id,
        witness_roster_id: chio_keyring::WitnessRosterId::new("roster")?,
        witness_roster_binding: Hash::from_bytes([1; 32]),
    };
    assert!(slot_allowed(
        &KeyLogOperation::Genesis {
            role: AuthorityRole::Receipt
        },
        Bootstrap
    ));
    assert!(!slot_allowed(
        &KeyLogOperation::Genesis {
            role: AuthorityRole::Receipt
        },
        NewKey
    ));
    assert!(slot_allowed(&rotate, OldKey) && slot_allowed(&rotate, NewKey));
    assert!(!slot_allowed(&rotate, ActiveKey) && !slot_allowed(&rotate, Recovery));
    assert!(slot_allowed(&KeyLogOperation::Retire, ActiveKey));
    assert!(!slot_allowed(&KeyLogOperation::Revoke, OldKey));
    Ok(())
}

#[test]
fn prepared_events_round_trip_and_are_never_overwritten() -> Outcome {
    let dir = private_dir()?;
    let path = dir.path().join("event.json");
    let public_key = Keypair::from_seed(&[5; 32]).public_key();
    let event = prepared(body(KeyLogOperation::Retire, public_key)?)?;
    write_prepared_event(&path, &event)?;
    assert_eq!(read_prepared_event(&path)?, event);
    assert!(write_prepared_event(&path, &event).is_err());

    let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    value["extra"] = serde_json::Value::Bool(true);
    let extra = dir.path().join("extra.json");
    std::fs::write(&extra, serde_json::to_vec(&value)?)?;
    assert!(read_prepared_event(&extra).is_err());
    Ok(())
}

#[test]
fn detached_authorizations_round_trip_with_the_recovery_authorizer() -> Outcome {
    let keypair = Keypair::from_seed(&[6; 32]);
    let event = body(
        KeyLogOperation::Genesis {
            role: AuthorityRole::Receipt,
        },
        keypair.public_key(),
    )?;
    let signed = chio_keyring::BootstrapAuthorization::sign(&event, &keypair)?;
    let authorization = DetachedAuthorization {
        schema: DETACHED_AUTHORIZATION_SCHEMA.to_string(),
        event_body_hash: Hash::from_bytes([9; 32]),
        slot: AuthorizeSlot::Recovery,
        authorizer_key_id: keypair.public_key().id(),
        authorizer_id: Some(RecoveryAuthorizerId::new("recovery-a")?),
        signature: signed.signature,
    };
    let text = serde_json::to_string(&authorization)?;
    assert!(text.contains("\"slot\":\"recovery\""), "{text}");
    let parsed: DetachedAuthorization = serde_json::from_str(&text)?;
    assert_eq!(parsed, authorization);
    Ok(())
}

fn detached_authorization() -> Result<DetachedAuthorization, Box<dyn std::error::Error>> {
    let keypair = Keypair::from_seed(&[6; 32]);
    let event = body(
        KeyLogOperation::Genesis {
            role: AuthorityRole::Receipt,
        },
        keypair.public_key(),
    )?;
    let signed = chio_keyring::BootstrapAuthorization::sign(&event, &keypair)?;
    Ok(DetachedAuthorization {
        schema: DETACHED_AUTHORIZATION_SCHEMA.to_string(),
        event_body_hash: Hash::from_bytes([9; 32]),
        slot: AuthorizeSlot::Bootstrap,
        authorizer_key_id: keypair.public_key().id(),
        authorizer_id: None,
        signature: signed.signature,
    })
}

#[test]
fn a_detached_authorization_file_reads_back_exactly() -> Outcome {
    let dir = private_dir()?;
    let path = dir.path().join("authorization.json");
    let authorization = detached_authorization()?;
    std::fs::write(&path, serde_json::to_vec_pretty(&authorization)?)?;
    assert_eq!(read_detached_authorization(&path)?, authorization);
    Ok(())
}

#[test]
fn a_detached_authorization_with_a_member_given_twice_is_refused() -> Outcome {
    let dir = private_dir()?;
    let path = dir.path().join("authorization.json");
    let text = serde_json::to_string(&detached_authorization()?)?;
    // The first slot is the valid one; the last would change it.
    std::fs::write(&path, format!("{{\"slot\":\"recovery\",{}", &text[1..]))?;
    let error = read_detached_authorization(&path)
        .err()
        .ok_or("a duplicate member was accepted")?;
    assert!(
        error
            .to_string()
            .contains("urn:chio:error:attest:signed-json-invalid-input"),
        "{error}"
    );
    Ok(())
}

#[test]
fn an_oversized_detached_authorization_is_refused_before_parsing() -> Outcome {
    let dir = private_dir()?;
    let path = dir.path().join("authorization.json");
    let mut bytes = serde_json::to_vec(&detached_authorization()?)?;
    bytes.resize(chio_keyring::MAX_CANONICAL_RECORD_BYTES + 1, b' ');
    std::fs::write(&path, bytes)?;
    let error = read_detached_authorization(&path)
        .err()
        .ok_or("an oversized document was accepted")?;
    assert!(
        error
            .to_string()
            .contains("urn:chio:error:attest:signed-json-too-large"),
        "{error}"
    );
    Ok(())
}

#[test]
fn signature_lines_name_schema_body_digest_key_and_role() {
    let key_id = Keypair::from_seed(&[8; 32]).public_key().id();
    let mut report = KeyAdminReport::new();
    report.signed(report::SignatureLine::new(
        "chio.key-log.key-authorization.v1",
        b"{}",
        key_id,
        None,
    ));
    report.signed(report::SignatureLine::new(
        "chio.key-log.checkpoint.v1",
        b"{}",
        key_id,
        Some(AuthorityRole::KeyLogOperator),
    ));
    let text = report.render_text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].starts_with("signed schema=chio.key-log.key-authorization.v1 body_sha512="));
    assert!(lines[0].ends_with(&format!("key_id={} role=any-role", key_id.to_hex())));
    assert!(lines[1].ends_with("role=key_log_operator"), "{text}");
    assert!(!text.contains("signed nothing"));
}

mod activation {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use chio_core_types::crypto::{AuthorityRole, Keypair, RoleSigner, Signer as _};
    use chio_keyring::test_support::TestSealKey;

    use crate::CliError;
    use chio_keyring::{
        AuthorityId, BootstrapAuthorization, EventId, KeyLogAuthorizations, KeyLogEventBody,
        KeyLogOperation, KeyLogPolicy, KeyLogPolicyConfig, LogId, NewKeyProofOfPossession,
        OldKeyAuthorization, RecoveryPolicyId, SignedKeyLogEvent, SqliteKeyLogStore, WitnessId,
        WitnessRosterId, WitnessSignature, KEY_LOG_EVENT_SCHEMA,
    };

    use super::super::witness::{replay_activation_commits, replayed_activation_commits};
    use super::{private_dir, Outcome};

    fn signer(role: AuthorityRole, seed: u8) -> RoleSigner {
        RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
    }

    struct Log {
        store: SqliteKeyLogStore,
        policy: KeyLogPolicy,
        _dir: tempfile::TempDir,
    }

    /// A Receipt key log with a witnessed Genesis and an activated Rotate.
    fn activated_log() -> Result<Log, Box<dyn std::error::Error>> {
        let bootstrap = Keypair::from_seed(&[1; 32]);
        let operator = signer(AuthorityRole::KeyLogOperator, 10);
        let old = Keypair::from_seed(&[2; 32]);
        let new = Keypair::from_seed(&[3; 32]);
        let witnesses = [20_u8, 21, 22].map(|seed| signer(AuthorityRole::KeyLogWitness, seed));
        let witness_ids = ["witness.a", "witness.b", "witness.c"];
        let mut witness_keys = BTreeMap::new();
        for (id, witness) in witness_ids.iter().zip(&witnesses) {
            witness_keys.insert(WitnessId::new(*id)?, witness.public_key()?);
        }
        let policy = KeyLogPolicy::new(KeyLogPolicyConfig {
            role: AuthorityRole::Receipt,
            cold_root: TestSealKey::from_seed(0xc0)?.public_key().clone(),
            log_id: LogId::new("log.key-admin")?,
            authority_id: AuthorityId::new("authority.key-admin")?,
            bootstrap_key: bootstrap.public_key(),
            operator_key: operator.public_key()?,
            witness_roster_id: WitnessRosterId::new("roster.key-admin.v1")?,
            witness_keys,
            recovery_policy_id: RecoveryPolicyId::new("recovery.key-admin.v1")?,
            recovery_keys: BTreeMap::new(),
            recovery_threshold: 0,
            max_checkpoint_future_skew: u64::MAX / 4,
        })?;
        let dir = private_dir()?;
        let path = std::fs::canonicalize(dir.path())?.join("key-log.sqlite");
        let store = SqliteKeyLogStore::open(&path, policy.clone())?;

        let genesis_body = KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: LogId::new("log.key-admin")?,
            sequence: 0,
            event_id: EventId::new("genesis.0")?,
            previous_event_hash: None,
            authority_id: AuthorityId::new("authority.key-admin")?,
            key_id: old.public_key().id(),
            public_key: old.public_key(),
            operation: KeyLogOperation::Genesis {
                role: AuthorityRole::Receipt,
            },
            effective_at: 1_000,
            verify_until: None,
            reason: None,
            issued_at: 1_000,
        };
        let genesis = SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::bootstrap(BootstrapAuthorization::sign(
                &genesis_body,
                &bootstrap,
            )?),
            body: genesis_body,
        };
        let rotation_body = KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: genesis.body.log_id.clone(),
            sequence: 1,
            event_id: EventId::new("rotate.1")?,
            previous_event_hash: Some(genesis.event_hash()?),
            authority_id: genesis.body.authority_id.clone(),
            key_id: new.public_key().id(),
            public_key: new.public_key(),
            operation: KeyLogOperation::Rotate {
                previous_key_id: old.public_key().id(),
                witness_roster_id: WitnessRosterId::new("roster.key-admin.v1")?,
                witness_roster_binding: policy.witness_roster_binding()?,
            },
            effective_at: 2_000,
            verify_until: None,
            reason: None,
            issued_at: 2_000,
        };
        let rotation = SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::rotation(
                OldKeyAuthorization::sign(&rotation_body, &old)?,
                NewKeyProofOfPossession::sign(&rotation_body, &new)?,
            ),
            body: rotation_body,
        };
        for event in [&genesis, &rotation] {
            let checkpoint = store.append_event(event, &operator)?;
            let hash = checkpoint.checkpoint_hash()?;
            for (id, witness) in witness_ids.iter().zip(&witnesses).take(2) {
                store.store_witness_signature(
                    &hash,
                    &WitnessSignature::sign(&checkpoint, WitnessId::new(*id)?, witness)?,
                )?;
            }
            if event.body.sequence == 1 {
                store.activate_rotation(&event.body.event_id, &hash, &operator)?;
            }
        }
        Ok(Log {
            store,
            policy,
            _dir: dir,
        })
    }

    fn history(
        log: &Log,
    ) -> Result<
        (
            Vec<SignedKeyLogEvent>,
            Vec<chio_keyring::SignedKeyLogCheckpoint>,
            Vec<chio_keyring::SignedKeyActivationCommit>,
        ),
        Box<dyn std::error::Error>,
    > {
        Ok((
            log.store.load_events()?,
            log.store
                .load_checkpoints()?
                .into_iter()
                .map(|stored| stored.checkpoint)
                .collect(),
            log.store.load_activation_commits()?,
        ))
    }

    #[test]
    fn stored_activation_commits_are_accepted_only_after_replay() -> Outcome {
        let log = activated_log()?;
        let commits = replayed_activation_commits(&log.store)?;
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].body.event_id.as_str(), "rotate.1");
        let report = super::super::key_log_status(&log.store)?;
        assert_eq!(super::fact(&report, "activations"), Some("1"));
        assert_eq!(super::fact(&report, "head_stage"), Some("activated"));
        assert_eq!(super::fact(&report, "activation_due"), None);
        Ok(())
    }

    #[test]
    fn a_tampered_activation_commit_is_refused() -> Outcome {
        let log = activated_log()?;
        let (events, checkpoints, mut commits) = history(&log)?;
        let other = commits[0].clone();
        commits[0].operator_signature = commits[0]
            .witness_signatures
            .first()
            .ok_or("activation commit has no witness signature")?
            .signature
            .clone();
        assert!(replay_activation_commits(&log.policy, &events, &checkpoints, commits).is_err());
        let mut retargeted = other;
        retargeted.body.checkpoint_sequence = 0;
        assert!(
            replay_activation_commits(&log.policy, &events, &checkpoints, vec![retargeted])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn an_activation_commit_without_its_history_is_refused() -> Outcome {
        let log = activated_log()?;
        let (events, checkpoints, commits) = history(&log)?;
        // The rotation it activates is not in the replayed history.
        assert!(replay_activation_commits(
            &log.policy,
            &events[..1],
            &checkpoints[..1],
            commits.clone()
        )
        .is_err());
        // A commit replayed twice is not one the log made.
        let doubled = vec![commits[0].clone(), commits[0].clone()];
        assert!(replay_activation_commits(&log.policy, &events, &checkpoints, doubled).is_err());
        Ok(())
    }

    /// A Retire of the rotated-out key, prepared at the log's current tip.
    fn prepared_retire(log: &Log) -> Result<super::PreparedEvent, Box<dyn std::error::Error>> {
        let (prepared, _) = super::prepare_event(
            Some(&log.store),
            &log.policy,
            super::EventRequest::Retire {
                key_id: Keypair::from_seed(&[2; 32]).public_key().id(),
            },
            3_000,
        )?;
        Ok(prepared)
    }

    fn operator() -> RoleSigner {
        signer(AuthorityRole::KeyLogOperator, 10)
    }

    #[test]
    fn submit_without_its_authorization_refuses_and_leaves_the_log_unchanged() -> Outcome {
        let log = activated_log()?;
        let before = log.store.load_events()?;
        let prepared = prepared_retire(&log)?;
        let Err(error) =
            super::append_prepared_event(&log.store, &log.policy, &operator(), &prepared, &[])
        else {
            return Err("an event without its authorization was appended".into());
        };
        assert_eq!(
            error.to_string(),
            super::keyring_error(chio_keyring::KeyringError::InvalidAuthorizationSet).to_string()
        );
        assert_eq!(log.store.load_events()?, before);
        Ok(())
    }

    #[test]
    fn submit_with_a_wrong_slot_authorization_refuses_and_leaves_the_log_unchanged() -> Outcome {
        let log = activated_log()?;
        let before = log.store.load_events()?;
        let prepared = prepared_retire(&log)?;
        let wrong_slot = super::DetachedAuthorization {
            schema: super::DETACHED_AUTHORIZATION_SCHEMA.to_string(),
            event_body_hash: prepared.event_body_hash,
            slot: super::AuthorizeSlot::Bootstrap,
            authorizer_key_id: Keypair::from_seed(&[1; 32]).public_key().id(),
            authorizer_id: None,
            signature: chio_core_types::crypto::Signature::from_bytes(
                &[0; chio_core_types::crypto::SIGNATURE_LEN],
            )?,
        };
        let Err(error) = super::append_prepared_event(
            &log.store,
            &log.policy,
            &operator(),
            &prepared,
            &[wrong_slot],
        ) else {
            return Err("a wrong-slot authorization was accepted".into());
        };
        assert_eq!(
            error.to_string(),
            super::CliError::cli_other_error(
                "an authorization fills a slot this operation does not take"
            )
            .to_string()
        );
        assert_eq!(log.store.load_events()?, before);
        Ok(())
    }

    #[test]
    fn submit_of_a_stale_event_refuses_and_leaves_the_log_unchanged() -> Outcome {
        let log = activated_log()?;
        let before = log.store.load_events()?;
        // The rotation was prepared at sequence 1; the log has moved past it.
        let rotation = before[1].body.clone();
        let stale = super::PreparedEvent {
            schema: super::PREPARED_EVENT_SCHEMA.to_string(),
            role: log.policy.role(),
            configuration_binding: log.store.configuration_binding()?,
            event_body_hash: rotation.body_digest()?,
            body: rotation,
        };
        let Err(error) =
            super::append_prepared_event(&log.store, &log.policy, &operator(), &stale, &[])
        else {
            return Err("a stale event was appended".into());
        };
        assert_eq!(
            error.to_string(),
            CliError::cli_other_error(
                "prepared event is stale: the log has moved; prepare it again"
            )
            .to_string()
        );
        assert_eq!(log.store.load_events()?, before);
        Ok(())
    }
}
