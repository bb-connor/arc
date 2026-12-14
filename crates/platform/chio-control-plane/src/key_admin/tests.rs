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
    assert!(slot_allowed(&KeyLogOperation::Genesis, Bootstrap));
    assert!(!slot_allowed(&KeyLogOperation::Genesis, NewKey));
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
    let event = body(KeyLogOperation::Genesis, keypair.public_key())?;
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
