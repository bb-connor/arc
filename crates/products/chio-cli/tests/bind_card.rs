//! Integration coverage for
//! `chio bind <provider> --card <path> --publisher-keys <path>`.
//!
//! Builds the `chio` binary via env!("CARGO_BIN_EXE_chio"), signs a model
//! card envelope under the registered model-card role, pins the publisher in
//! a pk1 file, runs the subcommand, and asserts the resolved-binding summary.
//! Includes a `--help` smoke test that locks the `--card` flag in the help
//! output (the gate_check command also greps `bind --help` for `--card`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::process::Command;
use std::sync::Arc;

use chio_core_types::canonical::canonical_json_bytes;
use chio_core_types::receipt::lineage::SignedExportEnvelope;
use chio_core_types::{registered_wrapper_schema_role, Keypair, RoleSigner};
use chio_weights::card::{ModelCard, StringSet};
use chio_weights::MODEL_CARD_SCHEMA;
use chrono::Utc;

const BIN: &str = env!("CARGO_BIN_EXE_chio");
const WEIGHTS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";

fn temp_file(bytes: &[u8]) -> tempfile::NamedTempFile {
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    tmp.write_all(bytes).unwrap();
    tmp.flush().unwrap();
    tmp
}

fn signed_card(publisher: Keypair) -> tempfile::NamedTempFile {
    let issued = Utc::now() - chrono::Duration::days(1);
    let card = ModelCard::new(
        WEIGHTS_HASH,
        StringSet::new(["tool:read", "tool:write"]),
        StringSet::new(["tool:exec"]),
        "public-internet",
        "https://example.com/issuer",
        issued,
        issued + chrono::Duration::days(30),
    )
    .unwrap();
    let role = registered_wrapper_schema_role(MODEL_CARD_SCHEMA).unwrap();
    let signer = RoleSigner::new(role, Arc::new(publisher));
    let envelope = SignedExportEnvelope::sign(card, &signer).unwrap();
    temp_file(&canonical_json_bytes(&envelope).unwrap())
}

fn pin_file(keys: &[&Keypair]) -> tempfile::NamedTempFile {
    let mut text = String::from("# model card publishers\n");
    for key in keys {
        text.push_str(&key.public_key().to_text());
        text.push('\n');
    }
    temp_file(text.as_bytes())
}

fn run_bind(extra: &[&str], card: &str, pins: &str) -> std::process::Output {
    let mut args: Vec<&str> = extra.to_vec();
    args.extend([
        "bind",
        "demo-provider",
        "--card",
        card,
        "--publisher-keys",
        pins,
    ]);
    Command::new(BIN).args(args).output().unwrap()
}

#[test]
fn bind_help_advertises_card_and_publisher_keys_flags() {
    let out = Command::new(BIN).args(["bind", "--help"]).output().unwrap();
    assert!(
        out.status.success(),
        "bind --help must succeed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for flag in ["--card", "--publisher-keys", "--weights-binding-mode"] {
        assert!(
            stdout.contains(flag),
            "bind --help must advertise {flag}: {stdout}"
        );
    }
    for removed in ["--bundle", "--issuer-san-regex", "--issuer-oidc"] {
        assert!(
            !stdout.contains(removed),
            "bind --help must not offer {removed}: {stdout}"
        );
    }
}

#[test]
fn bind_prints_verified_weights_hash_and_capability_set() {
    let publisher = Keypair::from_seed(&[41; 32]);
    let pins = pin_file(&[&publisher]);
    let publisher_id = publisher.public_key().id().to_string();
    let card = signed_card(publisher);
    let out = run_bind(
        &[],
        card.path().to_str().unwrap(),
        pins.path().to_str().unwrap(),
    );
    assert!(
        out.status.success(),
        "bind must succeed for a pinned publisher; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for expected in [
        "provider: demo-provider".to_string(),
        format!("publisher: {publisher_id}"),
        format!("weights_hash: {WEIGHTS_HASH}"),
        "allowed_capability_set:".to_string(),
        "- tool:read".to_string(),
        "- tool:write".to_string(),
        "banned_tools:".to_string(),
        "- tool:exec".to_string(),
    ] {
        assert!(
            stdout.contains(&expected),
            "stdout must contain {expected:?}: {stdout}"
        );
    }
    assert!(
        !stdout.contains("cosign"),
        "no cosign status remains: {stdout}"
    );
}

#[test]
fn bind_emits_json_when_format_json_supplied() {
    let publisher = Keypair::from_seed(&[41; 32]);
    let pins = pin_file(&[&publisher]);
    let card = signed_card(publisher);
    let out = run_bind(
        &["--format", "json"],
        card.path().to_str().unwrap(),
        pins.path().to_str().unwrap(),
    );
    assert!(
        out.status.success(),
        "bind --format json must succeed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("must emit JSON: {e}; got: {stdout}"));
    assert_eq!(v["provider"].as_str(), Some("demo-provider"));
    assert_eq!(v["card_version"].as_str(), Some("1"));
    assert_eq!(v["weights_hash"].as_str(), Some(WEIGHTS_HASH));
    assert!(v.get("cosign").is_none());
    assert_eq!(
        v["allowed_capability_set"].as_array().map(|a| a.len()),
        Some(2)
    );
}

#[test]
fn bind_refuses_an_unpinned_publisher() {
    let publisher = Keypair::from_seed(&[41; 32]);
    let other = Keypair::from_seed(&[42; 32]);
    let pins = pin_file(&[&other]);
    let card = signed_card(publisher);
    let out = run_bind(
        &[],
        card.path().to_str().unwrap(),
        pins.path().to_str().unwrap(),
    );
    assert!(
        !out.status.success(),
        "an unpinned publisher must be refused"
    );
    assert!(out.stdout.is_empty(), "no card field is printed on refusal");
}

#[test]
fn bind_refuses_a_hex_pin_file() {
    let publisher = Keypair::from_seed(&[41; 32]);
    let pins = temp_file(hex::encode(publisher.public_key().to_text()).as_bytes());
    let card = signed_card(publisher);
    let out = run_bind(
        &[],
        card.path().to_str().unwrap(),
        pins.path().to_str().unwrap(),
    );
    assert!(!out.status.success(), "a hex pin file must be refused");
}

#[test]
fn bind_refuses_an_unsigned_card() {
    let publisher = Keypair::from_seed(&[41; 32]);
    let pins = pin_file(&[&publisher]);
    let issued = Utc::now() - chrono::Duration::days(1);
    let unsigned = ModelCard::new(
        WEIGHTS_HASH,
        StringSet::new(["tool:read"]),
        StringSet::new(["tool:exec"]),
        "public-internet",
        "https://example.com/issuer",
        issued,
        issued + chrono::Duration::days(30),
    )
    .unwrap()
    .to_canonical_json()
    .unwrap();
    let card = temp_file(&unsigned);
    let out = run_bind(
        &[],
        card.path().to_str().unwrap(),
        pins.path().to_str().unwrap(),
    );
    assert!(
        !out.status.success(),
        "a bare unsigned card must be refused"
    );
}

#[test]
fn bind_rejects_missing_card_file() {
    let publisher = Keypair::from_seed(&[41; 32]);
    let pins = pin_file(&[&publisher]);
    let out = run_bind(
        &[],
        "/path/that/does/not/exist/card.json",
        pins.path().to_str().unwrap(),
    );
    assert!(
        !out.status.success(),
        "bind must fail when --card path does not exist"
    );
}

#[test]
fn bind_requires_publisher_keys() {
    let publisher = Keypair::from_seed(&[41; 32]);
    let card = signed_card(publisher);
    let out = Command::new(BIN)
        .args([
            "bind",
            "demo-provider",
            "--card",
            card.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "bind must refuse without --publisher-keys"
    );
}
