//! Integration coverage for `chio bind <provider> --card <path>`.
//!
//! Runs the `chio` binary from env!("CARGO_BIN_EXE_chio") against model
//! cards written to temp files. A card is accepted only as a signed
//! `chio.weights.model-card.v1` envelope under a pinned `--publisher-key`.
//! The `--help` smoke test locks the flags (the gate_check command also
//! greps `bind --help` for `--card`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::process::{Command, Output};
use std::sync::Arc;

use chio_core_types::receipt::lineage::SignedExportEnvelope;
use chio_core_types::{
    canonical_json_bytes, registered_wrapper_schema_role, AuthorityRole, Keypair, RoleSigner,
};
use chio_weights::bundle::MODEL_CARD_SCHEMA;
use chio_weights::card::{ModelCard, StringSet};
use chrono::Utc;

const BIN: &str = env!("CARGO_BIN_EXE_chio");
const WEIGHTS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";

fn live_card() -> ModelCard {
    let issued = Utc::now() - chrono::Duration::hours(1);
    ModelCard::new(
        WEIGHTS_HASH,
        StringSet::new(["tool:read", "tool:write"]),
        StringSet::new(["tool:exec"]),
        "public-internet",
        "https://example.com/issuer",
        issued,
        issued + chrono::Duration::days(30),
    )
    .unwrap()
}

fn write_temp(bytes: &[u8]) -> tempfile::NamedTempFile {
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    tmp.write_all(bytes).unwrap();
    tmp.flush().unwrap();
    tmp
}

fn bind(card: &std::path::Path, publisher_key: &str, extra: &[&str]) -> Output {
    Command::new(BIN)
        .args(extra)
        .args([
            "bind",
            "demo-provider",
            "--card",
            card.to_str().unwrap(),
            "--publisher-key",
            publisher_key,
        ])
        .output()
        .unwrap()
}

#[test]
fn bind_help_advertises_card_and_publisher_key_flags() {
    let out = Command::new(BIN).args(["bind", "--help"]).output().unwrap();
    assert!(
        out.status.success(),
        "bind --help must succeed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for flag in ["--card", "--publisher-key", "--weights-binding-mode"] {
        assert!(
            stdout.contains(flag),
            "bind --help must advertise {flag}: {stdout}"
        );
    }
    assert!(!stdout.contains("--bundle"), "bind --help: {stdout}");
}

#[test]
fn bind_requires_a_publisher_key() {
    let card = write_temp(&live_card().to_canonical_json().unwrap());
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
        "bind without --publisher-key must fail"
    );
}

#[test]
fn bind_rejects_a_malformed_publisher_key() {
    let card = write_temp(&live_card().to_canonical_json().unwrap());
    let out = bind(card.path(), "not-a-key", &[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid --publisher-key"),
        "stderr: {stderr}"
    );
}

#[test]
fn bind_rejects_missing_card_file() {
    let key = Keypair::generate().public_key().to_text();
    let out = bind(
        std::path::Path::new("/path/that/does/not/exist/card.json"),
        &key,
        &[],
    );
    assert!(
        !out.status.success(),
        "bind must fail when --card path does not exist"
    );
}

#[test]
fn bind_rejects_an_unsigned_card() {
    let card = write_temp(&live_card().to_canonical_json().unwrap());
    let key = Keypair::generate().public_key().to_text();
    let out = bind(card.path(), &key, &[]);
    assert!(
        !out.status.success(),
        "an unsigned model card must be refused"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("model card verification failed"),
        "stderr: {stderr}"
    );
}

#[test]
fn bind_verifies_a_signed_card_under_a_pinned_publisher_only() {
    let publisher = Keypair::generate();
    let pin = publisher.public_key();
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(publisher));
    let Some(role) = registered_wrapper_schema_role(MODEL_CARD_SCHEMA) else {
        // Before the body freeze registers the schema nothing can sign or
        // verify a card, and the command fails closed.
        assert!(SignedExportEnvelope::sign(live_card(), &signer).is_err());
        let card = write_temp(b"{}");
        let out = bind(card.path(), &pin.to_text(), &[]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("schema is unavailable"), "stderr: {stderr}");
        return;
    };
    assert_eq!(role, AuthorityRole::OperatorConfig);
    let envelope = SignedExportEnvelope::sign(live_card(), &signer).unwrap();
    let card = write_temp(&canonical_json_bytes(&envelope).unwrap());

    let out = bind(card.path(), &pin.to_text(), &[]);
    assert!(
        out.status.success(),
        "a pinned publisher's card must verify; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "provider: demo-provider".to_owned(),
        format!("signer: {}", pin.id().to_hex()),
        format!("weights_hash: {WEIGHTS_HASH}"),
        "  - tool:read".to_owned(),
        "  - tool:write".to_owned(),
        "  - tool:exec".to_owned(),
    ] {
        assert!(
            stdout.contains(&line),
            "stdout must contain {line:?}: {stdout}"
        );
    }

    let out = bind(card.path(), &pin.to_text(), &["--format", "json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["provider"].as_str(), Some("demo-provider"));
    assert_eq!(v["signer"].as_str(), Some(pin.id().to_hex().as_str()));
    assert_eq!(v["weights_hash"].as_str(), Some(WEIGHTS_HASH));
    assert_eq!(
        v["allowed_capability_set"].as_array().map(Vec::len),
        Some(2)
    );

    let other = Keypair::generate().public_key().to_text();
    let out = bind(card.path(), &other, &[]);
    assert!(
        !out.status.success(),
        "a card from an unpinned publisher must be refused"
    );
}
