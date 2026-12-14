//! `chio pki`: ML-DSA-87 roots, 7-day leaves, pinned leaves and public CSRs.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};

use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_chio");
const DAY: u64 = 24 * 60 * 60;

fn chio(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn path(dir: &tempfile::TempDir, name: &str) -> String {
    dir.path().join(name).to_str().unwrap().to_owned()
}

fn pinned_leaf(cert: &str, key: &str, extra: &[&str]) -> Output {
    let mut args = vec!["pki", "pinned-leaf", "--ip", "127.0.0.1"];
    args.extend_from_slice(extra);
    args.extend(["--out-cert", cert, "--out-key", key]);
    chio(&args)
}

#[cfg(unix)]
fn assert_owner_only(path: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{path}");
}

fn assert_no_key_material(output: &Output, key: &[u8]) {
    use base64::Engine as _;
    let encodings = [
        hex::encode(key),
        base64::engine::general_purpose::STANDARD.encode(key),
    ];
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        for encoding in &encodings {
            assert!(!text.contains(encoding.as_str()), "key material in output");
        }
    }
}

#[test]
fn pki_pinned_leaf_writes_files_and_prints_only_the_pin() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (path(&dir, "a.der"), path(&dir, "a.key"));
    let out = pinned_leaf(&cert, &key, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let der = std::fs::read(&cert).unwrap();
    let pin = hex::encode(Sha256::digest(&der));
    assert_eq!(
        String::from_utf8(out.stdout.clone()).unwrap(),
        format!("{pin}\n")
    );
    let key_bytes = std::fs::read(&key).unwrap();
    assert_eq!(key_bytes.len(), 54);
    let (rest, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(rest.is_empty());
    assert_eq!(
        parsed.issuer(),
        parsed.subject(),
        "a pinned leaf is self-issued"
    );
    let validity = parsed.validity();
    assert_eq!(
        validity.not_after.timestamp() - validity.not_before.timestamp(),
        i64::try_from(30 * DAY + chio_pki::BACKDATE_SECS).unwrap()
    );
    #[cfg(unix)]
    assert_owner_only(&key);
    assert_no_key_material(&out, &key_bytes);
}

#[test]
fn pki_pinned_leaf_refuses_to_overwrite_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (path(&dir, "a.der"), path(&dir, "a.key"));
    assert!(pinned_leaf(&cert, &key, &[]).status.success());
    let (cert_bytes, key_bytes) = (std::fs::read(&cert).unwrap(), std::fs::read(&key).unwrap());

    let other_cert = path(&dir, "b.der");
    let out = pinned_leaf(&other_cert, &key, &[]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!Path::new(&other_cert).exists());
    assert_eq!(std::fs::read(&key).unwrap(), key_bytes);

    let other_key = path(&dir, "b.key");
    let out = pinned_leaf(&cert, &other_key, &[]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!Path::new(&other_key).exists(), "no key is left behind");
    assert_eq!(std::fs::read(&cert).unwrap(), cert_bytes);
}

#[test]
fn pki_pinned_leaf_bounds_validity() {
    let dir = tempfile::tempdir().unwrap();
    for days in ["91", "0"] {
        let (cert, key) = (
            path(&dir, &format!("{days}.der")),
            path(&dir, &format!("{days}.key")),
        );
        let out = pinned_leaf(&cert, &key, &["--validity-days", days]);
        assert!(!out.status.success(), "{days} days");
        assert!(!Path::new(&cert).exists() && !Path::new(&key).exists());
    }
    let (cert, key) = (path(&dir, "90.der"), path(&dir, "90.key"));
    assert!(pinned_leaf(&cert, &key, &["--validity-days", "90"])
        .status
        .success());
}

#[test]
fn pki_pinned_leaf_needs_a_name() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (path(&dir, "a.der"), path(&dir, "a.key"));
    let out = chio(&["pki", "pinned-leaf", "--out-cert", &cert, "--out-key", &key]);
    assert!(!out.status.success());
    assert!(!Path::new(&cert).exists() && !Path::new(&key).exists());
}

#[test]
fn pki_pinned_leaf_json_output() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (path(&dir, "a.der"), path(&dir, "a.key"));
    let out = chio(&[
        "--json",
        "pki",
        "pinned-leaf",
        "--dns",
        "adapter.local",
        "--out-cert",
        &cert,
        "--out-key",
        &key,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let der = std::fs::read(&cert).unwrap();
    assert_eq!(report["certificate"], cert.as_str());
    assert_eq!(report["privateKey"], key.as_str());
    assert_eq!(
        report["certificateSha256"],
        hex::encode(Sha256::digest(&der))
    );
    let not_after = report["notAfter"].as_u64().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(not_after > now + 29 * DAY && not_after <= now + 30 * DAY + 60);
    assert_no_key_material(&out, &std::fs::read(&key).unwrap());
}

fn init_root(cert: &str, key: &str) -> Output {
    chio(&[
        "pki",
        "init-root",
        "--common-name",
        "Test Root",
        "--out-cert",
        cert,
        "--out-key",
        key,
    ])
}

#[test]
fn pki_issue_leaf_refuses_more_than_seven_days() {
    let dir = tempfile::tempdir().unwrap();
    let (root_cert, root_key) = (path(&dir, "root.pem"), path(&dir, "root.key"));
    assert!(init_root(&root_cert, &root_key).status.success());
    let (cert, key) = (path(&dir, "leaf.pem"), path(&dir, "leaf.key"));
    let out = chio(&[
        "pki",
        "issue-leaf",
        "--root-cert",
        &root_cert,
        "--root-key",
        &root_key,
        "--dns",
        "a.example",
        "--validity-days",
        "8",
        "--out-cert",
        &cert,
        "--out-key",
        &key,
    ]);
    assert!(!out.status.success());
    assert!(!Path::new(&cert).exists() && !Path::new(&key).exists());
}

#[test]
fn pki_init_root_then_issue_leaf_writes_a_chain_and_owner_only_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (root_cert, root_key) = (path(&dir, "root.pem"), path(&dir, "root.key"));
    let out = init_root(&root_cert, &root_key);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (cert, key) = (path(&dir, "leaf.pem"), path(&dir, "leaf.key"));
    let out = chio(&[
        "pki",
        "issue-leaf",
        "--root-cert",
        &root_cert,
        "--root-key",
        &root_key,
        "--dns",
        "a.example",
        "--ip",
        "127.0.0.1",
        "--usage",
        "both",
        "--out-cert",
        &cert,
        "--out-key",
        &key,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let chain = std::fs::read_to_string(&cert).unwrap();
    assert_eq!(chain.matches("-----BEGIN CERTIFICATE-----").count(), 2);
    #[cfg(unix)]
    {
        assert_owner_only(&root_key);
        assert_owner_only(&key);
    }

    let (cert_bytes, key_bytes) = (
        std::fs::read(&root_cert).unwrap(),
        std::fs::read(&root_key).unwrap(),
    );
    assert!(!init_root(&root_cert, &root_key).status.success());
    assert_eq!(std::fs::read(&root_cert).unwrap(), cert_bytes);
    assert_eq!(std::fs::read(&root_key).unwrap(), key_bytes);
}

#[test]
fn pki_public_csr_writes_a_key_and_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let (csr, key) = (path(&dir, "web.csr"), path(&dir, "web.key"));
    let out = chio(&[
        "pki",
        "public-csr",
        "--dns",
        "trust.example",
        "--out-key",
        &key,
        "--out-csr",
        &csr,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(std::fs::read_to_string(&csr)
        .unwrap()
        .contains("-----BEGIN CERTIFICATE REQUEST-----"));
    #[cfg(unix)]
    assert_owner_only(&key);
}
