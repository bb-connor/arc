use super::{load_trusted_kernel_pubkey, ValidateError, EXIT_BAD_TENANT_SIG};
use chio_core::crypto::{PUBLIC_KEY_LEN, PUBLIC_KEY_TEXT_LEN};
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn canonical_text() -> String {
    // Each group decodes to fb ff 00 and exercises both URL-specific characters.
    format!("pk1.{}", "-_8A".repeat(PUBLIC_KEY_LEN / 3))
}

fn assert_refused(path: &Path, expected: &str) -> TestResult {
    let Err(error) = load_trusted_kernel_pubkey(path) else {
        return Err("accepted a noncanonical trusted kernel key file".into());
    };
    assert_eq!(error.exit_code(), EXIT_BAD_TENANT_SIG);
    assert!(matches!(error, ValidateError::TenantSig(message) if message.starts_with(expected)));
    Ok(())
}

#[test]
fn exact_kernel_key_text_preserves_all_public_bytes() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("kernel.pub");
    let text = canonical_text();
    assert_eq!(text.len(), PUBLIC_KEY_TEXT_LEN);
    std::fs::write(&path, &text)?;
    let key = load_trusted_kernel_pubkey(&path)?;
    assert_eq!(
        key.as_bytes().as_slice(),
        [0xfbu8, 0xff, 0x00].repeat(PUBLIC_KEY_LEN / 3).as_slice()
    );
    assert_eq!(key.to_text(), text);
    Ok(())
}

#[test]
fn kernel_key_refuses_legacy_encodings_and_noncanonical_text() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("kernel.pub");
    let text = canonical_text();
    for invalid in [
        "x".repeat(32),
        "ab".repeat(32),
        format!("p256:{}", "ab".repeat(33)),
        "x".repeat(PUBLIC_KEY_LEN),
        text[..text.len() - 1].to_owned(),
        text.replacen("pk1.", "pk2.", 1),
        text.replacen('-', "+", 1),
        text.replacen('_', "/", 1),
        text.replacen('A', "=", 1),
    ] {
        std::fs::write(&path, invalid)?;
        assert_refused(&path, "invalid trusted kernel pubkey")?;
    }
    Ok(())
}

#[test]
fn kernel_key_reader_rejects_oversize_and_non_utf8_before_parsing() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("kernel.pub");
    let text = canonical_text();
    for invalid in [format!("{text}\n"), format!(" {text}"), text.repeat(2)] {
        std::fs::write(&path, invalid)?;
        assert_refused(&path, "failed to read trusted kernel pubkey file")?;
    }
    std::fs::write(&path, [0xffu8])?;
    assert_refused(&path, "failed to read trusted kernel pubkey file")
}

#[cfg(unix)]
#[test]
fn kernel_key_reader_refuses_symlinks_to_canonical_text() -> TestResult {
    let directory = tempfile::tempdir()?;
    let target = directory.path().join("kernel.pub");
    let link = directory.path().join("link.pub");
    std::fs::write(&target, canonical_text())?;
    std::os::unix::fs::symlink(&target, &link)?;
    assert_refused(&link, "failed to read trusted kernel pubkey file")
}
