use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use chio_core_types::crypto::{
    AuthorityRole, DisjointRoleKeys, PublicKey, RoleKeyResolver, PUBLIC_KEY_TEXT_LEN,
};
use chio_eval_receipt::{verify_bundle, verify_fixture_bundle, BundleError, VerifiedBundle};
use sha2::{Digest, Sha256};

/// Recognized scheme literal for the self-generated test sample memo signature.
///
/// This is intentionally NOT `sigstore-cosign` or any other real-cryptography
/// label. The memo signature in this repository is a self-generated SHA-256
/// receipt; rendering it as `sigstore-cosign` would misrepresent it as a
/// vendor-issued cosign attestation. The verifier does not perform real partner
/// cryptographic attestation.
const SYNTHETIC_TEST_SAMPLE: &str = "synthetic-test-sample";

/// Closed set of fields permitted in a `chio-memo-signature.v1` sig file.
///
/// Keeping this list explicit lets the verifier reject duplicate keys and any
/// unknown extension fields. That fail-closes two parser-disagreement attacks:
/// (1) a malicious sig that lists `scheme: synthetic-test-sample` first and
/// `scheme: sigstore-cosign` second, hoping a downstream tool picks the second
/// occurrence; (2) sneaking attacker-controlled claims past the verifier in
/// fields it never reads.
const ALLOWED_SIGNATURE_FIELDS: &[&str] = &[
    "signature_format",
    "scheme",
    "signer_identity",
    "signed_payload",
    "memo_sha256",
    "signature",
];

/// Largest bundle file `verify` and `verify-fixture` read.
const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;

/// Largest memo file `verify-memo` reads.
const MAX_MEMO_BYTES: u64 = 4 * 1024 * 1024;

/// Largest detached signature file `verify-memo` reads.
const MAX_SIGNATURE_BYTES: u64 = 64 * 1024;

fn main() -> ExitCode {
    match run() {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<String, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [command, bundle_path] if command == "verify" => verify_bundle_path(bundle_path),
        [command, bundle_path] if command == "verify-fixture" => {
            verify_fixture_bundle_path(bundle_path)
        }
        [command, memo_path, sig_path] if command == "verify-memo" => {
            verify_memo_path(memo_path, sig_path)
        }
        _ => Err(
            "usage: chio-eval-receipt verify <bundle-path> | verify-fixture <bundle-path> | verify-memo <memo-path> <sig-path>".to_owned(),
        ),
    }
}

fn verify_bundle_path(bundle_path: &str) -> Result<String, String> {
    verify_bundle_path_with(bundle_path, verify_bundle)
}

fn verify_fixture_bundle_path(bundle_path: &str) -> Result<String, String> {
    verify_bundle_path_with(bundle_path, verify_fixture_bundle)
}

fn verify_bundle_path_with(
    bundle_path: &str,
    verifier: fn(&str, &dyn RoleKeyResolver) -> Result<VerifiedBundle, BundleError>,
) -> Result<String, String> {
    let bundle_json = String::from_utf8(read_bounded(bundle_path, MAX_BUNDLE_BYTES)?)
        .map_err(|err| format!("failed to read {bundle_path}: {err}"))?;
    let keys = receipt_keys(env::var_os("CHIO_RECEIPT_PIN_FILE").as_deref())?;
    let verified = verifier(&bundle_json, &keys)
        .map_err(|err| format!("failed to verify {bundle_path}: {err}"))?;
    Ok(format!(
        "verified {} receipts={} signatures={} corpus_sha256={}",
        verified.bundle_id,
        verified.receipt_count,
        verified.signature_count,
        verified.corpus_sha256
    ))
}

fn receipt_keys(pin_file: Option<&OsStr>) -> Result<DisjointRoleKeys, String> {
    let pin = pin_file
        .map(|path| {
            // Reject special files before open can block. The bounded reader
            // checks the opened handle again and detects a growing file.
            if !fs::metadata(path).map_err(|err| err.to_string())?.is_file() {
                return Err("receipt pin is not a regular file".to_owned());
            }
            let bytes = read_bounded(path, PUBLIC_KEY_TEXT_LEN as u64)?;
            let text = std::str::from_utf8(&bytes).map_err(|err| err.to_string())?;
            PublicKey::from_text(text).map_err(|err| err.to_string())
        })
        .transpose()?;
    DisjointRoleKeys::from_pins(pin.into_iter().map(|key| (AuthorityRole::Receipt, key)))
        .map_err(|err| err.to_string())
}

fn verify_memo_path(memo_path: &str, sig_path: &str) -> Result<String, String> {
    let memo_bytes = read_bounded(memo_path, MAX_MEMO_BYTES)?;
    let memo_sha256 = sha256_hex(&memo_bytes);
    let sig = String::from_utf8(read_bounded(sig_path, MAX_SIGNATURE_BYTES)?)
        .map_err(|err| format!("failed to read {sig_path}: {err}"))?;
    let fields = parse_signature_fields(&sig)?;

    require_field(&fields, "signature_format", "chio-memo-signature.v1")?;
    require_field(&fields, "scheme", SYNTHETIC_TEST_SAMPLE)?;
    require_field(&fields, "signed_payload", "memo.md:sha256")?;

    let signer = field_value(&fields, "signer_identity")?;
    let signed_hash = field_value(&fields, "memo_sha256")?;
    if signed_hash != memo_sha256 {
        return Err(format!(
            "memo sha256 mismatch: expected {signed_hash}, computed {memo_sha256}"
        ));
    }
    let expected_signature = memo_signature(&memo_sha256, signer);
    let signature = field_value(&fields, "signature")?;
    if signature != expected_signature {
        return Err("memo detached signature mismatch".to_owned());
    }

    // Render the scheme literal verbatim. Do NOT remap to `sigstore-cosign` or
    // any other vendor label: this signature is a self-generated test sample,
    // not a vendor cryptographic attestation.
    let scheme = field_value(&fields, "scheme")?;
    Ok(format!(
        "verified memo {memo_path} signer={signer} sha256={memo_sha256} scheme={scheme}"
    ))
}

fn read_bounded(input: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>, String> {
    let input = input.as_ref();
    let path = input.display();
    let file = fs::File::open(input).map_err(|err| format!("failed to read {path}: {err}"))?;
    let metadata = file
        .metadata()
        .map_err(|err| format!("failed to read {path}: {err}"))?;
    if !metadata.is_file() {
        return Err(format!("failed to read {path}: not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read {path}: {err}"))?;
    if bytes.len() as u64 > limit {
        return Err(format!("failed to read {path}: exceeds {limit} byte limit"));
    }
    Ok(bytes)
}

fn parse_signature_fields(sig: &str) -> Result<Vec<(&str, &str)>, String> {
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for line in sig.lines() {
        // Lines that are entirely whitespace are tolerated as separators, but
        // we deliberately do not skip `#`-prefixed comments: the
        // chio-memo-signature.v1 format has no comment syntax, and silently
        // dropping arbitrary attacker-controlled bytes from a signed input is
        // exactly the parser-tolerance pattern that has caused real-world
        // signature verification bypasses.
        if line.chars().all(char::is_whitespace) {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(format!("invalid signature line: {}", line.trim()));
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            return Err("signature field key must not be empty".to_owned());
        }
        if !ALLOWED_SIGNATURE_FIELDS.contains(&key) {
            return Err(format!("unknown signature field: {key}"));
        }
        if fields.iter().any(|(existing, _)| *existing == key) {
            return Err(format!("duplicate signature field: {key}"));
        }
        fields.push((key, value));
    }
    Ok(fields)
}

fn require_field(fields: &[(&str, &str)], key: &str, expected: &str) -> Result<(), String> {
    let actual = field_value(fields, key)?;
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{key} mismatch: expected {expected}, got {actual}"))
    }
}

fn field_value<'a>(fields: &'a [(&str, &str)], key: &str) -> Result<&'a str, String> {
    fields
        .iter()
        .find_map(|(candidate, value)| (*candidate == key).then_some(*value))
        .ok_or_else(|| format!("missing signature field: {key}"))
}

fn memo_signature(memo_sha256: &str, signer: &str) -> String {
    sha256_hex(format!("memo_sha256:{memo_sha256}:signer_identity:{signer}").as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{
        memo_signature, read_bounded, receipt_keys, sha256_hex, verify_bundle_path,
        verify_memo_path, AuthorityRole, PublicKey, RoleKeyResolver, MAX_BUNDLE_BYTES,
        MAX_MEMO_BYTES, MAX_SIGNATURE_BYTES, PUBLIC_KEY_TEXT_LEN, SYNTHETIC_TEST_SAMPLE,
    };
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    fn write_temp(name: &str, contents: &[u8]) -> Result<PathBuf, String> {
        let mut path = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        path.push(format!(
            "chio-eval-receipt-test-{}-{nanos}-{name}",
            std::process::id(),
        ));
        let mut file = fs::File::create(&path).map_err(|err| format!("create temp file: {err}"))?;
        file.write_all(contents)
            .map_err(|err| format!("write temp file: {err}"))?;
        Ok(path)
    }

    fn path_str(path: &Path) -> Result<&str, String> {
        path.to_str().ok_or_else(|| "non-utf8 temp path".to_owned())
    }

    #[test]
    fn receipt_pin_resolves_only_the_selected_receipt_key() -> Result<(), String> {
        let key = PublicKey::from_bytes(&[7; chio_core_types::PUBLIC_KEY_LEN])
            .map_err(|err| err.to_string())?;
        let text = key.to_text();
        assert_eq!(text.len(), PUBLIC_KEY_TEXT_LEN);
        let path = write_temp("receipt.pk1", text.as_bytes())?;
        let result = receipt_keys(Some(path.as_os_str()));
        let _ = fs::remove_file(&path);
        let keys = result?;
        assert_eq!(
            keys.resolve(AuthorityRole::Receipt, &key.id()).as_ref(),
            Some(&key)
        );
        assert!(keys.resolve(AuthorityRole::Capability, &key.id()).is_none());
        assert!(receipt_keys(None)?
            .resolve(AuthorityRole::Receipt, &key.id())
            .is_none());
        Ok(())
    }

    #[test]
    fn receipt_pin_rejects_non_files_extra_bytes_and_invalid_text() -> Result<(), String> {
        assert!(receipt_keys(Some(std::env::temp_dir().as_os_str())).is_err());
        let key = PublicKey::from_bytes(&[9; chio_core_types::PUBLIC_KEY_LEN])
            .map_err(|err| err.to_string())?;
        let mut bytes = key.to_text().into_bytes();
        bytes.push(b'\n');
        let path = write_temp("receipt-newline.pk1", &bytes)?;
        let oversized = receipt_keys(Some(path.as_os_str()));
        let _ = fs::remove_file(&path);
        assert_eq!(
            oversized.err(),
            Some(oversize_error(&path, PUBLIC_KEY_TEXT_LEN as u64)?)
        );

        for malformed in [
            b"pk1.".to_vec(),
            vec![b'x'; PUBLIC_KEY_TEXT_LEN],
            vec![0xff; PUBLIC_KEY_TEXT_LEN],
        ] {
            let path = write_temp("invalid-receipt.pk1", &malformed)?;
            let rejected = receipt_keys(Some(path.as_os_str()));
            let _ = fs::remove_file(path);
            assert!(rejected.is_err());
        }
        Ok(())
    }

    #[test]
    fn receipt_pin_preserves_native_paths() -> Result<(), String> {
        // APFS requires valid Unicode. Exercise raw, non-UTF-8 bytes on Linux.
        #[cfg(target_os = "linux")]
        let extension = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(vec![0xff])
        };
        #[cfg(not(target_os = "linux"))]
        let extension = "受領.pk1";

        let key = PublicKey::from_bytes(&[11; chio_core_types::PUBLIC_KEY_LEN])
            .map_err(|err| err.to_string())?;
        let temp = write_temp("os-receipt.pk1", key.to_text().as_bytes())?;
        let path = temp.with_extension(extension);
        fs::rename(&temp, &path).map_err(|err| err.to_string())?;
        let result = receipt_keys(Some(path.as_os_str()));
        let _ = fs::remove_file(path);
        assert_eq!(
            result?.resolve(AuthorityRole::Receipt, &key.id()),
            Some(key)
        );
        Ok(())
    }

    #[test]
    fn synthetic_test_sample_constant_is_not_sigstore_cosign() {
        // Guard against accidental remapping back to a vendor-cosign label.
        assert_eq!(SYNTHETIC_TEST_SAMPLE, "synthetic-test-sample");
        assert_ne!(SYNTHETIC_TEST_SAMPLE, "sigstore-cosign");
        assert_ne!(SYNTHETIC_TEST_SAMPLE, "cosign-github-oidc-test");
    }

    #[test]
    fn verifier_renders_scheme_literal_verbatim() -> Result<(), String> {
        let memo = b"sample memo body for synthetic-test-sample render check\n";
        let memo_sha = sha256_hex(memo);
        let signer = "https://example.invalid/synthetic-test-sample-signer";
        let signature = memo_signature(&memo_sha, signer);
        let sig_body = format!(
            "signature_format: chio-memo-signature.v1\n\
             scheme: synthetic-test-sample\n\
             signer_identity: {signer}\n\
             signed_payload: memo.md:sha256\n\
             memo_sha256: {memo_sha}\n\
             signature: {signature}\n",
        );

        let memo_path = write_temp("memo.md", memo)?;
        let sig_path = write_temp("memo.sig", sig_body.as_bytes())?;

        let result = verify_memo_path(path_str(&memo_path)?, path_str(&sig_path)?);
        // Cleanup before asserting (best effort).
        let _ = fs::remove_file(&memo_path);
        let _ = fs::remove_file(&sig_path);

        let message = result?;
        assert!(
            message.contains("scheme=synthetic-test-sample"),
            "verifier output should print the literal scheme verbatim, got: {message}"
        );
        assert!(
            !message.contains("sigstore-cosign"),
            "verifier must not remap synthetic-test-sample to sigstore-cosign, got: {message}"
        );
        assert!(
            !message.contains("cosign-github-oidc-test"),
            "verifier must not surface the cosign-github-oidc-test scheme literal, got: {message}"
        );
        Ok(())
    }

    #[test]
    fn verifier_rejects_duplicate_scheme_field() -> Result<(), String> {
        // A sig file with two `scheme:` lines (one synthetic-test-sample, one
        // sigstore-cosign) must not slip through because the verifier happens
        // to match the first occurrence. Reject duplicates outright so any
        // downstream parser disagreement fail-closes.
        let memo = b"duplicate-scheme rejection test memo\n";
        let memo_sha = sha256_hex(memo);
        let signer = "https://example.invalid/dup-scheme-signer";
        let signature = memo_signature(&memo_sha, signer);
        let sig_body = format!(
            "signature_format: chio-memo-signature.v1\n\
             scheme: synthetic-test-sample\n\
             scheme: sigstore-cosign\n\
             signer_identity: {signer}\n\
             signed_payload: memo.md:sha256\n\
             memo_sha256: {memo_sha}\n\
             signature: {signature}\n",
        );

        let memo_path = write_temp("dup-scheme-memo.md", memo)?;
        let sig_path = write_temp("dup-scheme-memo.sig", sig_body.as_bytes())?;

        let result = verify_memo_path(path_str(&memo_path)?, path_str(&sig_path)?);
        let _ = fs::remove_file(&memo_path);
        let _ = fs::remove_file(&sig_path);

        let err = result
            .err()
            .ok_or_else(|| "duplicate scheme field must be rejected".to_owned())?;
        assert!(
            err.contains("duplicate signature field: scheme"),
            "expected duplicate-field rejection, got: {err}"
        );
        Ok(())
    }

    #[test]
    fn verifier_rejects_unknown_field() -> Result<(), String> {
        // The chio-memo-signature.v1 format is a closed set. Tolerating
        // attacker-controlled extension fields would let a malicious memo
        // smuggle claims (e.g. forged cosign certs, secret material) past the
        // verifier in fields it never reads.
        let memo = b"unknown-field rejection test memo\n";
        let memo_sha = sha256_hex(memo);
        let signer = "https://example.invalid/unknown-field-signer";
        let signature = memo_signature(&memo_sha, signer);
        let sig_body = format!(
            "signature_format: chio-memo-signature.v1\n\
             scheme: synthetic-test-sample\n\
             signer_identity: {signer}\n\
             signed_payload: memo.md:sha256\n\
             memo_sha256: {memo_sha}\n\
             signature: {signature}\n\
             attacker_claim: forged-cosign-cert\n",
        );

        let memo_path = write_temp("unknown-field-memo.md", memo)?;
        let sig_path = write_temp("unknown-field-memo.sig", sig_body.as_bytes())?;

        let result = verify_memo_path(path_str(&memo_path)?, path_str(&sig_path)?);
        let _ = fs::remove_file(&memo_path);
        let _ = fs::remove_file(&sig_path);

        let err = result
            .err()
            .ok_or_else(|| "unknown signature field must be rejected".to_owned())?;
        assert!(
            err.contains("unknown signature field: attacker_claim"),
            "expected unknown-field rejection, got: {err}"
        );
        Ok(())
    }

    #[test]
    fn verifier_rejects_comment_line() -> Result<(), String> {
        // The format has no comment syntax; silently dropping `#`-prefixed
        // lines is parser tolerance the verifier should not extend.
        let memo = b"comment rejection test memo\n";
        let memo_sha = sha256_hex(memo);
        let signer = "https://example.invalid/comment-signer";
        let signature = memo_signature(&memo_sha, signer);
        let sig_body = format!(
            "# spurious comment line\n\
             signature_format: chio-memo-signature.v1\n\
             scheme: synthetic-test-sample\n\
             signer_identity: {signer}\n\
             signed_payload: memo.md:sha256\n\
             memo_sha256: {memo_sha}\n\
             signature: {signature}\n",
        );

        let memo_path = write_temp("comment-memo.md", memo)?;
        let sig_path = write_temp("comment-memo.sig", sig_body.as_bytes())?;

        let result = verify_memo_path(path_str(&memo_path)?, path_str(&sig_path)?);
        let _ = fs::remove_file(&memo_path);
        let _ = fs::remove_file(&sig_path);

        let err = result
            .err()
            .ok_or_else(|| "comment-prefixed lines must be rejected".to_owned())?;
        assert!(
            err.contains("unknown signature field: # spurious comment line")
                || err.contains("invalid signature line"),
            "expected comment rejection, got: {err}"
        );
        Ok(())
    }

    #[test]
    fn verifier_rejects_cosign_github_oidc_test_scheme() -> Result<(), String> {
        let memo = b"scheme rejection test memo\n";
        let memo_sha = sha256_hex(memo);
        let signer = "https://example.invalid/rejected-scheme-signer";
        let signature = memo_signature(&memo_sha, signer);
        let sig_body = format!(
            "signature_format: chio-memo-signature.v1\n\
             scheme: cosign-github-oidc-test\n\
             signer_identity: {signer}\n\
             signed_payload: memo.md:sha256\n\
             memo_sha256: {memo_sha}\n\
             signature: {signature}\n",
        );

        let memo_path = write_temp("rejected-scheme-memo.md", memo)?;
        let sig_path = write_temp("rejected-scheme-memo.sig", sig_body.as_bytes())?;

        let result = verify_memo_path(path_str(&memo_path)?, path_str(&sig_path)?);
        let _ = fs::remove_file(&memo_path);
        let _ = fs::remove_file(&sig_path);

        let err = result.err().ok_or_else(|| {
            "cosign-github-oidc-test scheme must be rejected by the verifier".to_owned()
        })?;
        assert!(
            err.contains("scheme mismatch"),
            "expected scheme mismatch error, got: {err}"
        );
        Ok(())
    }

    fn oversize_error(path: &Path, limit: u64) -> Result<String, String> {
        let path = path_str(path)?;
        Ok(format!("failed to read {path}: exceeds {limit} byte limit"))
    }

    #[test]
    fn verify_rejects_oversize_bundle() -> Result<(), String> {
        let bundle = write_temp(
            "oversize-bundle.json",
            &vec![0u8; MAX_BUNDLE_BYTES as usize + 1],
        )?;
        let result = verify_bundle_path(path_str(&bundle)?);
        let expected = oversize_error(&bundle, MAX_BUNDLE_BYTES);
        let _ = fs::remove_file(&bundle);
        assert_eq!(result.err(), Some(expected?));
        Ok(())
    }

    #[test]
    fn verify_memo_rejects_oversize_memo() -> Result<(), String> {
        let memo = write_temp("oversize-memo.md", &vec![0u8; MAX_MEMO_BYTES as usize + 1])?;
        let sig = write_temp("oversize-memo.sig", b"")?;
        let result = verify_memo_path(path_str(&memo)?, path_str(&sig)?);
        let expected = oversize_error(&memo, MAX_MEMO_BYTES);
        let _ = fs::remove_file(&memo);
        let _ = fs::remove_file(&sig);
        assert_eq!(result.err(), Some(expected?));
        Ok(())
    }

    #[test]
    fn verify_memo_rejects_oversize_sig() -> Result<(), String> {
        let memo = write_temp("oversize-sig-memo.md", b"memo\n")?;
        let sig = write_temp(
            "oversize-sig.sig",
            &vec![0u8; MAX_SIGNATURE_BYTES as usize + 1],
        )?;
        let result = verify_memo_path(path_str(&memo)?, path_str(&sig)?);
        let expected = oversize_error(&sig, MAX_SIGNATURE_BYTES);
        let _ = fs::remove_file(&memo);
        let _ = fs::remove_file(&sig);
        assert_eq!(result.err(), Some(expected?));
        Ok(())
    }

    #[test]
    fn read_bounded_accepts_file_at_limit() -> Result<(), String> {
        let path = write_temp("at-limit.bin", &[7u8; 16])?;
        let result = read_bounded(path_str(&path)?, 16);
        let over = read_bounded(path_str(&path)?, 15);
        let _ = fs::remove_file(&path);
        assert_eq!(result, Ok(vec![7u8; 16]));
        assert_eq!(over.err(), Some(oversize_error(&path, 15)?));
        Ok(())
    }

    #[test]
    fn read_bounded_rejects_directory() -> Result<(), String> {
        let dir = std::env::temp_dir();
        let dir = path_str(&dir)?;
        #[cfg(windows)]
        let expected = format!(
            "failed to read {dir}: {}",
            std::io::Error::from_raw_os_error(5)
        );
        #[cfg(not(windows))]
        let expected = format!("failed to read {dir}: not a regular file");
        assert_eq!(read_bounded(dir, 16), Err(expected));
        Ok(())
    }
}
