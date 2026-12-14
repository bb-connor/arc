//! Exact role labels and custody boundaries. All inputs are deterministic test data.
use chio_core_types::crypto::{AuthorityRole, Keypair, Signer, SEED_LEN};
use chio_keyring::seed_file::{RoleSeed, SeedBinding, SeedFileError, SEED_FILE_MAX_BYTES};
use zeroize::Zeroizing;

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn line(name: &str) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(SEED_FILE_MAX_BYTES));
    bytes.extend_from_slice(b"chio-seed.v1 ");
    bytes.extend_from_slice(name.as_bytes());
    bytes.push(b' ');
    for _ in 0..4 {
        bytes.extend_from_slice(b"0123456789abcdef");
    }
    bytes.push(b'\n');
    bytes
}

#[test]
fn seed_file_round_trips_for_every_binding() -> Outcome {
    let sample = Zeroizing::new([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    let mut material = Zeroizing::new([0u8; SEED_LEN]);
    for (dst, src) in material.iter_mut().zip(sample.iter().cycle()) {
        *dst = *src;
    }
    let expected = Keypair::from_seed(&material).public_key();
    let mut labels = std::collections::BTreeSet::new();
    for role in AuthorityRole::ALL {
        let binding = SeedBinding::Role(role);
        assert!(labels.insert(binding.as_str()));
        assert_eq!(binding.as_str(), role.as_str());
        let bytes = line(role.as_str());
        let parsed = RoleSeed::parse(&bytes)?;
        assert_eq!(parsed.binding(), binding);
        assert_eq!(parsed.key_id(), expected.id());
        assert_eq!(parsed.public_key(), expected);
        parsed.require(binding)?;
        let signer = parsed.role_signer(role)?;
        assert_eq!(signer.role(), role);
        assert_eq!(signer.public_key()?, expected);
    }
    assert_eq!(labels.len(), 40);
    assert!(labels.insert(SeedBinding::KeyLogBootstrap.as_str()));
    let parsed = RoleSeed::parse(&line("key_log_bootstrap"))?;
    assert_eq!(parsed.binding(), SeedBinding::KeyLogBootstrap);
    assert_eq!(parsed.bootstrap_signer()?.public_key(), expected);
    Ok(())
}

fn malformed(bytes: &[u8]) {
    match RoleSeed::parse(bytes) {
        Err(SeedFileError::Malformed) => {}
        _ => panic!("expected a fixed malformed-seed error"),
    }
}

#[test]
fn seed_file_parser_is_exact() {
    let valid = line("receipt");
    for end in 0..valid.len() {
        malformed(&valid[..end]);
    }
    for label in [
        "",
        "Receipt",
        "key_log",
        " receipt",
        "receipt ",
        "receipt\t",
        "bootstrap",
        "unknown",
    ] {
        malformed(&line(label));
    }
    malformed(&[0u8; SEED_LEN]);
    malformed(&[b'3'; 64]);
    let mut long = line("receipt");
    long.resize(SEED_FILE_MAX_BYTES + 1, b' ');
    malformed(&long);
    for extra in [
        b"\r\n".as_slice(),
        b" \n",
        b"\n\n",
        b"\nextra\n",
        b"0\n",
        b"\0\n",
    ] {
        let mut bytes = line("receipt");
        bytes.pop();
        bytes.extend_from_slice(extra);
        malformed(&bytes);
    }
    let mut short = line("receipt");
    let final_digit = short.len() - 2;
    short.remove(final_digit);
    malformed(&short);
    for pos in 0..b"chio-seed.v1 ".len() {
        let mut bytes = line("receipt");
        bytes[pos] ^= 1;
        malformed(&bytes);
    }
}

#[test]
fn role_seed_debug_redacts() -> Outcome {
    let seed = RoleSeed::parse(&line("receipt"))?;
    let shown = format!("{seed:?}");
    assert!(shown.contains("Receipt"));
    assert!(shown.contains(&seed.key_id().to_hex()));
    assert!(!shown.contains("0123456789abcdef"));
    assert!(!shown.contains("0123456789ABCDEF"));
    let raw = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    for start in 0..raw.len() {
        let mut window = raw;
        window.rotate_left(start);
        assert!(!shown
            .as_bytes()
            .windows(window.len())
            .any(|bytes| bytes == window));
    }
    Ok(())
}

#[test]
fn seed_for_another_role_is_refused_by_require() -> Outcome {
    let parsed = RoleSeed::parse(&line("receipt"))?;
    for expected in [
        SeedBinding::Role(AuthorityRole::Capability),
        SeedBinding::KeyLogBootstrap,
    ] {
        assert_eq!(
            parsed.require(expected),
            Err(SeedFileError::BindingMismatch {
                expected,
                found: SeedBinding::Role(AuthorityRole::Receipt)
            })
        );
    }
    assert!(parsed.role_signer(AuthorityRole::Capability).is_err());
    assert!(RoleSeed::parse(&line("receipt"))?
        .bootstrap_signer()
        .is_err());
    assert!(RoleSeed::parse(&line("key_log_bootstrap"))?
        .role_signer(AuthorityRole::Receipt)
        .is_err());
    Ok(())
}

#[test]
fn every_seed_digit_accepts_only_lowercase_hex() {
    let mut bytes = line("receipt");
    let end = bytes.len() - 1;
    for index in end - 2 * SEED_LEN..end {
        let original = bytes[index];
        for value in u8::MIN..=u8::MAX {
            bytes[index] = value;
            if value.is_ascii_digit() || (b'a'..=b'f').contains(&value) {
                assert!(RoleSeed::parse(&bytes).is_ok());
            } else {
                malformed(&bytes);
            }
        }
        bytes[index] = original;
    }
}
