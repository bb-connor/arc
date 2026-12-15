mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use chio_tls::{
    chio_client, chio_server, ensure_negotiated, external_client, leaf_sha256, public_server,
    ChioTrust, ClientAuth, ExternalTrust, Identity, Profile,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CertificateError, ClientConfig, ClientConnection, ServerConfig, ServerConnection};
use sha2::{Digest, Sha256};
use x509_parser::certificate::X509Certificate;

use crate::fixtures::{
    chio_fixture, chio_fixture_pair, chio_self_signed_fixture, external_fixture,
};
use crate::*;
use support::handshake;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

const NAME: &str = "localhost";
/// A fixed time for tests that do not run a handshake.
const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 60 * 60;
const ML_DSA_87_OID: &str = "2.16.840.1.101.3.4.3.19";

fn clock() -> TestResult<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn request(usage: LeafUsage, validity_secs: u64) -> LeafRequest {
    LeafRequest {
        dns_names: vec![NAME.to_owned()],
        ip_addresses: Vec::new(),
        usage,
        validity_secs,
    }
}

fn root_at(now: u64) -> TestResult<RootCa> {
    Ok(RootCa::generate(
        "chio-pki unit test root",
        now,
        ROOT_VALIDITY_DEFAULT_SECS,
    )?)
}

fn debug_text<E: std::fmt::Debug>(error: E) -> String {
    format!("{error:?}")
}

fn parse(der: &[u8]) -> TestResult<X509Certificate<'_>> {
    let (rest, certificate) = x509_parser::parse_x509_certificate(der).map_err(debug_text)?;
    if !rest.is_empty() {
        return Err("trailing bytes after the certificate".into());
    }
    Ok(certificate)
}

fn identity(leaf: &IssuedLeaf) -> TestResult<Identity> {
    Ok(Identity::new(
        vec![leaf.certificate_der.clone()],
        PrivateKeyDer::Pkcs8(leaf.private_key_der.clone_key()),
    )?)
}

fn server_for(leaf: &IssuedLeaf) -> TestResult<ServerConfig> {
    Ok(chio_server(identity(leaf)?, ClientAuth::None, &[])?)
}

fn client_trusting(root: &CertificateDer<'static>) -> TestResult<ClientConfig> {
    Ok(chio_client(
        &ChioTrust::from_roots(vec![root.clone()])?,
        None,
        &[],
    )?)
}

fn assert_chio_negotiated(client: &ClientConnection, server: &ServerConnection) -> TestResult<()> {
    ensure_negotiated(client, Profile::Chio)?;
    ensure_negotiated(server, Profile::Chio)?;
    Ok(())
}

// Certificate contents.

#[test]
fn root_is_ml_dsa_87_ca_with_path_length_zero() -> TestResult<()> {
    let root = root_at(NOW)?;
    let certificate = parse(root.certificate_der())?;
    assert_eq!(
        certificate.public_key().algorithm.algorithm.to_id_string(),
        ML_DSA_87_OID
    );
    assert_eq!(
        certificate.signature_algorithm.algorithm.to_id_string(),
        ML_DSA_87_OID
    );
    assert!(certificate.is_ca());
    let constraints = certificate
        .basic_constraints()
        .map_err(debug_text)?
        .ok_or("the root has no basic constraints")?;
    assert_eq!(constraints.value.path_len_constraint, Some(0));
    let usage = certificate
        .key_usage()
        .map_err(debug_text)?
        .ok_or("the root has no key usage")?;
    assert!(usage.value.key_cert_sign());
    assert!(!usage.value.digital_signature());
    Ok(())
}

#[test]
fn leaf_is_ml_dsa_87_end_entity_signed_by_the_root() -> TestResult<()> {
    let root = root_at(NOW)?;
    let leaf = root.issue_leaf(&request(LeafUsage::Server, LEAF_VALIDITY_MAX_SECS), NOW)?;
    let root_certificate = parse(root.certificate_der())?;
    let certificate = parse(&leaf.certificate_der)?;
    assert_eq!(
        certificate.public_key().algorithm.algorithm.to_id_string(),
        ML_DSA_87_OID
    );
    assert_eq!(
        certificate.signature_algorithm.algorithm.to_id_string(),
        ML_DSA_87_OID
    );
    assert!(!certificate.is_ca());
    assert_eq!(
        certificate.issuer().as_raw(),
        root_certificate.subject().as_raw()
    );
    let usage = certificate
        .key_usage()
        .map_err(debug_text)?
        .ok_or("the leaf has no key usage")?;
    assert!(usage.value.digital_signature());
    assert!(!usage.value.key_cert_sign());
    Ok(())
}

#[test]
fn leaf_names_are_subject_alternative_names() -> TestResult<()> {
    let root = root_at(NOW)?;
    let leaf = root.issue_leaf(
        &LeafRequest {
            dns_names: vec!["node-1.chio.test".to_owned()],
            ip_addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            usage: LeafUsage::Server,
            validity_secs: DAY,
        },
        NOW,
    )?;
    let certificate = parse(&leaf.certificate_der)?;
    let names = certificate
        .subject_alternative_name()
        .map_err(debug_text)?
        .ok_or("the leaf has no subject alternative names")?;
    let rendered: Vec<String> = names
        .value
        .general_names
        .iter()
        .map(|name| format!("{name:?}"))
        .collect();
    assert_eq!(rendered.len(), 2);
    assert!(rendered
        .iter()
        .any(|name| name.contains("node-1.chio.test")));
    let common_name = certificate
        .subject()
        .iter_common_name()
        .next()
        .ok_or("the leaf has no common name")?
        .as_str()
        .map_err(debug_text)?
        .to_owned();
    assert_eq!(common_name, "node-1.chio.test");
    Ok(())
}

#[test]
fn leaf_usage_sets_extended_key_usage() -> TestResult<()> {
    let root = root_at(NOW)?;
    for (usage, server, client) in [
        (LeafUsage::Server, true, false),
        (LeafUsage::Client, false, true),
        (LeafUsage::ServerAndClient, true, true),
    ] {
        let leaf = root.issue_leaf(&request(usage, DAY), NOW)?;
        let certificate = parse(&leaf.certificate_der)?;
        let purposes = certificate
            .extended_key_usage()
            .map_err(debug_text)?
            .ok_or("the leaf has no extended key usage")?;
        assert_eq!(purposes.value.server_auth, server, "{usage:?}");
        assert_eq!(purposes.value.client_auth, client, "{usage:?}");
        assert!(!purposes.value.any, "{usage:?}");
        assert!(purposes.value.other.is_empty(), "{usage:?}");
    }
    Ok(())
}

// Validity bounds.

#[test]
fn leaf_validity_is_capped_at_seven_days() -> TestResult<()> {
    let root = root_at(NOW)?;
    let refused = root.issue_leaf(&request(LeafUsage::Server, 604_801), NOW);
    assert!(matches!(
        refused,
        Err(PkiError::LeafValidity {
            requested_secs: 604_801
        })
    ));
    let too_short = root.issue_leaf(&request(LeafUsage::Server, 59), NOW);
    assert!(matches!(
        too_short,
        Err(PkiError::LeafValidity { requested_secs: 59 })
    ));
    let leaf = root.issue_leaf(&request(LeafUsage::Server, 604_800), NOW)?;
    assert_eq!(leaf.not_after, NOW + 604_800);
    let certificate = parse(&leaf.certificate_der)?;
    assert_eq!(
        certificate.validity().not_after.timestamp(),
        i64::try_from(NOW + 604_800)?
    );
    Ok(())
}

#[test]
fn root_signed_leaf_above_seven_days_is_refused_even_at_the_pinned_bound() -> TestResult<()> {
    let root = root_at(NOW)?;
    for requested in [30 * DAY, PINNED_LEAF_VALIDITY_MAX_SECS] {
        let refused = root.issue_leaf(&request(LeafUsage::Server, requested), NOW);
        assert!(
            matches!(refused, Err(PkiError::LeafValidity { requested_secs }) if requested_secs == requested)
        );
    }
    Ok(())
}

#[test]
fn pinned_leaf_validity_is_capped_at_ninety_days() -> TestResult<()> {
    let refused = self_signed_leaf(&request(LeafUsage::Server, 7_776_001), NOW);
    assert!(matches!(
        refused,
        Err(PkiError::PinnedLeafValidity {
            requested_secs: 7_776_001
        })
    ));
    let leaf = self_signed_leaf(&request(LeafUsage::Server, 7_776_000), NOW)?;
    assert_eq!(leaf.not_after, NOW + 7_776_000);
    let too_short = self_signed_leaf(&request(LeafUsage::Server, 59), NOW);
    assert!(matches!(
        too_short,
        Err(PkiError::PinnedLeafValidity { requested_secs: 59 })
    ));
    Ok(())
}

#[test]
fn leaf_is_backdated_by_300_seconds() -> TestResult<()> {
    let root = root_at(NOW)?;
    let leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?;
    let expected = i64::try_from(NOW - BACKDATE_SECS)?;
    assert_eq!(
        parse(&leaf.certificate_der)?
            .validity()
            .not_before
            .timestamp(),
        expected
    );
    assert_eq!(
        parse(root.certificate_der())?
            .validity()
            .not_before
            .timestamp(),
        expected
    );
    Ok(())
}

#[test]
fn root_validity_is_bounded() -> TestResult<()> {
    for requested in [86_399, 63_072_001, 0] {
        let refused = RootCa::generate("bounded root", NOW, requested);
        assert!(
            matches!(refused, Err(PkiError::RootValidity { requested_secs }) if requested_secs == requested)
        );
    }
    let longest = RootCa::generate("bounded root", NOW, ROOT_VALIDITY_MAX_SECS)?;
    assert_eq!(
        parse(longest.certificate_der())?
            .validity()
            .not_after
            .timestamp(),
        i64::try_from(NOW + ROOT_VALIDITY_MAX_SECS)?
    );
    RootCa::generate("bounded root", NOW, DAY)?;
    Ok(())
}

#[test]
fn times_outside_the_range_are_refused() -> TestResult<()> {
    let overflow = RootCa::generate("time root", u64::MAX, DAY);
    assert!(matches!(overflow, Err(PkiError::Time)));
    let root = root_at(NOW)?;
    let before_epoch = root.issue_leaf(&request(LeafUsage::Server, DAY), BACKDATE_SECS - 1);
    assert!(matches!(before_epoch, Err(PkiError::Time)));
    let far_future = self_signed_leaf(&request(LeafUsage::Server, DAY), u64::MAX - DAY);
    assert!(matches!(far_future, Err(PkiError::Time)));
    Ok(())
}

#[test]
fn leaf_serials_are_positive_at_most_20_octets_and_differ() -> TestResult<()> {
    let root = root_at(NOW)?;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        let leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?;
        let certificate = parse(&leaf.certificate_der)?;
        let serial = certificate.raw_serial();
        assert!(
            (1..=20).contains(&serial.len()),
            "serial has {} octets",
            serial.len()
        );
        assert!(
            serial.first().is_some_and(|first| first & 0x80 == 0),
            "serial is negative"
        );
        assert!(serial.iter().any(|byte| *byte != 0), "serial is zero");
        assert!(seen.insert(serial.to_vec()), "serial repeated");
    }
    Ok(())
}

// Names.

#[test]
fn leaf_needs_a_name() -> TestResult<()> {
    let root = root_at(NOW)?;
    let nameless = LeafRequest {
        dns_names: Vec::new(),
        ip_addresses: Vec::new(),
        usage: LeafUsage::Server,
        validity_secs: DAY,
    };
    assert!(matches!(
        root.issue_leaf(&nameless, NOW),
        Err(PkiError::NoSubjectName)
    ));
    assert!(matches!(
        self_signed_leaf(&nameless, NOW),
        Err(PkiError::NoSubjectName)
    ));
    assert!(matches!(
        public_listener_request(&[]),
        Err(PkiError::NoSubjectName)
    ));
    Ok(())
}

#[test]
fn leaf_with_no_subject_alt_name_is_refused() -> TestResult<()> {
    let root = root_at(NOW)?;
    let nameless = LeafRequest {
        dns_names: Vec::new(),
        ip_addresses: Vec::new(),
        usage: LeafUsage::ServerAndClient,
        validity_secs: DAY,
    };
    assert!(matches!(
        root.issue_leaf(&nameless, NOW),
        Err(PkiError::NoSubjectName)
    ));
    assert!(matches!(
        self_signed_leaf(&nameless, NOW),
        Err(PkiError::NoSubjectName)
    ));
    let leaves = [
        root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?,
        self_signed_leaf(&request(LeafUsage::Server, DAY), NOW)?,
    ];
    for leaf in &leaves {
        let certificate = parse(&leaf.certificate_der)?;
        let names = certificate
            .subject_alternative_name()
            .map_err(debug_text)?
            .ok_or("an issued leaf has no subject alternative names")?;
        assert!(!names.value.general_names.is_empty());
    }
    Ok(())
}

#[test]
fn invalid_dns_names_are_refused() -> TestResult<()> {
    let root = root_at(NOW)?;
    for name in ["", "bad name", "under_score!", "127.0.0.1", "a..b"] {
        let refused = root.issue_leaf(
            &LeafRequest {
                dns_names: vec![name.to_owned()],
                ip_addresses: Vec::new(),
                usage: LeafUsage::Server,
                validity_secs: DAY,
            },
            NOW,
        );
        assert!(
            matches!(refused, Err(PkiError::InvalidDnsName)),
            "{name:?} was not refused as a DNS name"
        );
        assert!(matches!(
            public_listener_request(&[name.to_owned()]),
            Err(PkiError::InvalidDnsName)
        ));
    }
    Ok(())
}

#[test]
fn common_name_is_bounded() -> TestResult<()> {
    let too_long = "r".repeat(65);
    for name in ["", "bell\u{7}", too_long.as_str()] {
        assert!(
            matches!(
                RootCa::generate(name, NOW, DAY),
                Err(PkiError::InvalidCommonName)
            ),
            "{name:?} was accepted as a common name"
        );
    }
    RootCa::generate(&"r".repeat(64), NOW, DAY)?;
    let long_dns_name = format!("{}.{}", "a".repeat(30), "b".repeat(34));
    let root = root_at(NOW)?;
    let refused = root.issue_leaf(
        &LeafRequest {
            dns_names: vec![long_dns_name],
            ip_addresses: Vec::new(),
            usage: LeafUsage::Server,
            validity_secs: DAY,
        },
        NOW,
    );
    assert!(matches!(refused, Err(PkiError::InvalidCommonName)));
    Ok(())
}

// Loading a root.

#[test]
fn root_round_trips_through_pem_and_still_issues() -> TestResult<()> {
    let now = clock()?;
    let root = root_at(now)?;
    let loaded = RootCa::from_pem(&root.certificate_pem(), &root.private_key_pem())?;
    assert_eq!(loaded.certificate_der(), root.certificate_der());
    assert_eq!(*loaded.private_key_pem(), *root.private_key_pem());
    let leaf = loaded.issue_leaf(&request(LeafUsage::Server, DAY), now)?;
    let (client, server) = handshake(
        client_trusting(root.certificate_der())?,
        server_for(&leaf)?,
        NAME,
    )?;
    assert_chio_negotiated(&client, &server)
}

#[test]
fn from_pem_refuses_a_p384_root_key() -> TestResult<()> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params
        .distinguished_name
        .push(DnType::CommonName, "classical root");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key)?;
    let refused = RootCa::from_pem(&certificate.pem(), &key.serialize_pem());
    assert!(matches!(refused, Err(PkiError::RootKeyNotMlDsa87)));
    Ok(())
}

#[test]
fn from_pem_refuses_a_key_that_is_not_the_certificates_key() -> TestResult<()> {
    let first = root_at(NOW)?;
    let second = root_at(NOW)?;
    let refused = RootCa::from_pem(&first.certificate_pem(), &second.private_key_pem());
    assert!(matches!(refused, Err(PkiError::RootKeyMismatch)));
    Ok(())
}

#[test]
fn from_pem_refuses_a_leaf_as_a_root() -> TestResult<()> {
    let root = root_at(NOW)?;
    let leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?;
    let refused = RootCa::from_pem(&leaf.certificate_pem, &leaf.private_key_pem);
    assert!(matches!(refused, Err(PkiError::RootNotCa)));
    let pinned = self_signed_leaf(&request(LeafUsage::Server, DAY), NOW)?;
    let refused = RootCa::from_pem(&pinned.certificate_pem, &pinned.private_key_pem);
    assert!(matches!(refused, Err(PkiError::RootNotCa)));
    Ok(())
}

#[test]
fn root_from_pem_refuses_expanded_or_foreign_keys() -> TestResult<()> {
    let root = root_at(NOW)?;
    let certificate_pem = root.certificate_pem();
    let seed_only = PrivatePkcs8KeyDer::from_pem_slice(root.private_key_pem().as_bytes())?
        .secret_pkcs8_der()
        .to_vec();
    assert_eq!(seed_only.len(), 54);

    // The same seed-only shape under the ML-DSA-65 identifier (last arc 18).
    let mut other_algorithm = seed_only.clone();
    other_algorithm[17] = 0x12;
    // A valid key followed by one more byte, with the outer length to match.
    let mut trailing = seed_only.clone();
    trailing[1] = 0x35;
    trailing.push(0);
    // The expanded form: an OCTET STRING holding a 4896-byte expanded key.
    let mut expanded = vec![
        0x30, 0x82, 0x13, 0x38, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x03, 0x13, 0x04, 0x82, 0x13, 0x24, 0x04, 0x82, 0x13, 0x20,
    ];
    expanded.extend(std::iter::repeat_n(0x5a, 4896));
    let classical = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?.serialize_der();

    for (label, key) in [
        ("other algorithm", other_algorithm),
        ("trailing byte", trailing),
        ("expanded", expanded),
        ("P-384", classical),
    ] {
        let refused = RootCa::from_pem(&certificate_pem, &crate::pem::private_key(&key));
        assert!(
            matches!(refused, Err(PkiError::RootKeyNotMlDsa87)),
            "{label} key was not refused"
        );
    }
    RootCa::from_pem(&certificate_pem, &crate::pem::private_key(&seed_only))?;
    Ok(())
}

#[test]
fn from_pem_refuses_unreadable_input() -> TestResult<()> {
    let root = root_at(NOW)?;
    let no_key = RootCa::from_pem(&root.certificate_pem(), "not a key");
    assert!(matches!(no_key, Err(PkiError::RootUnreadable(_))));
    let no_certificate = RootCa::from_pem("not a certificate", &root.private_key_pem());
    assert!(matches!(no_certificate, Err(PkiError::RootUnreadable(_))));
    Ok(())
}

// Private keys.

#[test]
fn private_key_pem_is_seed_only_pkcs8() -> TestResult<()> {
    let root = root_at(NOW)?;
    let leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?;
    for pem_text in [root.private_key_pem(), leaf.private_key_pem.clone()] {
        let der = PrivatePkcs8KeyDer::from_pem_slice(pem_text.as_bytes())?;
        let bytes = der.secret_pkcs8_der();
        assert_eq!(bytes.len(), 54);
        assert_eq!(bytes.get(20..22), Some(&[0x80_u8, 0x20][..]));
        assert_eq!(bytes.get(22..).map(<[u8]>::len), Some(32));
    }
    let decoded = PrivatePkcs8KeyDer::from_pem_slice(leaf.private_key_pem.as_bytes())?;
    assert_eq!(
        decoded.secret_pkcs8_der(),
        leaf.private_key_der.secret_pkcs8_der()
    );
    Ok(())
}

#[test]
fn every_leaf_has_a_fresh_key() -> TestResult<()> {
    let root = root_at(NOW)?;
    let first = root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?;
    let second = root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?;
    assert_ne!(
        first.private_key_der.secret_pkcs8_der(),
        second.private_key_der.secret_pkcs8_der()
    );
    assert_ne!(
        parse(&first.certificate_der)?.raw_serial(),
        parse(&second.certificate_der)?.raw_serial()
    );
    Ok(())
}

#[test]
fn debug_output_has_no_key_material() -> TestResult<()> {
    let root = root_at(NOW)?;
    let leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?;
    let listener = public_listener_request(&[NAME.to_owned()])?;
    let texts = [
        format!("{root:?}"),
        format!("{leaf:?}"),
        format!("{listener:?}"),
    ];
    let secrets = [
        (*root.private_key_pem()).clone(),
        (*leaf.private_key_pem).clone(),
        (*listener.private_key_pem).clone(),
    ];
    for text in &texts {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        for secret in &secrets {
            for line in secret.lines().filter(|line| !line.starts_with("-----")) {
                assert!(!text.contains(line), "{text}");
            }
        }
        let key_hex: String = leaf
            .private_key_der
            .secret_pkcs8_der()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(!text.contains(&key_hex), "{text}");
    }
    let root_sha256: String = Sha256::digest(root.certificate_der().as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(texts[0].contains(&root_sha256));
    assert!(texts[1].contains(&leaf.not_after.to_string()));
    Ok(())
}

// Handshakes under the Chio profile.

#[test]
fn issued_chain_completes_a_chio_profile_handshake() -> TestResult<()> {
    let now = clock()?;
    let root = root_at(now)?;
    let leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), now)?;
    let (client, server) = handshake(
        client_trusting(root.certificate_der())?,
        server_for(&leaf)?,
        NAME,
    )?;
    assert_chio_negotiated(&client, &server)
}

#[test]
fn self_signed_leaf_is_accepted_only_under_its_own_pin() -> TestResult<()> {
    let now = clock()?;
    let leaf = self_signed_leaf(&request(LeafUsage::Server, 30 * DAY), now)?;
    let pinned = || -> TestResult<ClientConfig> {
        let trust = ChioTrust::from_roots(vec![leaf.certificate_der.clone()])?
            .with_leaf_pin(leaf.certificate_sha256());
        Ok(chio_client(&trust, None, &[])?)
    };
    let (client, server) = handshake(pinned()?, server_for(&leaf)?, NAME)?;
    assert_chio_negotiated(&client, &server)?;

    let other = self_signed_leaf(&request(LeafUsage::Server, 30 * DAY), now)?;
    let refused = handshake(pinned()?, server_for(&other)?, NAME);
    assert!(matches!(refused, Err(rustls::Error::InvalidCertificate(_))));

    let root = root_at(now)?;
    let root_signed = root.issue_leaf(&request(LeafUsage::Server, DAY), now)?;
    let refused = handshake(pinned()?, server_for(&root_signed)?, NAME);
    assert!(matches!(refused, Err(rustls::Error::InvalidCertificate(_))));
    Ok(())
}

#[test]
fn certificate_sha256_equals_the_chio_tls_pin() -> TestResult<()> {
    let root = root_at(NOW)?;
    let leaves = [
        root.issue_leaf(&request(LeafUsage::Server, DAY), NOW)?,
        self_signed_leaf(&request(LeafUsage::Server, DAY), NOW)?,
    ];
    for leaf in &leaves {
        let expected: [u8; 32] = Sha256::digest(leaf.certificate_der.as_ref()).into();
        assert_eq!(
            leaf.certificate_sha256(),
            leaf_sha256(&leaf.certificate_der)
        );
        assert_eq!(leaf.certificate_sha256(), expected);
    }
    let expected: [u8; 32] = Sha256::digest(root.certificate_der().as_ref()).into();
    assert_eq!(root.certificate_sha256(), expected);
    assert_eq!(
        root.certificate_sha256(),
        leaf_sha256(root.certificate_der())
    );
    Ok(())
}

#[test]
fn client_leaf_is_refused_as_a_server_certificate() -> TestResult<()> {
    let now = clock()?;
    let root = root_at(now)?;
    let leaf = root.issue_leaf(&request(LeafUsage::Client, DAY), now)?;
    let refused = handshake(
        client_trusting(root.certificate_der())?,
        server_for(&leaf)?,
        NAME,
    );
    assert!(matches!(
        refused,
        Err(rustls::Error::InvalidCertificate(_) | rustls::Error::AlertReceived(_))
    ));
    Ok(())
}

#[test]
fn server_leaf_is_refused_as_a_client_certificate() -> TestResult<()> {
    let now = clock()?;
    let root = root_at(now)?;
    let server_leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), now)?;
    let client_leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), now)?;
    let server = chio_server(
        identity(&server_leaf)?,
        ClientAuth::Required(vec![root.certificate_der().clone()]),
        &[],
    )?;
    let client = chio_client(
        &ChioTrust::from_roots(vec![root.certificate_der().clone()])?,
        Some(identity(&client_leaf)?),
        &[],
    )?;
    let refused = handshake(client, server, NAME);
    assert!(matches!(
        refused,
        Err(rustls::Error::InvalidCertificate(_) | rustls::Error::AlertReceived(_))
    ));
    Ok(())
}

#[test]
fn expired_leaf_is_refused() -> TestResult<()> {
    let now = clock()?;
    let issued_at = now - 8 * DAY;
    let root = root_at(issued_at)?;
    let leaf = root.issue_leaf(
        &request(LeafUsage::Server, LEAF_VALIDITY_MAX_SECS),
        issued_at,
    )?;
    let refused = handshake(
        client_trusting(root.certificate_der())?,
        server_for(&leaf)?,
        NAME,
    );
    assert!(matches!(
        refused,
        Err(rustls::Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. }
        ))
    ));
    Ok(())
}

#[test]
fn not_yet_valid_leaf_is_refused() -> TestResult<()> {
    let now = clock()?;
    let root = root_at(now)?;
    let leaf = root.issue_leaf(&request(LeafUsage::Server, DAY), now + DAY)?;
    let refused = handshake(
        client_trusting(root.certificate_der())?,
        server_for(&leaf)?,
        NAME,
    );
    assert!(matches!(
        refused,
        Err(rustls::Error::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
        ))
    ));
    Ok(())
}

#[test]
fn leaf_from_another_root_is_refused() -> TestResult<()> {
    let now = clock()?;
    let trusted = root_at(now)?;
    // A distinct subject, so the path builder finds no issuer at all. A root
    // with the trusted root's name instead fails its signature check.
    let other = RootCa::generate("chio-pki other root", now, ROOT_VALIDITY_DEFAULT_SECS)?;
    let leaf = other.issue_leaf(&request(LeafUsage::Server, DAY), now)?;
    let refused = handshake(
        client_trusting(trusted.certificate_der())?,
        server_for(&leaf)?,
        NAME,
    );
    assert!(matches!(
        refused,
        Err(rustls::Error::InvalidCertificate(
            CertificateError::UnknownIssuer
        ))
    ));
    Ok(())
}

#[test]
fn leaf_for_another_name_is_refused() -> TestResult<()> {
    let now = clock()?;
    let root = root_at(now)?;
    let leaf = root.issue_leaf(
        &LeafRequest {
            dns_names: vec!["other.chio.test".to_owned()],
            ip_addresses: Vec::new(),
            usage: LeafUsage::Server,
            validity_secs: DAY,
        },
        now,
    )?;
    let refused = handshake(
        client_trusting(root.certificate_der())?,
        server_for(&leaf)?,
        NAME,
    );
    assert!(matches!(
        refused,
        Err(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        ))
    ));
    Ok(())
}

// The public listener request.

#[test]
fn public_listener_request_is_p384() -> TestResult<()> {
    let request = public_listener_request(&["www.chio.test".to_owned()])?;
    let key = KeyPair::from_pem(&request.private_key_pem)?;
    assert!(key.is_compatible(&PKCS_ECDSA_P384_SHA384));
    assert!(request
        .csr_pem
        .starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
    let parsed = rcgen::CertificateSigningRequestParams::from_pem(&request.csr_pem)?;
    assert!(parsed.public_key.algorithm() == &PKCS_ECDSA_P384_SHA384);
    Ok(())
}

// Files.

#[test]
fn write_private_new_refuses_to_overwrite_and_sets_0600() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("key.pem");
    write_private_new(&path, b"first")?;
    let refused = write_private_new(&path, b"second");
    assert!(matches!(refused, Err(PkiError::Exists)));
    assert_eq!(std::fs::read(&path)?, b"first");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    Ok(())
}

#[test]
fn write_public_new_refuses_to_overwrite() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("cert.pem");
    write_public_new(&path, b"first")?;
    let refused = write_public_new(&path, b"second");
    assert!(matches!(refused, Err(PkiError::Exists)));
    assert_eq!(std::fs::read(&path)?, b"first");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
        assert_eq!(mode & !0o644, 0, "mode {mode:o} is wider than 0644");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn writers_refuse_a_symbolic_link() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let target = directory.path().join("target");
    std::fs::write(&target, b"unchanged")?;
    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&target, &link)?;
    assert!(matches!(
        write_private_new(&link, b"secret"),
        Err(PkiError::Exists)
    ));
    assert!(matches!(
        write_public_new(&link, b"public"),
        Err(PkiError::Exists)
    ));
    assert_eq!(std::fs::read(&target)?, b"unchanged");
    Ok(())
}

// Fixtures.

#[test]
fn fixtures_complete_handshakes_in_their_profiles() -> TestResult<()> {
    let chio = chio_fixture(&[NAME])?;
    let server = chio_server(
        Identity::new(
            vec![chio.leaf_der.clone()],
            PrivateKeyDer::Pkcs8(chio.leaf_key_der.clone_key()),
        )?,
        ClientAuth::None,
        &[],
    )?;
    let (client, server) = handshake(client_trusting(&chio.root_der)?, server, NAME)?;
    assert_chio_negotiated(&client, &server)?;

    let external = external_fixture(&[NAME])?;
    let server = public_server(
        Identity::new(
            vec![external.leaf_der.clone()],
            PrivateKeyDer::Pkcs8(external.leaf_key_der.clone_key()),
        )?,
        ClientAuth::None,
        &[],
    )?;
    let client = external_client(
        &ExternalTrust::web_pki_with(vec![external.root_der.clone()])?,
        None,
        &[],
    )?;
    let (client, server) = handshake(client, server, NAME)?;
    ensure_negotiated(&client, Profile::External)?;
    ensure_negotiated(&server, Profile::External)?;
    Ok(())
}

#[test]
fn fixture_pair_completes_mutual_tls_under_one_root() -> TestResult<()> {
    let (server_fixture, client_fixture) = chio_fixture_pair(&[NAME, "127.0.0.1"])?;
    assert_eq!(server_fixture.root_der, client_fixture.root_der);
    assert_ne!(server_fixture.leaf_der, client_fixture.leaf_der);
    let server = chio_server(
        Identity::new(
            vec![server_fixture.leaf_der.clone()],
            PrivateKeyDer::Pkcs8(server_fixture.leaf_key_der.clone_key()),
        )?,
        ClientAuth::Required(vec![server_fixture.root_der.clone()]),
        &[],
    )?;
    let client = chio_client(
        &ChioTrust::from_roots(vec![client_fixture.root_der.clone()])?,
        Some(Identity::new(
            vec![client_fixture.leaf_der.clone()],
            PrivateKeyDer::Pkcs8(client_fixture.leaf_key_der.clone_key()),
        )?),
        &[],
    )?;
    let (client, server) = handshake(client, server, "127.0.0.1")?;
    assert_chio_negotiated(&client, &server)
}

#[test]
fn self_signed_fixture_is_its_own_root() -> TestResult<()> {
    let fixture = chio_self_signed_fixture(&[NAME])?;
    assert_eq!(fixture.root_der, fixture.leaf_der);
    assert_eq!(fixture.root_pem, fixture.leaf_pem);
    let key = PrivatePkcs8KeyDer::from_pem_slice(fixture.leaf_key_pem.as_bytes())?;
    assert_eq!(
        key.secret_pkcs8_der(),
        fixture.leaf_key_der.secret_pkcs8_der()
    );
    assert_eq!(
        CertificateDer::from_pem_slice(fixture.leaf_pem.as_bytes())?,
        fixture.leaf_der
    );
    Ok(())
}
