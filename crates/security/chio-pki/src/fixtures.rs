//! Certificates for tests. Compiled only for this crate's tests and with the
//! `fixtures` feature. The fixtures read the system clock; nothing else
//! in the crate does.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{Issuer, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

use crate::error::PkiError;
use crate::pem;
use crate::root::{
    ca_params, leaf_params, self_signed_leaf, IssuedLeaf, LeafRequest, LeafUsage, RootCa,
    SecretKey, LEAF_VALIDITY_MAX_SECS, PINNED_LEAF_VALIDITY_DEFAULT_SECS,
    ROOT_VALIDITY_DEFAULT_SECS,
};

const CHIO_ROOT_NAME: &str = "chio-pki test root";
const EXTERNAL_ROOT_NAME: &str = "chio-pki external test root";

/// A root and one leaf for tests.
pub struct Fixture {
    pub root_der: CertificateDer<'static>,
    pub root_pem: String,
    pub leaf_der: CertificateDer<'static>,
    pub leaf_pem: String,
    pub leaf_key_der: PrivatePkcs8KeyDer<'static>,
    pub leaf_key_pem: String,
}

/// ML-DSA-87 root and leaf, valid now, for the `Chio` profile. `names` are DNS names or IP literals.
pub fn chio_fixture(names: &[&str]) -> Result<Fixture, PkiError> {
    let now = now()?;
    let root = RootCa::generate(CHIO_ROOT_NAME, now, ROOT_VALIDITY_DEFAULT_SECS)?;
    let leaf = root.issue_leaf(&request(names, LEAF_VALIDITY_MAX_SECS), now)?;
    Ok(fixture(root.certificate_der(), &leaf))
}

/// A second leaf under the same root.
pub fn chio_fixture_pair(names: &[&str]) -> Result<(Fixture, Fixture), PkiError> {
    let now = now()?;
    let root = RootCa::generate(CHIO_ROOT_NAME, now, ROOT_VALIDITY_DEFAULT_SECS)?;
    let leaf_request = request(names, LEAF_VALIDITY_MAX_SECS);
    let first = root.issue_leaf(&leaf_request, now)?;
    let second = root.issue_leaf(&leaf_request, now)?;
    Ok((
        fixture(root.certificate_der(), &first),
        fixture(root.certificate_der(), &second),
    ))
}

/// One self-signed ML-DSA-87 certificate from `self_signed_leaf`; `root_der` and `leaf_der` are the same certificate.
pub fn chio_self_signed_fixture(names: &[&str]) -> Result<Fixture, PkiError> {
    let leaf = self_signed_leaf(&request(names, PINNED_LEAF_VALIDITY_DEFAULT_SECS), now()?)?;
    Ok(fixture(&leaf.certificate_der, &leaf))
}

/// P-384 root and leaf, for tests of the `External` profile only. Not reachable without the feature.
pub fn external_fixture(names: &[&str]) -> Result<Fixture, PkiError> {
    let now = now()?;
    let root_key =
        SecretKey(KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(PkiError::Generate)?);
    let root_params = ca_params(EXTERNAL_ROOT_NAME, now, ROOT_VALIDITY_DEFAULT_SECS)?;
    let root_der = root_params
        .self_signed(&root_key)
        .map_err(PkiError::Generate)?
        .der()
        .clone();
    let issuer = Issuer::new(root_params, root_key);

    let (params, _) = leaf_params(&request(names, LEAF_VALIDITY_MAX_SECS), now)?;
    let leaf_key =
        SecretKey(KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(PkiError::Generate)?);
    let leaf_der = params
        .signed_by(&leaf_key, &issuer)
        .map_err(PkiError::Generate)?
        .der()
        .clone();
    Ok(Fixture {
        root_pem: pem::certificate(root_der.as_ref()),
        root_der,
        leaf_pem: pem::certificate(leaf_der.as_ref()),
        leaf_der,
        leaf_key_der: PrivatePkcs8KeyDer::from(leaf_key.0.serialize_der()),
        leaf_key_pem: String::clone(&leaf_key.pkcs8_pem()),
    })
}

fn fixture(root: &CertificateDer<'static>, leaf: &IssuedLeaf) -> Fixture {
    Fixture {
        root_der: root.clone(),
        root_pem: pem::certificate(root.as_ref()),
        leaf_der: leaf.certificate_der.clone(),
        leaf_pem: leaf.certificate_pem.clone(),
        leaf_key_der: leaf.private_key_der.clone_key(),
        leaf_key_pem: String::clone(&leaf.private_key_pem),
    }
}

/// A leaf request for `names`, usable for server and client authentication.
fn request(names: &[&str], validity_secs: u64) -> LeafRequest {
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    for name in names {
        match name.parse::<IpAddr>() {
            Ok(address) => ip_addresses.push(address),
            Err(_) => dns_names.push((*name).to_owned()),
        }
    }
    LeafRequest {
        dns_names,
        ip_addresses,
        usage: LeafUsage::ServerAndClient,
        validity_secs,
    }
}

fn now() -> Result<u64, PkiError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| PkiError::Time)
}
