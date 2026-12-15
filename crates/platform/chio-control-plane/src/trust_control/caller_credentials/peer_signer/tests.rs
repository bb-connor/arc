use super::*;
use chio_core::crypto::{Keypair, SigningMessage, SigningOutcome};
use chio_core::receipt::body::CHIO_RECEIPT_SCHEMA;
use chio_core::Error;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

// The test operator provisions the expected identity independently of any
// backend query. The replacement is never admitted for this node.
fn expected() -> PublicKey {
    Keypair::from_seed(&[147; 32]).public_key()
}

fn untrusted() -> PublicKey {
    Keypair::from_seed(&[148; 32]).public_key()
}

fn enrollment() -> Result<DisjointRoleKeys, Error> {
    DisjointRoleKeys::from_pins([(AuthorityRole::ClusterPeer, expected())])
}

fn payload(recipient: &str) -> Result<CanonicalBytes<CanonicalJsonWitness>, Error> {
    CanonicalBytes::from_serializable(&serde_json::json!({
        "scheme": CLUSTER_PEER_SIGNATURE_SCHEME,
        "deployment": "test-cluster",
        "recipient": recipient,
        "nodeId": "https://sender.example",
        "method": "POST",
        "path": "/v1/internal/authority/status",
        "query": "",
        "bodySha256": chio_core::sha256_hex(b""),
        "nonce": "1c".repeat(32),
        "issuedAt": 101,
        "term": 3
    }))
}

enum Fault {
    None,
    ForeignAtEnrollment,
    Offline,
    RotatedBeforeSigning,
    SigningFailure,
    WrongSignature,
    ForeignOutcome,
    RotatedAfterRoleCheck,
}

struct Backend {
    fault: Fault,
    node: Keypair,
    other: Keypair,
    reads: AtomicUsize,
    signs: AtomicUsize,
    after_sign: AtomicUsize,
}

impl Backend {
    fn new(fault: Fault) -> Arc<Self> {
        Arc::new(Self {
            fault,
            node: Keypair::from_seed(&[147; 32]),
            other: Keypair::from_seed(&[148; 32]),
            reads: AtomicUsize::new(0),
            signs: AtomicUsize::new(0),
            after_sign: AtomicUsize::new(0),
        })
    }

    fn peer(self: &Arc<Self>) -> RoleSigner {
        RoleSigner::new(AuthorityRole::ClusterPeer, self.clone())
    }
}

impl Signer for Backend {
    fn public_key(&self) -> Result<PublicKey, Error> {
        let read = self.reads.fetch_add(1, SeqCst);
        let signed = self.signs.load(SeqCst) != 0;
        match self.fault {
            Fault::ForeignAtEnrollment => Ok(self.other.public_key()),
            Fault::Offline if read > 0 => {
                Err(Error::SigningFailed("private backend detail".into()))
            }
            Fault::RotatedBeforeSigning if read > 0 => Ok(self.other.public_key()),
            // RoleSigner checks the reported key once inside sign(). Simulate
            // both a consistent foreign outcome and a later rotation.
            Fault::ForeignOutcome if signed && self.after_sign.fetch_add(1, SeqCst) == 0 => {
                Ok(self.other.public_key())
            }
            Fault::RotatedAfterRoleCheck if signed && self.after_sign.fetch_add(1, SeqCst) > 0 => {
                Ok(self.other.public_key())
            }
            _ => Ok(self.node.public_key()),
        }
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, Error> {
        self.signs.fetch_add(1, SeqCst);
        match self.fault {
            Fault::SigningFailure => Err(Error::SigningFailed("private signer detail".into())),
            Fault::ForeignOutcome => self.other.sign(message),
            Fault::WrongSignature => Ok(SigningOutcome {
                public_key: self.node.public_key(),
                signature: self.other.sign(message)?.signature,
            }),
            _ => self.node.sign(message),
        }
    }
}

#[test]
fn invalid_role_or_enrollment_is_refused_before_backend_access() -> TestResult {
    let backend = Backend::new(Fault::None);
    let node = expected();
    let wrong_role = RoleSigner::new(AuthorityRole::Receipt, backend.clone());
    assert!(matches!(
        ClusterPeerSigner::new(wrong_role, node.clone(), &enrollment()?),
        Err(TrustAccessError::InvalidNodeSigner)
    ));
    for policy in [
        DisjointRoleKeys::from_pins([])?,
        DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, node.clone())])?,
        DisjointRoleKeys::from_pins([(AuthorityRole::ClusterPeer, untrusted())])?,
    ] {
        assert!(matches!(
            ClusterPeerSigner::new(backend.peer(), node.clone(), &policy),
            Err(TrustAccessError::InvalidNodeSigner)
        ));
    }
    assert_eq!(backend.reads.load(SeqCst), 0);
    assert_eq!(backend.signs.load(SeqCst), 0);
    Ok(())
}

#[test]
fn canonical_request_signature_binds_schema_key_and_recipient() -> TestResult {
    let backend = Backend::new(Fault::None);
    let node = expected();
    let peer = ClusterPeerSigner::new(backend.peer(), node.clone(), &enrollment()?)?;
    assert_eq!(peer.public_key().id(), node.id());
    assert!(peer.public_key().as_bytes() == node.as_bytes());
    assert_eq!(backend.reads.load(SeqCst), 1);
    assert_eq!(backend.signs.load(SeqCst), 0);

    let body = payload("https://recipient.example")?;
    let signature = peer.sign(&body)?;
    assert_eq!(
        CLUSTER_PEER_SIGNATURE_SCHEME,
        "chio.cluster.peer-signature.v1"
    );
    verify_wrapped_bytes(&node, CLUSTER_PEER_SIGNATURE_SCHEME, &body, &signature)?;
    assert!(matches!(
        verify_wrapped_bytes(
            &node,
            CLUSTER_PEER_SIGNATURE_SCHEME,
            &payload("https://other.example")?,
            &signature
        ),
        Err(chio_core::Error::SignatureRejected)
    ));
    assert!(matches!(
        verify_wrapped_bytes(
            &untrusted(),
            CLUSTER_PEER_SIGNATURE_SCHEME,
            &body,
            &signature
        ),
        Err(chio_core::Error::SignatureRejected)
    ));
    assert!(matches!(
        verify_wrapped_bytes(&node, CHIO_RECEIPT_SCHEMA, &body, &signature),
        Err(chio_core::Error::SignatureRejected)
    ));
    assert_eq!(backend.signs.load(SeqCst), 1);
    Ok(())
}

#[test]
fn cluster_peer_key_cannot_sign_a_receipt() -> TestResult {
    let backend = Backend::new(Fault::None);
    let peer = ClusterPeerSigner::new(backend.peer(), expected(), &enrollment()?)?;
    let body = payload("https://recipient.example")?;
    assert!(matches!(
        sign_wrapped_bytes(&peer.signer, CHIO_RECEIPT_SCHEMA, &body),
        Err(Error::RoleRefusedSchema {
            role: AuthorityRole::ClusterPeer
        })
    ));
    assert_eq!(backend.signs.load(SeqCst), 0);
    Ok(())
}

#[test]
fn backend_identity_must_match_at_enrollment_and_before_signing() -> TestResult {
    let backend = Backend::new(Fault::ForeignAtEnrollment);
    assert!(matches!(
        ClusterPeerSigner::new(backend.peer(), expected(), &enrollment()?),
        Err(TrustAccessError::InvalidNodeSigner)
    ));
    assert_eq!(backend.signs.load(SeqCst), 0);

    let body = payload("https://recipient.example")?;
    for fault in [Fault::Offline, Fault::RotatedBeforeSigning] {
        let backend = Backend::new(fault);
        let peer = ClusterPeerSigner::new(backend.peer(), expected(), &enrollment()?)?;
        assert!(matches!(
            peer.sign(&body),
            Err(TrustAccessError::InvalidNodeSigner)
        ));
        assert_eq!(backend.signs.load(SeqCst), 0);
        assert!(peer.public_key().as_bytes() == expected().as_bytes());
    }
    Ok(())
}

#[test]
fn failed_or_foreign_outcome_and_late_rotation_release_nothing() -> TestResult {
    let body = payload("https://recipient.example")?;
    for fault in [
        Fault::SigningFailure,
        Fault::WrongSignature,
        Fault::ForeignOutcome,
        Fault::RotatedAfterRoleCheck,
    ] {
        let backend = Backend::new(fault);
        let peer = ClusterPeerSigner::new(backend.peer(), expected(), &enrollment()?)?;
        assert!(matches!(
            peer.sign(&body),
            Err(TrustAccessError::InvalidNodeSigner)
        ));
        assert_eq!(backend.signs.load(SeqCst), 1);
    }
    Ok(())
}
