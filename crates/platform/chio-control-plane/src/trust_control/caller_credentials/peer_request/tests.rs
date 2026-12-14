use super::{
    peer_signature_payload, CanonicalBytes, PeerRequestTarget, SignedPeerFields, TrustAccessError,
};
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EMPTY_BODY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const NONCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn request() -> PeerRequestTarget<'static> {
    PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/%2Fstatus",
        query: "tag=a+b&tag=a%20b&empty=",
        body: b"",
    }
}

fn fields() -> SignedPeerFields<'static> {
    SignedPeerFields {
        deployment: "dep-a",
        recipient: "http://127.0.0.1:9101",
        node_id: "https://node-b.example:9101",
        body_sha256: EMPTY_BODY_SHA256,
        nonce: NONCE,
        issued_at: 0,
        term: None,
    }
}

fn refused(request: &PeerRequestTarget<'_>, fields: &SignedPeerFields<'_>) {
    assert!(matches!(
        peer_signature_payload(request, fields),
        Err(TrustAccessError::SignaturePayload(_))
    ));
}

#[test]
fn canonical_peer_body_keeps_all_fields_and_binds_raw_request_text() -> TestResult {
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        for term in [None, Some(0), Some(u64::MAX)] {
            let request = PeerRequestTarget {
                method,
                ..request()
            };
            let signed = SignedPeerFields { term, ..fields() };
            let expected = json!({
                "scheme": "chio.cluster.peer-signature.v1",
                "deployment": "dep-a",
                "recipient": "http://127.0.0.1:9101",
                "nodeId": "https://node-b.example:9101",
                "method": method,
                "path": "/v1/internal/cluster/%2Fstatus",
                "query": "tag=a+b&tag=a%20b&empty=",
                "bodySha256": EMPTY_BODY_SHA256,
                "nonce": NONCE,
                "issuedAt": 0,
                "term": term,
            });
            assert_eq!(
                peer_signature_payload(&request, &signed)?,
                CanonicalBytes::from_value(&expected)?
            );
        }
    }
    Ok(())
}

#[test]
fn cluster_peer_request_with_negative_issued_at_is_refused() {
    for issued_at in [i64::MIN, -1] {
        refused(
            &request(),
            &SignedPeerFields {
                issued_at,
                ..fields()
            },
        );
    }
}

#[test]
fn issue_time_is_bounded_but_the_cluster_term_remains_u64() -> TestResult {
    let signed = SignedPeerFields {
        issued_at: 9_007_199_254_740_991,
        term: Some(u64::MAX),
        ..fields()
    };
    let bytes = peer_signature_payload(&request(), &signed)?;
    let body: serde_json::Value = serde_json::from_slice(bytes.as_bytes())?;
    assert_eq!(body["issuedAt"].as_u64(), Some(9_007_199_254_740_991));
    assert_eq!(body["term"].as_u64(), Some(u64::MAX));
    for issued_at in [9_007_199_254_740_992, i64::MAX] {
        refused(
            &request(),
            &SignedPeerFields {
                issued_at,
                ..fields()
            },
        );
    }
    Ok(())
}

#[test]
fn peer_methods_are_closed_and_case_sensitive() {
    for method in ["", "HEAD", "OPTIONS", "CONNECT", "TRACE", "post", "POST "] {
        refused(
            &PeerRequestTarget {
                method,
                ..request()
            },
            &fields(),
        );
    }
}

#[test]
fn peer_deployment_keeps_the_stricter_access_configuration_bound() -> TestResult {
    let deployment = "a".repeat(128);
    peer_signature_payload(
        &request(),
        &SignedPeerFields {
            deployment: &deployment,
            ..fields()
        },
    )?;
    let too_long = "a".repeat(129);
    for deployment in ["", " dep", "dep ", "dep\nloy", too_long.as_str()] {
        assert!(matches!(
            peer_signature_payload(
                &request(),
                &SignedPeerFields {
                    deployment,
                    ..fields()
                }
            ),
            Err(TrustAccessError::InvalidDeployment(_))
        ));
    }
    Ok(())
}

#[test]
fn peer_addresses_are_bounded_normalized_cluster_urls() -> TestResult {
    let prefix = "https://node.example/";
    let at_bound = format!("{prefix}{}", "a".repeat(2_048 - prefix.len()));
    for address in [
        "http://[::1]:9100",
        "https://node.example:443",
        at_bound.as_str(),
    ] {
        peer_signature_payload(
            &request(),
            &SignedPeerFields {
                recipient: address,
                ..fields()
            },
        )?;
        peer_signature_payload(
            &request(),
            &SignedPeerFields {
                node_id: address,
                ..fields()
            },
        )?;
    }
    let too_long = format!("{at_bound}a");
    for address in [
        "",
        "/",
        "node-a",
        "https:node-a",
        "https:///node-a",
        "https://node-a:65536",
        "ftp://node-a",
        " https://node-a",
        "https://node-a/",
        "https://no\nde-a",
        "https://node-a\\path",
        "https://@node-a",
        "https://user:pwd@node-a",
        "https://node-a?x=1",
        "https://node-a#x",
        too_long.as_str(),
    ] {
        refused(
            &request(),
            &SignedPeerFields {
                recipient: address,
                ..fields()
            },
        );
        refused(
            &request(),
            &SignedPeerFields {
                node_id: address,
                ..fields()
            },
        );
    }
    Ok(())
}

#[test]
fn path_and_raw_query_bounds_are_inclusive() -> TestResult {
    let path = format!("/{}", "p".repeat(2_047));
    let query = "q".repeat(8_192);
    let target = PeerRequestTarget {
        path: &path,
        query: &query,
        ..request()
    };
    peer_signature_payload(&target, &fields())?;
    peer_signature_payload(
        &PeerRequestTarget {
            path: "/",
            query: "",
            ..request()
        },
        &fields(),
    )?;
    refused(&PeerRequestTarget { path: "", ..target }, &fields());
    refused(
        &PeerRequestTarget {
            path: &format!("{path}x"),
            ..target
        },
        &fields(),
    );
    refused(
        &PeerRequestTarget {
            query: &format!("{query}x"),
            ..target
        },
        &fields(),
    );
    Ok(())
}

#[test]
fn digest_and_nonce_each_require_exactly_64_lowercase_hex_digits() {
    for invalid in [
        String::new(),
        "0".repeat(63),
        "0".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        format!("{} ", "0".repeat(63)),
    ] {
        refused(
            &request(),
            &SignedPeerFields {
                body_sha256: &invalid,
                ..fields()
            },
        );
        refused(
            &request(),
            &SignedPeerFields {
                nonce: &invalid,
                ..fields()
            },
        );
    }
}
