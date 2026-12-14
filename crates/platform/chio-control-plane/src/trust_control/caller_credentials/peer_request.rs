//! The single signed body reconstructed from the routed request and the
//! configured peer identities. The transport envelope is separate.

use super::{
    is_lowercase_hex_32, normalize_cluster_url, validate_deployment, CanonicalBytes,
    CanonicalJsonWitness, PeerRequestTarget, SignedPeerFields, TrustAccessError,
    CLUSTER_PEER_SIGNATURE_SCHEME,
};
use serde::Serialize;
use url::Url;

const MAX_ADDRESS_BYTES: usize = 2_048;
const MAX_PATH_BYTES: usize = 2_048;
const MAX_QUERY_BYTES: usize = 8_192;
const MAX_ISSUED_AT: u64 = (1 << 53) - 1;

#[derive(Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum PeerMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClusterPeerRequestBody<'a> {
    scheme: &'static str,
    deployment: String,
    recipient: &'a str,
    node_id: &'a str,
    method: PeerMethod,
    path: &'a str,
    query: &'a str,
    body_sha256: &'a str,
    nonce: &'a str,
    issued_at: u64,
    // Absence of a leader term is an explicit null in the signed body.
    term: Option<u64>,
}

// Both callers already normalize these identities. Reject any remaining
// ambiguity instead of rewriting either identity while signing. Endpoint
// reachability and network policy belong to cluster configuration.
fn is_cluster_address(value: &str) -> bool {
    if value.len() > MAX_ADDRESS_BYTES
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b' ' | b'\\'))
        || !normalize_cluster_url(value).is_ok_and(|normalized| normalized == value)
    {
        return false;
    }
    // URL parsing alone accepts missing authority separators and discards
    // empty userinfo. Neither spelling is a normalized cluster address.
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && scheme.eq_ignore_ascii_case(url.scheme())
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn invalid(reason: &'static str) -> TrustAccessError {
    TrustAccessError::SignaturePayload(reason.into())
}

pub(super) fn peer_signature_payload(
    request: &PeerRequestTarget<'_>,
    signed: &SignedPeerFields<'_>,
) -> Result<CanonicalBytes<CanonicalJsonWitness>, TrustAccessError> {
    let deployment = validate_deployment(signed.deployment)?;
    if !is_cluster_address(signed.recipient) || !is_cluster_address(signed.node_id) {
        return Err(invalid("invalid cluster peer address"));
    }
    let method = match request.method {
        "GET" => PeerMethod::Get,
        "POST" => PeerMethod::Post,
        "PUT" => PeerMethod::Put,
        "PATCH" => PeerMethod::Patch,
        "DELETE" => PeerMethod::Delete,
        _ => return Err(invalid("unsupported cluster peer method")),
    };
    if request.path.is_empty() || request.path.len() > MAX_PATH_BYTES {
        return Err(invalid("cluster peer path outside its length bound"));
    }
    if request.query.len() > MAX_QUERY_BYTES {
        return Err(invalid("cluster peer query exceeds its length bound"));
    }
    if !is_lowercase_hex_32(signed.body_sha256) || !is_lowercase_hex_32(signed.nonce) {
        return Err(invalid("invalid cluster peer body digest or nonce"));
    }
    let issued_at = u64::try_from(signed.issued_at)
        .ok()
        .filter(|value| *value <= MAX_ISSUED_AT)
        .ok_or_else(|| invalid("cluster peer issue time outside the safe integer range"))?;

    CanonicalBytes::from_serializable(&ClusterPeerRequestBody {
        scheme: CLUSTER_PEER_SIGNATURE_SCHEME,
        deployment,
        recipient: signed.recipient,
        node_id: signed.node_id,
        method,
        path: request.path,
        query: request.query,
        body_sha256: signed.body_sha256,
        nonce: signed.nonce,
        issued_at,
        term: signed.term,
    })
    .map_err(|error| TrustAccessError::SignaturePayload(error.to_string()))
}

#[cfg(test)]
#[path = "peer_request/tests.rs"]
mod tests;
