use super::super::super::caller_credentials::PeerRequestTarget;
use super::super::*;

impl TrustControlClient {
    /// A POST to a peer's internal listener whose body is a peer envelope
    /// sealed with this node's key for that peer. `request_path` is the path
    /// and raw query exactly as sent; `inner_body` is the inner request
    /// bytes the envelope carries. Returns the request and the envelope
    /// bytes the caller sends as its body.
    pub(super) fn build_internal_peer_request(
        &self,
        client: &Agent,
        url: &str,
        request_path: &str,
        inner_body: &[u8],
        term: Option<u64>,
    ) -> Result<(ureq::RequestBuilder<ureq::typestate::WithBody>, Vec<u8>), CliError> {
        let cluster_peer_auth = self.cluster_peer_auth.as_ref().ok_or_else(|| {
            CliError::cli_other_error(
                "internal trust-control routes require a cluster peer client".to_owned(),
            )
        })?;
        let (path, query) = request_path.split_once('?').unwrap_or((request_path, ""));
        let issued_at = i64::try_from(unix_timestamp_now()?).map_err(|_| {
            CliError::cli_other_error("clock exceeds signed timestamp field".to_owned())
        })?;
        let mut nonce = [0_u8; 32];
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut nonce).map_err(|error| {
            CliError::cli_other_error(format!("cluster peer nonce generation failed: {error}"))
        })?;
        let target = PeerRequestTarget {
            method: "POST",
            path,
            query,
            body: inner_body,
        };
        let (node_id, envelope) = cluster_peer_auth
            .access
            .seal_peer_request(
                &cluster_peer_auth.recipient,
                &target,
                &nonce,
                issued_at,
                term,
            )
            .map_err(|error| CliError::cli_other_error(error.to_string()))?;
        let request = client
            .post(url)
            .header("content-type", "application/json")
            .header(CLUSTER_NODE_ID_HEADER, &node_id);
        Ok((request, envelope))
    }
}
