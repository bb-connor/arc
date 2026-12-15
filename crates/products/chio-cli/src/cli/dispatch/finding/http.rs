//! The finding commands' HTTP client: the shared control agent on the
//! chio-tls Chio profile with the operator's pinned control roots, since the
//! venue is a Chio service. Redirects are refused and HTTP statuses come
//! back to the caller, so every caller decides what a non-success status
//! means.

use std::time::Duration;

/// A response with its body unread.
pub(crate) type HttpResponse = ureq::http::Response<ureq::Body>;

/// Deadline for one whole finding request.
const FINDING_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The outcome of a request that reached the server.
pub(crate) enum Reply {
    /// A 2xx response.
    Success(HttpResponse),
    /// Any other status, with its response.
    Status(u16, HttpResponse),
}

/// A request that never produced a response: TLS setup, connect, TLS
/// handshake or I/O failure.
#[derive(Debug)]
pub(crate) struct TransportFailure(String);

impl std::fmt::Display for TransportFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The venue is a Chio service, so its client is the one control agent:
/// the chio-tls Chio profile (ML-KEM-1024) trusting only the operator's
/// pinned control roots (--control-tls-roots-file), redirects refused,
/// https required except on loopback.
fn agent() -> Result<ureq::Agent, TransportFailure> {
    chio_control_plane::trust_control::control_agent(FINDING_REQUEST_TIMEOUT)
        .map_err(|error| TransportFailure(format!("TLS configuration failed: {error}")))
}

fn reply(result: Result<HttpResponse, ureq::Error>) -> Result<Reply, TransportFailure> {
    match result {
        Ok(response) if response.status().is_success() => Ok(Reply::Success(response)),
        Ok(response) => Ok(Reply::Status(response.status().as_u16(), response)),
        Err(error) => Err(TransportFailure(error.to_string())),
    }
}

/// GET `url`.
pub(crate) fn get(url: &str) -> Result<Reply, TransportFailure> {
    reply(agent()?.get(url).call())
}

/// POST a JSON `body` to `url` with a bearer token.
pub(crate) fn post_json(url: &str, bearer: &str, body: &[u8]) -> Result<Reply, TransportFailure> {
    reply(
        agent()?
            .post(url)
            .header("authorization", &format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .send(body),
    )
}

/// The response body as a reader. Callers bound what they read.
pub(crate) fn into_reader(response: HttpResponse) -> impl std::io::Read {
    response.into_body().into_reader()
}
