use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{
    compare_audit_wire_requests, BrokerAuditComparisonSalt, BrokerAuditReferenceRequest,
    BrokerAuditWireComparison,
};
use crate::backend::SecretMaterial;
use crate::proof::{body_digest, caller_header_digest, caller_option_digest, RequestProof};
use crate::protocol::{
    BrokerDestination, BrokerRequest, BrokerScheme, HeaderField, RequestConstraints,
    MAX_HEADER_COUNT,
};
use crate::provider::{rejects_forbidden_caller_header, ProviderAdapter};
use crate::service::DEFAULT_BROKER_IPC_DEADLINE_MS;
use crate::{BrokerError, Result};

const MAX_RESOLVED_ADDRESSES: usize = 16;
const MAX_RESOLUTIONS_IN_FLIGHT: usize = 4;
pub(super) const MAX_RESPONSE_HEAD_BYTES: usize = 16_384;

/// Fixed server-owned bound on how long preparation waits for destination
/// resolution, measured from the start of pinning. It equals the broker's
/// default control deadline and does not follow operator-configured IPC
/// deadlines; a shorter signed request timeout tightens it and a longer one
/// never extends it. A lookup that outlives the wait keeps its in-flight slot
/// until its resolver thread exits.
const PREPARATION_RESOLUTION_BUDGET: Duration =
    Duration::from_millis(DEFAULT_BROKER_IPC_DEADLINE_MS);

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 300 | 301 | 302 | 303 | 305 | 307 | 308)
}

mod local_adapter;
pub(crate) mod rustls_transport;
pub use local_adapter::LocalHttpsAdapterConfig;

pub(crate) use rustls_transport::RustlsPinnedHttpsTransport;

pub(crate) trait DestinationResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>>;
}

pub(crate) struct PinnedHttpsRequest {
    scheme: BrokerScheme,
    original_hostname: String,
    pinned_address: IpAddr,
    port: u16,
    method: String,
    path_and_query: String,
    caller_headers: Vec<HeaderField>,
    secret_headers: Vec<crate::provider::SecretHeader>,
    body: Vec<u8>,
    timeout_ms: u64,
    response_limit_bytes: u64,
    redirects_allowed: bool,
}

impl Drop for PinnedHttpsRequest {
    fn drop(&mut self) {
        #[cfg(test)]
        let populated = !self.body.is_empty()
            || self
                .caller_headers
                .iter()
                .any(|header| !header.value.is_empty());
        crate::private_request_wire::zeroize_caller_bytes(&mut self.caller_headers, &mut self.body);
        #[cfg(test)]
        crate::private_request_wire::observe_caller_drop(
            crate::private_request_wire::CallerOwner::Pinned,
            populated,
            self.body.is_empty()
                && self
                    .caller_headers
                    .iter()
                    .all(|header| header.value.is_empty()),
        );
    }
}

/// Secret-bearing, DNS-pinned request retained only inside brokerd between
/// pre-dispatch preparation and the post-capture network boundary.
pub(crate) struct PreparedHttpsDispatch {
    outbound: PinnedHttpsRequest,
}

impl PinnedHttpsRequest {
    #[cfg(test)]
    #[must_use]
    pub(crate) fn original_hostname(&self) -> &str {
        &self.original_hostname
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn pinned_address(&self) -> IpAddr {
        self.pinned_address
    }

    #[cfg(test)]
    pub(crate) fn secret_headers(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.secret_headers
            .iter()
            .map(|header| (header.name(), header.expose_secret()))
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn redirects_allowed(&self) -> bool {
        self.redirects_allowed
    }
}

pub(crate) struct RawHttpsResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<HeaderField>,
    pub(crate) decoded_body_chunks: Vec<Vec<u8>>,
    /// Exact HTTP status line, header lines, and terminating CRLF bytes consumed on the wire.
    pub(crate) response_head_bytes: usize,
    pub(crate) connected_address: IpAddr,
    pub(crate) tls_server_name: String,
    pub(crate) redirected: bool,
}

impl Drop for RawHttpsResponse {
    fn drop(&mut self) {
        zeroize_headers(&mut self.headers);
        for chunk in &mut self.decoded_body_chunks {
            chunk.zeroize();
        }
    }
}

pub(crate) trait PinnedHttpsTransport: Send + Sync {
    fn dispatch(&self, request: PinnedHttpsRequest) -> Result<RawHttpsResponse>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NetworkPolicy {
    pub(crate) allow_loopback_test: bool,
    pub(crate) allow_exact_address: Option<IpAddr>,
}

impl NetworkPolicy {
    #[must_use]
    pub(crate) const fn production() -> Self {
        Self {
            allow_loopback_test: false,
            allow_exact_address: None,
        }
    }
}

/// Secret-bearing transport selection is fixed for production callers.
///
/// Resolver and transport injection is not public, so this example must not
/// compile: an external caller cannot route credential-bearing requests through
/// a transport of its choice.
///
/// ```compile_fail
/// use std::net::IpAddr;
/// use std::sync::Arc;
/// use chio_secret_broker::generic_https::{
///     DestinationResolver, GenericHttpsExecutor, NetworkPolicy, PinnedHttpsRequest,
///     PinnedHttpsTransport, RawHttpsResponse,
/// };
/// use chio_secret_broker::{BrokerError, Result};
///
/// struct AlternateResolver;
///
/// impl DestinationResolver for AlternateResolver {
///     fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>> {
///         Ok(vec!["93.184.216.34".parse().expect("public address")])
///     }
/// }
///
/// struct AlternateTransport;
///
/// impl PinnedHttpsTransport for AlternateTransport {
///     fn dispatch(&self, _request: PinnedHttpsRequest) -> Result<RawHttpsResponse> {
///         Err(BrokerError::Upstream("alternate transport selected".to_string()))
///     }
/// }
///
/// let _executor = GenericHttpsExecutor::new(
///     Arc::new(AlternateResolver),
///     Arc::new(AlternateTransport),
///     NetworkPolicy::production(),
/// );
/// ```
pub struct GenericHttpsExecutor {
    resolver: Arc<dyn DestinationResolver>,
    transport: Arc<dyn PinnedHttpsTransport>,
    network_policy: NetworkPolicy,
    exact_destination: Option<(String, u16)>,
    resolutions_in_flight: Arc<AtomicUsize>,
}

/// A destination resolved and checked against the network policy exactly
/// once. Preparation dispatches only to this address and only for this
/// destination, so no later lookup can substitute a rebound address.
pub(crate) struct PinnedDestination {
    destination: BrokerDestination,
    address: IpAddr,
}

/// Counts one resolver lookup against the executor's in-flight cap until the
/// lookup itself returns, including a lookup its caller stopped waiting for.
struct ResolutionSlot(Arc<AtomicUsize>);

impl ResolutionSlot {
    fn acquire(in_flight: &Arc<AtomicUsize>) -> Result<Self> {
        in_flight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_RESOLUTIONS_IN_FLIGHT).then_some(count + 1)
            })
            .map_err(|_| {
                BrokerError::Upstream("destination resolution capacity is exhausted".to_string())
            })?;
        Ok(Self(Arc::clone(in_flight)))
    }
}

impl Drop for ResolutionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) enum HttpsDispatchFailure {
    Transport(BrokerError),
    Response(BrokerError),
}

impl GenericHttpsExecutor {
    /// Construct the only production executor, with system DNS, direct pinned
    /// rustls transport, and the production network policy.
    pub fn production() -> Result<Self> {
        Ok(Self {
            resolver: Arc::new(SystemDestinationResolver),
            transport: Arc::new(RustlsPinnedHttpsTransport::new()?),
            network_policy: NetworkPolicy::production(),
            exact_destination: None,
            resolutions_in_flight: Arc::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn new(
        resolver: Arc<dyn DestinationResolver>,
        transport: Arc<dyn PinnedHttpsTransport>,
        network_policy: NetworkPolicy,
    ) -> Self {
        Self {
            resolver,
            transport,
            network_policy,
            exact_destination: None,
            resolutions_in_flight: Arc::default(),
        }
    }

    pub(crate) fn preflight(
        &self,
        request: &BrokerRequest,
        constraints: &RequestConstraints,
        proof: &RequestProof,
    ) -> Result<PinnedDestination> {
        validate_request_before_secret_use(request, constraints)?;
        if proof.body.body_sha256 != body_digest(&request.body)
            || proof.body.caller_headers_sha256 != caller_header_digest(&request.headers)?
            || proof.body.caller_options_sha256 != caller_option_digest(&request.options)?
        {
            return Err(BrokerError::AuthorizationDenied(
                "request changed after proof verification".to_string(),
            ));
        }
        self.pin_destination(request)
    }

    pub(crate) fn prepare(
        &self,
        provider: &dyn ProviderAdapter,
        request: &BrokerRequest,
        constraints: &RequestConstraints,
        credential: &SecretMaterial,
        pinned: &PinnedDestination,
    ) -> Result<PreparedHttpsDispatch> {
        validate_request_before_secret_use(request, constraints)?;
        let mut prepared = provider.prepare(request, constraints, credential)?;
        let destination = &prepared.caller.destination;
        if *destination != pinned.destination {
            return Err(BrokerError::AuthorizationDenied(
                "prepared destination differs from its pinned resolution".to_string(),
            ));
        }
        Ok(PreparedHttpsDispatch {
            outbound: PinnedHttpsRequest {
                scheme: destination.scheme,
                original_hostname: destination.normalized_host.clone(),
                pinned_address: pinned.address,
                port: destination.explicit_port,
                method: destination.method.clone(),
                path_and_query: destination.exact_path_and_query.clone(),
                caller_headers: std::mem::take(&mut prepared.caller.headers),
                secret_headers: std::mem::take(&mut prepared.secret_headers),
                body: std::mem::take(&mut prepared.caller.body),
                timeout_ms: prepared.caller.options.timeout_ms,
                response_limit_bytes: prepared.caller.options.response_limit_bytes,
                redirects_allowed: false,
            },
        })
    }

    pub(crate) fn compare_prepared_request_for_audit(
        &self,
        provider: &dyn ProviderAdapter,
        request: &BrokerRequest,
        constraints: &RequestConstraints,
        credential: &SecretMaterial,
        comparison_salt: &BrokerAuditComparisonSalt,
        reference: BrokerAuditReferenceRequest,
    ) -> Result<BrokerAuditWireComparison> {
        validate_request_before_secret_use(request, constraints)?;
        let mut prepared = provider.prepare(request, constraints, credential)?;
        let destination = &prepared.caller.destination;
        let outbound = PinnedHttpsRequest {
            scheme: destination.scheme,
            original_hostname: destination.normalized_host.clone(),
            pinned_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: destination.explicit_port,
            method: destination.method.clone(),
            path_and_query: destination.exact_path_and_query.clone(),
            caller_headers: std::mem::take(&mut prepared.caller.headers),
            secret_headers: std::mem::take(&mut prepared.secret_headers),
            body: std::mem::take(&mut prepared.caller.body),
            timeout_ms: prepared.caller.options.timeout_ms,
            response_limit_bytes: prepared.caller.options.response_limit_bytes,
            redirects_allowed: false,
        };
        let request_head = rustls_transport::build_request_head(&outbound)?;
        compare_audit_wire_requests(comparison_salt, &request_head, &outbound.body, reference)
    }

    #[cfg(test)]
    pub(crate) fn dispatch(
        &self,
        prepared: PreparedHttpsDispatch,
        constraints: &RequestConstraints,
        credential: &SecretMaterial,
    ) -> Result<(u16, Vec<HeaderField>, Vec<u8>)> {
        self.dispatch_evidenced(prepared, constraints, credential)
            .map_err(|failure| match failure {
                HttpsDispatchFailure::Transport(error) | HttpsDispatchFailure::Response(error) => {
                    error
                }
            })
    }

    pub(crate) fn dispatch_evidenced(
        &self,
        prepared: PreparedHttpsDispatch,
        constraints: &RequestConstraints,
        credential: &SecretMaterial,
    ) -> std::result::Result<(u16, Vec<HeaderField>, Vec<u8>), HttpsDispatchFailure> {
        let pinned = prepared.outbound.pinned_address;
        let original_hostname = prepared.outbound.original_hostname.clone();
        let method = prepared.outbound.method.clone();
        let response_limit_bytes = prepared.outbound.response_limit_bytes;
        let mut response = self
            .transport
            .dispatch(prepared.outbound)
            .map_err(BrokerError::redacted)
            .map_err(HttpsDispatchFailure::Transport)?;
        let validated = (|| -> Result<(u16, Vec<HeaderField>, Vec<u8>)> {
            if response.connected_address != pinned || response.tls_server_name != original_hostname
            {
                return Err(BrokerError::Upstream(
                    "transport did not preserve DNS pinning and original-host TLS".to_string(),
                ));
            }
            if response.redirected || is_redirect_status(response.status) {
                return Err(BrokerError::ResponseRejected(
                    "redirect responses are forbidden".to_string(),
                ));
            }
            if !(200..=599).contains(&response.status) {
                return Err(BrokerError::ResponseRejected(
                    "upstream returned an informational or invalid HTTP status".to_string(),
                ));
            }
            let framing = validate_response_framing(&response.headers, &method, response.status)?;
            let limit =
                usize::try_from(constraints.maximum_response_bytes.min(response_limit_bytes))
                    .map_err(|_| {
                        BrokerError::InvalidRequest("response limit exceeds usize".to_string())
                    })?;
            let minimum_head_bytes = minimum_response_head_bytes(&response.headers)?;
            if response.response_head_bytes < minimum_head_bytes
                || response.response_head_bytes > MAX_RESPONSE_HEAD_BYTES
                || response.response_head_bytes > limit
            {
                return Err(BrokerError::ResponseRejected(
                    "response head violates the signed combined byte limit".to_string(),
                ));
            }
            let body_limit = limit - response.response_head_bytes;
            let mut decoded_body_bytes = 0_usize;
            for chunk in &response.decoded_body_chunks {
                decoded_body_bytes =
                    decoded_body_bytes.checked_add(chunk.len()).ok_or_else(|| {
                        BrokerError::ResponseRejected("response size overflow".to_string())
                    })?;
                if decoded_body_bytes > body_limit {
                    return Err(BrokerError::ResponseRejected(
                        "response headers and decoded body exceed the signed combined byte limit"
                            .to_string(),
                    ));
                }
            }
            let mut body = Vec::with_capacity(decoded_body_bytes);
            for mut chunk in std::mem::take(&mut response.decoded_body_chunks) {
                body.extend_from_slice(&chunk);
                chunk.zeroize();
            }
            match framing {
                ResponseFraming::Fixed(expected) if body.len() != expected => {
                    body.zeroize();
                    return Err(BrokerError::ResponseRejected(
                        "decoded response length does not match content length".to_string(),
                    ));
                }
                ResponseFraming::BodyFree if !body.is_empty() => {
                    body.zeroize();
                    return Err(BrokerError::ResponseRejected(
                        "body-free response contained decoded body bytes".to_string(),
                    ));
                }
                ResponseFraming::Fixed(_)
                | ResponseFraming::Chunked
                | ResponseFraming::BodyFree => {}
            }
            let mut headers = match sanitize_response_headers(
                std::mem::take(&mut response.headers),
                credential,
            ) {
                Ok(headers) => headers,
                Err(error) => {
                    body.zeroize();
                    return Err(error);
                }
            };
            if contains_secret(&body, credential.expose_secret()) {
                body.zeroize();
                zeroize_headers(&mut headers);
                return Err(BrokerError::ResponseRejected(
                    "response body contains credential material".to_string(),
                ));
            }
            Ok((response.status, headers, body))
        })();
        validated.map_err(HttpsDispatchFailure::Response)
    }

    fn pin_destination(&self, request: &BrokerRequest) -> Result<PinnedDestination> {
        let deadline = Instant::now()
            .checked_add(preparation_resolution_budget(request.options.timeout_ms))
            .ok_or_else(|| {
                BrokerError::InvalidRequest("destination resolution deadline overflow".to_string())
            })?;
        let destination = &request.destination;
        if self.exact_destination.as_ref().is_some_and(|(host, port)| {
            destination.scheme != BrokerScheme::Https
                || &destination.normalized_host != host
                || &destination.explicit_port != port
        }) {
            return Err(BrokerError::AuthorizationDenied(
                "request differs from the installed local adapter".into(),
            ));
        }
        let literal_address = destination.normalized_host.parse::<IpAddr>().ok();
        if literal_address.is_some() && literal_address != self.network_policy.allow_exact_address {
            return Err(BrokerError::AuthorizationDenied(
                "IP-literal destinations require a matching exact exception".to_string(),
            ));
        }
        let resolved = if let Some(address) = literal_address {
            vec![address]
        } else {
            self.resolve_within(
                &destination.normalized_host,
                destination.explicit_port,
                deadline,
            )?
        };
        Ok(PinnedDestination {
            destination: destination.clone(),
            address: validate_resolution(&resolved, self.network_policy)?,
        })
    }

    /// Resolve on a detached thread and accept only a result observed before
    /// the absolute `deadline`, which already includes slot acquisition and
    /// thread setup. A stalled lookup keeps its slot until the resolver
    /// returns, so abandoned lookups never exceed `MAX_RESOLUTIONS_IN_FLIGHT`.
    fn resolve_within(&self, host: &str, port: u16, deadline: Instant) -> Result<Vec<IpAddr>> {
        let slot = ResolutionSlot::acquire(&self.resolutions_in_flight)?;
        let resolver = Arc::clone(&self.resolver);
        let host = host.to_string();
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("chio-broker-resolve".to_string())
            .spawn(move || {
                let _slot = slot;
                let _ = sender.send(resolver.resolve(&host, port).map_err(BrokerError::redacted));
            })
            .map_err(|_| BrokerError::Upstream("destination resolution failed".to_string()))?;
        let received = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        accept_resolution(received, Instant::now(), deadline)
    }
}

fn preparation_resolution_budget(signed_timeout_ms: u64) -> Duration {
    Duration::from_millis(signed_timeout_ms).min(PREPARATION_RESOLUTION_BUDGET)
}

/// Accepts a resolver answer only when it was observed before `deadline`; an
/// answer that arrives at or after it is refused like a lookup that never
/// returned.
fn accept_resolution(
    received: std::result::Result<Result<Vec<IpAddr>>, RecvTimeoutError>,
    observed_at: Instant,
    deadline: Instant,
) -> Result<Vec<IpAddr>> {
    match received {
        Ok(resolved) if observed_at < deadline => resolved,
        Ok(_) | Err(RecvTimeoutError::Timeout) => Err(BrokerError::Upstream(
            "destination resolution timed out".to_string(),
        )),
        Err(RecvTimeoutError::Disconnected) => Err(BrokerError::Upstream(
            "destination resolution failed".to_string(),
        )),
    }
}

#[derive(Debug, Default)]
pub(crate) struct SystemDestinationResolver;

impl DestinationResolver for SystemDestinationResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>> {
        let addresses = (host, port)
            .to_socket_addrs()
            .map_err(|_| BrokerError::Upstream("destination resolution failed".to_string()))?
            .map(|address| address.ip())
            .take(MAX_RESOLVED_ADDRESSES + 1)
            .collect::<Vec<_>>();
        if addresses.is_empty() || addresses.len() > MAX_RESOLVED_ADDRESSES {
            return Err(BrokerError::AuthorizationDenied(
                "DNS resolution is empty or exceeds the address limit".to_string(),
            ));
        }
        Ok(addresses)
    }
}

pub(crate) fn validate_request_before_secret_use(
    request: &BrokerRequest,
    constraints: &RequestConstraints,
) -> Result<()> {
    request.validate_bounds()?;
    constraints.validate()?;
    let body_length = u64::try_from(request.body.len())
        .map_err(|_| BrokerError::InvalidRequest("request body length overflow".to_string()))?;
    if body_length > constraints.maximum_body_bytes
        || body_digest(&request.body) != constraints.required_body_sha256
        || request.options.timeout_ms > constraints.maximum_timeout_ms
        || request.options.response_limit_bytes > constraints.maximum_response_bytes
        || (request.options.streaming && !constraints.streaming_allowed)
        || request.approved_preview_sha256 != constraints.required_preview_sha256
    {
        return Err(BrokerError::AuthorizationDenied(
            "request body, preview, or caller options violate signed constraints".to_string(),
        ));
    }
    let allowed: BTreeSet<&str> = constraints
        .allowed_caller_headers
        .iter()
        .map(String::as_str)
        .collect();
    for header in &request.headers {
        if rejects_forbidden_caller_header(header)
            || !allowed.contains(header.name.as_str())
            || constraints
                .provider_owned_headers
                .binary_search(&header.name)
                .is_ok()
        {
            return Err(BrokerError::AuthorizationDenied(
                "caller supplied a forbidden or unlisted header".to_string(),
            ));
        }
    }
    let _ = caller_header_digest(&request.headers)?;
    let _ = caller_option_digest(&request.options)?;
    Ok(())
}

fn validate_resolution(addresses: &[IpAddr], policy: NetworkPolicy) -> Result<IpAddr> {
    if addresses.is_empty() || addresses.len() > MAX_RESOLVED_ADDRESSES {
        return Err(BrokerError::AuthorizationDenied(
            "DNS resolution is empty or oversized".to_string(),
        ));
    }
    let mut unique = BTreeSet::new();
    for address in addresses {
        if !unique.insert(*address) {
            continue;
        }
        if Some(*address) == policy.allow_exact_address {
            continue;
        }
        if is_restricted(*address, policy.allow_loopback_test) {
            return Err(BrokerError::AuthorizationDenied(
                "DNS resolved to a restricted address".to_string(),
            ));
        }
    }
    addresses
        .first()
        .copied()
        .ok_or_else(|| BrokerError::AuthorizationDenied("DNS resolution is empty".to_string()))
}

#[must_use]
pub fn is_restricted(address: IpAddr, allow_loopback_test: bool) -> bool {
    match address {
        IpAddr::V4(address) => restricted_v4(address, allow_loopback_test),
        IpAddr::V6(address) => restricted_v6(address, allow_loopback_test),
    }
}

fn restricted_v4(address: Ipv4Addr, allow_loopback_test: bool) -> bool {
    let octets = address.octets();
    (!allow_loopback_test && address.is_loopback())
        || address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_unspecified()
        || address.is_broadcast()
        || octets[0] == 0
        || octets[0] >= 224
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 198 && octets[1] == 18)
        || (octets[0] == 198 && octets[1] == 19)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
}

fn restricted_v6(address: Ipv6Addr, allow_loopback_test: bool) -> bool {
    if address.is_loopback() {
        return !allow_loopback_test;
    }
    let segments = address.segments();
    let is_global_unicast_prefix = (segments[0] & 0xe000) == 0x2000;
    let is_teredo = segments[0] == 0x2001 && segments[1] == 0;
    let is_orchid =
        segments[0] == 0x2001 && (segments[1] == 0x0010 || (segments[1] & 0xfff0) == 0x0020);
    address.is_unspecified()
        || address.is_multicast()
        || !is_global_unicast_prefix
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || is_teredo
        || is_orchid
        || segments[0] == 0x2002
        || address
            .to_ipv4_mapped()
            .is_some_and(|mapped| restricted_v4(mapped, allow_loopback_test))
}

fn sanitize_response_headers(
    mut headers: Vec<HeaderField>,
    credential: &SecretMaterial,
) -> Result<Vec<HeaderField>> {
    if headers.len() > MAX_HEADER_COUNT {
        zeroize_headers(&mut headers);
        return Err(BrokerError::ResponseRejected(
            "upstream response has too many headers".to_string(),
        ));
    }
    if headers.iter().any(|header| {
        let normalized_name = Zeroizing::new(header.name.to_ascii_lowercase());
        contains_secret(&header.value, credential.expose_secret())
            || contains_secret(header.name.as_bytes(), credential.expose_secret())
            || contains_secret(normalized_name.as_bytes(), credential.expose_secret())
    }) {
        zeroize_headers(&mut headers);
        return Err(BrokerError::ResponseRejected(
            "response header contains credential material".to_string(),
        ));
    }
    let mut sanitized = Vec::new();
    let mut invalid_header = false;
    for original in &mut headers {
        let normalized = HeaderField::normalized(&original.name, &original.value);
        original.name.zeroize();
        original.value.zeroize();
        let mut header = match normalized {
            Ok(header) => header,
            Err(_) => {
                invalid_header = true;
                break;
            }
        };
        if matches!(
            header.name.as_str(),
            "set-cookie" | "www-authenticate" | "proxy-authenticate" | "authorization"
        ) {
            header.value.zeroize();
            continue;
        }
        sanitized.push(header);
    }
    if invalid_header {
        zeroize_headers(&mut headers);
        zeroize_headers(&mut sanitized);
        return Err(BrokerError::ResponseRejected(
            "upstream response header is invalid".to_string(),
        ));
    }
    // Sign a name-sorted vector while retaining the wire value order of repeated
    // response fields (RFC 9110 section 5.3). Request uniqueness is a separate
    // contract; framing validation already rejects ambiguous length/encoding.
    sanitized.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(sanitized)
}

fn zeroize_headers(headers: &mut [HeaderField]) {
    for header in headers {
        header.name.zeroize();
        header.value.zeroize();
    }
}

fn minimum_response_head_bytes(headers: &[HeaderField]) -> Result<usize> {
    if headers.len() > MAX_HEADER_COUNT {
        return Err(BrokerError::ResponseRejected(
            "upstream response has too many headers".to_string(),
        ));
    }
    // "HTTP/1.1 " + three status digits + CRLF + final CRLF.
    headers.iter().try_fold(16_usize, |total, header| {
        let mut normalized =
            HeaderField::normalized(&header.name, &header.value).map_err(|_| {
                BrokerError::ResponseRejected("upstream response header is invalid".to_string())
            })?;
        let matches = normalized == *header;
        normalized.value.zeroize();
        if !matches {
            return Err(BrokerError::ResponseRejected(
                "upstream response header is not normalized".to_string(),
            ));
        }
        total
            .checked_add(header.name.len())
            .and_then(|value| value.checked_add(1))
            .and_then(|value| value.checked_add(header.value.len()))
            .and_then(|value| value.checked_add(2))
            .ok_or_else(|| {
                BrokerError::ResponseRejected("response header size overflow".to_string())
            })
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseFraming {
    Fixed(usize),
    Chunked,
    BodyFree,
}

fn validate_response_framing(
    headers: &[HeaderField],
    request_method: &str,
    status: u16,
) -> Result<ResponseFraming> {
    let mut content_length = None;
    let mut transfer_chunked = false;
    for header in headers {
        match header.name.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(BrokerError::ResponseRejected(
                        "duplicate content length is forbidden".to_string(),
                    ));
                }
                let text = std::str::from_utf8(&header.value).map_err(|_| {
                    BrokerError::ResponseRejected("content length is invalid".to_string())
                })?;
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(BrokerError::ResponseRejected(
                        "content length is invalid".to_string(),
                    ));
                }
                content_length = Some(text.parse::<usize>().map_err(|_| {
                    BrokerError::ResponseRejected("content length overflows".to_string())
                })?);
            }
            "transfer-encoding" => {
                if transfer_chunked || !header.value.eq_ignore_ascii_case(b"chunked") {
                    return Err(BrokerError::ResponseRejected(
                        "unsupported transfer coding".to_string(),
                    ));
                }
                transfer_chunked = true;
            }
            "content-encoding" => {
                return Err(BrokerError::ResponseRejected(
                    "compressed upstream responses are unsupported".to_string(),
                ));
            }
            "trailer" => {
                return Err(BrokerError::ResponseRejected(
                    "response trailers are unsupported".to_string(),
                ));
            }
            _ => {}
        }
    }
    if content_length.is_some() && transfer_chunked {
        return Err(BrokerError::ResponseRejected(
            "content length and transfer encoding cannot be combined".to_string(),
        ));
    }
    let body_forbidden = status == 204 || status == 205;
    let body_absent = status == 304;
    if request_method == "HEAD" || body_forbidden || body_absent {
        if transfer_chunked || (body_forbidden && content_length.is_some_and(|length| length != 0))
        {
            return Err(BrokerError::ResponseRejected(
                "body-free response cannot declare a body".to_string(),
            ));
        }
        return Ok(ResponseFraming::BodyFree);
    }
    match (content_length, transfer_chunked) {
        (Some(length), false) => Ok(ResponseFraming::Fixed(length)),
        (None, true) => Ok(ResponseFraming::Chunked),
        (None, false) => Err(BrokerError::ResponseRejected(
            "upstream response has no supported body framing".to_string(),
        )),
        (Some(_), true) => Err(BrokerError::ResponseRejected(
            "content length and transfer encoding cannot be combined".to_string(),
        )),
    }
}

fn contains_secret(haystack: &[u8], secret: &[u8]) -> bool {
    !secret.is_empty()
        && haystack
            .windows(secret.len())
            .any(|candidate| candidate == secret)
}

#[must_use]
pub(crate) fn response_digest(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

/// Commit the exact sanitized header vector returned by the broker. The
/// response domain is distinct from caller-controlled request headers.
pub fn response_header_digest(headers: &[HeaderField]) -> Result<String> {
    let canonical = chio_core_types::canonical_json_bytes(&headers).map_err(|error| {
        BrokerError::Invariant(format!("response header encoding failed: {error}"))
    })?;
    let mut digest = Sha256::new();
    digest.update(b"chio.broker-response-headers.v1\0");
    digest.update(canonical);
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
mod adapter_tls_tests {
    use super::tests::{pin_and_prepare, request_and_constraints};
    use super::*;

    pub(super) type AdapterTest = std::result::Result<(), Box<dyn std::error::Error>>;

    pub(super) fn adapter_server(
        fixture: chio_pki::fixtures::Fixture,
    ) -> std::result::Result<rustls::ServerConfig, chio_tls::TlsError> {
        let identity =
            chio_tls::Identity::new(vec![fixture.leaf_der], fixture.leaf_key_der.into())?;
        chio_tls::chio_server(identity, chio_tls::ClientAuth::None, &[b"http/1.1"])
    }

    #[test]
    fn local_adapter_transport_negotiates_mlkem1024_and_enforces_the_pin() -> AdapterTest {
        // Keep the trust anchor fixed so a second valid same-CA leaf can
        // only be rejected by the pin. Exercise the verifier before HTTP.
        let (trusted, other) = chio_pki::fixtures::chio_fixture_pair(&["adapter.example"])?;
        let trust = chio_tls::ChioTrust::from_roots(vec![trusted.root_der.clone()])?
            .with_leaf_pin(chio_tls::leaf_sha256(&trusted.leaf_der));
        for (fixture, accepted) in [(trusted, true), (other, false)] {
            let config = chio_tls::chio_client(&trust, None, &[b"http/1.1"])?;
            let transport = RustlsPinnedHttpsTransport::with_tls_config(
                Arc::new(config),
                chio_tls::Profile::Chio,
            );
            run_adapter(
                fixture.leaf_der.to_vec(),
                adapter_server(fixture)?,
                accepted,
                Some(transport),
            )?;
        }
        Ok(())
    }

    #[test]
    fn local_adapter_refuses_a_p384_certificate() -> AdapterTest {
        let fixture = chio_pki::fixtures::external_fixture(&["adapter.example"])?;
        let pin = fixture.leaf_der.to_vec();
        let identity = chio_tls::Identity::new(
            vec![fixture.leaf_der, fixture.root_der],
            fixture.leaf_key_der.into(),
        )?;
        let server = chio_tls::public_server(identity, chio_tls::ClientAuth::None, &[b"http/1.1"])?;
        exercise_adapter(pin, server, false)
    }

    fn pinned_lifetime(age_days: u64, accepted: bool) -> AdapterTest {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let leaf = chio_pki::self_signed_leaf(
            &chio_pki::LeafRequest {
                dns_names: vec!["adapter.example".into()],
                ip_addresses: vec![],
                usage: chio_pki::LeafUsage::Server,
                validity_secs: chio_pki::PINNED_LEAF_VALIDITY_DEFAULT_SECS,
            },
            now - age_days * 86_400,
        )?;
        let pin = leaf.certificate_der.to_vec();
        let identity =
            chio_tls::Identity::new(vec![leaf.certificate_der], leaf.private_key_der.into())?;
        let server = chio_tls::chio_server(identity, chio_tls::ClientAuth::None, &[b"http/1.1"])?;
        exercise_adapter(pin, server, accepted)
    }

    #[test]
    fn local_adapter_accepts_a_thirty_day_pinned_certificate() -> AdapterTest {
        pinned_lifetime(0, true)
    }

    #[test]
    fn local_adapter_refuses_an_expired_pinned_certificate() -> AdapterTest {
        pinned_lifetime(91, false)
    }

    pub(super) fn exercise_adapter(
        certificate_der: Vec<u8>,
        tls: rustls::ServerConfig,
        accepted: bool,
    ) -> AdapterTest {
        run_adapter(certificate_der, tls, accepted, None)
    }

    fn run_adapter(
        certificate_der: Vec<u8>,
        tls: rustls::ServerConfig,
        correct_certificate: bool,
        override_transport: Option<RustlsPinnedHttpsTransport>,
    ) -> AdapterTest {
        use rustls::{ServerConnection, StreamOwned};
        use std::{
            io::{Read, Write},
            net::TcpListener,
            thread,
            time::Duration,
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let configured = LocalHttpsAdapterConfig {
            server_name: "adapter.example".into(),
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            certificate_der,
        };
        let mut executor = GenericHttpsExecutor::for_local_adapter(&configured)?;
        if let Some(transport) = override_transport {
            executor.transport = Arc::new(transport);
        }
        let (mut request, mut constraints) = request_and_constraints();
        request.destination = crate::protocol::BrokerDestination::parse(
            &format!("https://adapter.example:{port}/execute"),
            "POST",
            false,
        )?;
        request.options.timeout_ms = 2000;
        constraints.maximum_timeout_ms = 2000;
        for change in 0..3 {
            let mut other = request.clone();
            match change {
                0 => other.destination.normalized_host = "different.example".into(),
                1 => other.destination.explicit_port = if port == 443 { 444 } else { 443 },
                _ => other.destination.normalized_host = "127.0.0.1".into(),
            }
            assert!(matches!(
                executor.pin_destination(&other),
                Err(BrokerError::AuthorizationDenied(_))
            ));
        }
        let mut public = configured.clone();
        public.address = "93.184.216.34".parse()?;
        assert!(matches!(
            GenericHttpsExecutor::for_local_adapter(&public),
            Err(BrokerError::InvalidRequest(_))
        ));
        let server = thread::spawn(
            move || -> std::result::Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
                let (socket, _) = listener.accept()?;
                socket.set_read_timeout(Some(Duration::from_secs(3)))?;
                socket.set_write_timeout(Some(Duration::from_secs(3)))?;
                let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(tls))?, socket);
                let mut received = Vec::new();
                loop {
                    let mut byte = [0];
                    if stream.read_exact(&mut byte).is_err() {
                        return Ok(received);
                    }
                    received.push(byte[0]);
                    if received.ends_with(b"\r\n\r\n") {
                        break;
                    }
                    if received.len() > 16_384 {
                        return Err("oversized fixture request".into());
                    }
                }
                chio_tls::ensure_negotiated(&stream.conn, chio_tls::Profile::Chio)?;
                let mut body = [0; 4];
                stream.read_exact(&mut body)?;
                received.extend(body);
                stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )?;
                stream.conn.send_close_notify();
                stream.flush()?;
                Ok(received)
            },
        );
        let credential = SecretMaterial::new(b"local-adapter-canary".to_vec());
        let prepared = pin_and_prepare(&executor, &request, &constraints, &credential)?;
        let response = executor.dispatch(prepared, &constraints, &credential);
        let received = server
            .join()
            .map_err(|_| "TLS fixture panicked")?
            .map_err(|error| error.to_string())?;
        if correct_certificate {
            assert_eq!(response?.2, b"{}");
            assert!(String::from_utf8(received)?
                .contains("authorization: Bearer local-adapter-canary\r\n"));
        } else {
            assert!(matches!(response, Err(BrokerError::Upstream(_))));
            assert!(
                received.is_empty(),
                "credential bytes preceded TLS authentication"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::adapter_tls_tests::{adapter_server, exercise_adapter, AdapterTest};
    use chio_test_support::prelude::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::protocol::{BrokerDestination, CallerOptions, RedirectPolicy};
    use crate::provider::{CredentialPlacement, GenericCredentialProvider};

    use super::*;

    struct StaticResolver(Vec<IpAddr>);

    impl DestinationResolver for StaticResolver {
        fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    struct SequencedResolver {
        calls: Arc<AtomicUsize>,
        first: IpAddr,
        later: IpAddr,
    }

    impl DestinationResolver for SequencedResolver {
        fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![if call == 0 { self.first } else { self.later }])
        }
    }

    enum ResponseMode {
        Valid,
        Redirect,
        NotModified,
        WrongAddress,
        WrongTlsName,
        Oversized,
        Canary,
        Timeout,
        UnderreportedHead,
    }

    struct StaticTransport(ResponseMode);

    impl PinnedHttpsTransport for StaticTransport {
        fn dispatch(&self, request: PinnedHttpsRequest) -> Result<RawHttpsResponse> {
            assert!(!request.redirects_allowed());
            if matches!(self.0, ResponseMode::Timeout) {
                return Err(BrokerError::Upstream("injected timeout".to_string()));
            }
            let connected_address = if matches!(self.0, ResponseMode::WrongAddress) {
                "1.1.1.1".parse().test_expect("address")
            } else {
                request.pinned_address()
            };
            let tls_server_name = if matches!(self.0, ResponseMode::WrongTlsName) {
                "attacker.example".to_string()
            } else {
                request.original_hostname().to_string()
            };
            let decoded_body_chunks = if matches!(self.0, ResponseMode::NotModified) {
                Vec::new()
            } else if matches!(self.0, ResponseMode::Oversized) {
                vec![vec![b'x'; 129]]
            } else if matches!(self.0, ResponseMode::Canary) {
                vec![b"unique-network-canary".to_vec()]
            } else {
                vec![b"response".to_vec()]
            };
            let status = match self.0 {
                ResponseMode::Redirect => 302,
                ResponseMode::NotModified => 304,
                _ => 200,
            };
            let (headers, mut response_head_bytes) = if status == 302 {
                (Vec::new(), b"HTTP/1.1 302 Found\r\n\r\n".len())
            } else if status == 304 {
                (Vec::new(), b"HTTP/1.1 304 Not Modified\r\n\r\n".len())
            } else {
                let body_length = decoded_body_chunks.iter().map(Vec::len).sum::<usize>();
                let value = body_length.to_string();
                let header = HeaderField::normalized("content-length", value.as_bytes())
                    .test_expect("content length");
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {value}\r\n\r\n");
                (vec![header], head.len())
            };
            if matches!(self.0, ResponseMode::UnderreportedHead) {
                response_head_bytes = 16;
            }
            Ok(RawHttpsResponse {
                status,
                headers,
                decoded_body_chunks,
                response_head_bytes,
                connected_address,
                tls_server_name,
                redirected: false,
            })
        }
    }

    pub(super) fn request_and_constraints() -> (BrokerRequest, RequestConstraints) {
        let request = BrokerRequest {
            destination: BrokerDestination::parse("https://example.com/v1", "POST", false)
                .test_expect("destination"),
            headers: Vec::new(),
            body: b"body".to_vec(),
            approved_preview_sha256: None,
            options: CallerOptions {
                timeout_ms: 100,
                streaming: false,
                response_limit_bytes: 128,
            },
        };
        let constraints = RequestConstraints {
            allowed_caller_headers: Vec::new(),
            provider_owned_headers: vec!["authorization".to_string()],
            maximum_body_bytes: 4,
            required_body_sha256: body_digest(&request.body),
            required_preview_sha256: None,
            redirect_policy: RedirectPolicy::Disabled,
            maximum_response_bytes: 128,
            streaming_allowed: false,
            maximum_timeout_ms: 100,
        };
        (request, constraints)
    }

    fn executor(mode: ResponseMode, addresses: Vec<IpAddr>) -> GenericHttpsExecutor {
        GenericHttpsExecutor::new(
            Arc::new(StaticResolver(addresses)),
            Arc::new(StaticTransport(mode)),
            NetworkPolicy::production(),
        )
    }

    fn provider() -> GenericCredentialProvider {
        GenericCredentialProvider::new(
            "generic-bearer".to_string(),
            1,
            CredentialPlacement::BearerAuthorization,
        )
        .test_expect("provider")
    }

    pub(super) fn pin_and_prepare(
        executor: &GenericHttpsExecutor,
        request: &BrokerRequest,
        constraints: &RequestConstraints,
        credential: &SecretMaterial,
    ) -> Result<PreparedHttpsDispatch> {
        let pinned = executor.pin_destination(request)?;
        executor.prepare(&provider(), request, constraints, credential, &pinned)
    }

    #[test]
    fn local_adapter_pins_endpoint_and_tls_before_credential_delivery() -> AdapterTest {
        let trusted = chio_pki::fixtures::chio_self_signed_fixture(&["adapter.example"])?;
        let pin = trusted.leaf_der.to_vec();
        exercise_adapter(pin.clone(), adapter_server(trusted)?, true)?;
        let other = chio_pki::fixtures::chio_self_signed_fixture(&["adapter.example"])?;
        exercise_adapter(pin, adapter_server(other)?, false)
    }

    #[test]
    fn restricted_ranges_cover_ipv4_ipv6_and_mapped_forms() {
        for address in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
            "2001::1",
            "2001:10::1",
            "2002::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                is_restricted(address.parse().test_expect("IP"), false),
                "{address}"
            );
        }
        assert!(!is_restricted(
            "93.184.216.34".parse().test_expect("IP"),
            false
        ));
        assert!(!is_restricted(
            "2606:4700:4700::1111".parse().test_expect("IP"),
            false
        ));
    }

    #[test]
    fn forbidden_headers_provider_collisions_body_preview_and_options_deny_before_secret_use() {
        let (request, constraints) = request_and_constraints();
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let executor = executor(
            ResponseMode::Valid,
            vec!["93.184.216.34".parse().test_expect("address")],
        );

        let mut forbidden = request.clone();
        forbidden.headers = vec![
            HeaderField::normalized("Authorization", b"caller").test_expect("forbidden header")
        ];
        assert!(matches!(
            pin_and_prepare(&executor, &forbidden, &constraints, &credential),
            Err(BrokerError::AuthorizationDenied(_))
        ));

        let mut body_changed = request.clone();
        body_changed.body.push(0);
        assert!(matches!(
            pin_and_prepare(&executor, &body_changed, &constraints, &credential),
            Err(BrokerError::AuthorizationDenied(_))
        ));

        let mut option_changed = request.clone();
        option_changed.options.streaming = true;
        assert!(matches!(
            pin_and_prepare(&executor, &option_changed, &constraints, &credential),
            Err(BrokerError::AuthorizationDenied(_))
        ));

        let mut collision = constraints;
        collision.provider_owned_headers = vec!["x-api-key".to_string()];
        assert!(matches!(
            pin_and_prepare(&executor, &request, &collision, &credential),
            Err(BrokerError::AuthorizationDenied(_))
        ));
    }

    #[test]
    fn dns_rebinding_tls_redirect_size_timeout_and_canary_responses_fail_closed() {
        let public = "93.184.216.34".parse().test_expect("address");
        for mode in [
            ResponseMode::Redirect,
            ResponseMode::WrongAddress,
            ResponseMode::WrongTlsName,
            ResponseMode::Oversized,
            ResponseMode::Canary,
            ResponseMode::Timeout,
            ResponseMode::UnderreportedHead,
        ] {
            let (request, constraints) = request_and_constraints();
            let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
            let executor = executor(mode, vec![public]);
            let prepared = pin_and_prepare(&executor, &request, &constraints, &credential)
                .test_expect("prepare");
            assert!(executor
                .dispatch(prepared, &constraints, &credential)
                .is_err());
        }

        let (request, constraints) = request_and_constraints();
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let restricted = executor(
            ResponseMode::Valid,
            vec!["127.0.0.1".parse().test_expect("address")],
        );
        assert!(matches!(
            pin_and_prepare(&restricted, &request, &constraints, &credential),
            Err(BrokerError::AuthorizationDenied(_))
        ));
    }

    #[test]
    fn not_modified_is_body_free_without_being_a_redirect() {
        let (mut request, constraints) = request_and_constraints();
        request.destination = BrokerDestination::parse("https://example.com/v1", "HEAD", false)
            .test_expect("destination");
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let executor = executor(
            ResponseMode::NotModified,
            vec!["93.184.216.34".parse().test_expect("address")],
        );
        let prepared =
            pin_and_prepare(&executor, &request, &constraints, &credential).test_expect("prepare");
        let (status, _headers, body) = executor
            .dispatch(prepared, &constraints, &credential)
            .test_expect("304 cache validation response");
        assert_eq!(status, 304);
        assert!(body.is_empty());
    }

    #[test]
    fn ip_literal_requires_the_matching_exact_exception() {
        let (mut request, constraints) = request_and_constraints();
        request.destination = BrokerDestination::parse("https://93.184.216.34/v1", "POST", true)
            .test_expect("IP destination");
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let mismatched = GenericHttpsExecutor::new(
            Arc::new(StaticResolver(Vec::new())),
            Arc::new(StaticTransport(ResponseMode::Valid)),
            NetworkPolicy {
                allow_loopback_test: false,
                allow_exact_address: Some("1.1.1.1".parse().test_expect("address")),
            },
        );
        assert!(matches!(
            pin_and_prepare(&mismatched, &request, &constraints, &credential),
            Err(BrokerError::AuthorizationDenied(_))
        ));

        let matching = GenericHttpsExecutor::new(
            Arc::new(StaticResolver(Vec::new())),
            Arc::new(StaticTransport(ResponseMode::Valid)),
            NetworkPolicy {
                allow_loopback_test: false,
                allow_exact_address: Some("93.184.216.34".parse().test_expect("address")),
            },
        );
        let prepared =
            pin_and_prepare(&matching, &request, &constraints, &credential).test_expect("prepare");
        matching
            .dispatch(prepared, &constraints, &credential)
            .test_expect("matching IP exception");
    }

    #[test]
    fn prepared_dispatch_pins_dns_once_and_dispatch_never_resolves_again() {
        let calls = Arc::new(AtomicUsize::new(0));
        let executor = GenericHttpsExecutor::new(
            Arc::new(SequencedResolver {
                calls: Arc::clone(&calls),
                first: "93.184.216.34".parse().test_expect("public address"),
                later: "127.0.0.1".parse().test_expect("restricted address"),
            }),
            Arc::new(StaticTransport(ResponseMode::Valid)),
            NetworkPolicy::production(),
        );
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let (request, constraints) = request_and_constraints();

        let prepared = pin_and_prepare(&executor, &request, &constraints, &credential)
            .test_expect("prepare and pin public address");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        executor
            .dispatch(prepared, &constraints, &credential)
            .test_expect("dispatch retained pinned request");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn prepare_refuses_a_destination_other_than_its_pinned_resolution() {
        let executor = executor(
            ResponseMode::Valid,
            vec!["93.184.216.34".parse().test_expect("address")],
        );
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let (request, constraints) = request_and_constraints();
        let pinned = executor
            .pin_destination(&request)
            .test_expect("pin destination");
        let mut rebound = request.clone();
        rebound.destination = BrokerDestination::parse("https://rebound.example/v1", "POST", false)
            .test_expect("destination");
        assert!(matches!(
            executor.prepare(&provider(), &rebound, &constraints, &credential, &pinned),
            Err(BrokerError::AuthorizationDenied(message))
                if message == "prepared destination differs from its pinned resolution"
        ));
    }

    /// Blocks every lookup until the test drops the gate sender.
    struct GatedResolver(std::sync::Mutex<mpsc::Receiver<()>>);

    impl DestinationResolver for GatedResolver {
        fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>> {
            if let Ok(gate) = self.0.lock() {
                let _ = gate.recv();
            }
            Ok(vec!["93.184.216.34".parse().test_expect("address")])
        }
    }

    fn gated_executor() -> (GenericHttpsExecutor, mpsc::Sender<()>) {
        let (release, gate) = mpsc::channel();
        let executor = GenericHttpsExecutor::new(
            Arc::new(GatedResolver(std::sync::Mutex::new(gate))),
            Arc::new(StaticTransport(ResponseMode::Valid)),
            NetworkPolicy::production(),
        );
        (executor, release)
    }

    #[test]
    fn stalled_resolution_fails_closed_at_the_signed_request_timeout() {
        let (executor, release) = gated_executor();
        let (request, _constraints) = request_and_constraints();
        assert!(matches!(
            executor.pin_destination(&request),
            Err(BrokerError::Upstream(message)) if message == "destination resolution timed out"
        ));
        drop(release);
    }

    #[test]
    fn preparation_resolution_waits_for_the_shorter_of_the_signed_and_server_budgets() {
        let server_ms = u64::try_from(PREPARATION_RESOLUTION_BUDGET.as_millis())
            .test_expect("server budget fits in u64");
        assert_eq!(
            preparation_resolution_budget(server_ms - 1),
            Duration::from_millis(server_ms - 1),
            "a shorter signed timeout wins"
        );
        assert_eq!(
            preparation_resolution_budget(server_ms),
            PREPARATION_RESOLUTION_BUDGET,
            "a signed timeout equal to the server budget keeps it"
        );
        assert_eq!(
            preparation_resolution_budget(server_ms + 1),
            PREPARATION_RESOLUTION_BUDGET,
            "a longer signed timeout never extends the server budget"
        );
    }

    #[test]
    fn a_resolution_observed_at_or_after_its_deadline_is_refused() {
        let answer = || Ok(vec!["93.184.216.34".parse().test_expect("address")]);
        let observed_at = Instant::now();
        let deadline = observed_at + Duration::from_millis(1);
        assert_eq!(
            accept_resolution(Ok(answer()), observed_at, deadline).test_expect("on time"),
            vec!["93.184.216.34".parse::<IpAddr>().test_expect("address")]
        );
        for late in [deadline, deadline + Duration::from_millis(1)] {
            assert!(matches!(
                accept_resolution(Ok(answer()), late, deadline),
                Err(BrokerError::Upstream(message)) if message == "destination resolution timed out"
            ));
        }
    }

    #[test]
    fn an_expired_deadline_fails_closed_end_to_end() {
        let executor = executor(
            ResponseMode::Valid,
            vec!["93.184.216.34".parse().test_expect("address")],
        );
        let spent_before_setup = Instant::now();
        assert!(matches!(
            executor.resolve_within("example.com", 443, spent_before_setup),
            Err(BrokerError::Upstream(message)) if message == "destination resolution timed out"
        ));
    }

    #[test]
    fn stalled_resolutions_hold_the_in_flight_cap_and_further_lookups_fail_closed() {
        let (executor, release) = gated_executor();
        let (mut request, _constraints) = request_and_constraints();
        request.options.timeout_ms = 1;
        for _ in 0..MAX_RESOLUTIONS_IN_FLIGHT {
            assert!(matches!(
                executor.pin_destination(&request),
                Err(BrokerError::Upstream(message)) if message == "destination resolution timed out"
            ));
        }
        assert!(matches!(
            executor.pin_destination(&request),
            Err(BrokerError::Upstream(message))
                if message == "destination resolution capacity is exhausted"
        ));
        drop(release);
    }

    #[test]
    fn response_headers_are_canonical_before_receipt_persistence() {
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let headers = sanitize_response_headers(
            vec![
                HeaderField::normalized("server", b"fixture").test_expect("server"),
                HeaderField::normalized("content-type", b"application/json")
                    .test_expect("content type"),
                HeaderField::normalized("content-length", b"2").test_expect("length"),
            ],
            &credential,
        )
        .test_expect("normalize response");
        assert_eq!(
            headers
                .iter()
                .map(|header| header.name.as_str())
                .collect::<Vec<_>>(),
            ["content-length", "content-type", "server"]
        );
        let repeated = sanitize_response_headers(
            vec![
                HeaderField {
                    name: "X-Result".into(),
                    value: b"one".to_vec(),
                },
                HeaderField {
                    name: "x-result".into(),
                    value: b"two".to_vec(),
                },
            ],
            &credential,
        )
        .test_expect("repeated normalized response headers retained");
        assert_eq!(
            repeated,
            vec![
                HeaderField::normalized("x-result", b"one").test_unwrap(),
                HeaderField::normalized("x-result", b"two").test_unwrap(),
            ]
        );
    }

    #[test]
    fn response_header_normalization_cannot_bypass_secret_header_stripping() {
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let stripped = sanitize_response_headers(
            vec![HeaderField {
                name: "Set-Cookie".to_string(),
                value: b"session=opaque".to_vec(),
            }],
            &credential,
        )
        .test_expect("sanitize");
        assert!(stripped.is_empty());

        assert!(sanitize_response_headers(
            vec![HeaderField {
                name: "x-response".to_string(),
                value: b"value\r\ninjected: true".to_vec(),
            }],
            &credential,
        )
        .is_err());
    }

    #[test]
    fn response_header_names_cannot_echo_credentials() {
        for (secret, name) in [
            ("canary-secret", "x-canary-secret"),
            ("Canary-Secret", "x-Canary-Secret"),
            ("canary-secret", "X-CANARY-SECRET"),
        ] {
            let credential = SecretMaterial::new(secret.as_bytes().to_vec());
            assert!(sanitize_response_headers(
                vec![HeaderField {
                    name: name.to_string(),
                    value: b"innocent".to_vec(),
                }],
                &credential
            )
            .is_err());
        }
    }

    #[test]
    fn executor_counts_response_head_overhead_in_the_signed_combined_budget() {
        let public = "93.184.216.34".parse().test_expect("address");
        let credential = SecretMaterial::new(b"unique-network-canary".to_vec());
        let (mut request, mut constraints) = request_and_constraints();
        let response_head_bytes = b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\n".len() as u64;
        let response_body_bytes = b"response".len() as u64;
        request.options.response_limit_bytes = response_head_bytes + response_body_bytes;
        constraints.maximum_response_bytes = request.options.response_limit_bytes;
        let allowed = executor(ResponseMode::Valid, vec![public]);
        let prepared =
            pin_and_prepare(&allowed, &request, &constraints, &credential).test_expect("prepare");
        assert!(allowed
            .dispatch(prepared, &constraints, &credential)
            .is_ok());

        request.options.response_limit_bytes -= 1;
        constraints.maximum_response_bytes = request.options.response_limit_bytes;
        let denied = executor(ResponseMode::Valid, vec![public]);
        let prepared =
            pin_and_prepare(&denied, &request, &constraints, &credential).test_expect("prepare");
        assert!(denied
            .dispatch(prepared, &constraints, &credential)
            .is_err());
    }
}
