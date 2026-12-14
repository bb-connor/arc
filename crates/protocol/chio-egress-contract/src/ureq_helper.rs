//! Blocking ureq transport that dispatches only under an [`HttpEgressContract`].

use crate::transport_failure::contract_refusal;
use crate::{HttpEgressContract, HttpEgressError, PreparedHttpEgressContract, RequestFailure};
use chio_tls::rustls::pki_types::pem::PemObject as _;
use chio_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use chio_tls::{ChioTrust, ExternalTrust, Identity, Profile, ProviderParts, TlsError};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use url::Url;

type ResolveFn = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// Lookups one [`ContractLookup`] runs at once. A lookup abandoned at a request
/// deadline keeps its slot until it returns.
const LOOKUPS_IN_FLIGHT: usize = 16;

/// Name lookup for one host and port. Every address it returns still passes
/// the contract address checks before a socket opens. Clones share their
/// lookups: requests for a host and port wait on the one lookup in flight for
/// it, and a request that needs a new lookup while a fixed number are running
/// is refused.
#[derive(Clone)]
pub struct ContractLookup {
    resolve: Arc<ResolveFn>,
    flights: Arc<Mutex<Flights>>,
}

impl ContractLookup {
    pub fn new(
        resolve: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            resolve: Arc::new(resolve),
            flights: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// The lookup in flight for `host` and `port`, starting one on its own
    /// thread when none is.
    fn flight(&self, host: &str, port: u16) -> Result<Arc<Flight>, HttpEgressError> {
        let key = (host.to_string(), port);
        let flight = {
            let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(flight) = flights.get(&key) {
                return Ok(Arc::clone(flight));
            }
            if flights.len() >= LOOKUPS_IN_FLIGHT {
                return Err(HttpEgressError::DnsResolutionFailed {
                    host: host.to_string(),
                    details: "too many name lookups are in flight".to_string(),
                });
            }
            let flight = Arc::new(Flight::default());
            flights.insert(key.clone(), Arc::clone(&flight));
            flight
        };
        let mut landing = FlightLanding {
            flights: Arc::clone(&self.flights),
            key,
            flight: Arc::clone(&flight),
            answer: None,
        };
        let resolve = Arc::clone(&self.resolve);
        thread::Builder::new()
            .name("chio-egress-lookup".to_string())
            .spawn(move || {
                let (host, port) = &landing.key;
                let answer = resolve(host, *port).map_err(|error| error.to_string());
                landing.record(answer);
            })
            .map_err(|error| HttpEgressError::DnsResolutionFailed {
                host: host.to_string(),
                details: error.to_string(),
            })?;
        Ok(flight)
    }
}

/// The system resolver as a [`ContractLookup`]. Every caller shares one set of
/// lookups.
#[must_use]
pub fn system_lookup() -> ContractLookup {
    static SYSTEM: OnceLock<ContractLookup> = OnceLock::new();
    SYSTEM
        .get_or_init(|| {
            ContractLookup::new(|host, port| (host, port).to_socket_addrs().map(Iterator::collect))
        })
        .clone()
}

type Flights = BTreeMap<(String, u16), Arc<Flight>>;
type LookupAnswer = Result<Vec<SocketAddr>, String>;

/// One running lookup and the answer its waiters share.
#[derive(Default)]
struct Flight {
    answer: Mutex<Option<LookupAnswer>>,
    answered: Condvar,
}

impl Flight {
    fn wait_until(&self, ends: Instant, host: &str) -> Result<Vec<SocketAddr>, HttpEgressError> {
        let mut answer = self.answer.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(answer) = answer.as_ref() {
                return answer
                    .clone()
                    .map_err(|details| HttpEgressError::DnsResolutionFailed {
                        host: host.to_string(),
                        details,
                    });
            }
            let wait = remaining_before(ends, host)?;
            answer = match self.answered.wait_timeout(answer, wait) {
                Ok((answer, _timeout)) => answer,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }
}

/// Owned by the lookup thread. Dropping it, when the lookup returns or
/// unwinds, frees the slot and answers every waiter.
struct FlightLanding {
    flights: Arc<Mutex<Flights>>,
    key: (String, u16),
    flight: Arc<Flight>,
    answer: Option<LookupAnswer>,
}

impl FlightLanding {
    fn record(&mut self, answer: LookupAnswer) {
        self.answer = Some(answer);
    }
}

impl Drop for FlightLanding {
    fn drop(&mut self) {
        self.flights
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
        let answer = self
            .answer
            .take()
            .unwrap_or_else(|| Err("resolver ended without an answer".to_string()));
        let mut slot = self
            .flight
            .answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = Some(answer);
        self.flight.answered.notify_all();
    }
}

/// Checked answers by host and port.
type PinnedAnswers = BTreeMap<(String, u16), Vec<SocketAddr>>;

/// Server trust and an optional client identity for a
/// [`BlockingContractAgent`], on one TLS profile of `chio-tls`. The agent
/// speaks TLS 1.3 only, with the profile's key exchange groups, verifies every
/// server certificate chain against the profile's roots, and presents the
/// identity when a server asks for one. Verification cannot be disabled, and
/// no caller can pass a rustls configuration.
#[derive(Clone)]
pub struct BlockingContractTls {
    profile: Profile,
    config: TlsConfig,
}

impl std::fmt::Debug for BlockingContractTls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BlockingContractTls")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// PEM client certificate chain and private key for mutual TLS.
#[derive(Clone, Copy)]
pub struct ClientIdentityPem<'a> {
    pub cert_chain_pem: &'a str,
    pub private_key_pem: &'a str,
}

/// TLS material that does not parse or does not form a client configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidTlsMaterial(String);

/// A client certificate chain and its PKCS#8 private key, parsed from PEM.
struct ClientIdentityDer {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    /// The same key for ureq. ureq 3.6 does not export the key kind its DER
    /// constructor needs, so the key is read from the PEM again.
    ureq_key: PrivateKey<'static>,
}

impl BlockingContractTls {
    /// The `External` profile for third-party servers: TLS 1.3 with a hybrid
    /// key exchange group, trusting the Mozilla roots, `root_ca_pems` and the
    /// operator roots named by `CHIO_TLS_EXTRA_ROOTS`. `client_identity` is
    /// presented when a server asks for a client certificate. A set
    /// `CHIO_TLS_EXTRA_ROOTS` whose file cannot be loaded is an error, never
    /// the other roots alone.
    pub fn external(
        root_ca_pems: &[String],
        client_identity: Option<ClientIdentityPem<'_>>,
    ) -> Result<Self, InvalidTlsMaterial> {
        let mut roots = custom_roots(root_ca_pems)?;
        roots.extend(
            chio_tls::operator_extra_roots()
                .map_err(|error| InvalidTlsMaterial(error_chain(&error)))?,
        );
        let trust = ExternalTrust::web_pki_with(roots).map_err(root_error)?;
        let identity = client_identity.map(parse_identity).transpose()?;
        // Building the whole client configuration once refuses material that
        // ureq would otherwise drop or panic on: a key that does not match
        // the leaf, or a chain rustls cannot use.
        chio_tls::external_client(
            &trust,
            identity.as_ref().map(identity_for_check).transpose()?,
            &[],
        )
        .map_err(|error| configuration_error(&error, identity.is_some()))?;
        let parts = chio_tls::external_provider_parts(&trust)
            .map_err(|error| configuration_error(&error, false))?;
        Ok(Self::from_parts(Profile::External, parts, identity))
    }

    /// The `Chio` profile for another Chio process: TLS 1.3 with `MLKEM1024`
    /// and ML-DSA-87 certificates only, trusting `root_ca_pems` alone (at
    /// least one). The operator roots and the Mozilla roots are never added.
    pub fn chio(
        root_ca_pems: &[String],
        client_identity: Option<ClientIdentityPem<'_>>,
    ) -> Result<Self, InvalidTlsMaterial> {
        let trust = ChioTrust::from_roots(custom_roots(root_ca_pems)?).map_err(root_error)?;
        let identity = client_identity.map(parse_identity).transpose()?;
        chio_tls::chio_client(
            &trust,
            identity.as_ref().map(identity_for_check).transpose()?,
            &[],
        )
        .map_err(|error| configuration_error(&error, identity.is_some()))?;
        let parts = chio_tls::chio_provider_parts(&trust)
            .map_err(|error| configuration_error(&error, false))?;
        Ok(Self::from_parts(Profile::Chio, parts, identity))
    }

    /// The profile this setting speaks.
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.profile
    }

    fn from_parts(
        profile: Profile,
        parts: ProviderParts,
        identity: Option<ClientIdentityDer>,
    ) -> Self {
        let roots: Vec<Certificate<'static>> = parts
            .roots
            .iter()
            .map(|root| Certificate::from_der(root.as_ref()).to_owned())
            .collect();
        let client = identity.map(|identity| {
            let chain: Vec<Certificate<'static>> = identity
                .chain
                .iter()
                .map(|certificate| Certificate::from_der(certificate.as_ref()).to_owned())
                .collect();
            ClientCert::new_with_certs(&chain, identity.ureq_key)
        });
        let config = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::new_with_certs(&roots))
            .client_cert(client)
            .unversioned_rustls_crypto_provider(parts.provider)
            .build();
        Self { profile, config }
    }
}

/// The same setting as a ureq 3 TLS configuration, for crates that hold a
/// ureq agent of their own. It carries the profile's crypto provider, so the
/// agent never falls back to a process default or to ureq's own provider.
#[must_use]
pub fn ureq_tls_config(tls: &BlockingContractTls) -> TlsConfig {
    tls.config.clone()
}

fn custom_roots(
    root_ca_pems: &[String],
) -> Result<Vec<CertificateDer<'static>>, InvalidTlsMaterial> {
    let mut roots = Vec::new();
    for root_ca_pem in root_ca_pems {
        roots.extend(pem_certificates(root_ca_pem, "custom TLS root CA")?);
    }
    Ok(roots)
}

fn parse_identity(
    identity: ClientIdentityPem<'_>,
) -> Result<ClientIdentityDer, InvalidTlsMaterial> {
    let chain = pem_certificates(
        identity.cert_chain_pem,
        "mutual TLS client certificate chain",
    )?;
    let key = PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes()).map_err(|_| {
        InvalidTlsMaterial("failed to parse mutual TLS client private key".to_string())
    })?;
    if !matches!(key, PrivateKeyDer::Pkcs8(_)) {
        return Err(InvalidTlsMaterial(
            "mutual TLS client private key is not PKCS#8".to_string(),
        ));
    }
    let ureq_key = PrivateKey::from_pem(identity.private_key_pem.as_bytes()).map_err(|_| {
        InvalidTlsMaterial("failed to parse mutual TLS client private key".to_string())
    })?;
    Ok(ClientIdentityDer {
        chain,
        key,
        ureq_key,
    })
}

fn identity_for_check(identity: &ClientIdentityDer) -> Result<Identity, InvalidTlsMaterial> {
    Identity::new(identity.chain.clone(), identity.key.clone_key()).map_err(|error| {
        InvalidTlsMaterial(format!(
            "failed to build mutual TLS client identity: {}",
            error_chain(&error)
        ))
    })
}

fn root_error(error: TlsError) -> InvalidTlsMaterial {
    match error {
        TlsError::EmptyTrust => InvalidTlsMaterial(
            "the Chio TLS profile needs at least one custom TLS root CA".to_string(),
        ),
        error => InvalidTlsMaterial(format!(
            "failed to add custom TLS root CA certificate: {}",
            error_chain(&error)
        )),
    }
}

fn configuration_error(error: &TlsError, with_identity: bool) -> InvalidTlsMaterial {
    if with_identity {
        InvalidTlsMaterial(format!(
            "failed to build mutual TLS client identity: {}",
            error_chain(error)
        ))
    } else {
        InvalidTlsMaterial(format!(
            "failed to build the TLS client configuration: {}",
            error_chain(error)
        ))
    }
}

/// `error` and each of its sources, joined by `: `.
fn error_chain(error: &(dyn Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

fn pem_certificates(
    pem: &str,
    field_name: &str,
) -> Result<Vec<CertificateDer<'static>>, InvalidTlsMaterial> {
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| InvalidTlsMaterial(format!("failed to parse {field_name}: {error}")))?;
    if certificates.is_empty() {
        return Err(InvalidTlsMaterial(format!(
            "{field_name} did not contain any PEM certificates"
        )));
    }
    Ok(certificates)
}

/// Blocking HTTP agent whose only constructors are [`BlockingContractAgent::new`]
/// and [`BlockingContractAgent::with_lookup`]. The first request to a host
/// resolves it within that request's deadline and checks every address in the
/// answer against the contract; that request and every later request to the
/// host, on this agent or its clones, dial only those addresses. It never
/// follows redirects and ignores proxy environment variables. It speaks the
/// `External` TLS profile unless [`BlockingContractAgent::with_tls`] sets
/// another [`BlockingContractTls`]; there is no agent without a TLS setting.
#[derive(Clone)]
pub struct BlockingContractAgent {
    prepared: PreparedHttpEgressContract,
    timeout: Duration,
    deadline: Duration,
    lookup: ContractLookup,
    pinned: Arc<Mutex<PinnedAnswers>>,
    tls: BlockingContractTls,
}

impl std::fmt::Debug for BlockingContractAgent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BlockingContractAgent")
            .field("prepared", &self.prepared)
            .field("timeout", &self.timeout)
            .field("deadline", &self.deadline)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl BlockingContractAgent {
    /// `timeout` bounds connect, each read and each write. `deadline` bounds
    /// each request from name resolution through the last body byte.
    pub fn new(
        contract: &HttpEgressContract,
        timeout: Duration,
        deadline: Duration,
    ) -> Result<Self, HttpEgressError> {
        Self::with_lookup(contract, timeout, deadline, system_lookup())
    }

    /// As [`Self::new`], resolving names through `lookup`. The agent speaks
    /// the `External` profile, trusting the Mozilla roots and the operator
    /// roots named by `CHIO_TLS_EXTRA_ROOTS`; a set variable whose file
    /// cannot be loaded refuses the agent.
    pub fn with_lookup(
        contract: &HttpEgressContract,
        timeout: Duration,
        deadline: Duration,
        lookup: ContractLookup,
    ) -> Result<Self, HttpEgressError> {
        let prepared = contract.prepare()?;
        prepared.validate_dispatchable_with_pinned_dns()?;
        let tls = BlockingContractTls::external(&[], None)
            .map_err(|error| HttpEgressError::InvalidContract(error.to_string()))?;
        Ok(Self {
            prepared,
            timeout,
            deadline,
            lookup,
            pinned: Arc::new(Mutex::new(BTreeMap::new())),
            tls,
        })
    }

    /// This agent, verifying servers and presenting a client identity as
    /// `tls` configures.
    #[must_use]
    pub fn with_tls(mut self, tls: BlockingContractTls) -> Self {
        self.tls = tls;
        self
    }

    pub fn get(&self, url: &str) -> Result<BlockingContractRequest, HttpEgressError> {
        self.request("GET", url)
    }

    pub fn post(&self, url: &str) -> Result<BlockingContractRequest, HttpEgressError> {
        self.request("POST", url)
    }

    pub fn delete(&self, url: &str) -> Result<BlockingContractRequest, HttpEgressError> {
        self.request("DELETE", url)
    }

    fn request(
        &self,
        method: &'static str,
        url: &str,
    ) -> Result<BlockingContractRequest, HttpEgressError> {
        self.prepared.enforce_url(url, 0)?;
        Ok(BlockingContractRequest {
            agent: self.clone(),
            deadline: self.deadline,
            body_limit: self.prepared.max_response_bytes(),
            method,
            url: url.to_string(),
            headers: Vec::new(),
            query: Vec::new(),
        })
    }
}

/// A request whose URL passed the contract. Its body is read under the
/// contract byte ceiling, or a lower one set by [`Self::body_limit`],
/// whatever the status.
pub struct BlockingContractRequest {
    agent: BlockingContractAgent,
    deadline: Duration,
    body_limit: u64,
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    query: Vec<(String, String)>,
}

impl std::fmt::Debug for BlockingContractRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BlockingContractRequest")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl BlockingContractRequest {
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    #[must_use]
    pub fn query(mut self, name: &str, value: &str) -> Self {
        self.query.push((name.to_string(), value.to_string()));
        self
    }

    /// Bound this request by `deadline` when it is shorter than the agent's.
    #[must_use]
    pub fn deadline(mut self, deadline: Duration) -> Self {
        self.deadline = self.deadline.min(deadline);
        self
    }

    /// Read at most `limit` body bytes when it is lower than the contract
    /// ceiling. A declared or read length above it is refused.
    #[must_use]
    pub fn body_limit(mut self, limit: u64) -> Self {
        self.body_limit = self.body_limit.min(limit);
        self
    }

    pub fn call(self) -> Result<BlockingContractResponse, HttpEgressError> {
        self.dispatch(None)?.read_all()
    }

    pub fn send_bytes(self, body: &[u8]) -> Result<BlockingContractResponse, HttpEgressError> {
        self.dispatch(Some(body))?.read_all()
    }

    /// As [`Self::call`], returning before the body is read.
    pub fn call_streaming(self) -> Result<BlockingContractStream, HttpEgressError> {
        self.dispatch(None)
    }

    /// As [`Self::send_bytes`], returning before the body is read.
    pub fn send_bytes_streaming(
        self,
        body: &[u8],
    ) -> Result<BlockingContractStream, HttpEgressError> {
        self.dispatch(Some(body))
    }

    fn dispatch(self, body: Option<&[u8]>) -> Result<BlockingContractStream, HttpEgressError> {
        let ends = Instant::now().checked_add(self.deadline).ok_or_else(|| {
            HttpEgressError::InvalidContract("request deadline is out of range".to_string())
        })?;
        let (host, port) = target_host_and_port(&self.url)?;
        let addresses = resolve_within(&self.agent, &host, port, ends)?;
        let remaining = remaining_before(ends, &host)?;
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(remaining))
            .timeout_connect(Some(self.agent.timeout.min(remaining)))
            .timeout_per_read(Some(self.agent.timeout))
            .timeout_per_write(Some(self.agent.timeout))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .http_status_as_error(false)
            .tls_config(ureq_tls_config(&self.agent.tls))
            .build();
        let agent = ureq::Agent::with_parts(
            config,
            DefaultConnector::new(),
            PinnedResolver { host, addresses },
        );
        let request = ureq::http::Request::builder()
            .method(self.method)
            .uri(request_uri(&self.url, &self.query)?);
        let request = self.headers.iter().fold(request, |request, (name, value)| {
            request.header(name.as_str(), value.as_str())
        });
        let outcome = match body {
            Some(body) => agent.run(request.body(body).map_err(invalid_request)?),
            None => agent.run(request.body(()).map_err(invalid_request)?),
        };
        open_capped_response(outcome, self.body_limit)
    }
}

/// `url` with `query` appended, without its fragment, as an HTTP request
/// target.
fn request_uri(url: &str, query: &[(String, String)]) -> Result<String, HttpEgressError> {
    let mut url =
        Url::parse(url).map_err(|error| HttpEgressError::InvalidUrl(error.to_string()))?;
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (name, value) in query {
            pairs.append_pair(name, value);
        }
    }
    url.set_fragment(None);
    Ok(url.into())
}

fn invalid_request(error: ureq::http::Error) -> HttpEgressError {
    HttpEgressError::InvalidUrl(error.to_string())
}

/// Status and body of a contract dispatch. A redirect status is returned
/// unfollowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockingContractResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl BlockingContractResponse {
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The first value of header `name`, matched without regard to case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        header_value(&self.headers, name)
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// Status and headers of a contract dispatch whose body is still unread. A
/// redirect status is returned unfollowed.
pub struct BlockingContractStream {
    status: u16,
    headers: Vec<(String, String)>,
    body: CappedBody,
}

impl std::fmt::Debug for BlockingContractStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BlockingContractStream")
            .field("status", &self.status)
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

impl BlockingContractStream {
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The first value of header `name`, matched without regard to case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        header_value(&self.headers, name)
    }

    /// The body, readable up to the request byte limit.
    #[must_use]
    pub fn into_body(self) -> CappedBody {
        self.body
    }

    /// Read the whole body under the request byte limit.
    pub fn read_all(self) -> Result<BlockingContractResponse, HttpEgressError> {
        let mut body = Vec::new();
        let mut reader = self.body;
        reader.read_to_end(&mut body).map_err(body_read_error)?;
        Ok(BlockingContractResponse {
            status: self.status,
            headers: self.headers,
            body,
        })
    }
}

/// A response body that yields at most its limit and then fails with
/// [`HttpEgressError::ResponseTooLarge`] inside the `io::Error`.
pub struct CappedBody {
    reader: Box<dyn Read + Send + Sync + 'static>,
    remaining: u64,
    limit: u64,
}

impl std::fmt::Debug for CappedBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CappedBody")
            .field("remaining", &self.remaining)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl Read for CappedBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let window = usize::try_from(self.remaining.saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let read = self.reader.read(&mut buf[..window])?;
        let read_bytes = u64::try_from(read).unwrap_or(u64::MAX);
        if read_bytes > self.remaining {
            return Err(io::Error::other(HttpEgressError::ResponseTooLarge {
                observed: self.limit.saturating_add(1),
                max: self.limit,
            }));
        }
        self.remaining -= read_bytes;
        Ok(read)
    }
}

/// The egress refusal a body read carries, or a transport failure.
fn body_read_error(error: io::Error) -> HttpEgressError {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<HttpEgressError>())
    {
        Some(refusal) => refusal.clone(),
        None => RequestFailure::new(error).into(),
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn open_capped_response(
    outcome: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    limit: u64,
) -> Result<BlockingContractStream, HttpEgressError> {
    let response = outcome.map_err(transport_failure)?;
    let status = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            Some((name.as_str().to_string(), value.to_str().ok()?.to_string()))
        })
        .collect();
    if let Some(declared) =
        header_value(&headers, "content-length").and_then(|value| value.trim().parse::<u64>().ok())
    {
        if declared > limit {
            return Err(HttpEgressError::ResponseTooLarge {
                observed: declared,
                max: limit,
            });
        }
    }
    Ok(BlockingContractStream {
        status,
        headers,
        body: CappedBody {
            reader: Box::new(response.into_body().into_reader()),
            remaining: limit,
            limit,
        },
    })
}

/// The contract refusal `error` carries, or a transport failure. A failure
/// whose cause is a server certificate from an unknown root carries the
/// `chio_tls::unknown_root_hint` text.
fn transport_failure(error: ureq::Error) -> HttpEgressError {
    let cause = ureq_cause(&error);
    if let Some(refusal) = cause.and_then(contract_refusal) {
        return refusal;
    }
    let hint = cause.and_then(chio_tls::unknown_root_hint);
    RequestFailure::with_hint(error, hint).into()
}

/// The error a `ureq::Error` wraps. `ureq::Error` reports no `source()`, so
/// the I/O error (which carries a resolver refusal or a TLS alert) and the
/// rustls error are reached here.
fn ureq_cause(error: &ureq::Error) -> Option<&(dyn Error + 'static)> {
    match error {
        ureq::Error::Io(cause) => Some(cause),
        ureq::Error::Rustls(cause) => Some(cause),
        _ => None,
    }
}

fn target_host_and_port(url: &str) -> Result<(String, u16), HttpEgressError> {
    let parsed = Url::parse(url).map_err(|error| HttpEgressError::InvalidUrl(error.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or(HttpEgressError::MissingAuthority)?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed.port_or_known_default().ok_or_else(|| {
        HttpEgressError::InvalidUrl(format!("egress URL {url} has no port or known default"))
    })?;
    Ok((host, port))
}

/// The addresses pinned for `host`, resolving it before `ends` when this
/// agent has not resolved it yet. An answer is pinned only if every address
/// passes the contract.
fn resolve_within(
    agent: &BlockingContractAgent,
    host: &str,
    port: u16,
    ends: Instant,
) -> Result<Vec<SocketAddr>, HttpEgressError> {
    agent.prepared.enforce_resolver_hostname(host)?;
    let key = (host.to_string(), port);
    if let Some(pinned) = pinned_addresses(agent, host)?.get(&key) {
        return Ok(pinned.clone());
    }
    let addresses = match host.parse::<IpAddr>() {
        Ok(address) => vec![SocketAddr::new(address, port)],
        Err(_) => lookup_before(&agent.lookup, host, port, ends)?,
    };
    let addresses = enforce_resolved_addresses(&agent.prepared, host, addresses)?;
    Ok(pinned_addresses(agent, host)?
        .entry(key)
        .or_insert(addresses)
        .clone())
}

fn pinned_addresses<'a>(
    agent: &'a BlockingContractAgent,
    host: &str,
) -> Result<MutexGuard<'a, PinnedAnswers>, HttpEgressError> {
    agent
        .pinned
        .lock()
        .map_err(|_poisoned| HttpEgressError::DnsResolutionFailed {
            host: host.to_string(),
            details: "pinned answers are unavailable".to_string(),
        })
}

/// Waits for the lookup of `host` until `ends`. A lookup still running then
/// is abandoned and keeps its slot until it returns.
fn lookup_before(
    lookup: &ContractLookup,
    host: &str,
    port: u16,
    ends: Instant,
) -> Result<Vec<SocketAddr>, HttpEgressError> {
    remaining_before(ends, host)?;
    lookup.flight(host, port)?.wait_until(ends, host)
}

fn remaining_before(ends: Instant, host: &str) -> Result<Duration, HttpEgressError> {
    ends.checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| deadline_refusal(host))
}

fn deadline_refusal(host: &str) -> HttpEgressError {
    HttpEgressError::DnsResolutionFailed {
        host: host.to_string(),
        details: "resolution did not finish within the request deadline".to_string(),
    }
}

/// The most addresses a ureq resolver answer holds.
const RESOLVED_ADDRESSES: usize = 16;

/// Answers only for the request host, with the addresses already checked
/// against the contract.
#[derive(Debug)]
struct PinnedResolver {
    host: String,
    addresses: Vec<SocketAddr>,
}

impl PinnedResolver {
    /// The pinned addresses for `host`, or a refusal for any other host.
    fn answer(&self, host: &str) -> Result<Vec<SocketAddr>, HttpEgressError> {
        if host == self.host {
            return Ok(self.addresses.clone());
        }
        Err(HttpEgressError::AuthorityDenied {
            authority: host.to_string(),
        })
    }
}

/// A resolver refusal as ureq carries it: inside an `io::Error`, where
/// [`transport_failure`] finds it.
fn resolver_refusal(refusal: HttpEgressError) -> ureq::Error {
    ureq::Error::Io(io::Error::new(io::ErrorKind::PermissionDenied, refusal))
}

impl Resolver for PinnedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri
            .host()
            .unwrap_or_default()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let addresses = self.answer(host).map_err(resolver_refusal)?;
        let mut resolved = self.empty();
        for address in addresses.into_iter().take(RESOLVED_ADDRESSES) {
            resolved.push(address);
        }
        Ok(resolved)
    }
}

/// Every address in the answer must pass, so one private record refuses the
/// host.
fn enforce_resolved_addresses(
    prepared: &PreparedHttpEgressContract,
    host: &str,
    addresses: Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>, HttpEgressError> {
    if addresses.is_empty() {
        return Err(HttpEgressError::DnsResolutionFailed {
            host: host.to_string(),
            details: "resolver returned no addresses".to_string(),
        });
    }
    for address in &addresses {
        prepared
            .contract()
            .enforce_resolved_address(host, *address)?;
    }
    Ok(addresses)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "ureq_helper_tests.rs"]
mod tests;

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "ureq_tls_tests.rs"]
mod tls_tests;
