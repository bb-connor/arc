use crate::transport_failure::contract_refusal;
use crate::{HttpEgressContract, HttpEgressError, PreparedHttpEgressContract, RequestFailure};
use chio_tls::rustls;
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST,
    LOCATION, PROXY_AUTHORIZATION,
};
use reqwest::{Method, StatusCode, Url};
use serde::de::DeserializeOwned;
use std::any::Any;
use std::collections::BTreeMap;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Response returned by [`send_with_contract`] after the full response body
/// has been read under the contract byte ceiling.
#[derive(Debug, Clone)]
pub struct ContractResponse {
    status: StatusCode,
    url: Url,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl ContractResponse {
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub async fn text(self) -> Result<String, std::string::FromUtf8Error> {
        String::from_utf8(self.body)
    }

    pub async fn json<T: DeserializeOwned>(
        self,
    ) -> Result<T, chio_core::canonical::UntrustedJsonError> {
        chio_core::canonical::UntrustedJsonText::from_wire(&self.body, self.body.len())?
            .decode_document()
    }
}

/// HTTP client whose only constructor is [`ContractClientBuilder::build`].
/// It speaks TLS 1.3 with the `External` profile of `chio-tls` (hybrid key
/// exchange only, the Mozilla roots plus the operator roots named by
/// `CHIO_TLS_EXTRA_ROOTS`) and HTTP/1.1 only; there is no caller-supplied TLS
/// option. It never follows redirects, never retries and ignores proxies. Each port
/// the contract admits has its own dispatcher whose resolver checks every
/// answer against that port, so an allowance pinning one `host:port` applies
/// to exactly that port. It exposes request construction but no dispatch;
/// [`send_with_contract`] is the only way to send.
///
/// ```no_run
/// # async fn demo(contract: chio_egress_contract::HttpEgressContract) -> Result<(), Box<dyn std::error::Error>> {
/// let client = chio_egress_contract::client_builder_with_contract(&contract).build()?;
/// let request = client.get("https://example.test/").build()?;
/// chio_egress_contract::send_with_contract(&contract, &client, request).await?;
/// # Ok(())
/// # }
/// ```
///
/// A plain `reqwest::Client` cannot become one:
///
/// ```compile_fail,E0451
/// fn wrap(inner: reqwest::Client) -> chio_egress_contract::ContractClient {
///     chio_egress_contract::ContractClient { inner }
/// }
/// ```
///
/// and cannot be handed to the contract helper:
///
/// ```compile_fail,E0308
/// # async fn demo(contract: chio_egress_contract::HttpEgressContract, request: reqwest::Request) {
/// let client = reqwest::Client::default();
/// let _ = chio_egress_contract::send_with_contract(&contract, &client, request).await;
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ContractClient {
    inner: reqwest::Client,
    dispatchers: Arc<BTreeMap<u16, reqwest::Client>>,
}

impl ContractClient {
    pub fn request<U: reqwest::IntoUrl>(&self, method: Method, url: U) -> ContractRequestBuilder {
        ContractRequestBuilder {
            inner: self.inner.request(method, url),
        }
    }

    pub fn get<U: reqwest::IntoUrl>(&self, url: U) -> ContractRequestBuilder {
        self.request(Method::GET, url)
    }

    pub fn post<U: reqwest::IntoUrl>(&self, url: U) -> ContractRequestBuilder {
        self.request(Method::POST, url)
    }

    pub fn put<U: reqwest::IntoUrl>(&self, url: U) -> ContractRequestBuilder {
        self.request(Method::PUT, url)
    }
}

/// Request under construction for a [`ContractClient`]. It builds a
/// `reqwest::Request` for [`send_with_contract`] and has no way to send.
#[must_use]
pub struct ContractRequestBuilder {
    inner: reqwest::RequestBuilder,
}

impl ContractRequestBuilder {
    pub fn header<K, V>(self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        Self {
            inner: self.inner.header(key, value),
        }
    }

    pub fn headers(self, headers: HeaderMap) -> Self {
        Self {
            inner: self.inner.headers(headers),
        }
    }

    pub fn basic_auth<U: std::fmt::Display, P: std::fmt::Display>(
        self,
        username: U,
        password: Option<P>,
    ) -> Self {
        Self {
            inner: self.inner.basic_auth(username, password),
        }
    }

    pub fn bearer_auth<T: std::fmt::Display>(self, token: T) -> Self {
        Self {
            inner: self.inner.bearer_auth(token),
        }
    }

    pub fn body<T: Into<reqwest::Body>>(self, body: T) -> Self {
        Self {
            inner: self.inner.body(body),
        }
    }

    pub fn json<T: serde::Serialize + ?Sized>(self, json: &T) -> Self {
        Self {
            inner: self.inner.json(json),
        }
    }

    pub fn form<T: serde::Serialize + ?Sized>(self, form: &T) -> Self {
        Self {
            inner: self.inner.form(form),
        }
    }

    pub fn query<T: serde::Serialize + ?Sized>(self, query: &T) -> Self {
        Self {
            inner: self.inner.query(query),
        }
    }

    pub fn version(self, version: reqwest::Version) -> Self {
        Self {
            inner: self.inner.version(version),
        }
    }

    pub fn build(self) -> Result<reqwest::Request, reqwest::Error> {
        self.inner.build()
    }
}

/// Wrap a [`ContractClient`] dispatch with [`HttpEgressContract`]
/// enforcement before each network hop and while reading the response body.
/// Redirects are followed here, one validated `Location` hop at a time.
pub async fn send_with_contract(
    contract: &HttpEgressContract,
    client: &ContractClient,
    request: reqwest::Request,
) -> Result<ContractResponse, HttpEgressError> {
    let prepared = contract.prepare()?;
    let mut request = request;
    let mut redirect_chain_len = 0_u8;

    loop {
        let request_url = request.url().clone();
        prepared.enforce_url_with_dns(request_url.as_str(), redirect_chain_len)?;
        let dispatcher = client.dispatcher(&request_url)?;
        let reusable_request = request.try_clone();
        let redirect_request = RedirectRequestParts {
            method: request.method().clone(),
            headers: request.headers().clone(),
            has_body: request.body().is_some(),
        };

        let response = dispatcher
            .execute(request)
            .await
            .map_err(map_reqwest_error)?;
        if response.url() != &request_url {
            return Err(HttpEgressError::InvalidUrl(
                "contract client followed a redirect internally".to_string(),
            ));
        }

        let status = response.status();
        if is_redirect_status(status) {
            if let Some(location) = response.headers().get(LOCATION).cloned() {
                if redirect_chain_len >= prepared.max_redirect_chain() {
                    return Err(HttpEgressError::RedirectLimitExceeded {
                        observed: redirect_chain_len.saturating_add(1),
                        max: prepared.max_redirect_chain(),
                    });
                }
                let location = location.to_str().map_err(RequestFailure::new)?;
                let next_url = request_url.join(location).map_err(RequestFailure::new)?;
                let next_chain_len = redirect_chain_len.saturating_add(1);
                prepared.enforce_url_with_dns(next_url.as_str(), next_chain_len)?;
                let cross_origin = !same_origin(&request_url, &next_url);
                request = build_redirect_request(
                    client,
                    reusable_request,
                    redirect_request,
                    status,
                    next_url,
                    cross_origin,
                )?;
                redirect_chain_len = next_chain_len;
                continue;
            }
        }

        return collect_capped_response(&prepared, response).await;
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

impl ContractClient {
    fn dispatcher(&self, url: &Url) -> Result<&reqwest::Client, HttpEgressError> {
        let port = url.port_or_known_default().ok_or_else(|| {
            HttpEgressError::InvalidUrl(format!("egress URL {url} has no known port"))
        })?;
        self.dispatchers.get(&port).ok_or_else(|| {
            HttpEgressError::InvalidUrl(format!(
                "contract client admits no dispatch to port {port}"
            ))
        })
    }
}

/// Builder for a contract-backed reqwest client. It deliberately exposes
/// only safe tuning knobs so callers cannot override the DNS resolver,
/// proxy policy, or redirect policy after contract protections are applied.
pub struct ContractClientBuilder {
    contract: HttpEgressContract,
    timeout: Duration,
}

impl ContractClientBuilder {
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Build the client. A TLS configuration that cannot be built (for
    /// example an unreadable `CHIO_TLS_EXTRA_ROOTS` file) fails here with a
    /// builder error; no client falls back to reqwest's default TLS.
    pub fn build(self) -> Result<ContractClient, reqwest::Error> {
        self.build_tuned(|builder| builder)
    }

    fn build_tuned(
        self,
        tune: impl Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Result<ContractClient, reqwest::Error> {
        self.build_with_tls(&external_tls(), tune)
    }

    fn build_with_tls(
        self,
        tls: &ExternalTls,
        tune: impl Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Result<ContractClient, reqwest::Error> {
        let inner = tune(base_client_builder(self.timeout, tls))
            .dns_resolver(Arc::new(RequestOnlyResolver))
            .build()?;
        let mut dispatchers = BTreeMap::new();
        for port in admitted_ports(&self.contract) {
            let resolver = ContractDnsResolver {
                contract: self.contract.clone(),
                port,
            };
            let dispatcher = tune(base_client_builder(self.timeout, tls))
                .dns_resolver(Arc::new(resolver))
                .build()?;
            dispatchers.insert(port, dispatcher);
        }
        Ok(ContractClient {
            inner,
            dispatchers: Arc::new(dispatchers),
        })
    }
}

fn base_client_builder(timeout: Duration, tls: &ExternalTls) -> reqwest::ClientBuilder {
    with_tls(
        reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .retry(reqwest::retry::never()),
        tls,
    )
}

/// The ALPN list of every client this crate builds. reqwest sets no ALPN on
/// a preconfigured TLS config, so these clients speak HTTP/1.1 only.
const HTTP_1_1: &[&[u8]] = &[b"http/1.1"];

/// A client TLS configuration, or the reason it could not be built.
pub(crate) type ExternalTls = Result<rustls::ClientConfig, chio_tls::TlsError>;

/// The TLS configuration of every reqwest client in this crate: the
/// `External` profile, trusting the Mozilla roots and the operator roots
/// named by `CHIO_TLS_EXTRA_ROOTS`. This is the one place the profile of
/// these clients is chosen.
pub(crate) fn external_tls() -> ExternalTls {
    external_tls_with(&chio_tls::ExternalTrust::from_environment()?)
}

fn external_tls_with(trust: &chio_tls::ExternalTrust) -> ExternalTls {
    chio_tls::external_client(trust, None, HTTP_1_1)
}

/// Handed to reqwest in place of a TLS configuration that could not be
/// built. reqwest does not recognise it as a TLS backend, so `.build()` fails
/// with a builder error.
pub(crate) struct TlsUnavailable;

/// `builder` with the External configuration in `tls`, or with
/// [`TlsUnavailable`] when it could not be built. The builders in this crate
/// return `reqwest::Error`, which cannot carry a `TlsError`, so reqwest's own
/// builder error at `.build()` is how the failure reaches the caller. A
/// client never falls back to reqwest's default TLS.
fn with_tls(builder: reqwest::ClientBuilder, tls: &ExternalTls) -> reqwest::ClientBuilder {
    match tls {
        Ok(config) => preconfigured(builder, config.clone()),
        Err(_) => refuse_tls(builder),
    }
}

/// `builder` set up to fail at `.build()` because no TLS configuration is
/// available.
pub(crate) fn refuse_tls(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    preconfigured(builder, TlsUnavailable)
}

fn preconfigured<T: Any>(builder: reqwest::ClientBuilder, tls: T) -> reqwest::ClientBuilder {
    builder.tls_backend_preconfigured(tls)
}

/// Every port a URL admitted by `contract` can name: an authority's explicit
/// port, or the default port of each allowed scheme for a bare authority.
fn admitted_ports(contract: &HttpEgressContract) -> Vec<u16> {
    let mut ports = Vec::new();
    for scheme in &contract.allowed_schemes {
        for authority in &contract.allowed_authority_set {
            if let Some(port) = Url::parse(&format!("{scheme}://{authority}/"))
                .ok()
                .and_then(|url| url.port_or_known_default())
            {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Build a contract-backed reqwest client builder. [`send_with_contract`]
/// manually follows redirects after validating each hop and stripping
/// sensitive headers on cross-origin hops. Protocol refusals never trigger
/// automatic transport retries.
pub fn client_builder_with_contract(contract: &HttpEgressContract) -> ContractClientBuilder {
    ContractClientBuilder {
        contract: contract.clone(),
        timeout: Duration::from_secs(60),
    }
}

/// Resolver of the request-construction client, which never dispatches.
struct RequestOnlyResolver;

impl reqwest::dns::Resolve for RequestOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            Err(boxed_egress_error(HttpEgressError::InvalidUrl(format!(
                "request construction client cannot resolve {host}"
            ))))
        })
    }
}

/// Resolver of the dispatcher for one admitted port. Every answer is checked
/// with that port and returned bound to it.
#[derive(Clone)]
struct ContractDnsResolver {
    contract: HttpEgressContract,
    port: u16,
}

impl reqwest::dns::Resolve for ContractDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let contract = self.contract.clone();
        let port = self.port;
        let host = name.as_str().to_string();
        Box::pin(async move {
            if let Err(error) = contract.enforce_resolver_hostname(&host) {
                return Err(boxed_egress_error(error));
            }

            let lookup = match tokio::net::lookup_host((host.as_str(), port)).await {
                Ok(lookup) => lookup,
                Err(error) => {
                    return Err(boxed_egress_error(HttpEgressError::DnsResolutionFailed {
                        host: host.clone(),
                        details: error.to_string(),
                    }));
                }
            };

            let mut addrs = Vec::new();
            for addr in lookup {
                let addr = SocketAddr::new(addr.ip(), port);
                if let Err(error) = contract.enforce_resolved_address(&host, addr) {
                    return Err(boxed_egress_error(error));
                }
                addrs.push(addr);
            }

            if addrs.is_empty() {
                return Err(boxed_egress_error(HttpEgressError::DnsResolutionFailed {
                    host: host.clone(),
                    details: "resolver returned no addresses".to_string(),
                }));
            }

            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn boxed_egress_error(error: HttpEgressError) -> Box<dyn Error + Send + Sync> {
    Box::new(error)
}

struct RedirectRequestParts {
    method: Method,
    headers: HeaderMap,
    has_body: bool,
}

fn build_redirect_request(
    client: &ContractClient,
    reusable_request: Option<reqwest::Request>,
    original: RedirectRequestParts,
    status: StatusCode,
    next_url: Url,
    cross_origin: bool,
) -> Result<reqwest::Request, HttpEgressError> {
    if cross_origin && (original.has_body || !is_idempotent_method(&original.method)) {
        return Err(HttpEgressError::InvalidUrl(format!(
            "cross-origin redirect method/body denied for {} {status}",
            original.method
        )));
    }

    let rewrite_to_get = status == StatusCode::SEE_OTHER && original.method != Method::HEAD
        || matches!(status, StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND)
            && original.method == Method::POST;
    if rewrite_to_get {
        let mut builder = client.inner.request(Method::GET, next_url);
        for (name, value) in &original.headers {
            if should_drop_redirect_header(name, cross_origin, true) {
                continue;
            }
            builder = builder.header(name, value);
        }
        return builder.build().map_err(map_reqwest_error);
    }

    let mut request = reusable_request.ok_or_else(|| {
        HttpEgressError::InvalidUrl(
            "redirect requires a cloneable request body to replay safely".to_string(),
        )
    })?;
    *request.url_mut() = next_url;
    strip_redirect_headers(request.headers_mut(), cross_origin, false);
    Ok(request)
}

fn is_idempotent_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE
    )
}

fn should_drop_redirect_header(
    name: &HeaderName,
    cross_origin: bool,
    body_was_dropped: bool,
) -> bool {
    *name == HOST
        || body_was_dropped && (*name == CONTENT_LENGTH || *name == CONTENT_TYPE)
        || cross_origin && is_sensitive_request_header(name)
}

fn strip_redirect_headers(headers: &mut HeaderMap, cross_origin: bool, body_was_dropped: bool) {
    let names = headers.keys().cloned().collect::<Vec<_>>();
    for name in names {
        if should_drop_redirect_header(&name, cross_origin, body_was_dropped) {
            headers.remove(name);
        }
    }
}

fn is_sensitive_request_header(name: &HeaderName) -> bool {
    *name == AUTHORIZATION || *name == COOKIE || *name == PROXY_AUTHORIZATION
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str().map(str::to_ascii_lowercase)
            == right.host_str().map(str::to_ascii_lowercase)
        && left.port_or_known_default() == right.port_or_known_default()
}

async fn collect_capped_response(
    contract: &PreparedHttpEgressContract,
    mut response: reqwest::Response,
) -> Result<ContractResponse, HttpEgressError> {
    if let Some(content_length) = response.content_length() {
        contract.enforce_response_bytes(content_length)?;
    }

    let status = response.status();
    let url = response.url().clone();
    let headers = response.headers().clone();
    let mut observed = 0_u64;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(map_reqwest_error)? {
        observed =
            observed
                .checked_add(chunk.len() as u64)
                .ok_or(HttpEgressError::ResponseTooLarge {
                    observed: u64::MAX,
                    max: contract.max_response_bytes(),
                })?;
        contract.enforce_response_bytes(observed)?;
        body.extend_from_slice(&chunk);
    }

    Ok(ContractResponse {
        status,
        url,
        headers,
        body,
    })
}

fn map_reqwest_error(error: reqwest::Error) -> HttpEgressError {
    contract_refusal(&error).unwrap_or_else(|| {
        let hint = chio_tls::unknown_root_hint(&error);
        RequestFailure::with_hint(error.without_url(), hint).into()
    })
}

#[cfg(test)]
mod producer_tests {
    use super::*;

    #[tokio::test]
    async fn ordinary_response_numbers_survive_and_duplicates_refuse() -> Result<(), Box<dyn Error>>
    {
        let response = |body: &[u8]| -> Result<ContractResponse, url::ParseError> {
            Ok(ContractResponse {
                status: StatusCode::OK,
                url: Url::parse("https://example.test/")?,
                headers: HeaderMap::new(),
                body: body.to_vec(),
            })
        };
        let value: serde_json::Value =
            response(br#"{"n":21.0,"small":1e-05,"id":9007199254740993}"#)?
                .json()
                .await?;
        assert_eq!(value["n"].as_f64(), Some(21.0));
        assert_eq!(value["small"].as_f64(), Some(0.00001));
        assert_eq!(value["id"].as_u64(), Some(9007199254740993));
        assert!(response(br#"{"n":1,"n":2}"#)?
            .json::<serde_json::Value>()
            .await
            .is_err());
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/single_attempt.rs"]
mod single_attempt_tests;

#[cfg(test)]
#[path = "tests/resolver_refusal.rs"]
mod resolver_refusal_tests;

#[cfg(test)]
#[path = "tests/port_bound_resolver.rs"]
mod port_bound_resolver_tests;

#[cfg(test)]
#[path = "tests/external_tls.rs"]
mod external_tls_tests;
