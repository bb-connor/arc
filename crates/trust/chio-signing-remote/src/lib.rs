#![forbid(unsafe_code)]
//! Remote ML-DSA-87 signing for hosted Chio deployments.
//!
//! A remote key exists in this crate only as a [`RoleSigner`]:
//! [`HttpRemoteSigner::connect`] validates the configuration, runs the key
//! preflight and returns the remote key behind its [`AuthorityRole`]. The
//! backend that talks to the service is private, so every message passes the
//! role check of [`RoleSigner`] in this process, before any request is built.
//!
//! The backend checks the message kind again: a wrapper role sends only a
//! 152-byte signing wrapper v2, and an exempt role sends only its one exempt
//! format, at most 64 KiB. Each request carries 32 fresh nonce bytes, and the
//! reply must echo the request id, the nonce and every binding member. The
//! returned signature is verified locally under the pinned key over the exact
//! bytes that were sent; the outcome names the pinned key, never a key read
//! from the network. A transport fault, a refusal by the service or a reply
//! that fails any check is an error. There is no retry, no second backend and
//! no local fallback key.
//!
//! ```no_run
//! use std::time::Duration;
//!
//! use chio_core_types::crypto::{AuthorityRole, Keypair};
//! use chio_signing_remote::{HttpRemoteSigner, RemoteSigningKey};
//! use zeroize::Zeroizing;
//!
//! // The operator pins the service's public key; a fixture key stands in here.
//! let pinned = Keypair::from_seed(&[7; 32]).public_key();
//! let key = RemoteSigningKey::new("receipt-key", 1, pinned, AuthorityRole::Receipt)?;
//! let signer = HttpRemoteSigner::connect(
//!     "https://signer.example.com",
//!     key,
//!     Zeroizing::new(String::from("operator-credential")),
//!     Duration::from_secs(5),
//! )?;
//! assert_eq!(signer.role(), AuthorityRole::Receipt);
//! # Ok::<(), chio_core_types::Error>(())
//! ```

use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chio_core_types::canonical::{JsonObject, UntrustedJsonText};
use chio_core_types::crypto::{
    verify_exempt, verify_wrapper, AuthorityRole, ExemptFormat, KeyId, PublicKey, RoleSigner,
    Signature, Signer, SigningMessage, SigningOutcome, SigningWrapper,
};
use chio_core_types::error::{Error, Result};
use chio_core_types::{canonical_json_bytes, sha256};
use rand_core::{OsRng, RngCore as _};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

const HTTP_SIGN_REQUEST_SCHEMA: &str = "chio.signing.http-request.v1";
const HTTP_SIGN_RESPONSE_SCHEMA: &str = "chio.signing.http-response.v1";
const HTTP_KEY_RESPONSE_SCHEMA: &str = "chio.signing.http-key.v1";
const KIND_WRAPPER: &str = "wrapper";
const KIND_JWS_SIGNING_INPUT: &str = "jws_signing_input";
const KIND_DSSE_PAE: &str = "dsse_pae";
/// Largest exempt-format message the backend sends.
const MAX_EXEMPT_MESSAGE_BYTES: usize = 65_536;
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;
const MAX_BEARER_TOKEN_BYTES: usize = 16 * 1024;
const MAX_KEY_HANDLE_BYTES: usize = 256;
/// Upper bound on the connect, read and write timeouts.
const MAX_TIMEOUT: Duration = Duration::from_secs(60);
const NONCE_LEN: usize = 32;

const REFUSED_MESSAGE_KIND: &str = "remote signer refused the message kind";
const REFUSED_OVERSIZED_EXEMPT: &str = "remote signer refused an oversized exempt message";
const INVALID_KEY_BINDING: &str = "remote signer key binding is invalid";
const INVALID_RESPONSE_BINDING: &str = "remote signer response binding is invalid";
const MALFORMED_SIGNATURE: &str = "remote signer returned a malformed signature";
const FAILED_LOCAL_VERIFICATION: &str = "remote signature failed local verification";

/// The bearer token. Zeroized when the last clone drops; `Debug` is redacted.
#[derive(Clone)]
struct RemoteSecret(Arc<Zeroizing<String>>);

impl RemoteSecret {
    fn new(value: Zeroizing<String>) -> Result<Self> {
        if value.is_empty()
            || value.len() > MAX_BEARER_TOKEN_BYTES
            || value.chars().any(char::is_control)
        {
            return Err(signing_error("remote signer credential is invalid"));
        }
        Ok(Self(Arc::new(value)))
    }

    /// The `Authorization` header value, zeroized when the caller drops it.
    fn authorization(&self) -> Zeroizing<String> {
        let mut header = Zeroizing::new(String::with_capacity("Bearer ".len() + self.0.len()));
        header.push_str("Bearer ");
        header.push_str(&self.0);
        header
    }
}

impl fmt::Debug for RemoteSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Pinned configuration for one remote key. Every member is checked in
/// [`RemoteSigningKey::new`].
#[derive(Clone)]
pub struct RemoteSigningKey {
    key_handle: String,
    key_version: u32,
    public_key: PublicKey,
    role: AuthorityRole,
}

impl RemoteSigningKey {
    /// Pin a remote key: its service handle, its nonzero version, its
    /// ML-DSA-87 public key and the one role it signs for.
    ///
    /// The handle is 1 to 256 bytes of ASCII letters, digits, `-`, `_`, `.`
    /// and `:`, and is neither `.` nor `..`, because it is a URL path segment.
    pub fn new(
        key_handle: impl Into<String>,
        key_version: u32,
        public_key: PublicKey,
        role: AuthorityRole,
    ) -> Result<Self> {
        let key_handle = key_handle.into();
        if key_version == 0
            || key_handle.is_empty()
            || key_handle.len() > MAX_KEY_HANDLE_BYTES
            || key_handle == "."
            || key_handle == ".."
            || !key_handle.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
            })
        {
            return Err(signing_error("remote signing key configuration is invalid"));
        }
        Ok(Self {
            key_handle,
            key_version,
            public_key,
            role,
        })
    }

    /// The service's handle for this key.
    #[must_use]
    pub fn key_handle(&self) -> &str {
        &self.key_handle
    }

    /// The pinned key version.
    #[must_use]
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }

    /// The id of the pinned public key.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.public_key.id()
    }

    /// The one role this key signs for.
    #[must_use]
    pub const fn role(&self) -> AuthorityRole {
        self.role
    }
}

impl fmt::Debug for RemoteSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RemoteSigningKey")
            .field("key_handle", &self.key_handle)
            .field("key_version", &self.key_version)
            .field("key_id", &self.key_id())
            .field("role", &self.role)
            .finish()
    }
}

/// Namespace only: no value of this type exists.
///
/// # Only a role signer
///
/// [`HttpRemoteSigner::connect`] is the only way to reach a remote key, and
/// it returns a [`RoleSigner`]. The backend type is private:
///
/// ```compile_fail,E0603
/// use chio_signing_remote::HttpBackend;
/// ```
///
/// and no value outside a [`RoleSigner`] can be asked to sign:
///
/// ```compile_fail,E0277
/// use chio_core_types::crypto::{Signer, SigningMessage};
/// use chio_signing_remote::HttpRemoteSigner;
///
/// fn sign_around_the_role(signer: &HttpRemoteSigner, message: SigningMessage<'_>) {
///     let _ = Signer::sign(signer, message);
/// }
/// ```
pub enum HttpRemoteSigner {}

impl HttpRemoteSigner {
    /// Validates the URL, the credential and the timeout, runs the key
    /// preflight, and returns the key behind its role.
    ///
    /// The preflight fetches `{base_url}/v1/signing-keys/{handle}` and
    /// refuses unless the service names exactly the pinned handle, version,
    /// key id, role and public key, and the key id hashes from that public
    /// key. There is no other way to obtain a remote signer.
    pub fn connect(
        base_url: &str,
        key: RemoteSigningKey,
        bearer_token: Zeroizing<String>,
        timeout: Duration,
    ) -> Result<RoleSigner> {
        let backend = HttpBackend::new(base_url, key, bearer_token, timeout)?;
        backend.preflight()?;
        let role = backend.key.role();
        Ok(RoleSigner::new(role, Arc::new(backend)))
    }
}

/// The client for one remote key. Private: it is reachable only through the
/// [`RoleSigner`] that [`HttpRemoteSigner::connect`] returns.
struct HttpBackend {
    base_url: String,
    key: RemoteSigningKey,
    bearer: RemoteSecret,
    http: ureq::Agent,
}

impl HttpBackend {
    fn new(
        base_url: &str,
        key: RemoteSigningKey,
        bearer_token: Zeroizing<String>,
        timeout: Duration,
    ) -> Result<Self> {
        let base_url = validate_base_url(base_url)?;
        let bearer = RemoteSecret::new(bearer_token)?;
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(signing_error("remote signer timeout is invalid"));
        }
        Ok(Self {
            base_url,
            key,
            bearer,
            http: build_agent(timeout)?,
        })
    }

    fn key_endpoint(&self) -> String {
        format!(
            "{}/v1/signing-keys/{}",
            self.base_url,
            self.key.key_handle()
        )
    }

    fn sign_endpoint(&self) -> String {
        format!(
            "{}/v1/signing-keys/{}/sign",
            self.base_url,
            self.key.key_handle()
        )
    }

    /// Transport call site 1 of 2: the key preflight GET. The header value
    /// is dropped, and zeroized, when this returns.
    fn fetch_key_document(&self) -> Result<HttpKeyResponse> {
        let authorization = self.bearer.authorization();
        read_json(
            self.http
                .get(&self.key_endpoint())
                .header("Authorization", &*authorization)
                .call(),
        )
    }

    /// Transport call site 2 of 2: the sign POST. Sent once; never retried.
    fn post_sign_request(&self, request: &HttpSignRequest<'_>) -> Result<HttpSignResponse> {
        let authorization = self.bearer.authorization();
        send_json(
            self.http
                .post(&self.sign_endpoint())
                .header("Authorization", &*authorization),
            request,
        )
    }

    /// Refuses unless the service exposes exactly the pinned key.
    fn preflight(&self) -> Result<()> {
        let response = self.fetch_key_document()?;
        let remote_key = PublicKey::from_text(&response.public_key)
            .map_err(|_| signing_error(INVALID_KEY_BINDING))?;
        let pinned_id = self.key.key_id().to_hex();
        if response.schema != HTTP_KEY_RESPONSE_SCHEMA
            || response.key_handle != self.key.key_handle()
            || response.key_version != self.key.key_version()
            || response.role != self.key.role().as_str()
            || response.key_id != pinned_id
            || remote_key.id().to_hex() != response.key_id
            || remote_key.as_bytes() != self.key.public_key.as_bytes()
        {
            return Err(signing_error(INVALID_KEY_BINDING));
        }
        Ok(())
    }
}

impl Signer for HttpBackend {
    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.key.public_key.clone())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        let payload = RemotePayload::accept(self.key.role(), &message)?;
        let bytes = payload.as_bytes();
        let mut nonce = [0_u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::EntropyUnavailable)?;
        let binding = HttpSignBinding {
            key_handle: self.key.key_handle(),
            key_version: self.key.key_version(),
            key_id: self.key.key_id().to_hex(),
            role: self.key.role().as_str(),
            kind: payload.kind(),
            message: URL_SAFE_NO_PAD.encode(bytes),
            message_sha256: sha256(bytes).to_hex(),
            nonce: hex::encode(nonce),
        };
        let request_id = request_id(&binding)?;
        let request = HttpSignRequest {
            schema: HTTP_SIGN_REQUEST_SCHEMA,
            request_id: &request_id,
            binding: &binding,
        };
        let response = self.post_sign_request(&request)?;
        if response.schema != HTTP_SIGN_RESPONSE_SCHEMA
            || response.request_id != request_id
            || response.nonce != binding.nonce
            || response.key_handle != binding.key_handle
            || response.key_version != binding.key_version
            || response.key_id != binding.key_id
            || response.message_sha256 != binding.message_sha256
        {
            return Err(signing_error(INVALID_RESPONSE_BINDING));
        }
        let signature = Signature::from_text(&response.signature)
            .map_err(|_| signing_error(MALFORMED_SIGNATURE))?;
        payload
            .verify(&self.key.public_key, &signature)
            .map_err(|_| signing_error(FAILED_LOCAL_VERIFICATION))?;
        Ok(SigningOutcome {
            public_key: self.key.public_key.clone(),
            signature,
        })
    }
}

/// The bytes a remote key may sign: a v2 wrapper for a wrapper role, or the
/// one exempt format of an exempt role. The value built here is the value
/// sent and the value verified.
enum RemotePayload<'m> {
    Wrapper(SigningWrapper),
    Exempt(ExemptFormat, &'m [u8]),
}

impl<'m> RemotePayload<'m> {
    fn accept(role: AuthorityRole, message: &'m SigningMessage<'_>) -> Result<Self> {
        match (role, message.exempt_format()) {
            (AuthorityRole::ExemptJws, Some(format @ ExemptFormat::JwsSigningInput))
            | (AuthorityRole::ExemptDsse, Some(format @ ExemptFormat::DssePae)) => {
                let bytes = message.as_bytes();
                if bytes.len() > MAX_EXEMPT_MESSAGE_BYTES {
                    return Err(signing_error(REFUSED_OVERSIZED_EXEMPT));
                }
                Ok(Self::Exempt(format, bytes))
            }
            (_, None) if !role.is_exempt() && message.wrapper_schema_digest().is_some() => {
                SigningWrapper::from_bytes(message.as_bytes())
                    .map(Self::Wrapper)
                    .map_err(|_| signing_error(REFUSED_MESSAGE_KIND))
            }
            _ => Err(signing_error(REFUSED_MESSAGE_KIND)),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Wrapper(wrapper) => wrapper.as_bytes(),
            Self::Exempt(_, bytes) => bytes,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Wrapper(_) => KIND_WRAPPER,
            Self::Exempt(ExemptFormat::JwsSigningInput, _) => KIND_JWS_SIGNING_INPUT,
            Self::Exempt(ExemptFormat::DssePae, _) => KIND_DSSE_PAE,
        }
    }

    fn verify(&self, pinned: &PublicKey, signature: &Signature) -> Result<()> {
        match self {
            Self::Wrapper(wrapper) => verify_wrapper(pinned, wrapper, signature),
            Self::Exempt(format, bytes) => verify_exempt(pinned, *format, bytes, signature),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpSignBinding<'a> {
    key_handle: &'a str,
    key_version: u32,
    key_id: String,
    role: &'static str,
    kind: &'static str,
    message: String,
    message_sha256: String,
    nonce: String,
}

/// The value `requestId` hashes: the request tag and the binding.
#[derive(Serialize)]
struct RequestIdPreimage<'a> {
    schema: &'static str,
    binding: &'a HttpSignBinding<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpSignRequest<'a> {
    schema: &'static str,
    request_id: &'a str,
    binding: &'a HttpSignBinding<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpSignResponse {
    schema: String,
    request_id: String,
    nonce: String,
    key_handle: String,
    key_version: u32,
    key_id: String,
    message_sha256: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpKeyResponse {
    schema: String,
    key_handle: String,
    key_version: u32,
    key_id: String,
    role: String,
    public_key: String,
}

/// SHA-256 over the canonical JSON of `{ schema, binding }`. A correlation
/// value: it carries the nonce, so no two requests share it, and no trust
/// decision rests on it alone.
fn request_id(binding: &HttpSignBinding<'_>) -> Result<String> {
    let canonical = canonical_json_bytes(&RequestIdPreimage {
        schema: HTTP_SIGN_REQUEST_SCHEMA,
        binding,
    })?;
    Ok(sha256(&canonical).to_hex())
}

fn validate_base_url(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).map_err(|_| signing_error("remote signer URL is invalid"))?;
    let loopback_http = parsed.scheme() == "http"
        && parsed.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        });
    if (parsed.scheme() != "https" && !loopback_http)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.host_str().is_none()
    {
        return Err(signing_error("remote signer URL is invalid"));
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

fn build_agent(timeout: Duration) -> Result<ureq::Agent> {
    let tls = chio_egress_contract::BlockingContractTls::external(&[], None)
        .map_err(|_| signing_error("remote signer TLS configuration failed"))?;
    // CHIO_EGRESS_LINT_ALLOW_DIRECT_UREQ: remote signer at the operator-configured signer endpoint,
    // redirects off
    Ok(ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_connect(Some(timeout))
            .timeout_recv_response(Some(timeout))
            .timeout_recv_body(Some(timeout))
            .timeout_send_request(Some(timeout))
            .timeout_send_body(Some(timeout))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .http_status_as_error(false)
            .tls_config(chio_egress_contract::ureq_tls_config(&tls))
            .build(),
    ))
}

fn send_json<B: Serialize, T: DeserializeOwned>(
    request: ureq::RequestBuilder<ureq::typestate::WithBody>,
    body: &B,
) -> Result<T> {
    let payload = serde_json::to_vec(body)?;
    read_json(
        request
            .header("content-type", "application/json")
            .send(&payload[..]),
    )
}

/// Maps the transport outcome: a refusal by the service is
/// [`Error::ServiceRefused`], a network fault is [`Error::Transport`], and a
/// body that is too large or not the expected JSON is refused. No message
/// carries response bytes.
fn read_json<T: DeserializeOwned>(
    response: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<T> {
    let response = response.map_err(|_| Error::Transport("remote signer request failed"))?;
    // Status codes are not errors on this agent, and redirects are not
    // followed. Only a successful response may supply a key or a signature.
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(Error::ServiceRefused { status });
    }
    let mut reader = response
        .into_body()
        .into_reader()
        .take(MAX_RESPONSE_BYTES + 1);
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Transport("remote signer response could not be read"))?;
    if bytes.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(signing_error("remote signer response is too large"));
    }
    UntrustedJsonText::from_wire(&bytes, MAX_RESPONSE_BYTES as usize)
        .and_then(|input| input.decode_external::<JsonObject<T>>())
        .map(|JsonObject(value)| value)
        .map_err(|error| Error::UntrustedInput(error.into()))
}

fn signing_error(message: &'static str) -> Error {
    Error::SigningFailed(message.to_owned())
}

#[cfg(test)]
mod tests;
