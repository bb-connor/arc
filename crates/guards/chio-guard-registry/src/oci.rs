//! OCI distribution primitives for Chio guard artifacts.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::TryFrom;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use chio_egress_contract::{
    client_builder_with_contract, send_with_contract, ContractClient, ContractRequestBuilder,
    ContractResponse, HttpEgressContract,
};
use oci_distribution::client::{ClientConfig, ClientProtocol, Config, ImageData, ImageLayer};
use oci_distribution::errors::OciDistributionError;
use oci_distribution::secrets::RegistryAuth;
use oci_distribution::{Client, ParseError, Reference};
use reqwest::header::{ACCEPT, USER_AGENT, WWW_AUTHENTICATE};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// OCI artifact media type for a Chio guard bundle.
pub const GUARD_ARTIFACT_MEDIA_TYPE: &str = "application/vnd.chio.guard.v1+wasm";
/// OCI config media type for guard runtime metadata.
pub const GUARD_CONFIG_MEDIA_TYPE: &str = "application/vnd.chio.guard.config.v2+json";
/// WIT contract layer media type.
pub const GUARD_WIT_LAYER_MEDIA_TYPE: &str = "application/vnd.chio.guard.wit.v1";
/// Wasm component layer media type.
pub const GUARD_MODULE_LAYER_MEDIA_TYPE: &str = "application/vnd.chio.guard.module.v1+wasm";
/// Chio guard manifest layer media type.
pub const GUARD_MANIFEST_LAYER_MEDIA_TYPE: &str = "application/vnd.chio.guard.manifest.v1+json";
/// Annotation role for the WIT layer.
pub const GUARD_WIT_LAYER_ROLE: &str = "wit";
/// Annotation role for the wasm layer.
pub const GUARD_MODULE_LAYER_ROLE: &str = "wasm";
/// Annotation role for the manifest layer.
pub const GUARD_MANIFEST_LAYER_ROLE: &str = "manifest";

pub(crate) const OCI_SCHEME: &str = "oci://";
const SHA256_PREFIX: &str = "sha256:";
const SHA256_HEX_LEN: usize = 64;
const REGISTRY_HTTP_MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const REGISTRY_HTTP_MAX_REDIRECT_CHAIN: u8 = 3;

/// Result type for guard registry operations.
pub type Result<T> = std::result::Result<T, GuardRegistryError>;

/// Errors returned by the guard registry.
#[derive(Debug, thiserror::Error)]
pub enum GuardRegistryError {
    /// Original registry JSON violated its bounded input contract.
    #[error("guard registry input rejected: {0}")]
    Input(#[from] chio_core_types::canonical::UntrustedJsonError),
    /// The user provided a reference without the required `oci://` prefix.
    #[error("guard OCI reference must start with oci://")]
    MissingOciScheme,

    /// The reference would fall back to Docker Hub or another implicit registry.
    #[error("guard OCI reference must include an explicit registry")]
    MissingRegistry,

    /// The reference was not pinned by digest.
    #[error("guard OCI reference must be pinned by sha256 digest")]
    MissingDigest,

    /// The reference had a tag in addition to a digest.
    #[error("guard OCI reference must not include a tag when pinned by digest")]
    TaggedDigestReference,

    /// The digest was not a lower-case sha256 digest.
    #[error("guard OCI digest must be sha256 followed by 64 lower-case hex characters")]
    InvalidSha256Digest,

    /// The underlying OCI reference parser rejected the reference.
    #[error("invalid OCI reference: {0}")]
    InvalidReference(#[from] ParseError),

    /// The configured registry client would weaken fail-closed behavior.
    #[error("invalid registry client config: {0}")]
    InvalidClientConfig(&'static str),

    /// The OCI registry client returned an error.
    #[error("registry operation failed: {0}")]
    Registry(#[from] OciDistributionError),

    /// The OCI artifact config media type was not the Chio guard config type.
    #[error("guard OCI config media type mismatch: expected {expected}, got {actual}")]
    ConfigMediaType {
        /// Expected media type.
        expected: &'static str,
        /// Actual media type.
        actual: String,
    },

    /// The OCI artifact layer order or media type was not the normative order.
    #[error("guard OCI layer {index} media type mismatch: expected {expected}, got {actual}")]
    LayerMediaType {
        /// Layer index.
        index: usize,
        /// Expected media type.
        expected: &'static str,
        /// Actual media type.
        actual: String,
    },

    /// The OCI artifact had too few or too many layers.
    #[error("guard OCI artifact must contain exactly 3 layers, got {actual}")]
    LayerCount {
        /// Actual layer count.
        actual: usize,
    },

    /// The publish reference was pinned by digest.
    #[error("guard publish reference must be tag-addressed, not pinned by digest")]
    PublishReferencePinnedByDigest,

    /// The publish reference did not carry an explicit tag.
    #[error("guard publish reference must include an explicit tag")]
    PublishReferenceMissingTag,

    /// The artifact config could not be serialized.
    #[error("failed to serialize guard artifact config: {0}")]
    ConfigSerialize(#[from] serde_json::Error),

    /// No cache root could be derived from XDG_CACHE_HOME or HOME.
    #[error("could not derive Chio guard cache root from XDG_CACHE_HOME or HOME")]
    CacheRootUnavailable,

    /// A cache filesystem operation failed.
    #[error("failed to {operation} guard cache path {path}: {source}")]
    CacheIo {
        /// Filesystem operation being attempted.
        operation: &'static str,
        /// Cache path involved in the operation.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The OCI image manifest digest did not match the pinned digest.
    #[error("guard OCI manifest digest mismatch: expected {expected}, got {actual}")]
    ManifestDigestMismatch {
        /// Digest pinned in the pull reference.
        expected: String,
        /// Digest returned by the registry.
        actual: String,
    },

    /// Pulled blob bytes did not match their pinned OCI manifest descriptor.
    #[error(
        "guard OCI descriptor digest mismatch for {artifact}: expected {expected}, got {actual}"
    )]
    DescriptorDigestMismatch {
        /// Artifact component being checked.
        artifact: &'static str,
        /// Digest recorded in the OCI manifest descriptor.
        expected: String,
        /// Digest computed from the pulled blob bytes.
        actual: String,
    },

    /// A pinned OCI manifest descriptor used the wrong media type.
    #[error("guard OCI descriptor media type mismatch for {artifact}: expected {expected}, got {actual}")]
    DescriptorMediaTypeMismatch {
        /// Artifact component being checked.
        artifact: &'static str,
        /// Expected media type.
        expected: &'static str,
        /// Actual media type.
        actual: String,
    },

    /// Pulled blob bytes had a different size from their OCI descriptor.
    #[error(
        "guard OCI descriptor size mismatch for {artifact}: expected {expected}, got {actual}"
    )]
    DescriptorSizeMismatch {
        /// Artifact component being checked.
        artifact: &'static str,
        /// Size recorded in the OCI manifest descriptor.
        expected: i64,
        /// Size computed from the pulled blob bytes.
        actual: i64,
    },

    /// The cached or pulled guard config was not a valid closed
    /// `chio.guard.config.v2` object.
    #[error("guard config invalid: {0}")]
    GuardConfigInvalid(String),

    /// The config `signer` differs from the signed statement's signer.
    #[error("guard config signer {config} does not match module_signature signer {statement}")]
    GuardConfigSignerMismatch {
        /// Config signer key id.
        config: String,
        /// Statement signer key id.
        statement: String,
    },

    /// The guard manifest layer's pinned `signer`, name, version or module
    /// digest differs from the expected or signed values.
    #[error("guard manifest layer does not match the admission: {0}")]
    GuardManifestMismatch(String),

    /// The signed statement or verified module names a different module
    /// digest from the cached module bytes
    /// (`guard_module_admission_digest_mismatch`).
    #[error("guard_module_admission_digest_mismatch: expected {expected}, got {actual}")]
    GuardModuleAdmissionDigestMismatch {
        /// Digest the statement or admission names.
        expected: String,
        /// Digest of the cached module bytes.
        actual: String,
    },

    /// The guard module verifier refused the module. Carries
    /// `guard_module_trusted_signers_unconfigured`,
    /// `guard_module_signer_untrusted` and signature failures.
    #[error("guard module refused: {0}")]
    GuardModuleRefused(#[source] Box<chio_wasm_guards::WasmGuardError>),

    /// A cache directory held a file outside the closed cache layout, such
    /// as one left by a retired layout.
    #[error("guard cache entry holds a file outside the closed layout: {path}")]
    CacheStrayFile {
        /// Unexpected path.
        path: PathBuf,
    },

    /// The registry referrers API request failed.
    #[error("guard OCI referrers request failed for {url}: {source}")]
    ReferrersRequest {
        /// Referrers or blob URL.
        url: String,
        /// Underlying HTTP error.
        #[source]
        source: reqwest::Error,
    },

    /// The registry referrers API request was denied by the typed egress contract.
    #[error("guard OCI referrers request denied by HttpEgressContract for {url}: {source}")]
    ReferrersEgress {
        /// Referrers, blob, or token URL.
        url: String,
        /// Typed egress contract denial.
        #[source]
        source: chio_egress_contract::HttpEgressError,
    },

    /// The registry referrers API returned an error status.
    #[error("guard OCI referrers request failed for {url}: HTTP {status}: {body}")]
    ReferrersStatus {
        /// Referrers or blob URL.
        url: String,
        /// HTTP status code.
        status: reqwest::StatusCode,
        /// Response body, truncated by the caller.
        body: String,
    },

    /// The registry returned malformed referrers or bundle manifest JSON.
    #[error("guard OCI referrers response was malformed: {message}")]
    ReferrersMalformed {
        /// Parse or shape failure context.
        message: String,
    },
}

/// A validated `sha256:<hex>` digest.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sha256Digest(String);

impl Sha256Digest {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Sha256Digest {
    type Err = GuardRegistryError;

    fn from_str(input: &str) -> Result<Self> {
        let Some(hex) = input.strip_prefix(SHA256_PREFIX) else {
            return Err(GuardRegistryError::InvalidSha256Digest);
        };

        if hex.len() != SHA256_HEX_LEN || !hex.bytes().all(is_lower_hex) {
            return Err(GuardRegistryError::InvalidSha256Digest);
        }

        Ok(Self(input.to_owned()))
    }
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// Digest-pinned Chio guard OCI reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GuardOciRef {
    reference: Reference,
    digest: Sha256Digest,
}

impl GuardOciRef {
    pub fn as_oci_reference(&self) -> &Reference {
        &self.reference
    }

    pub fn registry(&self) -> &str {
        self.reference.registry()
    }

    pub fn repository(&self) -> &str {
        self.reference.repository()
    }

    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }
}

impl fmt::Display for GuardOciRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{OCI_SCHEME}{}", self.reference)
    }
}

impl FromStr for GuardOciRef {
    type Err = GuardRegistryError;

    fn from_str(input: &str) -> Result<Self> {
        let Some(without_scheme) = input.strip_prefix(OCI_SCHEME) else {
            return Err(GuardRegistryError::MissingOciScheme);
        };

        if !has_explicit_registry(without_scheme) {
            return Err(GuardRegistryError::MissingRegistry);
        }

        let digest = match without_scheme.rsplit_once('@') {
            Some((_name, digest)) => Some(digest.parse::<Sha256Digest>()?),
            None => None,
        };
        let has_explicit_tag = has_explicit_tag(without_scheme);
        let reference = without_scheme.parse::<Reference>()?;
        if has_explicit_tag && reference.tag().is_some() {
            return Err(GuardRegistryError::TaggedDigestReference);
        }

        let digest = digest.ok_or(GuardRegistryError::MissingDigest)?;

        Ok(Self { reference, digest })
    }
}

pub(crate) fn has_explicit_registry(reference: &str) -> bool {
    let Some((first_component, _rest)) = reference.split_once('/') else {
        return false;
    };

    first_component == "localhost" || first_component.contains('.') || first_component.contains(':')
}

pub(crate) fn has_explicit_tag(reference: &str) -> bool {
    let last_component = reference.rsplit('/').next().unwrap_or(reference);
    let name = last_component
        .split_once('@')
        .map_or(last_component, |(name, _digest)| name);
    name.contains(':')
}

/// Registry credentials supported by the OCI client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryCredentials {
    /// Anonymous registry access.
    Anonymous,
    /// HTTP basic registry access.
    Basic {
        /// Registry username.
        username: String,
        /// Registry password or token.
        password: String,
    },
}

impl RegistryCredentials {
    pub(crate) fn to_registry_auth(&self) -> RegistryAuth {
        match self {
            Self::Anonymous => RegistryAuth::Anonymous,
            Self::Basic { username, password } => {
                RegistryAuth::Basic(username.clone(), password.clone())
            }
        }
    }
}

/// Configuration for the guard registry client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRegistryConfig {
    /// Registries allowed to use HTTP instead of HTTPS.
    pub allow_http_registries: Vec<String>,
    /// Maximum concurrent uploads.
    pub max_concurrent_upload: usize,
}

impl Default for GuardRegistryConfig {
    fn default() -> Self {
        Self {
            allow_http_registries: Vec::new(),
            max_concurrent_upload: oci_distribution::client::DEFAULT_MAX_CONCURRENT_UPLOAD,
        }
    }
}

impl GuardRegistryConfig {
    fn validate(&self) -> Result<()> {
        if self.allow_http_registries.iter().any(String::is_empty) {
            return Err(GuardRegistryError::InvalidClientConfig(
                "HTTP registry exceptions must not be empty",
            ));
        }

        if self.max_concurrent_upload == 0 {
            return Err(GuardRegistryError::InvalidClientConfig(
                "registry concurrency limits must be greater than zero",
            ));
        }

        Ok(())
    }

    fn into_oci_config(self) -> Result<ClientConfig> {
        self.validate()?;

        Ok(ClientConfig {
            protocol: if self.allow_http_registries.is_empty() {
                ClientProtocol::Https
            } else {
                ClientProtocol::HttpsExcept(self.allow_http_registries)
            },
            accept_invalid_certificates: false,
            platform_resolver: None,
            max_concurrent_upload: self.max_concurrent_upload,
            ..ClientConfig::default()
        })
    }
}

/// OCI registry client for guard artifacts.
#[derive(Clone)]
pub struct GuardRegistryClient {
    pub(crate) client: Client,
    allow_http_registries: Vec<String>,
}

impl GuardRegistryClient {
    /// Build a registry client with fail-closed defaults.
    pub fn try_new(config: GuardRegistryConfig) -> Result<Self> {
        let allow_http_registries = config.allow_http_registries.clone();
        ensure_tls_crypto_provider()?;
        let client = Client::try_from(config.into_oci_config()?)?;
        Ok(Self {
            client,
            allow_http_registries,
        })
    }

    /// Pull a digest-pinned guard artifact and validate its Chio layer shape.
    pub async fn pull_guard_artifact(
        &self,
        reference: &GuardOciRef,
        credentials: &RegistryCredentials,
    ) -> Result<PulledGuardArtifact> {
        self.pull_bounded_artifact(reference, credentials).await
    }

    pub(crate) async fn registry_get(
        &self,
        reference: &GuardOciRef,
        credentials: &RegistryCredentials,
        read: RegistryRead<'_>,
    ) -> Result<Option<Vec<u8>>> {
        let RegistryRead {
            url,
            query,
            accept,
            max_bytes,
            not_found,
        } = read;
        let mut contract = self.registry_egress_contract_for_url(url)?;
        contract.max_response_bytes = max_bytes.max(1);
        let client = self.registry_http_client(url, &contract)?;
        let mut request = client
            .get(url)
            .header(USER_AGENT, "chio-guard-registry")
            .header(ACCEPT, accept)
            .query(query);
        if let RegistryCredentials::Basic { username, password } = credentials {
            request = request.basic_auth(username, Some(password));
        }
        let response = self
            .send_registry_request(url, &contract, &client, request)
            .await?;

        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            let challenge = response
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok())
                .and_then(parse_bearer_challenge);
            if let Some(challenge) = challenge {
                let token = self
                    .registry_bearer_token(reference, credentials, &challenge)
                    .await?;
                let response = client
                    .get(url)
                    .header(USER_AGENT, "chio-guard-registry")
                    .header(ACCEPT, accept)
                    .bearer_auth(token)
                    .query(query);
                let response = self
                    .send_registry_request(url, &contract, &client, response)
                    .await?;
                return registry_response_body(url, response, not_found);
            }
        }

        registry_response_body(url, response, not_found)
    }

    async fn registry_bearer_token(
        &self,
        reference: &GuardOciRef,
        credentials: &RegistryCredentials,
        challenge: &BearerChallenge,
    ) -> Result<String> {
        let scope = format!("repository:{}:pull", reference.repository());
        let contract = self.registry_egress_contract_for_url(&challenge.realm)?;
        let client = self.registry_http_client(&challenge.realm, &contract)?;
        let mut request = client
            .get(&challenge.realm)
            .header(USER_AGENT, "chio-guard-registry")
            .query(&[("scope", scope.as_str())]);
        if let Some(service) = challenge.service.as_deref() {
            request = request.query(&[("service", service)]);
        }
        if let RegistryCredentials::Basic { username, password } = credentials {
            let realm = reqwest::Url::parse(&challenge.realm).map_err(|_| {
                GuardRegistryError::InvalidClientConfig("invalid registry token realm")
            })?;
            if normalized_reqwest_url_authority(&realm)? != reference.registry() {
                return Err(GuardRegistryError::InvalidClientConfig(
                    "cross-origin registry credential delegation is not configured",
                ));
            }
            request = request.basic_auth(username, Some(password));
        }
        let response = self
            .send_registry_request(&challenge.realm, &contract, &client, request)
            .await?;
        let body = registry_response_body(
            &challenge.realm,
            response,
            RegistryNotFoundBehavior::ReturnNone,
        )?
        .ok_or_else(|| GuardRegistryError::ReferrersMalformed {
            message: "token response unexpectedly returned 404".to_string(),
        })?;
        let token: RegistryTokenResponse = crate::input::external(&body)?;
        token
            .token
            .or(token.access_token)
            .ok_or_else(|| GuardRegistryError::ReferrersMalformed {
                message: "registry token response omitted token".to_string(),
            })
    }

    pub(crate) fn scheme_for(&self, registry: &str) -> &'static str {
        if self
            .allow_http_registries
            .iter()
            .any(|allowed| allowed == registry)
        {
            "http"
        } else {
            "https"
        }
    }

    fn registry_egress_contract_for_url(&self, url: &str) -> Result<HttpEgressContract> {
        let parsed =
            reqwest::Url::parse(url).map_err(|source| GuardRegistryError::ReferrersMalformed {
                message: format!("invalid registry URL `{url}`: {source}"),
            })?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") {
            return Err(GuardRegistryError::ReferrersMalformed {
                message: format!("registry URL `{url}` used unsupported scheme `{scheme}`"),
            });
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| GuardRegistryError::ReferrersMalformed {
                message: format!("registry URL `{url}` omitted a host"),
            })?;
        let authority = normalized_reqwest_url_authority(&parsed)?;
        let http_allowlisted = self
            .allow_http_registries
            .iter()
            .any(|allowed| allowed == host || allowed == &authority);
        if scheme == "http" && !http_allowlisted {
            return Err(GuardRegistryError::InvalidClientConfig(
                "HTTP guard registry referrer requests require allow_http_registries",
            ));
        }
        let mut allowed_schemes = BTreeSet::new();
        allowed_schemes.insert(scheme);
        let mut allowed_authority_set = BTreeSet::new();
        allowed_authority_set.insert(authority);
        Ok(HttpEgressContract {
            tenant_egress_namespace: "chio-guard-registry".to_string(),
            allowed_schemes,
            allowed_authority_set,
            deny_loopback: !http_allowlisted,
            deny_link_local: true,
            max_redirect_chain: REGISTRY_HTTP_MAX_REDIRECT_CHAIN,
            max_response_bytes: REGISTRY_HTTP_MAX_RESPONSE_BYTES,
            private_network_allowances: Default::default(),
        })
    }

    fn registry_http_client(
        &self,
        url: &str,
        contract: &HttpEgressContract,
    ) -> Result<ContractClient> {
        client_builder_with_contract(contract)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|source| GuardRegistryError::ReferrersRequest {
                url: url.to_string(),
                source,
            })
    }

    async fn send_registry_request(
        &self,
        url: &str,
        contract: &HttpEgressContract,
        client: &ContractClient,
        request: ContractRequestBuilder,
    ) -> Result<ContractResponse> {
        let request = request
            .build()
            .map_err(|source| GuardRegistryError::ReferrersRequest {
                url: url.to_string(),
                source,
            })?;
        send_with_contract(contract, client, request)
            .await
            .map_err(|source| GuardRegistryError::ReferrersEgress {
                url: url.to_string(),
                source,
            })
    }
}

pub(crate) struct RegistryRead<'a> {
    pub url: &'a str,
    pub query: &'a [(&'a str, &'a str)],
    pub accept: &'a str,
    pub max_bytes: u64,
    pub not_found: RegistryNotFoundBehavior,
}

#[derive(Clone, Copy)]
pub(crate) enum RegistryNotFoundBehavior {
    ReturnNone,
    Error,
}

/// Make sure a process rustls `CryptoProvider` exists before the OCI client
/// builds its reqwest 0.12 client, which carries no provider of its own.
///
/// A provider the embedding binary already installed is kept. Otherwise the
/// aws-lc-rs provider is installed. If neither leaves a provider in place the
/// client is refused rather than built without TLS crypto.
fn ensure_tls_crypto_provider() -> Result<()> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // An `Err` means another thread installed a provider first; the
        // check below accepts that provider.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        return Err(GuardRegistryError::InvalidClientConfig(
            "no rustls crypto provider is available for registry TLS",
        ));
    }
    Ok(())
}

fn registry_response_body(
    url: &str,
    response: ContractResponse,
    not_found_behavior: RegistryNotFoundBehavior,
) -> Result<Option<Vec<u8>>> {
    let status = response.status();
    let body = response.body();
    if status == reqwest::StatusCode::NOT_FOUND {
        return match not_found_behavior {
            RegistryNotFoundBehavior::ReturnNone => Ok(None),
            RegistryNotFoundBehavior::Error => Err(GuardRegistryError::ReferrersStatus {
                url: url.to_string(),
                status,
                body: "response body withheld".to_string(),
            }),
        };
    }
    if !status.is_success() {
        return Err(GuardRegistryError::ReferrersStatus {
            url: url.to_string(),
            status,
            body: "response body withheld".to_string(),
        });
    }
    Ok(Some(body.to_vec()))
}

fn normalized_reqwest_url_authority(url: &reqwest::Url) -> Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| GuardRegistryError::ReferrersMalformed {
            message: format!("registry URL `{url}` omitted a host"),
        })?;
    let host = host.to_ascii_lowercase();
    let host_authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(match url.port() {
        Some(port) => format!("{host_authority}:{port}"),
        None => host_authority,
    })
}

fn parse_bearer_challenge(input: &str) -> Option<BearerChallenge> {
    let fields = input.strip_prefix("Bearer ")?;
    let mut values = BTreeMap::new();
    for field in fields.split(',') {
        let (key, value) = field.trim().split_once('=')?;
        values.insert(
            key.trim().to_string(),
            value.trim().trim_matches('"').to_string(),
        );
    }
    let realm = values.remove("realm")?;
    Some(BearerChallenge {
        realm,
        service: values.remove("service"),
    })
}

struct BearerChallenge {
    realm: String,
    service: Option<String>,
}

#[derive(Deserialize)]
struct RegistryTokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

/// A validated pulled guard artifact.
#[derive(Debug, Clone)]
pub struct PulledGuardArtifact {
    /// Digest-pinned source reference.
    pub reference: GuardOciRef,
    /// Raw config blob bytes.
    pub config: Vec<u8>,
    /// WIT layer bytes.
    pub wit: GuardArtifactLayer,
    /// Wasm component layer bytes.
    pub module: GuardArtifactLayer,
    /// Guard manifest layer bytes.
    pub manifest: GuardArtifactLayer,
    /// Registry-reported manifest digest, if supplied by the registry.
    pub registry_manifest_digest: Option<String>,
}

impl PulledGuardArtifact {
    pub(crate) fn from_image_data(reference: GuardOciRef, image: ImageData) -> Result<Self> {
        validate_config(&image.config)?;
        let (wit, module, manifest) = normalize_layers(image.layers)?;

        Ok(Self {
            reference,
            config: image.config.data,
            wit: GuardArtifactLayer::new(wit, GUARD_WIT_LAYER_ROLE),
            module: GuardArtifactLayer::new(module, GUARD_MODULE_LAYER_ROLE),
            manifest: GuardArtifactLayer::new(manifest, GUARD_MANIFEST_LAYER_ROLE),
            registry_manifest_digest: image.digest,
        })
    }
}

fn validate_config(config: &Config) -> Result<()> {
    if config.media_type != GUARD_CONFIG_MEDIA_TYPE {
        return Err(GuardRegistryError::ConfigMediaType {
            expected: GUARD_CONFIG_MEDIA_TYPE,
            actual: config.media_type.clone(),
        });
    }

    Ok(())
}

fn normalize_layers(layers: Vec<ImageLayer>) -> Result<(ImageLayer, ImageLayer, ImageLayer)> {
    const EXPECTED_LEN: usize = 3;

    if layers.len() != EXPECTED_LEN {
        return Err(GuardRegistryError::LayerCount {
            actual: layers.len(),
        });
    }

    let mut layers = layers;
    let wit = take_layer(&mut layers, 0, GUARD_WIT_LAYER_MEDIA_TYPE)?;
    let module = take_layer(&mut layers, 1, GUARD_MODULE_LAYER_MEDIA_TYPE)?;
    let manifest = take_layer(&mut layers, 2, GUARD_MANIFEST_LAYER_MEDIA_TYPE)?;

    Ok((wit, module, manifest))
}

fn take_layer(
    layers: &mut Vec<ImageLayer>,
    index: usize,
    expected: &'static str,
) -> Result<ImageLayer> {
    let Some(position) = layers.iter().position(|layer| layer.media_type == expected) else {
        let actual = layers
            .get(index)
            .or_else(|| layers.first())
            .map_or_else(|| "<missing>".to_owned(), |layer| layer.media_type.clone());
        return Err(GuardRegistryError::LayerMediaType {
            index,
            expected,
            actual,
        });
    };

    Ok(layers.remove(position))
}

/// Layer bytes with their normalized Chio role.
#[derive(Debug, Clone)]
pub struct GuardArtifactLayer {
    /// Raw layer bytes.
    pub data: Vec<u8>,
    /// OCI layer media type.
    pub media_type: String,
    /// Chio role from the normative layer order.
    pub role: &'static str,
}

impl GuardArtifactLayer {
    fn new(layer: ImageLayer, role: &'static str) -> Self {
        Self {
            data: layer.data,
            media_type: layer.media_type,
            role,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publish::GUARD_OCI_MANIFEST_MEDIA_TYPE;

    const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn parses_digest_pinned_oci_reference() {
        let parsed = match format!("oci://ghcr.io/chio/tool-gate@{DIGEST}").parse::<GuardOciRef>() {
            Ok(parsed) => parsed,
            Err(error) => panic!("reference should parse: {error}"),
        };

        assert_eq!(parsed.registry(), "ghcr.io");
        assert_eq!(parsed.repository(), "chio/tool-gate");
        assert_eq!(parsed.digest().as_str(), DIGEST);
        assert_eq!(
            parsed.to_string(),
            "oci://ghcr.io/chio/tool-gate@sha256:1111111111111111111111111111111111111111111111111111111111111111"
        );
    }

    #[test]
    fn rejects_ambiguous_or_unpinned_references() {
        assert!(matches!(
            "ghcr.io/chio/tool-gate@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .parse::<GuardOciRef>(),
            Err(GuardRegistryError::MissingOciScheme)
        ));
        assert!(matches!(
            "oci://tool-gate@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .parse::<GuardOciRef>(),
            Err(GuardRegistryError::MissingRegistry)
        ));
        assert!(matches!(
            "oci://ghcr.io/chio/tool-gate:latest".parse::<GuardOciRef>(),
            Err(GuardRegistryError::TaggedDigestReference)
        ));
        assert!(matches!(
            "oci://ghcr.io/chio/tool-gate:latest@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .parse::<GuardOciRef>(),
            Err(GuardRegistryError::TaggedDigestReference)
        ));
        assert!(matches!(
            "oci://ghcr.io/chio/tool-gate@sha256:AAAA111111111111111111111111111111111111111111111111111111111111"
                .parse::<GuardOciRef>(),
            Err(GuardRegistryError::InvalidSha256Digest)
        ));
    }

    #[test]
    fn registry_config_defaults_are_fail_closed() {
        let config = match GuardRegistryConfig::default().into_oci_config() {
            Ok(config) => config,
            Err(error) => panic!("default config should validate: {error}"),
        };

        assert!(matches!(config.protocol, ClientProtocol::Https));
        assert!(!config.accept_invalid_certificates);
        assert!(config.platform_resolver.is_none());
        assert!(config.max_concurrent_upload > 0);
    }

    #[test]
    fn rejects_invalid_registry_config() {
        let empty_http_exception = GuardRegistryConfig {
            allow_http_registries: vec![String::new()],
            ..GuardRegistryConfig::default()
        };
        assert!(matches!(
            empty_http_exception.into_oci_config(),
            Err(GuardRegistryError::InvalidClientConfig(_))
        ));

        let zero_concurrency = GuardRegistryConfig {
            max_concurrent_upload: 0,
            ..GuardRegistryConfig::default()
        };
        assert!(matches!(
            zero_concurrency.into_oci_config(),
            Err(GuardRegistryError::InvalidClientConfig(_))
        ));
    }

    #[test]
    fn parses_registry_bearer_challenge() {
        let challenge =
            parse_bearer_challenge(r#"Bearer realm="https://ghcr.io/token",service="ghcr.io""#)
                .unwrap_or_else(|| panic!("bearer challenge should parse"));

        assert_eq!(challenge.realm, "https://ghcr.io/token");
        assert_eq!(challenge.service.as_deref(), Some("ghcr.io"));
    }

    #[test]
    fn validates_guard_artifact_shape() {
        let reference = parsed_reference();
        let image = image_data(vec![
            ImageLayer::new(vec![3], GUARD_MANIFEST_LAYER_MEDIA_TYPE.to_owned(), None),
            ImageLayer::new(vec![1], GUARD_WIT_LAYER_MEDIA_TYPE.to_owned(), None),
            ImageLayer::new(vec![2], GUARD_MODULE_LAYER_MEDIA_TYPE.to_owned(), None),
        ]);

        let artifact = match PulledGuardArtifact::from_image_data(reference, image) {
            Ok(artifact) => artifact,
            Err(error) => panic!("artifact should validate: {error}"),
        };

        assert_eq!(artifact.config, b"{}".to_vec());
        assert_eq!(artifact.wit.role, GUARD_WIT_LAYER_ROLE);
        assert_eq!(artifact.wit.data, vec![1]);
        assert_eq!(artifact.module.role, GUARD_MODULE_LAYER_ROLE);
        assert_eq!(artifact.module.data, vec![2]);
        assert_eq!(artifact.manifest.role, GUARD_MANIFEST_LAYER_ROLE);
        assert_eq!(artifact.manifest.data, vec![3]);
        assert_eq!(artifact.registry_manifest_digest.as_deref(), Some(DIGEST));
    }

    #[test]
    fn rejects_wrong_guard_artifact_shape() {
        let reference = parsed_reference();
        let wrong_config = ImageData {
            config: Config::new(b"{}".to_vec(), "application/json".to_owned(), None),
            ..image_data(vec![
                ImageLayer::new(vec![1], GUARD_WIT_LAYER_MEDIA_TYPE.to_owned(), None),
                ImageLayer::new(vec![2], GUARD_MODULE_LAYER_MEDIA_TYPE.to_owned(), None),
                ImageLayer::new(vec![3], GUARD_MANIFEST_LAYER_MEDIA_TYPE.to_owned(), None),
            ])
        };
        assert!(matches!(
            PulledGuardArtifact::from_image_data(reference.clone(), wrong_config),
            Err(GuardRegistryError::ConfigMediaType { .. })
        ));

        let missing_layer = image_data(vec![
            ImageLayer::new(vec![1], GUARD_WIT_LAYER_MEDIA_TYPE.to_owned(), None),
            ImageLayer::new(vec![2], GUARD_MODULE_LAYER_MEDIA_TYPE.to_owned(), None),
        ]);
        assert!(matches!(
            PulledGuardArtifact::from_image_data(reference.clone(), missing_layer),
            Err(GuardRegistryError::LayerCount { actual: 2 })
        ));

        let duplicate_layer = image_data(vec![
            ImageLayer::new(vec![1], GUARD_WIT_LAYER_MEDIA_TYPE.to_owned(), None),
            ImageLayer::new(vec![2], GUARD_MODULE_LAYER_MEDIA_TYPE.to_owned(), None),
            ImageLayer::new(vec![3], GUARD_MODULE_LAYER_MEDIA_TYPE.to_owned(), None),
        ]);
        assert!(matches!(
            PulledGuardArtifact::from_image_data(reference, duplicate_layer),
            Err(GuardRegistryError::LayerMediaType { index: 2, .. })
        ));
    }

    fn parsed_reference() -> GuardOciRef {
        match format!("oci://ghcr.io/chio/tool-gate@{DIGEST}").parse::<GuardOciRef>() {
            Ok(reference) => reference,
            Err(error) => panic!("test reference should parse: {error}"),
        }
    }

    fn image_data(layers: Vec<ImageLayer>) -> ImageData {
        ImageData {
            layers,
            digest: Some(DIGEST.to_owned()),
            config: Config::new(b"{}".to_vec(), GUARD_CONFIG_MEDIA_TYPE.to_owned(), None),
            manifest: None,
        }
    }
}
