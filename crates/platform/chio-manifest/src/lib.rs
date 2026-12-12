//! # chio-manifest
//!
//! Tool server manifest format for the Chio protocol. A manifest declares what
//! tools a server provides, what arguments they accept, and what permissions
//! they require. Manifests are signed by the tool server's Ed25519 key and
//! verified by the Runtime Kernel before the server is admitted.
//!
//! The manifest serves two purposes:
//!
//! 1. **Discovery**: the kernel learns what tools are available and their schemas.
//! 2. **Trust**: the kernel verifies the manifest signature against the server's
//!    registered public key, preventing a compromised server from advertising
//!    tools it should not expose.

#![forbid(unsafe_code)]

mod admission;
mod input_schema;
mod validation;

use chio_core::crypto::{Keypair, PublicKey, Signature};
pub use chio_core::manifest::{
    DeclassificationPurpose, LatencyHint, PricingModel, ToolAnnotations, ToolDefinition,
    ToolFlowDeclaration, ToolFlowValidationError, ToolPricing,
};
use serde::{Deserialize, Serialize};

pub use admission::{
    load_existing_verified_manifest_registry, AdmittedToolSecurity, AuthoritativeToolPolicy,
    RuntimeToolTopology, VerifiedCageManifest, VerifiedManifestAdmissionError,
    VerifiedManifestLoadError, VerifiedManifestRegistry,
};
pub use input_schema::{
    trusted_server_tool_input_schema, ToolInputSchemaError, ToolInputSchemaValidator,
    VerifiedManifestInvocationError, SERVER_TOOL_INPUT_SCHEMA_CATALOG_VERSION,
};
pub use validation::validate_manifest;

/// Supported Chio tool-manifest schema identifier.
pub const TOOL_MANIFEST_SCHEMA: &str = chio_core::signed_artifact::CHIO_TOOL_MANIFEST_SCHEMA;

fn deserialize_present_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    if value.is_null() {
        return Err(serde::de::Error::custom(
            "explicit null is not a canonical manifest representation",
        ));
    }
    T::deserialize(value)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

fn deserialize_non_empty_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let values = Vec::<T>::deserialize(deserializer)?;
    if values.is_empty() {
        Err(serde::de::Error::custom(
            "explicit empty array is not a canonical manifest representation",
        ))
    } else {
        Ok(values)
    }
}

/// A signed declaration of the tools a Chio tool server provides.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolManifest {
    /// Schema version. Must equal [`TOOL_MANIFEST_SCHEMA`].
    pub schema: String,

    /// The server's unique identifier.
    pub server_id: chio_core::ServerId,

    /// Human-readable server name.
    pub name: String,

    /// Server description.
    #[serde(
        default,
        deserialize_with = "deserialize_present_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,

    /// Semantic version of this tool server.
    pub version: String,

    /// The tools this server provides.
    pub tools: Vec<ToolDefinition>,

    /// Provider-native server tools this manifest explicitly allows.
    ///
    /// Anthropic server tools are larger trust-boundary surfaces than regular
    /// client-hosted tools. They default to deny unless the manifest lists the
    /// stable logical tool name here.
    #[serde(
        default,
        deserialize_with = "deserialize_non_empty_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub server_tools: Vec<ServerTool>,

    /// Permissions this server requires from the host environment
    /// (filesystem paths, network access, environment variables, etc.).
    #[serde(
        default,
        deserialize_with = "deserialize_present_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub required_permissions: Option<RequiredPermissions>,

    /// Hex-encoded Ed25519 public key of this tool server.
    pub public_key: String,
}

impl ToolManifest {
    /// Return whether a provider-native server tool is explicitly allowlisted.
    pub fn allows_server_tool(&self, server_tool: ServerTool) -> bool {
        self.server_tools.contains(&server_tool)
    }

    /// Whether the named tool is annotated as having no side effects. A tool
    /// absent from the manifest reads as not read-only: only a positive
    /// annotation may exempt a call from side-effect handling, so unknown
    /// tools keep the fail-safe side-effecting classification.
    pub fn tool_is_read_only(&self, tool_name: &str) -> bool {
        self.tools
            .iter()
            .find(|tool| tool.name == tool_name)
            .is_some_and(|tool| tool.annotations.read_only)
    }

    /// Return whether admission requires an installed information-flow runtime.
    #[must_use]
    pub fn requires_flow_runtime(&self) -> bool {
        self.tools.iter().any(|tool| tool.flow.is_some())
    }
}

/// Provider-native server tools that require manifest allowlisting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerTool {
    /// Anthropic `computer_use_*` server tool.
    ComputerUse,
    /// Anthropic `bash_*` server tool.
    Bash,
    /// Anthropic `text_editor_*` server tool.
    TextEditor,
}

impl ServerTool {
    /// Stable manifest spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            ServerTool::ComputerUse => "computer_use",
            ServerTool::Bash => "bash",
            ServerTool::TextEditor => "text_editor",
        }
    }

    /// Map Anthropic server-tool wire names to stable manifest entries.
    ///
    /// Anthropic versions server-tool names with a trailing date, for example
    /// `bash_20241022`. Treat known categories as server tools so version bumps
    /// stay fail-closed behind the same allowlist entry.
    pub fn from_anthropic_wire_name(name: &str) -> Option<Self> {
        if name == "computer_use" || has_anthropic_date_suffix(name, "computer_use_") {
            Some(ServerTool::ComputerUse)
        } else if name == "bash" || has_anthropic_date_suffix(name, "bash_") {
            Some(ServerTool::Bash)
        } else if name == "text_editor" || has_anthropic_date_suffix(name, "text_editor_") {
            Some(ServerTool::TextEditor)
        } else {
            None
        }
    }
}

/// Security metadata retained by protocol bridges whose public dialect cannot
/// carry the normative manifest fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeSecurityMetadata {
    flow: Option<ToolFlowDeclaration>,
    effective_egress: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_id: Option<chio_core::ServerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_name: Option<String>,
}

impl BridgeSecurityMetadata {
    #[must_use]
    pub fn from_tool(tool: &ToolDefinition) -> Self {
        Self {
            flow: tool.flow.clone(),
            effective_egress: tool.flow.as_ref().is_some_and(|flow| flow.egress),
            manifest_digest: None,
            server_id: None,
            tool_name: None,
        }
    }

    #[must_use]
    pub fn from_flow(flow: Option<ToolFlowDeclaration>) -> Self {
        let effective_egress = flow.as_ref().is_some_and(|declaration| declaration.egress);
        Self {
            flow,
            effective_egress,
            manifest_digest: None,
            server_id: None,
            tool_name: None,
        }
    }

    #[must_use]
    pub const fn unconstrained() -> Self {
        Self {
            flow: None,
            effective_egress: false,
            manifest_digest: None,
            server_id: None,
            tool_name: None,
        }
    }

    #[must_use]
    pub fn flow(&self) -> Option<&ToolFlowDeclaration> {
        self.flow.as_ref()
    }

    #[must_use]
    pub const fn effective_egress(&self) -> bool {
        self.effective_egress
    }

    #[must_use]
    pub const fn has_registry_coordinates(&self) -> bool {
        self.manifest_digest.is_some() && self.server_id.is_some() && self.tool_name.is_some()
    }

    #[must_use]
    pub fn manifest_digest(&self) -> Option<&str> {
        self.manifest_digest.as_deref()
    }

    #[must_use]
    pub fn server_id(&self) -> Option<&str> {
        self.server_id.as_deref()
    }

    #[must_use]
    pub fn tool_name(&self) -> Option<&str> {
        self.tool_name.as_deref()
    }

    /// Merge this sidecar into internal kernel metadata.
    ///
    /// This operation preserves the sidecar bytes but does not establish that
    /// they came from a verified registry. Execution boundaries must validate
    /// the complete value against a live [`VerifiedManifestRegistry`] before
    /// calling it.
    pub fn merge_into_kernel_metadata(
        &self,
        metadata: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ManifestError> {
        let mut object = match metadata {
            None => serde_json::Map::new(),
            Some(serde_json::Value::Object(object)) => object,
            Some(_) => {
                return Err(ManifestError::InvalidManifestField(
                    "bridge kernel metadata",
                ));
            }
        };
        let sidecar = serde_json::to_value(self)
            .map_err(|_| ManifestError::InvalidManifestField("bridge security metadata"))?;
        if object.contains_key("chio_manifest_security_v1") {
            return Err(ManifestError::InvalidManifestField(
                "reserved bridge security metadata",
            ));
        }
        object.insert("chio_manifest_security_v1".to_string(), sidecar);
        Ok(serde_json::Value::Object(object))
    }
}

fn has_anthropic_date_suffix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|suffix| suffix.len() == 8 && suffix.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Permissions that a tool server requires from its sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredPermissions {
    /// Filesystem paths the server needs to read.
    #[serde(
        default,
        deserialize_with = "deserialize_present_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub read_paths: Option<Vec<String>>,

    /// Filesystem paths the server needs to write.
    #[serde(
        default,
        deserialize_with = "deserialize_present_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub write_paths: Option<Vec<String>>,

    /// Network destinations the server needs to reach.
    #[serde(
        default,
        deserialize_with = "deserialize_present_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_destinations: Option<Vec<NetworkDestination>>,

    /// Environment variables the server reads.
    #[serde(
        default,
        deserialize_with = "deserialize_present_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub environment_variables: Option<Vec<EnvironmentVariableName>>,

    /// Closed native syscall profile required for launch.
    pub native_syscall_profile: NativeSyscallProfile,
}

/// Normalized network host and explicit destination port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkDestination {
    host: NormalizedHost,
    port: std::num::NonZeroU16,
}

impl NetworkDestination {
    pub fn new(host: impl AsRef<str>, port: u16) -> Result<Self, ManifestError> {
        // Preserve the invariant through both construction and deserialization.
        let port = std::num::NonZeroU16::new(port).ok_or_else(|| {
            ManifestError::InvalidRequiredPermission {
                field: "required_permissions.network_destinations.port",
                value: port.to_string(),
            }
        })?;
        Ok(Self {
            host: NormalizedHost::new(host)?,
            port,
        })
    }

    #[must_use]
    pub fn host(&self) -> &NormalizedHost {
        &self.host
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port.get()
    }
}

/// Canonical network host used by cage permission matching.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct NormalizedHost(String);

impl NormalizedHost {
    pub fn new(host: impl AsRef<str>) -> Result<Self, ManifestError> {
        Self::parse(host.as_ref(), true)
    }

    fn parse(host: &str, require_canonical: bool) -> Result<Self, ManifestError> {
        if host.is_empty()
            || host.trim() != host
            || host.chars().any(char::is_control)
            || host.contains('*')
            || host.contains('/')
        {
            return Err(ManifestError::InvalidRequiredPermission {
                field: "required_permissions.network_destinations.host",
                value: host.to_string(),
            });
        }
        let parsed =
            url::Host::parse(host).map_err(|_| ManifestError::InvalidRequiredPermission {
                field: "required_permissions.network_destinations.host",
                value: host.to_string(),
            })?;
        let canonical = parsed.to_string().to_ascii_lowercase();
        if require_canonical && canonical != host {
            return Err(ManifestError::InvalidRequiredPermission {
                field: "required_permissions.network_destinations.host",
                value: host.to_string(),
            });
        }
        Ok(Self(canonical))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for NormalizedHost {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// Validated environment-variable name. Values are never part of a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct EnvironmentVariableName(String);

const FORBIDDEN_ENVIRONMENT_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "MALLOC_"];
const FORBIDDEN_ENVIRONMENT_NAMES: &[&str] = &[
    "BASH_ENV",
    "DOCKER_CONFIG",
    "ENV",
    "GCONV_PATH",
    "GEM_HOME",
    "GEM_PATH",
    "GIT_ASKPASS",
    "GLIBC_TUNABLES",
    "GPG_AGENT_INFO",
    "IFS",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "KRB5CCNAME",
    "LOCPATH",
    "NETRC",
    "NLSPATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NPM_CONFIG_USERCONFIG",
    "PERL5OPT",
    "PERL5LIB",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYLIB",
    "RUBYOPT",
    "RUSTC_WRAPPER",
    "SSLKEYLOGFILE",
    "SSL_CERT_DIR",
    "SSL_CERT_FILE",
    "SSH_AUTH_SOCK",
    "SUDO_ASKPASS",
    "ZDOTDIR",
    "_JAVA_OPTIONS",
];
const CREDENTIAL_ENVIRONMENT_MARKERS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "API_KEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "AUTHORIZATION",
];

fn is_forbidden_environment_variable(name: &str) -> bool {
    let normalized = name.to_ascii_uppercase();
    let name = normalized.as_str();
    FORBIDDEN_ENVIRONMENT_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || FORBIDDEN_ENVIRONMENT_NAMES.contains(&name)
        || CREDENTIAL_ENVIRONMENT_MARKERS
            .iter()
            .any(|marker| name.contains(marker))
}

impl EnvironmentVariableName {
    pub fn new(name: impl Into<String>) -> Result<Self, ManifestError> {
        let name = name.into();
        let mut bytes = name.bytes();
        let valid_start = bytes.next().is_some_and(|byte| {
            byte == b'_' || byte.is_ascii_uppercase() || byte.is_ascii_lowercase()
        });
        let valid_rest = bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric());
        let forbidden = is_forbidden_environment_variable(&name);
        if !valid_start || !valid_rest || forbidden {
            return Err(ManifestError::InvalidRequiredPermission {
                field: "required_permissions.environment_variables",
                value: name,
            });
        }
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for EnvironmentVariableName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}
pub use chio_cage_plan::NativeSyscallProfile;

/// A manifest wrapped in its Ed25519 signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    /// The tool manifest.
    pub manifest: ToolManifest,

    /// Ed25519 signature over the canonical JSON encoding of `manifest`.
    pub signature: Signature,

    /// The signing key (for verification without out-of-band lookup).
    pub signer_key: PublicKey,
}

/// Errors specific to manifest operations.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("signing error: {0}")]
    Signing(#[from] chio_core::Error),

    #[error("manifest contains no tools")]
    EmptyManifest,

    #[error("duplicate tool name: {0}")]
    DuplicateToolName(String),

    #[error("invalid tool name: {0}")]
    InvalidToolName(String),

    #[error("invalid manifest field: {0}")]
    InvalidManifestField(&'static str),

    #[error("tool input schema is not a JSON object: {0}")]
    InvalidInputSchema(String),

    #[error("tool output schema is not a JSON object: {0}")]
    InvalidOutputSchema(String),

    #[error("duplicate server tool allowlist entry: {0}")]
    DuplicateServerTool(String),

    #[error("invalid required permission {field}: {value}")]
    InvalidRequiredPermission { field: &'static str, value: String },

    #[error("duplicate required permission {field}: {value}")]
    DuplicateRequiredPermission { field: &'static str, value: String },

    #[error("manifest schema version is not supported: {0}")]
    UnsupportedSchema(String),

    #[error("signature verification failed")]
    VerificationFailed,
}

/// Sign a manifest with an Ed25519 keypair.
pub fn sign_manifest(
    manifest: &ToolManifest,
    keypair: &Keypair,
) -> Result<SignedManifest, ManifestError> {
    validate_manifest(manifest)?;
    let signer_key = keypair.public_key();
    ensure_embedded_public_key_matches(manifest, &signer_key)?;
    let signature = keypair.sign_wrapped(
        TOOL_MANIFEST_SCHEMA,
        &chio_core::CanonicalBytes::from_serializable(manifest)?,
    )?;
    Ok(SignedManifest {
        manifest: manifest.clone(),
        signature,
        signer_key,
    })
}

fn ensure_embedded_public_key_matches(
    manifest: &ToolManifest,
    signer_key: &PublicKey,
) -> Result<(), ManifestError> {
    let embedded_key = embedded_public_key(manifest)?;
    if embedded_key == *signer_key {
        Ok(())
    } else {
        Err(ManifestError::VerificationFailed)
    }
}

fn embedded_public_key(manifest: &ToolManifest) -> Result<PublicKey, ManifestError> {
    PublicKey::from_hex(&manifest.public_key).map_err(|_| ManifestError::VerificationFailed)
}

/// Verify a signed manifest against a known public key.
pub fn verify_manifest(
    signed: &SignedManifest,
    public_key: &PublicKey,
) -> Result<(), ManifestError> {
    validate_manifest(&signed.manifest)?;
    ensure_embedded_public_key_matches(&signed.manifest, &signed.signer_key)?;
    if signed.signer_key != *public_key {
        return Err(ManifestError::VerificationFailed);
    }
    match chio_core::crypto::verify_wrapped(
        public_key,
        TOOL_MANIFEST_SCHEMA,
        &signed.manifest,
        &signed.signature,
    ) {
        Ok(()) => Ok(()),
        Err(chio_core::Error::SignatureRejected) => Err(ManifestError::VerificationFailed),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests.rs"]
mod tests;
