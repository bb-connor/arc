//! Signed IAM principal mapping loader for the Bedrock Converse adapter.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use chio_core::canonical::{UntrustedJsonError, UntrustedJsonText};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver};
use chio_tool_call_fabric::bedrock_iam::SignedIamPrincipalsConfig;
use chio_tool_call_fabric::Principal;
use thiserror::Error;

pub use chio_tool_call_fabric::bedrock_iam::{
    IamPrincipalMapping, IamPrincipalsConfig, IamPrincipalsInvalid,
};

/// Default IAM principal map loaded by production adapter initialization.
pub const DEFAULT_IAM_PRINCIPALS_CONFIG_PATH: &str = "config/iam_principals.json";

/// Largest signed IAM principal file read before parsing.
pub const MAX_IAM_PRINCIPALS_FILE_BYTES: u64 = 1024 * 1024;

const ASSUMED_ROLE_PREFIX: &str = "assumed-role/";

static PROCESS_STS_IDENTITY: OnceLock<BedrockCallerIdentity> = OnceLock::new();

/// STS `GetCallerIdentity` material used to resolve a Bedrock caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockCallerIdentity {
    /// ARN returned by STS. For assumed roles this is the session ARN.
    pub arn: String,
    /// AWS account id returned by STS.
    pub account_id: String,
}

impl BedrockCallerIdentity {
    /// Build a caller identity from STS output.
    pub fn new(arn: impl Into<String>, account_id: impl Into<String>) -> Self {
        Self {
            arn: arn.into(),
            account_id: account_id.into(),
        }
    }
}

/// AWS STS identity source. The resolved identity is cached process-wide.
#[derive(Debug, Clone)]
pub struct AwsStsCallerIdentityProvider {
    client: aws_sdk_sts::Client,
}

impl AwsStsCallerIdentityProvider {
    /// Wrap an AWS SDK STS client supplied by the caller.
    pub fn new(client: aws_sdk_sts::Client) -> Self {
        Self { client }
    }

    /// Resolve `GetCallerIdentity` once per process.
    pub async fn get_caller_identity_once(
        &self,
    ) -> Result<BedrockCallerIdentity, IamPrincipalConfigError> {
        if let Some(identity) = PROCESS_STS_IDENTITY.get() {
            return Ok(identity.clone());
        }

        let output = self
            .client
            .get_caller_identity()
            .send()
            .await
            .map_err(|source| IamPrincipalConfigError::CallerIdentity {
                detail: source.to_string(),
            })?;
        let arn = output
            .arn()
            .ok_or_else(|| IamPrincipalConfigError::CallerIdentity {
                detail: "STS GetCallerIdentity response omitted arn".to_string(),
            })?;
        let account_id =
            output
                .account()
                .ok_or_else(|| IamPrincipalConfigError::CallerIdentity {
                    detail: "STS GetCallerIdentity response omitted account".to_string(),
                })?;
        let identity = BedrockCallerIdentity::new(arn, account_id);

        match PROCESS_STS_IDENTITY.set(identity.clone()) {
            Ok(()) => Ok(identity),
            Err(candidate) => Ok(PROCESS_STS_IDENTITY.get().cloned().unwrap_or(candidate)),
        }
    }
}

/// Principal material resolved from a signed mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBedrockPrincipal {
    /// Chio owner/team label from the matched mapping.
    pub owner: String,
    /// Canonical caller ARN used in fabric provenance.
    pub caller_arn: String,
    /// AWS account id.
    pub account_id: String,
    /// Original STS assumed-role session ARN, when present.
    pub assumed_role_session_arn: Option<String>,
    /// Mapping pattern that authorized this caller.
    pub matched_pattern: String,
}

impl ResolvedBedrockPrincipal {
    /// Convert to the shared fabric principal shape.
    pub fn principal(&self) -> Principal {
        Principal::BedrockIam {
            caller_arn: self.caller_arn.clone(),
            account_id: self.account_id.clone(),
            assumed_role_session_arn: self.assumed_role_session_arn.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct NormalizedCaller {
    caller_arn: String,
    account_id: String,
    assumed_role_session_arn: Option<String>,
    match_arns: Vec<String>,
}

/// Operator-configured keys trusted to sign the IAM principal mapping, each
/// pinned under the `OperatorConfig` role. An empty set refuses every file.
pub struct TrustedIamPrincipalsKeys {
    keys: DisjointRoleKeys,
    len: usize,
}

impl TrustedIamPrincipalsKeys {
    /// Pin `keys` under `OperatorConfig`. A key listed twice is kept once.
    /// Hosts parse each configured key from its `pk1` text form.
    pub fn new(keys: Vec<PublicKey>) -> Result<Self, chio_core::Error> {
        let unique: BTreeMap<KeyId, PublicKey> =
            keys.into_iter().map(|key| (key.id(), key)).collect();
        let len = unique.len();
        let keys = DisjointRoleKeys::from_pins(
            unique
                .into_values()
                .map(|key| (AuthorityRole::OperatorConfig, key)),
        )?;
        Ok(Self { keys, len })
    }

    /// True when no signer is trusted.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// True when `signer` names a trusted `OperatorConfig` key.
    pub fn contains(&self, signer: &KeyId) -> bool {
        self.keys
            .resolve(AuthorityRole::OperatorConfig, signer)
            .is_some()
    }
}

/// Errors surfaced by signed IAM principal loading and resolution.
#[derive(Debug, Error)]
pub enum IamPrincipalConfigError {
    /// No trusted signer is configured, so no file can be accepted.
    #[error(
        "bedrock_iam_principals_trusted_signers_unconfigured: no trusted IAM principals signer is configured"
    )]
    TrustedSignerSetEmpty,
    /// The required config file was absent.
    #[error("iam principals config missing: {path}")]
    MissingConfig { path: String },
    /// Any non-not-found filesystem failure.
    #[error("iam principals config io error at {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    /// The file exceeds the read bound.
    #[error("iam principals config at {path} exceeds {MAX_IAM_PRINCIPALS_FILE_BYTES} bytes")]
    TooLarge { path: String },
    /// The bytes are not a signed IAM principals envelope.
    #[error("iam principals config at {path} is not a signed envelope: {source}")]
    Envelope {
        path: String,
        source: UntrustedJsonError,
    },
    /// The envelope names a signer outside the trusted set.
    #[error("bedrock_iam_principals_signer_untrusted: signer {signer_key} is not trusted")]
    SignerNotTrusted { signer_key: String },
    /// The signature did not verify under the trusted signer.
    #[error("iam principals config signature rejected")]
    SignatureRejected,
    /// Schema or semantic validation error.
    #[error("invalid iam principals config: {0}")]
    Invalid(String),
    /// STS identity lookup failed or returned incomplete data.
    #[error("bedrock STS caller identity failed: {detail}")]
    CallerIdentity { detail: String },
    /// The caller identity was malformed.
    #[error("invalid bedrock caller identity: {0}")]
    InvalidCallerIdentity(String),
    /// No mapping matched the resolved caller.
    #[error(
        "bedrock IAM principal is unmapped: caller {caller_arn}, assumed-role session {assumed_role_session_arn}"
    )]
    PrincipalUnknown {
        caller_arn: String,
        assumed_role_session_arn: String,
    },
}

impl From<IamPrincipalsInvalid> for IamPrincipalConfigError {
    fn from(invalid: IamPrincipalsInvalid) -> Self {
        Self::Invalid(invalid.0)
    }
}

/// Load the signed IAM principal mapping. Stops at the first failure:
///
/// 1. An empty trusted set refuses before any file read.
/// 2. Read at most [`MAX_IAM_PRINCIPALS_FILE_BYTES`].
/// 3. Parse a [`SignedIamPrincipalsConfig`].
/// 4. Refuse a signer outside the trusted set. No signature is evaluated
///    under a key the operator did not configure.
/// 5. Verify the signature under the trusted `OperatorConfig` key.
/// 6. Validate the body.
pub fn load_signed_from_path(
    path: impl AsRef<Path>,
    trusted: &TrustedIamPrincipalsKeys,
) -> Result<IamPrincipalsConfig, IamPrincipalConfigError> {
    if trusted.is_empty() {
        return Err(IamPrincipalConfigError::TrustedSignerSetEmpty);
    }
    let path = path.as_ref();
    let bytes = read_bounded(path)?;
    // Original-byte reader: the signed envelope is decoded losslessly, and a
    // member given twice is refused rather than resolved to its last value,
    // before the signer or the signature is looked at.
    let bound = usize::try_from(MAX_IAM_PRINCIPALS_FILE_BYTES).map_err(|_| {
        IamPrincipalConfigError::TooLarge {
            path: display_path(path),
        }
    })?;
    let envelope: SignedIamPrincipalsConfig = UntrustedJsonText::from_wire(&bytes, bound)
        .and_then(|input| input.decode_signed())
        .map_err(|source| IamPrincipalConfigError::Envelope {
            path: display_path(path),
            source,
        })?;
    if !trusted.contains(&envelope.signer) {
        return Err(IamPrincipalConfigError::SignerNotTrusted {
            signer_key: envelope.signer.to_string(),
        });
    }
    let verified = envelope
        .verify(&trusted.keys)
        .map_err(|_| IamPrincipalConfigError::SignatureRejected)?;
    let config = verified.body().clone();
    config.validate()?;
    Ok(config)
}

/// Resolve a caller identity to a Bedrock fabric principal.
pub fn resolve(
    config: &IamPrincipalsConfig,
    identity: &BedrockCallerIdentity,
) -> Result<ResolvedBedrockPrincipal, IamPrincipalConfigError> {
    let caller = normalize_caller_identity(identity)?;

    for mapping in &config.mapping {
        let matched = caller
            .match_arns
            .iter()
            .any(|arn| wildcard_match(&mapping.match_pattern, arn));
        if matched {
            return Ok(ResolvedBedrockPrincipal {
                owner: mapping.owner.clone(),
                caller_arn: caller.caller_arn,
                account_id: caller.account_id,
                assumed_role_session_arn: caller.assumed_role_session_arn,
                matched_pattern: mapping.match_pattern.clone(),
            });
        }
    }

    Err(IamPrincipalConfigError::PrincipalUnknown {
        caller_arn: caller.caller_arn,
        assumed_role_session_arn: caller
            .assumed_role_session_arn
            .unwrap_or_else(|| "None".to_string()),
    })
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, IamPrincipalConfigError> {
    let io = |source: std::io::Error| match source.kind() {
        std::io::ErrorKind::NotFound => IamPrincipalConfigError::MissingConfig {
            path: display_path(path),
        },
        _ => IamPrincipalConfigError::Io {
            path: display_path(path),
            source,
        },
    };
    let file = std::fs::File::open(path).map_err(io)?;
    let mut bytes = Vec::new();
    file.take(MAX_IAM_PRINCIPALS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_IAM_PRINCIPALS_FILE_BYTES) {
        return Err(IamPrincipalConfigError::TooLarge {
            path: display_path(path),
        });
    }
    Ok(bytes)
}

fn normalize_caller_identity(
    identity: &BedrockCallerIdentity,
) -> Result<NormalizedCaller, IamPrincipalConfigError> {
    let arn = identity.arn.trim();
    let account_id = identity.account_id.trim();
    if arn.is_empty() {
        return Err(IamPrincipalConfigError::InvalidCallerIdentity(
            "arn is empty".to_string(),
        ));
    }
    if !is_valid_account_id(account_id) {
        return Err(IamPrincipalConfigError::InvalidCallerIdentity(
            "account_id must be 12 digits".to_string(),
        ));
    }

    let parsed = parse_arn(arn)?;
    if parsed.account_id != account_id {
        return Err(IamPrincipalConfigError::InvalidCallerIdentity(format!(
            "STS account {account_id} did not match ARN account {}",
            parsed.account_id
        )));
    }

    if parsed.service == "sts" && parsed.resource.starts_with(ASSUMED_ROLE_PREFIX) {
        let assumed_session_arn = arn.to_string();
        let role_session = &parsed.resource[ASSUMED_ROLE_PREFIX.len()..];
        let Some((role_name, session_name)) = role_session.split_once('/') else {
            return Err(IamPrincipalConfigError::InvalidCallerIdentity(
                "assumed-role ARN must include role name and session name".to_string(),
            ));
        };
        if role_name.is_empty() || session_name.is_empty() {
            return Err(IamPrincipalConfigError::InvalidCallerIdentity(
                "assumed-role ARN role name and session name must be non-empty".to_string(),
            ));
        }
        let caller_arn = format!(
            "arn:{}:iam::{}:role/{}",
            parsed.partition, parsed.account_id, role_name
        );
        return Ok(NormalizedCaller {
            match_arns: vec![assumed_session_arn.clone(), caller_arn.clone()],
            caller_arn,
            account_id: parsed.account_id,
            assumed_role_session_arn: Some(assumed_session_arn),
        });
    }

    Ok(NormalizedCaller {
        caller_arn: arn.to_string(),
        account_id: parsed.account_id,
        assumed_role_session_arn: None,
        match_arns: vec![arn.to_string()],
    })
}

#[derive(Debug, Clone)]
struct ParsedArn {
    partition: String,
    service: String,
    account_id: String,
    resource: String,
}

fn parse_arn(arn: &str) -> Result<ParsedArn, IamPrincipalConfigError> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "arn" {
        return Err(IamPrincipalConfigError::InvalidCallerIdentity(format!(
            "invalid ARN shape: {arn}"
        )));
    }
    if parts[1].is_empty() || parts[2].is_empty() || parts[4].is_empty() || parts[5].is_empty() {
        return Err(IamPrincipalConfigError::InvalidCallerIdentity(format!(
            "invalid ARN components: {arn}"
        )));
    }
    if !is_valid_account_id(parts[4]) {
        return Err(IamPrincipalConfigError::InvalidCallerIdentity(
            "ARN account id must be 12 digits".to_string(),
        ));
    }

    Ok(ParsedArn {
        partition: parts[1].to_string(),
        service: parts[2].to_string(),
        account_id: parts[4].to_string(),
        resource: parts[5].to_string(),
    })
}

fn is_valid_account_id(account_id: &str) -> bool {
    account_id.len() == 12 && account_id.bytes().all(|byte| byte.is_ascii_digit())
}

fn wildcard_match(pattern: &str, candidate: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == candidate;
    }

    let anchored_start = !pattern.starts_with('*');
    let anchored_end = !pattern.ends_with('*');
    let parts: Vec<&str> = pattern.split('*').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return true;
    }

    let mut position = 0usize;
    for (index, part) in parts.iter().enumerate() {
        if index == 0 && anchored_start {
            if !candidate[position..].starts_with(part) {
                return false;
            }
            position += part.len();
            continue;
        }

        let Some(found) = candidate[position..].find(part) else {
            return false;
        };
        position += found + part.len();
    }

    if anchored_end {
        if let Some(last) = parts.last() {
            return candidate.ends_with(last);
        }
    }

    true
}

fn display_path(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_match_supports_ordered_star_patterns() {
        assert!(wildcard_match(
            "arn:aws:iam::123456789012:*",
            "arn:aws:iam::123456789012:role/ChioAgentRole"
        ));
        assert!(wildcard_match(
            "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/*",
            "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1"
        ));
        assert!(!wildcard_match(
            "arn:aws:iam::123456789012:role/Admin",
            "arn:aws:iam::123456789012:role/ChioAgentRole"
        ));
    }

    #[test]
    fn assumed_role_identity_preserves_session_arn() {
        let identity = BedrockCallerIdentity::new(
            "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1",
            "123456789012",
        );
        let caller = normalize_caller_identity(&identity).unwrap();

        assert_eq!(
            caller.caller_arn,
            "arn:aws:iam::123456789012:role/ChioAgentRole"
        );
        assert_eq!(
            caller.assumed_role_session_arn.as_deref(),
            Some("arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1")
        );
        assert_eq!(
            caller.match_arns,
            vec![
                "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1".to_string(),
                "arn:aws:iam::123456789012:role/ChioAgentRole".to_string(),
            ]
        );
    }
}
