use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    UntrustedInput,
    InvalidPublicKey,
    InvalidHex,
    InvalidSignature,
    Json,
    CanonicalJson,
    CapabilityExpired,
    CapabilityNotYetValid,
    CapabilityRevoked,
    DelegationChainBroken,
    AttenuationViolation,
    ScopeMismatch,
    SignatureVerificationFailed,
    DelegationDepthExceeded,
    InvalidHashLength,
    MerkleProofFailed,
    EmptyTree,
    InvalidProofIndex,
    UnregisteredSchemaId,
    RoleRefusedSchema,
    NotOwnCustodySchema,
    SigningFailed,
    EntropyUnavailable,
    InvalidKeyId,
    ExemptFormatRejected,
    ThresholdApprovalRefused,
    UnresolvedSigner,
    SignatureRejected,
    SignerKeyMismatch,
    ReceiptParameterHashMismatch,
    EmptyManifest,
    DuplicateToolName,
    InvalidToolName,
    InvalidInputSchema,
    InvalidOutputSchema,
    DuplicateServerTool,
    InvalidManifestField,
    InvalidRequiredPermission,
    DuplicateRequiredPermission,
    UnsupportedSchema,
    ManifestVerificationFailed,
    Transport,
    ServiceRefused,
}

// Keep the typed cause for Rust callers. A derived source chain or Debug
// implementation would expose resolver roles and rejected input in logs.
#[derive(thiserror::Error)]
pub enum Error {
    #[error("{}", core_message(.0))]
    Core(chio_core::Error),

    #[error("invalid JSON")]
    Json(serde_json::Error),

    #[error("{}", manifest_message(.0))]
    Manifest(chio_manifest::ManifestError),
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.code(), f)
    }
}

impl From<chio_core::Error> for Error {
    fn from(error: chio_core::Error) -> Self {
        Self::Core(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<chio_manifest::ManifestError> for Error {
    fn from(error: chio_manifest::ManifestError) -> Self {
        Self::Manifest(error)
    }
}

fn manifest_message(error: &chio_manifest::ManifestError) -> &'static str {
    use chio_manifest::ManifestError as Manifest;
    match error {
        Manifest::Signing(source) => core_message(source),
        Manifest::EmptyManifest => "manifest contains no tools",
        Manifest::DuplicateToolName(_) => "duplicate tool name",
        Manifest::InvalidToolName(_) => "invalid tool name",
        Manifest::InvalidManifestField(_) => "invalid manifest field",
        Manifest::InvalidInputSchema(_) => "invalid tool input schema",
        Manifest::InvalidOutputSchema(_) => "invalid tool output schema",
        Manifest::DuplicateServerTool(_) => "duplicate server tool allowlist entry",
        Manifest::InvalidRequiredPermission { .. } => "invalid required permission",
        Manifest::DuplicateRequiredPermission { .. } => "duplicate required permission",
        Manifest::UnsupportedSchema(_) => "manifest schema version is not supported",
        Manifest::VerificationFailed => "signature verification failed",
    }
}

fn core_message(error: &chio_core::Error) -> &'static str {
    use chio_core::Error as Core;
    match error {
        Core::UntrustedInput(rule) => rule.code(),
        Core::InvalidPublicKey(_) => "invalid public key",
        Core::InvalidHex(_) => "invalid hex",
        Core::InvalidSignature(_) => "invalid signature",
        Core::Json(_) => "invalid JSON",
        Core::CanonicalJson(_) => "canonical JSON error",
        Core::CapabilityExpired { .. } => "capability expired",
        Core::CapabilityNotYetValid { .. } => "capability not yet valid",
        Core::CapabilityRevoked { .. } => "capability revoked",
        Core::DelegationChainBroken { .. } => "delegation chain broken",
        Core::AttenuationViolation { .. } => "attenuation violation",
        Core::ScopeMismatch { .. } => "scope mismatch",
        Core::SignatureVerificationFailed => "signature verification failed",
        Core::DelegationDepthExceeded { .. } => "delegation depth exceeded",
        Core::InvalidHashLength { .. } => "invalid hash length",
        Core::MerkleProofFailed => "merkle proof verification failed",
        Core::EmptyTree => "empty tree",
        Core::InvalidProofIndex { .. } => "invalid proof index",
        Core::UnregisteredSchemaId(_) => "unregistered signed-artifact schema id",
        Core::RoleRefusedSchema { .. } => "signer role refused for schema",
        Core::NotOwnCustodySchema { .. } => "invalid own-custody schema",
        Core::SigningFailed(_) => "signing failed",
        Core::EntropyUnavailable => "entropy unavailable",
        Core::InvalidKeyId(_) => "invalid key id",
        Core::ExemptFormatRejected(_) => "exempt format rejected",
        Core::ThresholdApprovalRefused(_) => "threshold approval refused",
        Core::UnresolvedSigner { .. } => "unresolved signer",
        Core::SignatureRejected => "signature rejected",
        Core::SignerKeyMismatch => "signer key does not match the pinned key",
        Core::ReceiptParameterHashMismatch => {
            "receipt parameter hash does not match its parameters"
        }
        Core::Transport(_) => "signing service transport failed",
        Core::ServiceRefused { .. } => "signing service refused the request",
    }
}

impl Error {
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Core(error) => core_error_code(error),
            Self::Json(_) => ErrorCode::Json,
            Self::Manifest(error) => match error {
                chio_manifest::ManifestError::Signing(source) => core_error_code(source),
                chio_manifest::ManifestError::EmptyManifest => ErrorCode::EmptyManifest,
                chio_manifest::ManifestError::DuplicateToolName(_) => ErrorCode::DuplicateToolName,
                chio_manifest::ManifestError::InvalidToolName(_) => ErrorCode::InvalidToolName,
                chio_manifest::ManifestError::InvalidManifestField(_) => {
                    ErrorCode::InvalidManifestField
                }
                chio_manifest::ManifestError::InvalidInputSchema(_) => {
                    ErrorCode::InvalidInputSchema
                }
                chio_manifest::ManifestError::InvalidOutputSchema(_) => {
                    ErrorCode::InvalidOutputSchema
                }
                chio_manifest::ManifestError::DuplicateServerTool(_) => {
                    ErrorCode::DuplicateServerTool
                }
                chio_manifest::ManifestError::InvalidRequiredPermission { .. } => {
                    ErrorCode::InvalidRequiredPermission
                }
                chio_manifest::ManifestError::DuplicateRequiredPermission { .. } => {
                    ErrorCode::DuplicateRequiredPermission
                }
                chio_manifest::ManifestError::UnsupportedSchema(_) => ErrorCode::UnsupportedSchema,
                chio_manifest::ManifestError::VerificationFailed => {
                    ErrorCode::ManifestVerificationFailed
                }
            },
        }
    }
}

fn core_error_code(error: &chio_core::Error) -> ErrorCode {
    match error {
        chio_core::Error::UntrustedInput(_) => ErrorCode::UntrustedInput,
        chio_core::Error::InvalidPublicKey(_) => ErrorCode::InvalidPublicKey,
        chio_core::Error::InvalidHex(_) => ErrorCode::InvalidHex,
        chio_core::Error::InvalidSignature(_) => ErrorCode::InvalidSignature,
        chio_core::Error::Json(_) => ErrorCode::Json,
        chio_core::Error::CanonicalJson(_) => ErrorCode::CanonicalJson,
        chio_core::Error::CapabilityExpired { .. } => ErrorCode::CapabilityExpired,
        chio_core::Error::CapabilityNotYetValid { .. } => ErrorCode::CapabilityNotYetValid,
        chio_core::Error::CapabilityRevoked { .. } => ErrorCode::CapabilityRevoked,
        chio_core::Error::DelegationChainBroken { .. } => ErrorCode::DelegationChainBroken,
        chio_core::Error::AttenuationViolation { .. } => ErrorCode::AttenuationViolation,
        chio_core::Error::ScopeMismatch { .. } => ErrorCode::ScopeMismatch,
        chio_core::Error::SignatureVerificationFailed => ErrorCode::SignatureVerificationFailed,
        chio_core::Error::DelegationDepthExceeded { .. } => ErrorCode::DelegationDepthExceeded,
        chio_core::Error::InvalidHashLength { .. } => ErrorCode::InvalidHashLength,
        chio_core::Error::MerkleProofFailed => ErrorCode::MerkleProofFailed,
        chio_core::Error::EmptyTree => ErrorCode::EmptyTree,
        chio_core::Error::InvalidProofIndex { .. } => ErrorCode::InvalidProofIndex,
        chio_core::Error::UnregisteredSchemaId(_) => ErrorCode::UnregisteredSchemaId,
        chio_core::Error::RoleRefusedSchema { .. } => ErrorCode::RoleRefusedSchema,
        chio_core::Error::NotOwnCustodySchema { .. } => ErrorCode::NotOwnCustodySchema,
        chio_core::Error::SigningFailed(_) => ErrorCode::SigningFailed,
        chio_core::Error::EntropyUnavailable => ErrorCode::EntropyUnavailable,
        chio_core::Error::InvalidKeyId(_) => ErrorCode::InvalidKeyId,
        chio_core::Error::ExemptFormatRejected(_) => ErrorCode::ExemptFormatRejected,
        chio_core::Error::ThresholdApprovalRefused(_) => ErrorCode::ThresholdApprovalRefused,
        chio_core::Error::UnresolvedSigner { .. } => ErrorCode::UnresolvedSigner,
        chio_core::Error::SignatureRejected => ErrorCode::SignatureRejected,
        chio_core::Error::SignerKeyMismatch => ErrorCode::SignerKeyMismatch,
        chio_core::Error::ReceiptParameterHashMismatch => ErrorCode::ReceiptParameterHashMismatch,
        chio_core::Error::Transport(_) => ErrorCode::Transport,
        chio_core::Error::ServiceRefused { .. } => ErrorCode::ServiceRefused,
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorCode};

    #[test]
    fn codes_map_core_errors() {
        let error = Error::from(chio_core::Error::CapabilityExpired { expires_at: 42 });
        assert_eq!(error.code(), ErrorCode::CapabilityExpired);
    }

    #[test]
    fn codes_map_manifest_errors() {
        let error = Error::from(chio_manifest::ManifestError::DuplicateToolName(
            "echo".to_string(),
        ));
        assert_eq!(error.code(), ErrorCode::DuplicateToolName);
    }

    #[test]
    fn codes_map_invalid_tool_name_manifest_errors() {
        let error = Error::from(chio_manifest::ManifestError::InvalidToolName(
            " echo ".to_string(),
        ));
        assert_eq!(error.code(), ErrorCode::InvalidToolName);
    }

    #[test]
    fn codes_map_invalid_schema_manifest_errors() {
        let input = Error::from(chio_manifest::ManifestError::InvalidInputSchema(
            "echo".to_string(),
        ));
        assert_eq!(input.code(), ErrorCode::InvalidInputSchema);

        let output = Error::from(chio_manifest::ManifestError::InvalidOutputSchema(
            "echo".to_string(),
        ));
        assert_eq!(output.code(), ErrorCode::InvalidOutputSchema);
    }

    #[test]
    fn codes_map_manifest_identity_and_permission_errors() {
        let identity = Error::from(chio_manifest::ManifestError::InvalidManifestField(
            "server_id",
        ));
        assert_eq!(identity.code(), ErrorCode::InvalidManifestField);

        let invalid_permission =
            Error::from(chio_manifest::ManifestError::InvalidRequiredPermission {
                field: "required_permissions.read_paths",
                value: String::new(),
            });
        assert_eq!(
            invalid_permission.code(),
            ErrorCode::InvalidRequiredPermission
        );

        let duplicate_permission =
            Error::from(chio_manifest::ManifestError::DuplicateRequiredPermission {
                field: "required_permissions.network_hosts",
                value: "api.example.com".to_string(),
            });
        assert_eq!(
            duplicate_permission.code(),
            ErrorCode::DuplicateRequiredPermission
        );
    }
    const PRIVATE: &str = "private-credential-and-id";

    fn check_public_error(error: &Error, expected: ErrorCode, name: &str) -> crate::Result<()> {
        assert_eq!(error.code(), expected);
        assert_eq!(serde_json::to_value(error.code())?, name);
        assert_eq!(format!("{error:?}"), format!("{expected:?}"));
        assert_eq!(format!("{error:#?}"), format!("{expected:#?}"));
        assert!(!error.to_string().contains(PRIVATE));
        assert!(std::error::Error::source(error).is_none());
        Ok(())
    }

    #[test]
    fn core_errors_have_distinct_binding_codes() -> crate::Result<()> {
        use chio_core::{
            capability::threshold_approval::ThresholdApprovalRefusal, crypto::AuthorityRole,
            Error as Core,
        };
        let role = AuthorityRole::Receipt;
        let cases = [
            (
                Core::UntrustedInput(chio_core::canonical::UntrustedJsonError::NonCanonical.into()),
                ErrorCode::UntrustedInput,
                "untrusted_input",
            ),
            (
                Core::InvalidPublicKey(PRIVATE.into()),
                ErrorCode::InvalidPublicKey,
                "invalid_public_key",
            ),
            (
                Core::InvalidHex(PRIVATE.into()),
                ErrorCode::InvalidHex,
                "invalid_hex",
            ),
            (
                Core::InvalidSignature(PRIVATE.into()),
                ErrorCode::InvalidSignature,
                "invalid_signature",
            ),
            (
                Core::Json(serde::de::Error::custom(PRIVATE)),
                ErrorCode::Json,
                "json",
            ),
            (
                Core::CanonicalJson(PRIVATE.into()),
                ErrorCode::CanonicalJson,
                "canonical_json",
            ),
            (
                Core::CapabilityExpired { expires_at: 1 },
                ErrorCode::CapabilityExpired,
                "capability_expired",
            ),
            (
                Core::CapabilityNotYetValid { not_before: 1 },
                ErrorCode::CapabilityNotYetValid,
                "capability_not_yet_valid",
            ),
            (
                Core::CapabilityRevoked { id: PRIVATE.into() },
                ErrorCode::CapabilityRevoked,
                "capability_revoked",
            ),
            (
                Core::DelegationChainBroken {
                    reason: PRIVATE.into(),
                },
                ErrorCode::DelegationChainBroken,
                "delegation_chain_broken",
            ),
            (
                Core::AttenuationViolation {
                    reason: PRIVATE.into(),
                },
                ErrorCode::AttenuationViolation,
                "attenuation_violation",
            ),
            (
                Core::ScopeMismatch {
                    reason: PRIVATE.into(),
                },
                ErrorCode::ScopeMismatch,
                "scope_mismatch",
            ),
            (
                Core::SignatureVerificationFailed,
                ErrorCode::SignatureVerificationFailed,
                "signature_verification_failed",
            ),
            (
                Core::DelegationDepthExceeded { depth: 2, max: 1 },
                ErrorCode::DelegationDepthExceeded,
                "delegation_depth_exceeded",
            ),
            (
                Core::InvalidHashLength {
                    expected: 32,
                    actual: 31,
                },
                ErrorCode::InvalidHashLength,
                "invalid_hash_length",
            ),
            (
                Core::MerkleProofFailed,
                ErrorCode::MerkleProofFailed,
                "merkle_proof_failed",
            ),
            (Core::EmptyTree, ErrorCode::EmptyTree, "empty_tree"),
            (
                Core::InvalidProofIndex {
                    index: 2,
                    leaves: 1,
                },
                ErrorCode::InvalidProofIndex,
                "invalid_proof_index",
            ),
            (
                Core::UnregisteredSchemaId(PRIVATE.into()),
                ErrorCode::UnregisteredSchemaId,
                "unregistered_schema_id",
            ),
            (
                Core::RoleRefusedSchema { role },
                ErrorCode::RoleRefusedSchema,
                "role_refused_schema",
            ),
            (
                Core::NotOwnCustodySchema {
                    schema_id: PRIVATE.into(),
                },
                ErrorCode::NotOwnCustodySchema,
                "not_own_custody_schema",
            ),
            (
                Core::SigningFailed(PRIVATE.into()),
                ErrorCode::SigningFailed,
                "signing_failed",
            ),
            (
                Core::EntropyUnavailable,
                ErrorCode::EntropyUnavailable,
                "entropy_unavailable",
            ),
            (
                Core::InvalidKeyId(PRIVATE.into()),
                ErrorCode::InvalidKeyId,
                "invalid_key_id",
            ),
            (
                Core::ExemptFormatRejected(PRIVATE),
                ErrorCode::ExemptFormatRejected,
                "exempt_format_rejected",
            ),
            (
                Core::ThresholdApprovalRefused(ThresholdApprovalRefusal::RequirementInvalid),
                ErrorCode::ThresholdApprovalRefused,
                "threshold_approval_refused",
            ),
            (
                Core::UnresolvedSigner { role },
                ErrorCode::UnresolvedSigner,
                "unresolved_signer",
            ),
            (
                Core::SignatureRejected,
                ErrorCode::SignatureRejected,
                "signature_rejected",
            ),
            (
                Core::SignerKeyMismatch,
                ErrorCode::SignerKeyMismatch,
                "signer_key_mismatch",
            ),
            (
                Core::ReceiptParameterHashMismatch,
                ErrorCode::ReceiptParameterHashMismatch,
                "receipt_parameter_hash_mismatch",
            ),
            (Core::Transport(PRIVATE), ErrorCode::Transport, "transport"),
            (
                Core::ServiceRefused { status: 429 },
                ErrorCode::ServiceRefused,
                "service_refused",
            ),
        ];
        assert_eq!(cases.len(), 32);
        let mut names = std::collections::BTreeSet::new();
        for (source, expected, name) in cases {
            assert!(names.insert(name));
            assert_eq!(super::core_error_code(&source), expected);
            let direct = Error::from(source);
            check_public_error(&direct, expected, name)?;
            let message = direct.to_string();
            let Error::Core(source) = direct else {
                panic!("core conversion changed")
            };
            let nested = Error::from(chio_manifest::ManifestError::Signing(source));
            check_public_error(&nested, expected, name)?;
            assert_eq!(nested.to_string(), message);
        }
        Ok(())
    }

    #[test]
    fn manifest_errors_have_distinct_binding_codes() -> crate::Result<()> {
        use chio_manifest::ManifestError as Manifest;
        let cases = [
            (
                Manifest::Signing(chio_core::Error::SignatureRejected),
                ErrorCode::SignatureRejected,
                "signature_rejected",
            ),
            (
                Manifest::EmptyManifest,
                ErrorCode::EmptyManifest,
                "empty_manifest",
            ),
            (
                Manifest::DuplicateToolName(PRIVATE.into()),
                ErrorCode::DuplicateToolName,
                "duplicate_tool_name",
            ),
            (
                Manifest::InvalidToolName(PRIVATE.into()),
                ErrorCode::InvalidToolName,
                "invalid_tool_name",
            ),
            (
                Manifest::InvalidManifestField(PRIVATE),
                ErrorCode::InvalidManifestField,
                "invalid_manifest_field",
            ),
            (
                Manifest::InvalidInputSchema(PRIVATE.into()),
                ErrorCode::InvalidInputSchema,
                "invalid_input_schema",
            ),
            (
                Manifest::InvalidOutputSchema(PRIVATE.into()),
                ErrorCode::InvalidOutputSchema,
                "invalid_output_schema",
            ),
            (
                Manifest::DuplicateServerTool(PRIVATE.into()),
                ErrorCode::DuplicateServerTool,
                "duplicate_server_tool",
            ),
            (
                Manifest::InvalidRequiredPermission {
                    field: PRIVATE,
                    value: PRIVATE.into(),
                },
                ErrorCode::InvalidRequiredPermission,
                "invalid_required_permission",
            ),
            (
                Manifest::DuplicateRequiredPermission {
                    field: PRIVATE,
                    value: PRIVATE.into(),
                },
                ErrorCode::DuplicateRequiredPermission,
                "duplicate_required_permission",
            ),
            (
                Manifest::UnsupportedSchema(PRIVATE.into()),
                ErrorCode::UnsupportedSchema,
                "unsupported_schema",
            ),
            (
                Manifest::VerificationFailed,
                ErrorCode::ManifestVerificationFailed,
                "manifest_verification_failed",
            ),
        ];
        assert_eq!(cases.len(), 12);
        let mut names = std::collections::BTreeSet::new();
        for (source, expected, name) in cases {
            assert!(names.insert(name));
            check_public_error(&Error::from(source), expected, name)?;
        }
        let json: serde_json::Error = serde::de::Error::custom(PRIVATE);
        check_public_error(&Error::from(json), ErrorCode::Json, "json")
    }

    #[test]
    fn signing_service_errors_hide_transport_details_and_status() {
        for (source, message) in [
            (
                chio_core::Error::Transport(PRIVATE),
                "signing service transport failed",
            ),
            (
                chio_core::Error::ServiceRefused { status: 403 },
                "signing service refused the request",
            ),
            (
                chio_core::Error::ServiceRefused { status: 503 },
                "signing service refused the request",
            ),
        ] {
            assert_eq!(Error::from(source).to_string(), message);
        }
    }

    #[test]
    fn unresolved_signer_is_indistinguishable_across_roles() -> crate::Result<()> {
        use chio_core::crypto::{
            AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver, Signer,
        };
        use std::cell::Cell;
        struct Counted {
            lookups: Cell<usize>,
            expected: KeyId,
            pins: DisjointRoleKeys,
        }
        impl RoleKeyResolver for Counted {
            fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
                assert_eq!(role, AuthorityRole::Receipt);
                assert_eq!(*id, self.expected);
                self.lookups.set(self.lookups.get() + 1);
                self.pins.resolve(role, id)
            }
        }
        let role = AuthorityRole::Receipt;
        let signer = crate::tests::signer(role, 7);
        let key = signer.public_key()?;
        let schema = "chio.receipt.v1";
        let bad = crate::sign_json(schema, "[]", &signer)?.signature;
        for assigned in [None, Some(AuthorityRole::Manifest), Some(role)] {
            let resolver = Counted {
                lookups: Cell::new(0),
                expected: key.id(),
                pins: DisjointRoleKeys::from_pins(assigned.map(|r| (r, key.clone())))?,
            };
            let calls = &crate::signing::VERIFY_CALLS;
            calls.set(0);
            let check = |signature: &str| {
                crate::verify_json(schema, "{}", role, &key.id(), &resolver, signature)
            };
            assert!(
                matches!(crate::key_id("bad."), Err(Error::Core(chio_core::Error::InvalidPublicKey(reason))) if reason == "public key text has the wrong length")
            );
            assert!(
                matches!(check("bad."),Err(Error::Core(chio_core::Error::InvalidSignature(reason))) if reason=="signature text has the wrong length")
            );
            assert_eq!((resolver.lookups.get(), calls.get()), (0, 0));
            let Err(error) = check(&bad) else {
                panic!("accepted changed body")
            };
            assert_eq!(resolver.lookups.get(), 1);
            if assigned == Some(role) {
                assert_eq!(calls.get(), 1);
                assert_eq!(error.code(), ErrorCode::SignatureRejected);
            } else {
                assert_eq!(calls.get(), 0);
                check_public_error(&error, ErrorCode::UnresolvedSigner, "unresolved_signer")?;
                assert_eq!(error.to_string(), "unresolved signer");
            }
        }
        // A manifest wrapper must not expose even the expected lookup role.
        let hidden = chio_core::Error::UnresolvedSigner {
            role: AuthorityRole::Manifest,
        };
        let nested = Error::from(chio_manifest::ManifestError::Signing(hidden));
        check_public_error(&nested, ErrorCode::UnresolvedSigner, "unresolved_signer")?;
        assert_eq!(nested.to_string(), "unresolved signer");
        Ok(())
    }
}
