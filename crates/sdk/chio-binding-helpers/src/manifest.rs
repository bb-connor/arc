use chio_core::canonical::UntrustedJsonText;
use chio_core::crypto::{verify_wrapped, AuthorityRole, KeyId, PublicKey};
use chio_manifest::SignedManifest;
use serde::Serialize;

use crate::Result;

/// Signature and structure evidence for the configured server. The returned
/// manifest contains the signed permissions and does not authorize execution.
#[derive(Debug, Clone, Serialize)]
pub struct ManifestVerification {
    pub manifest: chio_manifest::ToolManifest,
}

/// Decodes a signed manifest after the signed-input reader refuses a duplicate
/// object key or a non-canonical number token, so shape errors keep their
/// serde position.
pub fn parse_signed_manifest_json(input: &str) -> Result<SignedManifest> {
    UntrustedJsonText::from_wire(input.as_bytes(), crate::MAX_JSON_INPUT_BYTES)
        .and_then(|text| text.decode_signed::<serde::de::IgnoredAny>())
        .map_err(|error| chio_core::Error::UntrustedInput(error.into()))?;
    Ok(serde_json::from_str(input)?)
}

pub fn signed_manifest_body_canonical_json(signed_manifest: &SignedManifest) -> Result<String> {
    chio_core::canonical_json_string(&signed_manifest.manifest).map_err(Into::into)
}

/// The caller selects both the server ID and its allowed signer IDs from
/// configuration. An entry in the key table alone grants no trust.
pub fn verify_signed_manifest(
    signed: &SignedManifest,
    server_id: &str,
    keys: &[(KeyId, PublicKey)],
    trusted_signers: &[(AuthorityRole, KeyId)],
) -> Result<ManifestVerification> {
    let manifest = &signed.manifest;
    if server_id.is_empty() || manifest.server_id != server_id {
        return Err(chio_manifest::ManifestError::VerificationFailed.into());
    }
    let resolver = crate::trusted_keys(keys, trusted_signers)?;
    let key = crate::trust::resolve(
        chio_manifest::TOOL_MANIFEST_SCHEMA,
        AuthorityRole::Manifest,
        &manifest.signer,
        &resolver,
    )?;
    if manifest.schema != chio_manifest::TOOL_MANIFEST_SCHEMA {
        return Err(
            chio_manifest::ManifestError::UnsupportedSchema(manifest.schema.clone()).into(),
        );
    }
    // Preserve SignatureRejected. The platform convenience verifier maps
    // a bad signature to the same failure as a mismatched identity.
    verify_wrapped(
        &key,
        chio_manifest::TOOL_MANIFEST_SCHEMA,
        manifest,
        &signed.signature,
    )?;
    chio_manifest::validate_manifest(manifest)?;
    Ok(ManifestVerification {
        manifest: manifest.clone(),
    })
}

pub fn verify_signed_manifest_json(
    input: &str,
    server_id: &str,
    keys: &[(KeyId, PublicKey)],
    trusted_signers: &[(AuthorityRole, KeyId)],
) -> Result<ManifestVerification> {
    verify_signed_manifest(
        &parse_signed_manifest_json(input)?,
        server_id,
        keys,
        trusted_signers,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use chio_core::crypto::{sign_wrapped, Signer};
    use chio_manifest::{
        sign_manifest, LatencyHint, NativeSyscallProfile, RequiredPermissions, ToolDefinition,
        ToolManifest,
    };
    use serde_json::json;

    const SERVER: &str = "srv-bindings-demo";
    const ROLE: AuthorityRole = AuthorityRole::Manifest;

    fn sample_manifest(signer: KeyId) -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: SERVER.to_string(),
            name: "Bindings Demo".to_string(),
            description: Some("Bindings manifest verification sample".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "file_read".to_string(),
                description: "Reads a file from the workspace".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    },
                    "required": ["path"]
                }),
                output_schema: Some(serde_json::json!({
                    "type": "object",
                    "properties": {
                        "content": { "type": "string" }
                    }
                })),
                pricing: None,
                annotations: chio_manifest::ToolAnnotations {
                    read_only: true,
                    destructive: false,
                    idempotent: false,
                    requires_approval: false,
                },
                latency_hint: Some(LatencyHint::Fast),
                flow: None,
            }],
            server_tools: Vec::new(),
            required_permissions: Some(RequiredPermissions {
                read_paths: None,
                write_paths: None,
                network_destinations: None,
                environment_variables: None,
                native_syscall_profile: NativeSyscallProfile::NativeMinimalV1,
            }),
            signer,
        }
    }

    fn expect_code<T>(result: Result<T>, code: ErrorCode) {
        assert_eq!(result.err().map(|e| e.code()), Some(code));
    }

    #[test]
    fn verify_valid_signed_manifest() -> Result<()> {
        let signer = crate::tests::signer(ROLE, 21);
        let key = chio_core::crypto::Keypair::from_seed(&[21; 32]).public_key();
        let manifest = sample_manifest(key.id());
        let mut signed = sign_manifest(&manifest, &signer)?;
        let keys = [(key.id(), key.clone())];
        let pins = [(ROLE, key.id())];
        let verified = verify_signed_manifest(&signed, SERVER, &keys, &pins)?;
        let canonical = signed_manifest_body_canonical_json(&signed)?;
        assert_eq!(
            canonical,
            chio_core::canonical_json_string(&verified.manifest)?
        );
        signed.manifest.required_permissions = None;
        expect_code(
            verify_signed_manifest(&signed, SERVER, &keys, &pins),
            ErrorCode::SignatureRejected,
        );
        assert_eq!(
            serde_json::to_value(&verified.manifest.required_permissions)?,
            serde_json::to_value(&manifest.required_permissions)?
        );
        Ok(())
    }

    #[test]
    fn manifest_refuses_another_servers_valid_key() -> Result<()> {
        let signer = crate::tests::signer(ROLE, 21);
        let key = signer.public_key()?;
        let signed = sign_manifest(&sample_manifest(key.id()), &signer)?;
        let evidence = crate::tests::policy_cases(
            &serde_json::to_string(&signed)?,
            ROLE,
            key.clone(),
            |json, keys, pins| verify_signed_manifest_json(json, SERVER, keys, pins),
        )?;
        assert_eq!(evidence.manifest.signer, key.id());
        let other = crate::tests::signer(ROLE, 22);
        let foreign = other.public_key()?;
        let keys = [(key.id(), key.clone()), (foreign.id(), foreign.clone())];
        let pins = [(ROLE, key.id())];
        for expected in ["", "other", "srv-bindings-demo ", "SRV-BINDINGS-DEMO"] {
            expect_code(
                verify_signed_manifest(&signed, expected, &keys, &pins),
                ErrorCode::ManifestVerificationFailed,
            );
        }

        // Isolate the server check even when the registered signer is shared.
        let mut changed = sample_manifest(key.id());
        changed.server_id = "other".to_owned();
        let other_server = sign_manifest(&changed, &signer)?;
        let json = serde_json::to_string(&other_server)?;
        verify_signed_manifest_json(&json, "other", &keys, &pins)?;
        expect_code(
            verify_signed_manifest(&other_server, SERVER, &[], &[]),
            ErrorCode::ManifestVerificationFailed,
        );
        expect_code(
            verify_signed_manifest_json(&json, SERVER, &keys, &pins),
            ErrorCode::ManifestVerificationFailed,
        );

        // The foreign server can sign the target name with its own key.
        // Supplying both public keys must not widen the target's pins.
        let foreign_signed = sign_manifest(&sample_manifest(foreign.id()), &other)?;
        chio_manifest::verify_manifest(&foreign_signed, &foreign)?;
        expect_code(
            verify_signed_manifest_json(
                &serde_json::to_string(&foreign_signed)?,
                SERVER,
                &keys,
                &pins,
            ),
            ErrorCode::UnresolvedSigner,
        );
        Ok(())
    }

    #[test]
    fn untrusted_manifest_signer_is_redacted_before_signature_verification() -> Result<()> {
        let key = crate::tests::signer(ROLE, 21).public_key()?;
        let other = crate::tests::signer(ROLE, 22);
        let manifest = sample_manifest(key.id());
        let (outcome, _) = sign_wrapped(&other, chio_manifest::TOOL_MANIFEST_SCHEMA, &manifest)?;
        let signed = SignedManifest {
            manifest,
            signature: outcome.signature,
        };
        let keys = [(key.id(), key.clone())];
        let pins = [(ROLE, key.id())];
        let missing = verify_signed_manifest(&signed, SERVER, &[], &pins);
        let wrong_role = verify_signed_manifest(
            &signed,
            SERVER,
            &keys,
            &[(AuthorityRole::Receipt, key.id())],
        );
        for result in [missing, wrong_role] {
            let Err(error) = result else {
                panic!("unresolved manifest signer accepted");
            };
            assert_eq!(error.code(), ErrorCode::UnresolvedSigner);
            assert_eq!(error.to_string(), "unresolved signer");
            assert_eq!(format!("{error:?}"), "UnresolvedSigner");
            assert!(std::error::Error::source(&error).is_none());
        }
        expect_code(
            verify_signed_manifest(&signed, SERVER, &keys, &pins),
            ErrorCode::SignatureRejected,
        );
        Ok(())
    }

    #[test]
    fn valid_signature_does_not_override_manifest_structure_or_permissions() -> Result<()> {
        let signer = crate::tests::signer(ROLE, 21);
        let key = signer.public_key()?;
        let keys = [(key.id(), key.clone())];
        let pins = [(ROLE, key.id())];
        let mut invalid = sample_manifest(key.id());
        if let Some(permissions) = &mut invalid.required_permissions {
            permissions.read_paths = Some(vec!["/workspace/../private".into()]);
        }
        let mut obsolete = sample_manifest(key.id());
        obsolete.schema = "chio.manifest.v0".into();
        for (manifest, code) in [
            (invalid, ErrorCode::InvalidRequiredPermission),
            (obsolete, ErrorCode::UnsupportedSchema),
        ] {
            let (outcome, _) =
                sign_wrapped(&signer, chio_manifest::TOOL_MANIFEST_SCHEMA, &manifest)?;
            let signed = SignedManifest {
                manifest,
                signature: outcome.signature,
            };
            expect_code(verify_signed_manifest(&signed, SERVER, &keys, &pins), code);
        }
        Ok(())
    }

    #[test]
    fn manifest_wire_refuses_aliases_open_records_and_malformed_text() -> Result<()> {
        let signer = crate::tests::signer(ROLE, 21);
        let key = signer.public_key()?;
        let signed = sign_manifest(&sample_manifest(key.id()), &signer)?;
        let envelope = serde_json::to_value(&signed)?;
        let wire = serde_json::to_string(&envelope)?;
        let parsed = parse_signed_manifest_json(&wire)?;
        assert_eq!(serde_json::to_value(&parsed)?, envelope);
        let sig = signed.signature.to_text();
        let mut bad_tail = sig.clone();
        assert!(bad_tail.pop().is_some());
        bad_tail.push('B');
        expect_code(
            parse_signed_manifest_json(&serde_json::to_string(&json!([
                envelope["manifest"],
                envelope["signature"]
            ]))?),
            ErrorCode::Json,
        );
        for (field, value) in [
            ("algorithm", json!("ML-DSA-87")),
            ("signer_key", json!(key.to_text())),
            ("signature", json!(sig.replace("sig1.", "SIG1."))),
            ("signature", json!(bad_tail)),
            ("signature", json!(format!("{sig}="))),
            ("manifest", json!([envelope["manifest"]])),
        ] {
            let mut edited = envelope.clone();
            edited[field] = value;
            expect_code(
                parse_signed_manifest_json(&serde_json::to_string(&edited)?),
                ErrorCode::Json,
            );
        }
        for (field, value) in [
            ("public_key", json!(key.to_text())),
            ("signer", json!(key.to_text())),
            ("signer", json!("A".repeat(64))),
            ("signer", json!(format!(" {}", key.id()))),
            ("server_tools", json!([])),
            ("required_permissions", json!(null)),
        ] {
            let mut edited = envelope.clone();
            edited["manifest"][field] = value;
            expect_code(
                parse_signed_manifest_json(&serde_json::to_string(&edited)?),
                ErrorCode::Json,
            );
        }
        let mut extra = envelope.clone();
        extra["manifest"]["required_permissions"]["unknown"] = json!(true);
        expect_code(
            parse_signed_manifest_json(&serde_json::to_string(&extra)?),
            ErrorCode::Json,
        );
        let mut extra = envelope;
        extra["manifest"]["tools"][0]["annotations"]["unknown"] = json!(true);
        expect_code(
            parse_signed_manifest_json(&serde_json::to_string(&extra)?),
            ErrorCode::Json,
        );
        // A nested JSON Schema value could otherwise collapse to the original value.
        for replacement in [
            r#""path":{"type":"number"},"p\u0061th":{"type":"string"}"#,
            r#""path":{"type":"string","maxLength":1e0}"#,
        ] {
            let malformed = wire.replacen(r#""path":{"type":"string"}"#, replacement, 1);
            assert_ne!(malformed, wire);
            expect_code(
                parse_signed_manifest_json(&malformed),
                ErrorCode::UntrustedInput,
            );
        }
        Ok(())
    }
}
