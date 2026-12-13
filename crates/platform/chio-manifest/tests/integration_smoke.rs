use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_manifest::{
    sign_manifest, validate_manifest, verify_manifest, LatencyHint, ManifestError, SignedManifest,
    ToolAnnotations, ToolDefinition, ToolManifest, TOOL_MANIFEST_SCHEMA,
};

#[test]
fn manifest_sign_and_verify_roundtrip_uses_public_api() -> Result<(), Box<dyn std::error::Error>> {
    let keypair = Keypair::from_seed(&[5u8; 32]);
    let registered_key = keypair.public_key();
    let signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(keypair));
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: "srv-test".into(),
        name: "Test Server".to_string(),
        description: Some("integration smoke".to_string()),
        version: "1.0.0".to_string(),
        tools: vec![ToolDefinition {
            name: "echo".to_string(),
            description: "Echo input".to_string(),
            input_schema: serde_json::json!({"type": "object"}),
            output_schema: Some(serde_json::json!({"type": "object"})),
            pricing: None,
            annotations: ToolAnnotations {
                read_only: true,
                destructive: false,
                idempotent: true,
                requires_approval: false,
            },
            latency_hint: Some(LatencyHint::Instant),
            flow: None,
        }],
        server_tools: Vec::new(),
        required_permissions: None,
        signer: registered_key.id(),
    };

    validate_manifest(&manifest)?;
    let signed = sign_manifest(&manifest, &signer)?;
    verify_manifest(&signed, &registered_key)?;
    let wire = serde_json::to_vec(&signed)?;
    let mut received: SignedManifest = serde_json::from_slice(&wire)?;
    assert_eq!(received.manifest.signer, registered_key.id());
    verify_manifest(&received, &registered_key)?;

    let other_key = Keypair::from_seed(&[6; 32]).public_key();
    assert!(matches!(
        verify_manifest(&received, &other_key),
        Err(ManifestError::VerificationFailed)
    ));

    // A structurally valid schema change still invalidates the signed body.
    received.manifest.tools[0].input_schema = serde_json::json!({"type": "string"});
    validate_manifest(&received.manifest)?;
    assert!(matches!(
        verify_manifest(&received, &registered_key),
        Err(ManifestError::VerificationFailed)
    ));
    Ok(())
}
