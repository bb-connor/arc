use super::*;
use chio_core::capability::scope::MonetaryAmount;
use chio_core::crypto::Keypair;

fn sample_manifest() -> ToolManifest {
    ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.into(),
        server_id: "srv-hello".into(),
        name: "Hello Tool Server".into(),
        description: Some("A demo tool server".into()),
        version: "0.1.0".into(),
        tools: vec![ToolDefinition {
            name: "greet".into(),
            description: "Returns a greeting".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" }
                },
                "required": ["name"]
            }),
            output_schema: None,
            pricing: Some(ToolPricing {
                pricing_model: PricingModel::PerInvocation,
                base_price: None,
                unit_price: Some(MonetaryAmount {
                    units: 50,
                    currency: "USD".to_string(),
                }),
                billing_unit: Some("invocation".into()),
            }),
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
        public_key: Keypair::from_seed(&[7u8; 32]).public_key().to_hex(),
    }
}

#[test]
fn validate_valid_manifest() {
    let m = sample_manifest();
    validate_manifest(&m).unwrap_or_else(|e| panic!("validation: {e}"));
}

#[test]
fn flow_declaration_requires_flow_runtime() {
    let mut manifest = sample_manifest();
    assert!(!manifest.requires_flow_runtime());

    manifest.tools[0].flow = Some(ToolFlowDeclaration::public_egress());
    assert!(manifest.requires_flow_runtime());
}

#[test]
fn validate_empty_manifest() {
    let mut m = sample_manifest();
    m.tools.clear();
    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::EmptyManifest)
    ));
}

#[test]
fn validate_duplicate_tool_name() {
    let mut m = sample_manifest();
    let tool = m.tools[0].clone();
    m.tools.push(tool);
    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::DuplicateToolName(_))
    ));
}

#[test]
fn validate_rejects_padded_tool_name() {
    let mut m = sample_manifest();
    m.tools[0].name = " greet".into();

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidToolName(_))
    ));
}

#[test]
fn validate_allows_unsigned_demo_public_key() {
    let mut m = sample_manifest();
    m.public_key = "hello-a2a-manifest".into();

    validate_manifest(&m).unwrap_or_else(|e| panic!("validation: {e}"));
}

#[test]
fn validate_rejects_blank_manifest_identity() {
    let mut m = sample_manifest();
    m.server_id = " ".into();

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidManifestField("server_id"))
    ));
}

#[test]
fn validate_rejects_padded_manifest_identity() {
    let mut m = sample_manifest();
    m.version = " 0.1.0".into();

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidManifestField("version"))
    ));
}

#[test]
fn validate_rejects_manifest_identity_control_characters() {
    let mut m = sample_manifest();
    m.server_id = "srv-hello\nbad".into();

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidManifestField("server_id"))
    ));
}

#[test]
fn validate_rejects_tool_name_control_characters() {
    let mut m = sample_manifest();
    m.tools[0].name = "greet\nbad".into();

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidToolName(_))
    ));
}

#[test]
fn validate_rejects_non_object_input_schema() {
    let mut m = sample_manifest();
    m.tools[0].input_schema = serde_json::json!(["not", "an", "object"]);

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidInputSchema(tool)) if tool == "greet"
    ));
}

#[test]
fn validate_rejects_non_object_output_schema() {
    let mut m = sample_manifest();
    m.tools[0].output_schema = Some(serde_json::json!("not an object"));

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidOutputSchema(tool)) if tool == "greet"
    ));
}

#[test]
fn validate_rejects_empty_required_permission_entry() {
    let mut m = sample_manifest();
    m.required_permissions = Some(RequiredPermissions {
        read_paths: Some(vec![String::new()]),
        write_paths: None,
        network_destinations: None,
        environment_variables: None,
        native_syscall_profile: NativeSyscallProfile::NativeMinimalV1,
    });

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidRequiredPermission {
            field: "required_permissions.read_paths",
            ..
        })
    ));
}

#[test]
fn validate_rejects_duplicate_required_permission_entry() {
    let mut m = sample_manifest();
    m.required_permissions = Some(RequiredPermissions {
        read_paths: None,
        write_paths: None,
        network_destinations: Some(vec![
            NetworkDestination::new("api.example.com", 443).unwrap(),
            NetworkDestination::new("api.example.com", 443).unwrap(),
        ]),
        environment_variables: None,
        native_syscall_profile: NativeSyscallProfile::NativeMinimalV1,
    });

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::DuplicateRequiredPermission {
            field: "required_permissions.network_destinations",
            value,
        }) if value == "api.example.com:443"
    ));
}

#[test]
fn validate_rejects_required_permission_control_characters() {
    let mut m = sample_manifest();
    m.required_permissions = Some(RequiredPermissions {
        read_paths: Some(vec!["/tmp/in\nbad".into()]),
        write_paths: None,
        network_destinations: None,
        environment_variables: None,
        native_syscall_profile: NativeSyscallProfile::NativeMinimalV1,
    });

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidRequiredPermission {
            field: "required_permissions.read_paths",
            ..
        })
    ));
}

#[test]
fn validate_rejects_per_invocation_pricing_without_unit_price() {
    let mut m = sample_manifest();
    m.tools[0].pricing.as_mut().unwrap().unit_price = None;

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidManifestField(
            "tools.pricing.unit_price"
        ))
    ));
}

#[test]
fn validate_rejects_hybrid_pricing_without_base_price() {
    let mut m = sample_manifest();
    let pricing = m.tools[0].pricing.as_mut().unwrap();
    pricing.pricing_model = PricingModel::Hybrid;
    pricing.base_price = None;
    pricing.unit_price = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_string(),
    });
    pricing.billing_unit = Some("document".to_string());

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidManifestField(
            "tools.pricing.base_price"
        ))
    ));
}

#[test]
fn validate_rejects_padded_pricing_billing_unit() {
    let mut m = sample_manifest();
    m.tools[0].pricing.as_mut().unwrap().billing_unit = Some(" invocation".to_string());

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidManifestField(
            "tools.pricing.billing_unit"
        ))
    ));
}

#[test]
fn validate_rejects_invalid_pricing_currency() {
    let mut m = sample_manifest();
    m.tools[0]
        .pricing
        .as_mut()
        .unwrap()
        .unit_price
        .as_mut()
        .unwrap()
        .currency = "usd".to_string();

    assert!(matches!(
        validate_manifest(&m),
        Err(ManifestError::InvalidManifestField(
            "tools.pricing.currency"
        ))
    ));
}

#[test]
fn sign_and_verify_manifest() {
    let kp = Keypair::generate();

    let mut m = sample_manifest();
    m.public_key = kp.public_key().to_hex();
    let signed = sign_manifest(&m, &kp).unwrap_or_else(|e| panic!("sign: {e}"));
    verify_manifest(&signed, &kp.public_key()).unwrap_or_else(|e| panic!("verify: {e}"));
}

#[test]
fn sign_manifest_rejects_mismatched_embedded_public_key() {
    let signer = Keypair::generate();
    let other = Keypair::generate();
    let mut m = sample_manifest();
    m.public_key = other.public_key().to_hex();

    assert!(matches!(
        sign_manifest(&m, &signer),
        Err(ManifestError::VerificationFailed)
    ));
}

#[test]
fn sign_manifest_rejects_invalid_embedded_public_key() {
    let signer = Keypair::generate();
    let mut m = sample_manifest();
    m.public_key = "not-a-public-key".into();

    assert!(matches!(
        sign_manifest(&m, &signer),
        Err(ManifestError::VerificationFailed)
    ));
}

#[test]
fn verify_manifest_rejects_mismatched_embedded_public_key() {
    let trusted = Keypair::generate();
    let other = Keypair::generate();
    let mut m = sample_manifest();
    m.public_key = other.public_key().to_hex();
    let signature = trusted
        .sign_wrapped(
            TOOL_MANIFEST_SCHEMA,
            &chio_core::CanonicalBytes::from_serializable(&m)
                .unwrap_or_else(|e| panic!("canonical: {e}")),
        )
        .unwrap_or_else(|e| panic!("sign: {e}"));
    let signed = SignedManifest {
        manifest: m,
        signature,
        signer_key: trusted.public_key(),
    };

    assert!(matches!(
        verify_manifest(&signed, &trusted.public_key()),
        Err(ManifestError::VerificationFailed)
    ));
}

#[test]
fn verify_manifest_rejects_invalid_embedded_public_key() {
    let trusted = Keypair::generate();
    let mut m = sample_manifest();
    m.public_key = "not-a-public-key".into();
    let signature = trusted
        .sign_wrapped(
            TOOL_MANIFEST_SCHEMA,
            &chio_core::CanonicalBytes::from_serializable(&m)
                .unwrap_or_else(|e| panic!("canonical: {e}")),
        )
        .unwrap_or_else(|e| panic!("sign: {e}"));
    let signed = SignedManifest {
        manifest: m,
        signature,
        signer_key: trusted.public_key(),
    };

    assert!(matches!(
        verify_manifest(&signed, &trusted.public_key()),
        Err(ManifestError::VerificationFailed)
    ));
}

#[test]
fn verify_manifest_rejects_mismatched_signed_signer_key() {
    let trusted = Keypair::generate();
    let other = Keypair::generate();

    let mut m = sample_manifest();
    m.public_key = trusted.public_key().to_hex();
    let mut signed = sign_manifest(&m, &trusted).unwrap_or_else(|e| panic!("sign: {e}"));
    signed.signer_key = other.public_key();

    assert!(matches!(
        verify_manifest(&signed, &trusted.public_key()),
        Err(ManifestError::VerificationFailed)
    ));
}

#[test]
fn signed_manifest_rejects_unknown_envelope_fields() {
    let kp = Keypair::generate();
    let mut m = sample_manifest();
    m.public_key = kp.public_key().to_hex();
    let signed = sign_manifest(&m, &kp).unwrap_or_else(|e| panic!("sign: {e}"));
    let mut encoded =
        serde_json::to_value(&signed).unwrap_or_else(|e| panic!("encode signed manifest: {e}"));
    encoded
        .as_object_mut()
        .unwrap_or_else(|| panic!("signed manifest encodes as object"))
        .insert("unsigned_policy_hint".to_string(), serde_json::json!(true));

    let error = serde_json::from_value::<SignedManifest>(encoded).unwrap_err();

    assert!(
        error.to_string().contains("unknown field"),
        "expected unknown-field parse error, got {error}"
    );
}

#[test]
fn required_permissions_reject_unknown_fields() {
    let result = serde_json::from_value::<RequiredPermissions>(serde_json::json!({
        "read_paths": ["/tmp"],
        "extra_permission": true
    }));
    assert!(result.is_err());
}

#[test]
fn event_permissions_reject_until_event_actions_land() {
    let result = serde_json::from_value::<RequiredPermissions>(serde_json::json!({
        "event_publish": [{"broker_kind": "kafka"}]
    }));
    assert!(result.is_err());
}
