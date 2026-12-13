use super::*;
use chio_core::capability::scope::MonetaryAmount;
use chio_core::crypto::{Keypair, SigningMessage, SigningOutcome};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

fn manifest_key() -> Keypair {
    Keypair::from_seed(&[7; 32])
}

fn manifest_signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::Manifest, Arc::new(manifest_key()))
}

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
        signer: manifest_key().public_key().id(),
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
fn manifest_with_non_key_id_signer_text_is_refused() {
    let mut body = serde_json::to_value(sample_manifest()).unwrap();
    for value in [
        "hello-a2a-manifest".to_owned(),
        "A".repeat(64),
        "a".repeat(63),
        "0x".to_owned() + &"a".repeat(64),
        manifest_key().public_key().to_text(),
    ] {
        body["signer"] = serde_json::json!(value);
        assert!(serde_json::from_value::<ToolManifest>(body.clone()).is_err());
    }
    assert!(body.as_object_mut().unwrap().remove("signer").is_some());
    assert!(serde_json::from_value::<ToolManifest>(body).is_err());
}

#[test]
fn manifest_with_public_key_member_is_refused() {
    let mut body = serde_json::to_value(sample_manifest()).unwrap();
    body["public_key"] = serde_json::json!(manifest_key().public_key().to_text());
    assert!(serde_json::from_value::<ToolManifest>(body)
        .unwrap_err()
        .to_string()
        .contains("unknown field"));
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
    let manifest = sample_manifest();
    let signed = sign_manifest(&manifest, &manifest_signer()).unwrap();
    let wire = serde_json::to_value(&signed).unwrap();
    assert_eq!(wire.as_object().unwrap().len(), 2);
    assert_eq!(wire["manifest"]["signer"], manifest.signer.to_hex());
    assert!(wire["manifest"].get("public_key").is_none());
    assert!(wire["signature"].as_str().unwrap().starts_with("sig1."));
    let decoded: SignedManifest = serde_json::from_value(wire).unwrap();
    verify_manifest(&decoded, &manifest_key().public_key()).unwrap();
}

#[test]
fn manifest_whose_signer_is_not_the_registered_key_is_refused() {
    let mut manifest = sample_manifest();
    let registered_key = manifest_key().public_key();
    let other = Keypair::from_seed(&[8; 32]);
    let signed = sign_manifest(&manifest, &manifest_signer()).unwrap();
    assert!(matches!(
        verify_manifest(&signed, &other.public_key()),
        Err(ManifestError::VerificationFailed)
    ));

    // Even a valid signature by the registered key cannot name a different signer.
    manifest.signer = other.public_key().id();
    assert!(matches!(
        sign_manifest(&manifest, &manifest_signer()),
        Err(ManifestError::VerificationFailed)
    ));
    let (outcome, _) = sign_wrapped_for_identity(
        &manifest_signer(),
        &registered_key,
        TOOL_MANIFEST_SCHEMA,
        &manifest,
    )
    .unwrap();
    let mismatched = SignedManifest {
        manifest,
        signature: outcome.signature,
    };
    assert!(matches!(
        verify_manifest(&mismatched, &registered_key),
        Err(ManifestError::VerificationFailed)
    ));
}

#[test]
fn manifest_role_and_initial_identity_are_required_before_and_after_signing() {
    struct Rotating {
        initial: Keypair,
        next: Keypair,
        calls: AtomicUsize,
    }
    impl Signer for Rotating {
        fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
            if self.calls.load(Ordering::SeqCst) == 0 {
                Ok(self.initial.public_key())
            } else {
                Ok(self.next.public_key())
            }
        }

        fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Signer::sign(&self.next, message)
        }
    }
    let backend = Arc::new(Rotating {
        initial: manifest_key(),
        next: Keypair::from_seed(&[8; 32]),
        calls: AtomicUsize::new(0),
    });
    let manifest = sample_manifest();
    let wrong = RoleSigner::new(AuthorityRole::GuardModule, backend.clone());
    assert!(matches!(
        sign_manifest(&manifest, &wrong),
        Err(ManifestError::Signing(
            chio_core::Error::RoleRefusedSchema {
                role: AuthorityRole::GuardModule
            }
        ))
    ));
    let signer = RoleSigner::new(AuthorityRole::Manifest, backend.clone());
    let mut changed = manifest.clone();
    changed.signer = backend.next.public_key().id();
    assert!(matches!(
        sign_manifest(&changed, &signer),
        Err(ManifestError::VerificationFailed)
    ));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    // The backend now reports the same new key that actually signed. Its
    // internal consistency alone cannot establish the original body identity.
    assert!(matches!(
        sign_manifest(&manifest, &signer),
        Err(ManifestError::Signing(chio_core::Error::InvalidPublicKey(
            _
        )))
    ));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn manifest_signature_under_another_schema_id_is_refused() {
    let manifest = sample_manifest();
    let key = manifest_key();
    let registered_key = key.public_key();
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
    let (outcome, _) = sign_wrapped_for_identity(
        &signer,
        &registered_key,
        chio_core::receipt::body::CHIO_RECEIPT_SCHEMA,
        &manifest,
    )
    .unwrap();
    let signed = SignedManifest {
        manifest,
        signature: outcome.signature,
    };
    assert!(matches!(
        verify_manifest(&signed, &registered_key),
        Err(ManifestError::VerificationFailed)
    ));
}

fn populated_signed_manifest_map() -> serde_json::Value {
    let mut body = sample_manifest();
    let tool = &mut body.tools[0];
    tool.output_schema =
        Some(serde_json::json!({"type":"array","items":{"enum":["ready","done"]}}));
    let pricing = tool.pricing.as_mut().unwrap();
    pricing.pricing_model = PricingModel::Hybrid;
    pricing.base_price = Some(MonetaryAmount {
        units: 100,
        currency: "USD".into(),
    });
    let mut flow = ToolFlowDeclaration::public_egress();
    flow.declassification_purposes
        .insert(DeclassificationPurpose::new("report").unwrap());
    tool.flow = Some(flow);
    body.server_tools = vec![ServerTool::Bash];
    body.required_permissions = Some(RequiredPermissions {
        read_paths: Some(vec!["/data".into()]),
        write_paths: Some(vec!["/output".into()]),
        network_destinations: Some(vec![NetworkDestination::new("example.com", 443).unwrap()]),
        environment_variables: Some(vec![EnvironmentVariableName::new("VAR_1").unwrap()]),
        native_syscall_profile: NativeSyscallProfile::NativeMinimalV1,
    });
    let signed = sign_manifest(&body, &manifest_signer()).unwrap();
    let map = serde_json::to_value(signed).unwrap();
    assert!(map.is_object() && map["manifest"].is_object());
    map
}

#[test]
fn signed_manifest_populated_map_roundtrips_unchanged() {
    let map = populated_signed_manifest_map();
    let text = serde_json::to_string(&map).unwrap();
    let registered = manifest_key().public_key();
    for decoded in [
        serde_json::from_str::<SignedManifest>(&text).unwrap(),
        chio_core::canonical::UntrustedJsonText::new(&text)
            .decode_signed::<SignedManifest>()
            .unwrap(),
    ] {
        verify_manifest(&decoded, &registered).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), map);
    }
}

#[test]
fn signed_manifest_refuses_positional_envelope() {
    let map = populated_signed_manifest_map();
    let array = serde_json::json!([map["manifest"], map["signature"]]);
    let text = serde_json::to_string(&array).unwrap();
    let direct = serde_json::from_str::<SignedManifest>(&text);
    let signed =
        chio_core::canonical::UntrustedJsonText::new(&text).decode_signed::<SignedManifest>();
    assert!(direct.is_err(), "serde accepted an array envelope");
    assert!(signed.is_err(), "signed decoder accepted an array envelope");
}

#[test]
fn tool_manifest_refuses_populated_positional_body() {
    let mut map = populated_signed_manifest_map();
    let body = &map["manifest"];
    // Supply all fields in declaration order so omission, null, or an empty
    // server tool list cannot account for rejection.
    let fields = [
        "schema",
        "server_id",
        "name",
        "description",
        "version",
        "tools",
        "server_tools",
        "required_permissions",
        "signer",
    ];
    assert_eq!(body.as_object().unwrap().len(), fields.len());
    let values: Vec<_> = fields
        .iter()
        .map(|field| body.get(*field).unwrap().clone())
        .collect();
    assert!(values.iter().all(|value| !value.is_null()));
    map["manifest"] = serde_json::Value::Array(values);
    let body_text = serde_json::to_string(&map["manifest"]).unwrap();
    let text = serde_json::to_string(&map).unwrap();
    let direct = serde_json::from_str::<ToolManifest>(&body_text);
    let nested = serde_json::from_str::<SignedManifest>(&text);
    let signed =
        chio_core::canonical::UntrustedJsonText::new(&text).decode_signed::<SignedManifest>();
    assert!(direct.is_err(), "serde accepted an array body");
    assert!(
        nested.is_err(),
        "serde accepted an array body inside the map envelope"
    );
    assert!(signed.is_err(), "signed decoder accepted an array body");
}

// Only the selected record changes shape. Keep each value in declaration
// order, including optional fields, and carry the original signature.
fn assert_positional_record_refused(pointer: &str, fields: &[&str]) -> serde_json::Value {
    let mut map = populated_signed_manifest_map();
    let record = map.pointer_mut(pointer).unwrap();
    assert_eq!(record.as_object().unwrap().len(), fields.len(), "{pointer}");
    let values: Vec<_> = fields
        .iter()
        .map(|field| record.get(*field).unwrap().clone())
        .collect();
    assert!(values.iter().all(|value| !value.is_null()));
    *record = serde_json::Value::Array(values);
    let array = record.clone();
    let text = serde_json::to_string(&map).unwrap();
    let direct = serde_json::from_str::<SignedManifest>(&text);
    let signed =
        chio_core::canonical::UntrustedJsonText::new(&text).decode_signed::<SignedManifest>();
    assert!(direct.is_err(), "serde accepted an array at {pointer}");
    assert!(
        signed.is_err(),
        "signed decoder accepted an array at {pointer}"
    );
    array
}

#[test]
fn signed_manifest_refuses_positional_required_permissions() {
    let array = assert_positional_record_refused(
        "/manifest/required_permissions",
        &[
            "read_paths",
            "write_paths",
            "network_destinations",
            "environment_variables",
            "native_syscall_profile",
        ],
    );
    assert!(serde_json::from_value::<RequiredPermissions>(array).is_err());
}

#[test]
fn signed_manifest_refuses_positional_network_destination() {
    let array = assert_positional_record_refused(
        "/manifest/required_permissions/network_destinations/0",
        &["host", "port"],
    );
    assert!(serde_json::from_value::<NetworkDestination>(array).is_err());
}

#[test]
fn signed_manifest_refuses_positional_tool_definition() {
    assert_positional_record_refused(
        "/manifest/tools/0",
        &[
            "name",
            "description",
            "input_schema",
            "output_schema",
            "pricing",
            "annotations",
            "latency_hint",
            "flow",
        ],
    );
}

#[test]
fn signed_manifest_refuses_positional_annotations() {
    assert_positional_record_refused(
        "/manifest/tools/0/annotations",
        &[
            "read_only",
            "destructive",
            "idempotent",
            "requires_approval",
        ],
    );
}

#[test]
fn signed_manifest_refuses_positional_pricing() {
    assert_positional_record_refused(
        "/manifest/tools/0/pricing",
        &["pricing_model", "base_price", "unit_price", "billing_unit"],
    );
}

#[test]
fn signed_manifest_refuses_positional_base_price() {
    assert_positional_record_refused(
        "/manifest/tools/0/pricing/base_price",
        &["units", "currency"],
    );
}

#[test]
fn signed_manifest_refuses_positional_unit_price() {
    assert_positional_record_refused(
        "/manifest/tools/0/pricing/unit_price",
        &["units", "currency"],
    );
}

#[test]
fn signed_manifest_refuses_positional_flow() {
    assert_positional_record_refused(
        "/manifest/tools/0/flow",
        &[
            "output_label",
            "input_clearance",
            "egress",
            "declassification_purposes",
        ],
    );
}

#[test]
fn signed_manifest_rejects_unknown_envelope_fields() {
    let signed = sign_manifest(&sample_manifest(), &manifest_signer()).unwrap();
    let original = serde_json::to_value(signed).unwrap();
    for field in ["signer_key", "keys", "unsigned_policy_hint"] {
        let mut wire = original.clone();
        wire[field] = serde_json::json!(true);
        let error = serde_json::from_value::<SignedManifest>(wire).unwrap_err();
        assert!(error.to_string().contains("unknown field"));
    }
    for required in ["signature", "manifest"] {
        let mut missing = original.clone();
        assert!(missing.as_object_mut().unwrap().remove(required).is_some());
        assert!(serde_json::from_value::<SignedManifest>(missing).is_err());
    }
    let mut legacy = original;
    legacy["signature"] = serde_json::json!("a".repeat(128));
    assert!(serde_json::from_value::<SignedManifest>(legacy).is_err());
}

#[test]
fn manifest_limits_apply_before_signing_and_verification() {
    let mut manifest = sample_manifest();
    manifest.server_id = "s".repeat(256);
    manifest.name = "é".repeat(256);
    manifest.version = "v".repeat(64);
    manifest.description = Some("d".repeat(4096));
    manifest.tools[0].name = "a".repeat(256);
    manifest.tools[0].description = "t".repeat(4096);
    validate_manifest(&manifest).unwrap();
    let mut invalid = manifest.clone();
    invalid.name.push('é');
    assert!(matches!(
        sign_manifest(&invalid, &manifest_signer()),
        Err(ManifestError::InvalidManifestField("name"))
    ));
    let registered = manifest_key().public_key();
    let (outcome, _) = sign_wrapped_for_identity(
        &manifest_signer(),
        &registered,
        TOOL_MANIFEST_SCHEMA,
        &invalid,
    )
    .unwrap();
    let signed = SignedManifest {
        manifest: invalid,
        signature: outcome.signature,
    };
    assert!(matches!(
        verify_manifest(&signed, &registered),
        Err(ManifestError::InvalidManifestField("name"))
    ));

    let mut changed = manifest.clone();
    changed.version.push('v');
    assert!(matches!(
        validate_manifest(&changed),
        Err(ManifestError::InvalidManifestField("version"))
    ));
    let mut changed = manifest.clone();
    changed.server_id.push('s');
    assert!(matches!(
        validate_manifest(&changed),
        Err(ManifestError::InvalidManifestField("server_id"))
    ));
    for description in [String::new(), "d".repeat(4097)] {
        let mut changed = manifest.clone();
        changed.description = Some(description);
        assert!(matches!(
            validate_manifest(&changed),
            Err(ManifestError::InvalidManifestField("description"))
        ));
    }
    manifest.tools[0].description.push('x');
    assert!(matches!(
        validate_manifest(&manifest),
        Err(ManifestError::InvalidManifestField("tools.description"))
    ));
    manifest.tools[0].description.clear();
    validate_manifest(&manifest).unwrap();
    manifest.tools[0].name.push('x');
    assert!(matches!(
        validate_manifest(&manifest),
        Err(ManifestError::InvalidToolName(_))
    ));
}

#[test]
fn manifest_tool_and_permission_limits_are_inclusive() {
    let mut manifest = sample_manifest();
    let template = manifest.tools[0].clone();
    manifest.tools = (0..512)
        .map(|index| ToolDefinition {
            name: format!("tool_{index}"),
            ..template.clone()
        })
        .collect();
    manifest.required_permissions = Some(RequiredPermissions {
        read_paths: Some((0..256).map(|i| format!("/read/{i}")).collect()),
        write_paths: Some(vec![format!("/{}", "x".repeat(4095))]),
        network_destinations: Some(
            (1..=256)
                .map(|port| NetworkDestination::new("example.com", port).unwrap())
                .collect(),
        ),
        environment_variables: Some(
            (0..256)
                .map(|i| EnvironmentVariableName::new(format!("VAR_{i}")).unwrap())
                .collect(),
        ),
        native_syscall_profile: NativeSyscallProfile::NativeMinimalV1,
    });
    validate_manifest(&manifest).unwrap();
    manifest.tools.push(template);
    assert!(matches!(
        validate_manifest(&manifest),
        Err(ManifestError::InvalidManifestField("tools"))
    ));
    assert!(manifest.tools.pop().is_some());
    let mut oversized = manifest.clone();
    oversized.required_permissions.as_mut().unwrap().write_paths =
        Some((0..257).map(|i| format!("/write/{i}")).collect());
    assert!(matches!(
        validate_manifest(&oversized),
        Err(ManifestError::InvalidManifestField(
            "required_permissions.write_paths"
        ))
    ));
    for field in [
        "read_paths",
        "write_paths",
        "network_destinations",
        "environment_variables",
    ] {
        let mut changed = manifest.clone();
        let permissions = changed.required_permissions.as_mut().unwrap();
        match field {
            "read_paths" => permissions
                .read_paths
                .as_mut()
                .unwrap()
                .push("/extra".into()),
            "write_paths" => permissions.write_paths.as_mut().unwrap()[0].push('x'),
            "network_destinations" => permissions
                .network_destinations
                .as_mut()
                .unwrap()
                .push(NetworkDestination::new("example.com", 257).unwrap()),
            "environment_variables" => permissions
                .environment_variables
                .as_mut()
                .unwrap()
                .push(EnvironmentVariableName::new("VAR_256").unwrap()),
            _ => unreachable!(),
        }
        assert!(
            matches!(
                validate_manifest(&changed),
                Err(ManifestError::InvalidManifestField(_))
            ),
            "{field}"
        );
    }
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
