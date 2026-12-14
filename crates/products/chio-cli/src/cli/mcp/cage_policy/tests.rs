use super::*;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_security_types::EnterpriseMigrationStateStore;
use chio_test_support::prelude::*;

const TEST_SERVER: &str = "cage-policy-test";

fn manifest_signer() -> chio_core::Keypair {
    chio_core::Keypair::from_seed(&[85; 32])
}

fn policy_signer() -> chio_core::Keypair {
    chio_core::Keypair::from_seed(&[92; 32])
}

pub(super) fn receipt_signer() -> chio_core::Keypair {
    chio_core::Keypair::from_seed(&[93; 32])
}

fn migration_signer() -> chio_core::Keypair {
    chio_core::Keypair::from_seed(&[94; 32])
}

fn sign_test_manifest(manifest: &chio_manifest::ToolManifest) -> chio_manifest::SignedManifest {
    let signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(manifest_signer()));
    chio_manifest::sign_manifest(manifest, &signer).test_expect("sign fixture manifest")
}

fn signed_manifest(
    profile: chio_manifest::NativeSyscallProfile,
) -> (chio_manifest::SignedManifest, chio_core::Keypair) {
    let keypair = manifest_signer();
    let manifest = chio_manifest::ToolManifest {
        schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: TEST_SERVER.to_string(),
        name: "Cage policy test".to_string(),
        description: None,
        version: "1".to_string(),
        tools: vec![chio_manifest::ToolDefinition {
            name: "echo".to_string(),
            description: "Echo".to_string(),
            input_schema: serde_json::json!({"type": "object"}),
            output_schema: None,
            pricing: None,
            annotations: chio_manifest::ToolAnnotations {
                read_only: true,
                destructive: false,
                idempotent: true,
                requires_approval: false,
            },
            latency_hint: Some(chio_manifest::LatencyHint::Fast),
            flow: None,
        }],
        server_tools: Vec::new(),
        required_permissions: Some(chio_manifest::RequiredPermissions {
            read_paths: None,
            write_paths: None,
            network_destinations: None,
            environment_variables: None,
            native_syscall_profile: profile,
        }),
        signer: keypair.public_key().id(),
    };
    let signed = sign_test_manifest(&manifest);
    (signed, keypair)
}

pub(super) fn policy(
    manifest_profile: chio_manifest::NativeSyscallProfile,
    ceiling_profile: chio_manifest::NativeSyscallProfile,
) -> McpCageLaunchPolicy {
    let (signed_manifest, keypair) = signed_manifest(manifest_profile);
    let deployment_id = chio_security_types::ports::RecordId::new("production.test")
        .test_expect("cage migration deployment id");
    let tool_server_id = chio_security_types::ports::RecordId::new("cage-policy-test")
        .test_expect("cage migration tool server id");
    let migration_key = chio_security_types::EnterpriseMigrationKey {
        deployment_id: deployment_id.clone(),
        scope_kind: chio_security_types::EnterpriseMigrationScopeKind::ToolServer,
        scope_id: tool_server_id,
        control: chio_security_types::EnterpriseMigrationControl::CageEnforcement,
    };
    McpCageLaunchPolicy {
        schema: MCP_CAGE_LAUNCH_POLICY_SCHEMA.to_string(),
        signed_manifest,
        registered_public_key: keypair.public_key(),
        operator_ceilings: CageOperatorCeilings {
            read_paths: BTreeSet::new(),
            write_paths: BTreeSet::new(),
            network_destinations: BTreeSet::new(),
            environment_variables: BTreeSet::new(),
            native_syscall_profiles: [ceiling_profile].into_iter().collect(),
            forbidden_paths: BTreeSet::new(),
        },
        runtime: CageRuntimePolicy {
            cage_init_path: PathBuf::from("/operator/chio-cage-init"),
            cage_init_binding_digest: "1".repeat(64),
            target_path: PathBuf::from("/operator/mcp-server"),
            target_binding_digest: "2".repeat(64),
            working_directory: PathBuf::from("/operator/workdir"),
            runtime_files: BTreeSet::new(),
            target_argv: vec!["/operator/mcp-server".to_string()],
            execution_identity: chio_cage::ExecutionIdentity::new(10001, 10001, Vec::new())
                .test_expect("valid execution identity"),
        },
        limits: CageLimitPolicy {
            max_artifact_bytes: 1024 * 1024,
            launch_timeout_ms: 10_000,
            nofile_soft: 192,
            nofile_hard: 192,
        },
        receipt: CageReceiptRuntimePolicy {
            database_path: PathBuf::from("/operator/cage-receipts.sqlite3"),
            rollback_anchor_root: None,
            signer_seed_path: PathBuf::from("/operator/cage-receipt-seed"),
            trusted_signer_public_key: receipt_signer().public_key().to_text(),
            capability_id: "cage-launch-capability".to_string(),
            tenant_id: Some("tenant-test".to_string()),
        },
        enterprise_migration: CageMigrationPolicy {
            state_database_path: PathBuf::from("/operator/enterprise-migration.sqlite3"),
            deployment_id,
            trusted_transition_signers: vec![migration_signer().public_key()],
            head: chio_security_types::EnterpriseMigrationHead {
                key: migration_key,
                transition_digest: chio_security_types::ports::Digest32::new([0x77; 32]),
            },
        },
        broker: None,
    }
}

pub(super) fn signed_policy(
    policy: McpCageLaunchPolicy,
    signer: &chio_core::Keypair,
) -> serde_json::Value {
    let operator = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(signer.clone()));
    let bytes = wire::seal_fixture_unchecked(&policy, &operator, &signer.public_key())
        .test_expect("sign cage launch policy");
    crate::input::canonical_ijson(&bytes).test_expect("decode canonical cage policy fixture")
}

fn test_launch_contract() -> chio_security_types::CageLaunchContractDigests {
    chio_security_types::CageLaunchContractDigests {
        policy_schema_digest: chio_security_types::ports::Digest32::new([0x80; 32]),
        policy_signer_digest: chio_security_types::ports::Digest32::new([0x81; 32]),
        signed_manifest_digest: chio_security_types::ports::Digest32::new([0x82; 32]),
        registered_public_key_digest: chio_security_types::ports::Digest32::new([0x83; 32]),
        operator_ceilings_digest: chio_security_types::ports::Digest32::new([0x84; 32]),
        runtime_digest: chio_security_types::ports::Digest32::new([0x85; 32]),
        limits_digest: chio_security_types::ports::Digest32::new([0x86; 32]),
        receipt_digest: chio_security_types::ports::Digest32::new([0x87; 32]),
        broker_binding_digest: chio_security_types::ports::Digest32::new([0x88; 32]),
        migration_ledger_digest: chio_security_types::ports::Digest32::new([0x89; 32]),
    }
}

fn durable_migration_policy(directory: &Path) -> (CageMigrationPolicy, chio_core::Keypair) {
    durable_migration_policy_with_evidence(directory, 0x31)
}

fn durable_migration_policy_with_evidence(
    directory: &Path,
    evidence: u8,
) -> (CageMigrationPolicy, chio_core::Keypair) {
    let trusted_directory = directory
        .canonicalize()
        .test_expect("canonical cage migration directory");
    let state_database_path = trusted_directory.join("enterprise-migration.sqlite3");
    let signer = migration_signer();
    let pin = migration_signer().public_key();
    let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::OperatorConfig, pin.clone())])
        .test_expect("enroll migration operator");
    let deployment_id = chio_security_types::ports::RecordId::new("production.test")
        .test_expect("cage migration deployment id");
    let tool_server_id = chio_security_types::ports::RecordId::new("cage-policy-test")
        .test_expect("cage migration tool server id");
    let key = chio_security_types::EnterpriseMigrationKey {
        deployment_id: deployment_id.clone(),
        scope_kind: chio_security_types::EnterpriseMigrationScopeKind::ToolServer,
        scope_id: tool_server_id.clone(),
        control: chio_security_types::EnterpriseMigrationControl::CageEnforcement,
    };
    let open_policy = chio_store_sqlite::SqliteEnterpriseMigrationOpenPolicy::new(
        vec![pin.clone()],
        Vec::new(),
        &enrolled,
    )
    .test_expect("cage migration open policy");
    let store = chio_store_sqlite::SqliteEnterpriseMigrationStateStore::open(
        &state_database_path,
        open_policy.clone(),
    )
    .test_expect("open cage migration ledger");
    let body = chio_security_types::EnterpriseMigrationTransitionBody::enforced(
        key.clone(),
        chio_security_types::cage_migration_posture_digest(
            &deployment_id,
            &tool_server_id,
            &test_launch_contract(),
        )
        .test_expect("cage migration posture"),
        chio_security_types::ports::Digest32::new([evidence; 32]),
        chio_security_types::ports::Digest32::new([0x32; 32]),
        chio_security_types::ports::Digest32::new([0x33; 32]),
        1,
        pin.to_text(),
    )
    .test_expect("cage migration registration body");
    let operator = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(signer.clone()));
    let registration =
        chio_store_sqlite::sign_enterprise_migration_transition(body, &operator, &open_policy)
            .test_expect("sign cage migration registration");
    let _ = store
        .register(&registration)
        .test_expect("register cage migration ledger");
    let state = store
        .load(&key)
        .test_expect("load cage migration registration")
        .test_expect("cage migration registration exists");
    (
        CageMigrationPolicy {
            state_database_path,
            deployment_id,
            trusted_transition_signers: vec![pin],
            head: state.head(),
        },
        signer,
    )
}

#[test]
fn cage_policy_requires_canonical_deny_unknown_json() {
    let body = policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    );
    let signer = policy_signer();
    let signed = signed_policy(body, &signer);
    let canonical = chio_core::canonical_json_bytes(&signed).test_unwrap();
    decode_cage_policy(Path::new("policy.json"), &canonical, &signer.public_key()).test_unwrap();

    let mut noncanonical = canonical.clone();
    noncanonical.push(b'\n');
    assert!(decode_cage_policy(
        Path::new("policy.json"),
        &noncanonical,
        &signer.public_key(),
    )
    .test_unwrap_err()
    .to_string()
    .contains("canonical JSON"));

    let mut value = signed;
    value["unknown"] = serde_json::json!(true);
    let unknown = chio_core::canonical_json_bytes(&value).test_unwrap();
    assert!(decode_cage_policy(Path::new("policy.json"), &unknown, &signer.public_key(),).is_err());
    assert!(decode_cage_policy(
        Path::new("policy.json"),
        &canonical,
        &receipt_signer().public_key(),
    )
    .is_err());

    let mut forged_body = serde_json::to_value(policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    ))
    .test_unwrap();
    forged_body["runtime"]["execution_identity"]["uid"] = serde_json::json!(0);
    let forged_body: McpCageLaunchPolicy = serde_json::from_value(forged_body).test_unwrap();
    let forged = signed_policy(forged_body, &signer);
    let forged = chio_core::canonical_json_bytes(&forged).test_unwrap();
    assert!(
        decode_cage_policy(Path::new("policy.json"), &forged, &signer.public_key(),)
            .test_unwrap_err()
            .to_string()
            .contains("execution identity")
    );
}

fn minimal_policy() -> McpCageLaunchPolicy {
    policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    )
}

impl SignedCagePolicyLaunchFactory {
    pub(crate) fn signed_route_fixture(
        launch_timeout_ms: u64,
    ) -> (
        chio_manifest::ToolManifest,
        Vec<String>,
        chio_core::PublicKey,
        Vec<u8>,
    ) {
        let mut policy = minimal_policy();
        policy.limits.launch_timeout_ms = launch_timeout_ms;
        let operator = policy_signer();
        let pin = operator.public_key();
        let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(operator));
        let bytes = wire::seal(&policy, &signer, &pin).test_expect("sign route policy");
        (
            policy.signed_manifest.manifest,
            policy.runtime.target_argv,
            pin,
            bytes,
        )
    }
}

fn decode_fixture(value: &serde_json::Value) -> Result<McpCageLaunchPolicy, CliError> {
    let bytes = chio_core::canonical_json_bytes(value).test_unwrap();
    decode_cage_policy(
        Path::new("policy.json"),
        &bytes,
        &policy_signer().public_key(),
    )
}

fn valid_envelope() -> serde_json::Value {
    let value = signed_policy(minimal_policy(), &policy_signer());
    decode_fixture(&value).test_expect("accept the unmodified policy");
    value
}

#[test]
fn cage_policy_trust_root_flag_accepts_only_pk1_text() {
    let key = policy_signer().public_key();
    let text = key.to_text();
    let parsed = parse_cage_policy_trust_root(&text).test_unwrap();
    assert_eq!(parsed.as_bytes(), key.as_bytes());
    for bad in [
        IDENTITY_POINT_HEX.to_string(),
        key.id().to_hex(),
        hex::encode(key.as_bytes()),
        format!(" {text}"),
        format!("{text}="),
        text.replacen("pk1.", "pk0.", 1),
    ] {
        assert!(parse_cage_policy_trust_root(&bad).is_err());
    }
}

#[test]
fn cage_policy_digest_excludes_the_policy_signature() {
    let body = minimal_policy();
    let signer = policy_signer();
    let first = signed_policy(body.clone(), &signer);
    let second = signed_policy(body.clone(), &signer);
    let mut preimage = b"chio.mcp.cage-launch-policy.body-digest.v1\0".to_vec();
    preimage.extend(chio_core::canonical_json_bytes(&first["body"]).test_unwrap());
    let expected = chio_core::sha256_hex(&preimage);
    for envelope in [&first, &second] {
        let verified = decode_fixture(envelope).test_unwrap();
        assert_eq!(wire::body_digest(&verified).test_unwrap(), expected);
    }

    let mut changed = body;
    changed.runtime.target_argv.push("--verbose".to_string());
    let mut replacement = signed_policy(changed, &signer);
    let verified = decode_fixture(&replacement).test_unwrap();
    assert_ne!(wire::body_digest(&verified).test_unwrap(), expected);
    replacement["signature"] = first["signature"].clone();
    assert!(decode_fixture(&replacement).is_err());
}

#[test]
fn cage_launch_contract_digest_is_unchanged_when_the_manifest_is_resigned() {
    let mut body = minimal_policy();
    let operator = policy_signer().public_key();
    let first = cage_launch_contract_digests(&body, &operator).test_unwrap();
    body.signed_manifest = sign_test_manifest(&body.signed_manifest.manifest);
    chio_manifest::verify_manifest(&body.signed_manifest, &manifest_signer().public_key())
        .test_unwrap();
    assert_eq!(
        cage_launch_contract_digests(&body, &operator).test_unwrap(),
        first
    );
    body.signed_manifest.manifest.version = "2".to_string();
    body.signed_manifest = sign_test_manifest(&body.signed_manifest.manifest);
    let changed = cage_launch_contract_digests(&body, &operator).test_unwrap();
    assert_ne!(changed.signed_manifest_digest, first.signed_manifest_digest);
}

#[test]
fn cage_policy_with_a_public_key_in_the_body_is_refused() {
    let mut envelope = valid_envelope();
    assert!(envelope["body"].get("registered_public_key").is_none());
    assert!(envelope["body"].get("signed_manifest").is_none());
    envelope["body"]["registered_public_key"] = manifest_signer().public_key().to_text().into();
    let error = decode_fixture(&envelope).test_unwrap_err();
    assert!(error
        .to_string()
        .contains("invalid cage launch policy envelope"));
}

#[test]
fn cage_policy_keys_table_must_supply_each_named_key() {
    let envelope = valid_envelope();
    let table = envelope["keys"].as_object().test_unwrap();
    assert_eq!(table.len(), 3);
    assert!(!table.contains_key(&policy_signer().public_key().id().to_hex()));
    for key in [manifest_signer(), receipt_signer(), migration_signer()] {
        let key = key.public_key();
        let id = key.id().to_hex();
        assert_eq!(
            table.get(&id),
            Some(&serde_json::Value::String(key.to_text()))
        );
        let mut missing = envelope.clone();
        missing["keys"]
            .as_object_mut()
            .test_unwrap()
            .remove(&id)
            .test_unwrap();
        assert!(decode_fixture(&missing).is_err());
    }
}

#[test]
fn cage_policy_keys_table_with_a_key_not_named_in_the_body_is_refused() {
    let envelope = valid_envelope();
    for extra in [policy_signer(), chio_core::Keypair::from_seed(&[96; 32])] {
        let key = extra.public_key();
        let mut extended = envelope.clone();
        extended["keys"][key.id().to_hex()] = key.to_text().into();
        assert!(decode_fixture(&extended).is_err());
    }
}

#[test]
fn cage_policy_keys_table_with_a_mislabelled_key_is_refused() {
    let mut envelope = valid_envelope();
    let id = receipt_signer().public_key().id().to_hex();
    let other = chio_core::Keypair::from_seed(&[96; 32]).public_key();
    envelope["keys"][id] = other.to_text().into();
    assert!(decode_fixture(&envelope).is_err());
}

#[test]
fn cage_policy_manifest_signed_by_a_key_other_than_manifest_signer_is_refused() {
    let mut envelope = valid_envelope();
    let other = chio_core::Keypair::from_seed(&[86; 32]);
    let pin = other.public_key();
    let signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(other));
    // A different Manifest key signs the very same declared body.
    let manifest = &envelope["body"]["manifest"];
    let (foreign, _) = chio_core::sign_wrapped_for_identity(
        &signer,
        &pin,
        chio_manifest::TOOL_MANIFEST_SCHEMA,
        manifest,
    )
    .test_unwrap();
    chio_core::verify_wrapped(
        &pin,
        chio_manifest::TOOL_MANIFEST_SCHEMA,
        manifest,
        &foreign.signature,
    )
    .test_unwrap();
    envelope["manifest_signature"] = foreign.signature.to_text().into();
    let error = decode_fixture(&envelope).test_unwrap_err();
    assert!(error.to_string().contains("manifest verification failed"));
}

#[test]
fn cage_policy_signed_by_the_manifest_or_receipt_key_is_refused() {
    let policy = minimal_policy();
    let operator = policy_signer();
    let authorized = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(operator.clone()));
    wire::seal(&policy, &authorized, &operator.public_key()).test_expect("dedicated policy signer");
    for (role, key) in [
        (AuthorityRole::Manifest, manifest_signer()),
        (AuthorityRole::Receipt, receipt_signer()),
    ] {
        let pin = key.public_key();
        let signer = RoleSigner::new(role, Arc::new(key));
        assert!(wire::seal(&policy, &signer, &pin).is_err());
        let wrong_role = RoleSigner::new(role, Arc::new(operator.clone()));
        assert!(wire::seal(&policy, &wrong_role, &operator.public_key()).is_err());
    }
}

#[test]
fn cage_policy_with_unsorted_transition_signers_is_refused() {
    let mut policy = minimal_policy();
    let operator = policy_signer();
    let pin = operator.public_key();
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(operator));
    let roots = &mut policy.enterprise_migration.trusted_transition_signers;
    roots.push(chio_core::Keypair::from_seed(&[95; 32]).public_key());
    roots.sort_by_key(chio_core::PublicKey::id);
    let valid = wire::seal(&policy, &signer, &pin).test_unwrap();
    decode_cage_policy(Path::new("policy.json"), &valid, &pin).test_unwrap();
    policy
        .enterprise_migration
        .trusted_transition_signers
        .reverse();
    assert!(wire::seal(&policy, &signer, &pin).is_err());
}

#[test]
fn live_registry_rejects_replayed_policy_manifest_before_compilation() {
    let mut policy = policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    );
    let original = policy.signed_manifest.clone();
    let mut registry = chio_manifest::VerifiedManifestRegistry::default();
    registry
        .register_public_only(
            original,
            TEST_SERVER,
            &manifest_signer().public_key(),
            chio_manifest::RuntimeToolTopology::local(),
        )
        .test_expect("register live manifest");
    let registry = Arc::new(registry);
    policy.signed_manifest = sign_test_manifest(&policy.signed_manifest.manifest);
    resolve_launch_manifest_registry(
        &policy,
        chio_manifest::RuntimeToolTopology::local(),
        Some(Arc::clone(&registry)),
        "test launch",
    )
    .test_expect("admit a fresh signature over the unchanged manifest");

    policy
        .signed_manifest
        .manifest
        .required_permissions
        .as_mut()
        .test_expect("test manifest permissions")
        .read_paths = Some(vec!["/operator/broader".to_string()]);
    policy.signed_manifest = sign_test_manifest(&policy.signed_manifest.manifest);

    let error = resolve_launch_manifest_registry(
        &policy,
        chio_manifest::RuntimeToolTopology::local(),
        Some(registry),
        "test launch",
    )
    .test_unwrap_err();
    assert!(error.to_string().contains("manifest body or signer"));
}

#[test]
fn migration_posture_changes_with_every_authority_component() {
    let signer = policy_signer();
    let mut first = policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    );
    let first_contract = cage_launch_contract_digests(&first, &signer.public_key())
        .test_expect("first launch contract");
    first.runtime.execution_identity = chio_cage::ExecutionIdentity::new(10003, 10001, Vec::new())
        .test_expect("changed execution identity");
    let changed_contract = cage_launch_contract_digests(&first, &signer.public_key())
        .test_expect("changed launch contract");
    assert_ne!(
        first_contract.runtime_digest,
        changed_contract.runtime_digest
    );

    let deployment_id =
        chio_security_types::ports::RecordId::new("production.test").test_expect("deployment id");
    let tool_server_id =
        chio_security_types::ports::RecordId::new("cage-policy-test").test_expect("tool server id");
    let first_posture = chio_security_types::cage_migration_posture_digest(
        &deployment_id,
        &tool_server_id,
        &first_contract,
    )
    .test_expect("first posture");
    let changed_posture = chio_security_types::cage_migration_posture_digest(
        &deployment_id,
        &tool_server_id,
        &changed_contract,
    )
    .test_expect("changed posture");
    assert_ne!(first_posture, changed_posture);
}

const IDENTITY_POINT_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000";

#[test]
fn an_identity_point_trust_root_cannot_authenticate_a_forged_policy() {
    let directory = tempfile::tempdir().test_expect("forged policy directory");
    let path = directory.path().join("cage-policy.json");
    // Refuse the legacy root at the flag parser, independently of envelope decoding.
    assert!(parse_cage_policy_trust_root(IDENTITY_POINT_HEX).is_err());
    let forged = serde_json::json!({
        "body": policy(
            chio_manifest::NativeSyscallProfile::NativeMinimalV1,
            chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        ),
        "signer_public_key": IDENTITY_POINT_HEX,
        "signature": format!("{IDENTITY_POINT_HEX}{}", "0".repeat(64)),
    });
    std::fs::write(
        &path,
        chio_core::canonical_json_bytes(&forged).test_expect("canonical forged policy"),
    )
    .test_expect("write forged policy");
    assert!(SignedCagePolicyLaunchFactory::new(path, IDENTITY_POINT_HEX.to_string()).is_err());
}

#[test]
fn launch_factory_pins_verified_policy_bytes_at_construction() {
    let directory = tempfile::tempdir().test_expect("launch factory directory");
    let path = directory.path().join("cage-policy.json");
    let signer = policy_signer();
    let signed = signed_policy(
        policy(
            chio_manifest::NativeSyscallProfile::NativeMinimalV1,
            chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        ),
        &signer,
    );
    std::fs::write(
        &path,
        chio_core::canonical_json_bytes(&signed).test_expect("canonical signed policy"),
    )
    .test_expect("write signed cage policy");
    let factory = SignedCagePolicyLaunchFactory::new(path.clone(), signer.public_key().to_text())
        .test_expect("pin signed cage policy");
    let pinned =
        chio_mcp_adapter::transport::NativeMcpLaunchFactory::authorization_contract_digest(
            &factory,
        )
        .test_expect("pinned launch authorization");

    let resigned = signed_policy(minimal_policy(), &signer);
    std::fs::write(
        &path,
        chio_core::canonical_json_bytes(&resigned).test_unwrap(),
    )
    .test_unwrap();
    let refreshed = SignedCagePolicyLaunchFactory::new(path.clone(), signer.public_key().to_text())
        .test_expect("pin re-signed policy");
    assert_eq!(
        pinned,
        chio_mcp_adapter::transport::NativeMcpLaunchFactory::authorization_contract_digest(
            &refreshed
        )
        .test_expect("re-signed launch authorization"),
    );

    std::fs::write(&path, b"substituted").test_expect("replace policy path");
    let after_replacement =
        chio_mcp_adapter::transport::NativeMcpLaunchFactory::authorization_contract_digest(
            &factory,
        )
        .test_expect("retained pinned launch authorization");
    assert_eq!(pinned, after_replacement);
}

#[test]
fn cage_migration_binding_fails_closed_when_the_ledger_is_replaced() {
    let directory = tempfile::tempdir().test_expect("cage migration test directory");
    let (policy, _signer) = durable_migration_policy(directory.path());
    let enforcer =
        load_cage_migration_enforcer(&policy, "cage-policy-test", &test_launch_contract())
            .test_expect("load enforced cage migration binding");
    enforcer
        .revalidate()
        .test_expect("revalidate unchanged cage migration binding");

    let replacement = tempfile::tempdir().test_expect("replacement ledger directory");
    let (replacement_policy, _) = durable_migration_policy_with_evidence(replacement.path(), 0x41);
    std::fs::remove_file(&policy.state_database_path).test_expect("remove pinned ledger");
    std::fs::copy(
        &replacement_policy.state_database_path,
        &policy.state_database_path,
    )
    .test_expect("install a different valid ledger");
    assert!(enforcer.revalidate().is_err());

    let error = load_cage_migration_enforcer(&policy, "cage-policy-test", &test_launch_contract())
        .err()
        .test_expect("a replaced ledger cannot satisfy the pinned registration head");
    assert_eq!(
        error.to_string(),
        CliError::cli_other_error(
            "cage migration ledger denied: enterprise migration state schema or transition ledger failed integrity validation"
        )
        .to_string()
    );
}

#[test]
fn cage_migration_binding_refuses_a_different_launch_posture() {
    let directory = tempfile::tempdir().test_expect("cage migration test directory");
    let (policy, _signer) = durable_migration_policy(directory.path());
    let mut changed_contract = test_launch_contract();
    changed_contract.limits_digest = chio_security_types::ports::Digest32::new([0x99; 32]);
    let error = load_cage_migration_enforcer(&policy, "cage-policy-test", &changed_contract)
        .err()
        .test_expect("a different launch contract cannot bind the registered posture");
    assert_eq!(
        error.to_string(),
        CliError::cli_other_error(
            "cage migration runtime binding denied: enterprise migration posture differs from the registered posture"
        )
        .to_string()
    );
}

#[test]
fn independent_operator_ceiling_rejection_precedes_runtime_launch() {
    let error = compose_cage_required_launch(
        policy(
            chio_manifest::NativeSyscallProfile::NativeStandardV1,
            chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        ),
        &"a".repeat(64),
        "/operator/mcp-server",
        &[],
        &test_launch_contract(),
        None,
    )
    .test_unwrap_err();
    assert!(error.to_string().contains("operator ceilings"));
}

#[test]
fn retired_launch_policy_schema_id_is_refused() {
    let mut retired = policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    );
    retired.schema = "chio.mcp.cage-launch-policy.v2".to_string();
    let error = compose_cage_required_launch(
        retired,
        &"a".repeat(64),
        "/operator/mcp-server",
        &[],
        &test_launch_contract(),
        None,
    )
    .test_unwrap_err();
    assert_eq!(
        error.to_string(),
        CliError::cli_other_error("unsupported MCP cage launch policy schema").to_string()
    );
}

#[test]
fn operator_runtime_file_cannot_widen_verified_manifest_authority() {
    let mut policy = policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    );
    policy
        .runtime
        .runtime_files
        .insert(PathBuf::from("/operator/arbitrary-secret"));

    let error = compose_cage_required_launch(
        policy,
        &"a".repeat(64),
        "/operator/mcp-server",
        &[],
        &test_launch_contract(),
        None,
    )
    .test_unwrap_err();
    assert!(error
        .to_string()
        .contains("exact read paths in the verified manifest"));
}

#[test]
fn brokered_profile_without_authenticated_broker_binding_is_rejected() {
    let error = compose_cage_required_launch(
        policy(
            chio_manifest::NativeSyscallProfile::BrokeredNativeV1,
            chio_manifest::NativeSyscallProfile::BrokeredNativeV1,
        ),
        &"a".repeat(64),
        "/operator/mcp-server",
        &[],
        &test_launch_contract(),
        None,
    )
    .test_unwrap_err();
    assert!(error.to_string().contains("authenticated broker FD"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn provisioned_broker_socket_authenticates_live_peer() {
    let directory = tempfile::tempdir().test_expect("broker directory");
    let socket_path = directory.path().join("broker.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket_path).test_expect("broker listener");
    let peer = chio_cage::BrokerPeerIdentity::current_process().test_expect("broker peer");
    let binding = ProvisionedBrokerBinding {
        socket_path,
        authentication_digest: "ab".repeat(32),
        expected_peer_identity: peer,
    };
    binding.validate().test_expect("reviewed binding");
    let retained = retain_policy_broker(binding.policy_binding()).test_expect("live broker");
    assert_eq!(
        retained.authentication_digest(),
        binding.authentication_digest
    );
    drop(retained);
    let mut wrong = binding.clone();
    wrong.expected_peer_identity.pid += 1;
    assert!(retain_policy_broker(wrong.policy_binding()).is_err());
    drop(listener);
    assert!(retain_policy_broker(binding.policy_binding()).is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn prepared_broker_retains_the_original_socket_without_reconnecting() {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    let directory = tempfile::tempdir().test_expect("prepared broker directory");
    let path = directory.path().join("prepared.sock");
    let listener = UnixListener::bind(&path).test_expect("prepared listener");
    let stream = UnixStream::connect(&path).test_expect("prepared connection");
    let (_accepted, _) = listener.accept().test_expect("prepared accept");
    let original = std::fs::File::from(OwnedFd::from(
        stream
            .try_clone()
            .test_expect("original descriptor witness"),
    ));
    let identity = original.metadata().test_expect("original identity");
    let binding = ProvisionedBrokerBinding {
        socket_path: path,
        authentication_digest: "cd".repeat(32),
        expected_peer_identity: chio_cage::BrokerPeerIdentity::current_process()
            .test_expect("prepared broker peer"),
    };
    // Closing the listener prevents a new connection. The authenticated
    // prepared channel is still live and must be the retained channel.
    drop(listener);
    let retained = retain_prepared_policy_broker(binding.policy_binding(), stream)
        .test_expect("retain original prepared channel");
    assert_eq!(retained.identity().device(), identity.dev());
    assert_eq!(retained.identity().inode(), identity.ino());
    assert_eq!(
        retained.authentication_digest(),
        binding.authentication_digest
    );
    assert_eq!(retained.peer_identity(), binding.expected_peer_identity);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn prepared_broker_rejects_another_endpoint_peer_or_binding() {
    use std::os::unix::net::{UnixListener, UnixStream};

    let directory = tempfile::tempdir().test_expect("prepared broker directory");
    let path = directory.path().join("prepared.sock");
    let other_path = directory.path().join("other.sock");
    let _listener = UnixListener::bind(&path).test_expect("prepared listener");
    let _other = UnixListener::bind(&other_path).test_expect("other listener");
    let binding = ProvisionedBrokerBinding {
        socket_path: path.clone(),
        authentication_digest: "cd".repeat(32),
        expected_peer_identity: chio_cage::BrokerPeerIdentity::current_process()
            .test_expect("prepared broker peer"),
    };
    // Both listeners have identical kernel peer credentials. The signed
    // endpoint binding must still reject a different connected socket.
    assert!(retain_prepared_policy_broker(
        binding.policy_binding(),
        UnixStream::connect(&other_path).test_expect("other connection"),
    )
    .is_err());
    let mut wrong_peer = binding.policy_binding();
    wrong_peer.expected_peer_identity.pid += 1;
    assert!(retain_prepared_policy_broker(
        wrong_peer,
        UnixStream::connect(&path).test_expect("wrong peer connection"),
    )
    .is_err());
    let mut ambiguous = binding.policy_binding();
    ambiguous.inherited_fd = Some(3);
    assert!(retain_prepared_policy_broker(
        ambiguous,
        UnixStream::connect(&path).test_expect("ambiguous connection"),
    )
    .is_err());
    let mut invalid_digest = binding.policy_binding();
    invalid_digest.authentication_digest = "invalid".to_string();
    assert!(retain_prepared_policy_broker(
        invalid_digest,
        UnixStream::connect(&path).test_expect("invalid digest connection"),
    )
    .is_err());
}

#[test]
fn unprotected_wrapper_uses_signed_registry_flow_requirement() {
    let mut policy = policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    );
    let keypair = manifest_signer();
    policy.signed_manifest.manifest.tools[0].flow =
        Some(chio_manifest::ToolFlowDeclaration::public_egress());
    policy.signed_manifest = sign_test_manifest(&policy.signed_manifest.manifest);

    let mut registry = chio_manifest::VerifiedManifestRegistry::default();
    registry
        .register_public_only(
            policy.signed_manifest,
            TEST_SERVER,
            &keypair.public_key(),
            chio_manifest::RuntimeToolTopology::local(),
        )
        .test_unwrap();
    assert!(registry.authorize_cage_manifest("cage-policy-test").is_ok());

    assert!(registry.requires_flow_runtime());
    let error =
        super::super::wrap::require_unprotected_wrap_compatible(&registry).test_unwrap_err();
    assert!(error
        .to_string()
        .contains("rejects flow-required manifests"));

    let (signed_manifest, registered_key) =
        signed_manifest(chio_manifest::NativeSyscallProfile::NativeMinimalV1);
    let mut flow_free_registry = chio_manifest::VerifiedManifestRegistry::default();
    flow_free_registry
        .register_public_only(
            signed_manifest,
            TEST_SERVER,
            &registered_key.public_key(),
            chio_manifest::RuntimeToolTopology::local(),
        )
        .test_expect("register flow-free signed manifest");
    assert!(!flow_free_registry.requires_flow_runtime());
    super::super::wrap::require_unprotected_wrap_compatible(&flow_free_registry)
        .test_expect("flow-free registry remains wrapper compatible");
}

#[test]
fn staged_migration_policy_shapes_are_refused() {
    let body = policy(
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        chio_manifest::NativeSyscallProfile::NativeMinimalV1,
    );
    let current = serde_json::to_value(&body).test_unwrap();
    for (field, value) in [
        ("stage", serde_json::json!("enforced")),
        (
            "minimum_head",
            current["enterprise_migration"]["head"].clone(),
        ),
    ] {
        let mut staged = current.clone();
        staged["enterprise_migration"][field] = value;
        let error = serde_json::from_value::<McpCageLaunchPolicy>(staged)
            .err()
            .test_expect("a staged migration policy shape decoded");
        assert!(
            error
                .to_string()
                .starts_with(&format!("unknown field `{field}`")),
            "{field}: {error}"
        );
    }
    let mut generation_bound = current;
    generation_bound["enterprise_migration"]["head"]["minimum_generation"] = serde_json::json!(2);
    let error = serde_json::from_value::<McpCageLaunchPolicy>(generation_bound)
        .err()
        .test_expect("a generation-bounded head decoded");
    assert!(
        error
            .to_string()
            .starts_with("unknown field `minimum_generation`"),
        "{error}"
    );
}
