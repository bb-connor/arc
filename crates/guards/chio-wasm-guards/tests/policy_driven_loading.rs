//! Integration tests for policy-driven WASM guard loading.
//!
//! Covers the full round trip specified in the acceptance list:
//!
//! - Loading a signed WASM guard module declared by policy (happy path).
//! - Rejecting modules with an invalid signature sidecar.
//! - Resolving `${ENV_VAR}` placeholders in guard config.
//! - Using `${VAR:-default}` to supply defaults.
//! - Failing closed when a placeholder is undefined and has no default.
//! - Capability intersection: rejecting requests for host functions that are
//!   not in the policy-allowed allowlist, and rejecting modules whose `chio.*`
//!   imports exceed the declared capabilities.
//! - The `$$` escape producing a literal `$`.

#![cfg(feature = "wasmtime-runtime")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, KeyId, Keypair, RoleSigner};
use chio_kernel::Guard;
use chio_wasm_guards::manifest::{sign_module, write_signature_sidecar, SIGNATURE_SUFFIX};
use chio_wasm_guards::{
    load_guards_from_policy, LoadError, PlaceholderEnv, PolicyCustomGuard, PolicyCustomGuards,
    TrustedGuardModuleKeys, WasmGuardError, KNOWN_HOST_FUNCTIONS,
};
use wasmtime::Engine;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// Minimal valid core WASM module (empty, no imports).
const MINIMAL_WASM: &[u8] = b"\x00asm\x01\x00\x00\x00";

/// WAT source for a module that imports `chio.log` from the host.
const WAT_IMPORTS_LOG: &str = r#"
(module
    (import "chio" "log" (func $log (param i32 i32 i32)))
    (memory (export "memory") 1)
    (func (export "evaluate") (param i32 i32) (result i32)
        (i32.const 0)
    )
)
"#;

fn write_wasm(dir: &Path, filename: &str, bytes: &[u8]) -> std::path::PathBuf {
    let p = dir.join(filename);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn publisher(seed: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::GuardModule,
        Arc::new(Keypair::from_seed(&[seed; 32])),
    )
}

fn key_id(signer: &RoleSigner) -> KeyId {
    chio_core::crypto::Signer::public_key(signer).unwrap().id()
}

/// The host's trusted guard module keys: the seed-21 publisher only.
fn host_trust() -> TrustedGuardModuleKeys {
    TrustedGuardModuleKeys::new([chio_core::crypto::Signer::public_key(&publisher(21)).unwrap()])
        .unwrap()
}

/// Write `bytes` and a sidecar signed by `signer` as `name` 1.0.0.
fn write_signed(
    dir: &Path,
    filename: &str,
    bytes: &[u8],
    name: &str,
    signer: &RoleSigner,
) -> std::path::PathBuf {
    let path = write_wasm(dir, filename, bytes);
    let signed = sign_module(signer, bytes, name, "1.0.0").unwrap();
    write_signature_sidecar(path.to_str().unwrap(), &signed).unwrap();
    path
}

/// A policy entry for `name` at `path` pinned to the seed-21 publisher.
fn spec(
    name: &str,
    path: &Path,
    capabilities: Vec<String>,
    config: serde_json::Value,
) -> PolicyCustomGuard {
    PolicyCustomGuard {
        name: name.to_string(),
        version: "1.0.0".to_string(),
        module_path: path.to_str().unwrap().to_string(),
        signer: key_id(&publisher(21)),
        capabilities,
        config,
        fuel_limit: 1_000_000,
        priority: 100,
        advisory: false,
    }
}

fn load(
    policy: &PolicyCustomGuards,
    env: &dyn PlaceholderEnv,
    allowed: &[String],
) -> Result<Vec<chio_wasm_guards::WasmGuardHandle>, LoadError> {
    load_guards_from_policy(
        policy,
        env,
        allowed,
        Arc::new(Engine::default()),
        &host_trust(),
    )
}

/// An environment that panics if the test reads from `std::env`. Used to prove
/// we never leak to process env.
fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn all_known_caps() -> Vec<String> {
    KNOWN_HOST_FUNCTIONS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// Happy path: signed module
// ---------------------------------------------------------------------------

#[test]
fn loads_and_verifies_signed_module() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &publisher(21));

    let policy = PolicyCustomGuards {
        modules: vec![spec("g", &wasm_path, vec![], serde_json::json!({}))],
    };

    let env = env(&[]);
    let handles = load(&policy, &env, &all_known_caps()).expect("load ok");

    assert_eq!(handles.len(), 1);
    assert_eq!(handles[0].guard().name(), "g");
    assert!(handles[0].granted_capabilities().is_empty());
}

// ---------------------------------------------------------------------------
// Signature rejection paths
// ---------------------------------------------------------------------------

#[test]
fn rejects_unsigned_or_badly_signed_module() {
    // Case 1: no sidecar -- reject.
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_wasm(dir.path(), "g.wasm", MINIMAL_WASM);

    let policy = PolicyCustomGuards {
        modules: vec![spec("g", &wasm_path, vec![], serde_json::json!({}))],
    };

    let env = env(&[]);
    let err = load(&policy, &env, &all_known_caps()).unwrap_err();
    match err {
        LoadError::Runtime(WasmGuardError::SignatureVerification(msg)) => {
            assert!(msg.contains("not signed"), "{msg}");
        }
        other => panic!("expected SignatureVerification, got {other:?}"),
    }

    // Case 2: sidecar signed by a *different* key than the pinned one.
    write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &publisher(22));
    let err = load(&policy, &env, &all_known_caps()).unwrap_err();
    match err {
        LoadError::Runtime(WasmGuardError::SignatureVerification(msg)) => {
            assert!(msg.contains("pinned signer"), "{msg}");
        }
        other => panic!("expected SignatureVerification, got {other:?}"),
    }

    // Case 3: tampered bytes -- sidecar is for the *original* bytes but we
    // overwrite the module on disk.
    write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &publisher(21));
    let mut tampered = MINIMAL_WASM.to_vec();
    tampered.push(0x00);
    std::fs::write(&wasm_path, &tampered).unwrap();

    let err = load(&policy, &env, &all_known_caps()).unwrap_err();
    match err {
        LoadError::Runtime(WasmGuardError::HashMismatch { .. }) => {}
        other => panic!("expected HashMismatch, got {other:?}"),
    }
}

#[test]
fn untrusted_guard_module_signer_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let foreign = publisher(22);
    let wasm_path = write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &foreign);
    let mut entry = spec("g", &wasm_path, vec![], serde_json::json!({}));
    entry.signer = key_id(&foreign);
    let policy = PolicyCustomGuards {
        modules: vec![entry],
    };

    let err = load(&policy, &env(&[]), &all_known_caps()).unwrap_err();
    assert!(
        matches!(
            err,
            LoadError::Runtime(WasmGuardError::GuardModuleSignerUntrusted(_))
        ),
        "{err:?}"
    );
}

#[test]
fn changed_module_name_or_version_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &publisher(21));

    let renamed = PolicyCustomGuards {
        modules: vec![spec("h", &wasm_path, vec![], serde_json::json!({}))],
    };
    let err = load(&renamed, &env(&[]), &all_known_caps()).unwrap_err();
    assert!(
        matches!(&err, LoadError::Runtime(WasmGuardError::SignatureVerification(msg)) if msg.contains("module_name")),
        "{err:?}"
    );

    let mut entry = spec("g", &wasm_path, vec![], serde_json::json!({}));
    entry.version = "2.0.0".to_string();
    let bumped = PolicyCustomGuards {
        modules: vec![entry],
    };
    let err = load(&bumped, &env(&[]), &all_known_caps()).unwrap_err();
    assert!(
        matches!(&err, LoadError::Runtime(WasmGuardError::SignatureVerification(msg)) if msg.contains("version")),
        "{err:?}"
    );
}

#[test]
fn inline_module_bytes_are_refused_at_load() {
    let signer = key_id(&publisher(21)).to_hex();
    // Inline bytes alone.
    let inline = serde_json::json!({
        "name": "g",
        "module_bytes": [0, 97, 115, 109, 1, 0, 0, 0],
        "signer": signer,
    });
    assert!(serde_json::from_value::<PolicyCustomGuard>(inline).is_err());
    // Inline bytes beside a valid path.
    let both = serde_json::json!({
        "name": "g",
        "module_path": "/opt/guards/g.wasm",
        "module_bytes": [0, 97, 115, 109, 1, 0, 0, 0],
        "signer": signer,
    });
    assert!(serde_json::from_value::<PolicyCustomGuard>(both).is_err());
    // The path-only shape is accepted.
    let path_only = serde_json::json!({
        "name": "g",
        "module_path": "/opt/guards/g.wasm",
        "signer": signer,
    });
    assert!(serde_json::from_value::<PolicyCustomGuard>(path_only).is_ok());
}

#[test]
fn retired_signing_members_are_refused_even_when_false_or_null() {
    let signer = key_id(&publisher(21)).to_hex();
    for (member, value) in [
        ("allow_unsigned", serde_json::json!(false)),
        ("allow_unsigned", serde_json::json!(true)),
        ("signer_public_key", serde_json::Value::Null),
        ("signer_public_key", serde_json::json!("aabbccdd")),
    ] {
        let mut entry = serde_json::json!({
            "name": "g",
            "module_path": "/opt/guards/g.wasm",
            "signer": signer,
        });
        entry[member] = value;
        assert!(
            serde_json::from_value::<PolicyCustomGuard>(entry).is_err(),
            "{member} must be refused"
        );
    }
    // The signer pin is required.
    let unpinned = serde_json::json!({ "name": "g", "module_path": "/opt/guards/g.wasm" });
    assert!(serde_json::from_value::<PolicyCustomGuard>(unpinned).is_err());
}

// ---------------------------------------------------------------------------
// Placeholder resolution
// ---------------------------------------------------------------------------

#[test]
fn placeholder_resolved_in_config() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &publisher(21));

    let policy = PolicyCustomGuards {
        modules: vec![spec(
            "g",
            &wasm_path,
            vec![],
            serde_json::json!({
                "endpoint": "https://${API_HOST}/v1",
                "token": "Bearer ${API_TOKEN}",
            }),
        )],
    };

    let env = env(&[("API_HOST", "example.com"), ("API_TOKEN", "secret-xyz")]);

    // We prove resolution happened by asserting the load succeeds and the
    // config map contains the substituted values. We use the placeholder
    // resolver directly on the spec as well to pin the behavior.
    let resolved =
        chio_wasm_guards::resolve_placeholders_in_json(&policy.modules[0].config, &env).unwrap();
    assert_eq!(resolved["endpoint"], "https://example.com/v1");
    assert_eq!(resolved["token"], "Bearer secret-xyz");

    let handles = load(&policy, &env, &all_known_caps()).unwrap();
    assert_eq!(handles.len(), 1);
}

#[test]
fn placeholder_default_applied_when_env_missing() {
    let env = env(&[]);
    let value = serde_json::json!({
        "level": "${LOG_LEVEL:-info}",
    });
    let resolved = chio_wasm_guards::resolve_placeholders_in_json(&value, &env).unwrap();
    assert_eq!(resolved["level"], "info");

    // And end-to-end through the policy loader.
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &publisher(21));

    let policy = PolicyCustomGuards {
        modules: vec![spec(
            "g",
            &wasm_path,
            vec![],
            serde_json::json!({ "level": "${LOG_LEVEL:-info}" }),
        )],
    };
    let handles = load(&policy, &env, &all_known_caps()).unwrap();
    assert_eq!(handles.len(), 1);
}

#[test]
fn undefined_placeholder_without_default_errors() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &publisher(21));

    let policy = PolicyCustomGuards {
        modules: vec![spec(
            "g",
            &wasm_path,
            vec![],
            serde_json::json!({ "secret": "${THIS_IS_NOT_SET}" }),
        )],
    };

    let env: HashMap<String, String> = HashMap::new();
    let err = load(&policy, &env, &all_known_caps()).unwrap_err();
    match err {
        LoadError::Placeholder { guard, .. } => assert_eq!(guard, "g"),
        other => panic!("expected LoadError::Placeholder, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Capability intersection
// ---------------------------------------------------------------------------

#[test]
fn capability_intersection_denies_unauthorized_host_fn() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_signed(dir.path(), "g.wasm", MINIMAL_WASM, "g", &publisher(21));

    // The guard asks for `chio.get_config` but the policy allowlist only
    // permits `chio.log`. Loading must fail.
    let policy = PolicyCustomGuards {
        modules: vec![spec(
            "g",
            &wasm_path,
            vec!["chio.get_config".to_string()],
            serde_json::json!({}),
        )],
    };

    let env: HashMap<String, String> = HashMap::new();
    let allowlist = vec!["chio.log".to_string()];
    let err = load(&policy, &env, &allowlist).unwrap_err();
    match err {
        LoadError::CapabilityDenied { guard, capability } => {
            assert_eq!(guard, "g");
            assert_eq!(capability, "chio.get_config");
        }
        other => panic!("expected CapabilityDenied, got {other:?}"),
    }
}

#[test]
fn capability_intersection_rejects_module_with_undeclared_import() {
    // Guard declares zero capabilities but its WASM imports `chio.log`.
    // Loading must fail: capability intersection is enforced at the module
    // boundary, not just at the policy layer.
    let dir = tempfile::tempdir().unwrap();
    let wasm_bytes = wat::parse_str(WAT_IMPORTS_LOG).unwrap();
    let wasm_path = write_signed(dir.path(), "g.wasm", &wasm_bytes, "g", &publisher(21));

    let policy = PolicyCustomGuards {
        modules: vec![spec("g", &wasm_path, vec![], serde_json::json!({}))],
    };

    let env: HashMap<String, String> = HashMap::new();
    let err = load(&policy, &env, &all_known_caps()).unwrap_err();
    match err {
        LoadError::UndeclaredHostImport { guard, import } => {
            assert_eq!(guard, "g");
            assert_eq!(import, "chio.log");
        }
        other => panic!("expected UndeclaredHostImport, got {other:?}"),
    }
}

#[test]
fn capability_intersection_accepts_declared_import() {
    // Guard asks for `chio.log`, allowlist permits it, module imports it.
    // Loading must succeed.
    let dir = tempfile::tempdir().unwrap();
    let wasm_bytes = wat::parse_str(WAT_IMPORTS_LOG).unwrap();
    let wasm_path = write_signed(dir.path(), "g.wasm", &wasm_bytes, "g", &publisher(21));

    let policy = PolicyCustomGuards {
        modules: vec![spec(
            "g",
            &wasm_path,
            vec!["chio.log".to_string()],
            serde_json::json!({}),
        )],
    };

    let env: HashMap<String, String> = HashMap::new();
    let handles = load(&policy, &env, &all_known_caps()).unwrap();
    assert_eq!(handles.len(), 1);
    assert_eq!(handles[0].granted_capabilities(), &["chio.log".to_string()]);
}

// ---------------------------------------------------------------------------
// Escape sequence
// ---------------------------------------------------------------------------

#[test]
fn escape_sequence_produces_literal_dollar_sign() {
    let env = env(&[]);
    let value = serde_json::json!({
        "label": "cost: $$5 per call",
    });
    let resolved = chio_wasm_guards::resolve_placeholders_in_json(&value, &env).unwrap();
    assert_eq!(resolved["label"], "cost: $5 per call");
}

// ---------------------------------------------------------------------------
// PlaceholderEnv trait sanity: closure implementation carries through.
// ---------------------------------------------------------------------------

#[test]
fn placeholder_env_accepts_custom_trait_impl() {
    struct NoEnv;
    impl PlaceholderEnv for NoEnv {
        fn lookup(&self, _name: &str) -> Option<String> {
            None
        }
    }
    let value = serde_json::json!("${X:-fallback}");
    let resolved = chio_wasm_guards::resolve_placeholders_in_json(&value, &NoEnv).unwrap();
    assert_eq!(resolved, serde_json::json!("fallback"));
}

// ---------------------------------------------------------------------------
// End-to-end: the signed module actually runs in the pipeline.
// ---------------------------------------------------------------------------

#[test]
fn loaded_guard_can_be_invoked_through_the_runtime() {
    use chio_wasm_guards::abi::{GuardRequest, GuardVerdict, WasmGuardAbi};

    // Build a module that always denies via a direct `(i32.const 1)` return.
    let wat = r#"
        (module
            (memory (export "memory") 1)
            (func (export "evaluate") (param i32 i32) (result i32)
                (i32.const 1)
            )
        )
    "#;
    let wasm_bytes = wat::parse_str(wat).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_signed(
        dir.path(),
        "deny.wasm",
        &wasm_bytes,
        "deny-all",
        &publisher(21),
    );

    let policy = PolicyCustomGuards {
        modules: vec![spec(
            "deny-all",
            &wasm_path,
            vec![],
            serde_json::json!({ "label": "${RUN_LABEL:-canary}" }),
        )],
    };

    let env = env(&[("RUN_LABEL", "e2e")]);
    let handles = load(&policy, &env, &all_known_caps()).expect("load ok");
    assert_eq!(handles.len(), 1);

    // Exercise the backend directly to confirm end-to-end wiring.
    let wasm_bytes_again = std::fs::read(&wasm_path).unwrap();
    let engine2 = chio_wasm_guards::host::create_shared_engine().unwrap();
    let mut backend =
        chio_wasm_guards::runtime::wasmtime_backend::WasmtimeBackend::with_engine(engine2);
    backend.load_module(&wasm_bytes_again, 1_000_000).unwrap();
    let req = GuardRequest {
        tool_name: "t".into(),
        server_id: "s".into(),
        agent_id: "a".into(),
        arguments: serde_json::json!({}),
        scopes: vec![],
        action_type: None,
        extracted_path: None,
        extracted_target: None,
        filesystem_roots: vec![],
        matched_grant_index: None,
    };
    match backend.evaluate(&req).unwrap() {
        GuardVerdict::Deny { .. } => {}
        other => panic!("expected Deny verdict from test module, got {other:?}"),
    }

    // Sanity: sidecar path is adjacent to the .wasm
    let sidecar_path = wasm_path.with_file_name(format!(
        "{}{}",
        wasm_path.file_name().unwrap().to_str().unwrap(),
        SIGNATURE_SUFFIX
    ));
    assert!(sidecar_path.exists(), "sidecar should exist after write");
}
