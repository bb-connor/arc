use chio_api_protect::{ProtectConfig, ProtectError, ProtectProxy, ProtectRoleCustody};
use chio_core_types::crypto::Keypair;
use chio_http_core::HttpMethod;
use chio_openapi::PolicyDecision;
use std::{
    error::Error,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

type TestResult = Result<(), Box<dyn Error>>;

fn spec(lines: &str) -> String {
    format!("openapi: 3.1.0\ninfo:\n  title: Protected extensions\n  version: 1.0.0\npaths:\n  /data:\n    get:\n      operationId: readData\n{lines}      responses:\n        '200':\n          description: ok\n")
}

#[test]
fn f069_actual_route_policy_requires_sensitive_restricted_approval() -> TestResult {
    for sensitivity in ["sensitive", "restricted"] {
        let routes = ProtectProxy::routes_from_spec(&spec(&format!(
            "      x-chio-sensitivity: {sensitivity}\n      x-chio-approval-required: false\n      x-chio-side-effects: false\n"
        )))?;
        let route = routes.first().ok_or("missing actual route")?;
        assert_eq!(route.method, HttpMethod::Get);
        assert_eq!(route.policy, PolicyDecision::DenyByDefault);
    }
    Ok(())
}

#[test]
fn f069_actual_route_loader_refuses_invalid_authority_extensions() {
    for lines in [
        "      x-chio-approval-required: 'true'\n",
        "      x-chio-sensitivity: Restricted\n",
        "      x-chio-budget-limit: 5000\n",
        "      x-chio-private-unknown-marker: private-value-marker\n",
    ] {
        assert!(matches!(
            ProtectProxy::routes_from_spec(&spec(lines)),
            Err(ProtectError::SpecParse(_))
        ));
    }
}

/// Write one private seed per sidecar role and return the custody enrolling them.
fn role_custody(dir: &std::path::Path) -> Result<ProtectRoleCustody, Box<dyn Error>> {
    use std::io::Write as _;
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut keys = Vec::new();
    for (role, seed) in [
        ("receipt", 0x71u8),
        ("dispatch", 0x72),
        ("capability", 0x73),
    ] {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let hex: String = std::iter::repeat_n(format!("{seed:02x}"), 32).collect();
        options
            .open(dir.join(format!("{role}.seed")))?
            .write_all(format!("chio-seed.v1 {role} {hex}\n").as_bytes())?;
        keys.push(Keypair::from_seed(&[seed; 32]).public_key());
    }
    let [receipt, dispatch, capability]: [_; 3] = keys.try_into().map_err(|_| "three role keys")?;
    Ok(ProtectRoleCustody {
        receipt_seed_file: dir.join("receipt.seed"),
        dispatch_seed_file: dir.join("dispatch.seed"),
        capability_seed_file: dir.join("capability.seed"),
        receipt,
        dispatch,
        capability,
    })
}

#[tokio::test]
async fn f069_invalid_extension_never_activates_issuance_or_proxy_listener() -> TestResult {
    let directory = tempfile::tempdir()?;
    let observed = Arc::new(AtomicBool::new(false));
    let captured = Arc::clone(&observed);
    let config = ProtectConfig {
        transport: Default::default(),
        upstream: "http://127.0.0.1:1".into(),
        spec_content: Some(spec("      x-chio-approval-required: 'true'\n")),
        spec_path: None,
        spec_sha256: None,
        allow_anonymous_reads: true,
        listen_addr: "127.0.0.1:0".into(),
        receipt_db: None,
        allow_ephemeral_receipts: true,
        sidecar_control_token: Some("F069-local-test-control".into()),
        receipt_retention: None,
        role_custody: Some(role_custody(&directory.path().join("seeds"))?),
        trusted_capability_issuers: Vec::new(),
        dpop_replay_authority: None,
        approval: None,
        control_url: None,
        control_token: None,
        budget_db: None,
        revocation_db: None,
        allow_advisory: false,
        upstream_request_timeout: Duration::from_millis(100),
    };
    let result = tokio::time::timeout(
        Duration::from_millis(500),
        ProtectProxy::new(config)
            .run_with_observer(move |_| captured.store(true, Ordering::SeqCst)),
    )
    .await;
    assert!(
        matches!(result, Ok(Err(ProtectError::SpecParse(_)))),
        "invalid extension passed startup validation: {result:?}"
    );
    assert!(
        !observed.load(Ordering::SeqCst),
        "authority/proxy listener activated for rejected spec"
    );
    Ok(())
}
