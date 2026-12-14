use super::*;
use crate::mcp_cli::SignedCagePolicyLaunchFactory;
use chio_manifest::ToolManifest;
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn record(
    policy: &Path,
    manifest: ToolManifest,
    command: Vec<String>,
    pin: &chio_core::PublicKey,
) -> Result<Record, CliError> {
    let config = crate::input::project(json!({
        "schema": super::super::state::SCHEMA,
        "policy": "policy.yaml",
        "servers": [{
            "id": manifest.server_id, "command": command,
            "launch_policy": policy, "launch_policy_signer": pin.to_text()
        }],
        "limits": {"max_processes": 2, "max_depth": 1, "max_calls": 4}
    }))?;
    Ok(Record {
        config,
        source_policy_hash: "0".repeat(64),
        runtime_policy_hash: "0".repeat(64),
        manifests: vec![manifest],
        abi: chio_process::PROCESS_ABI.to_owned(),
        written_by: None,
    })
}

#[test]
fn launch_policy_fifo_is_refused_without_blocking() -> TestResult {
    let (manifest, command, pin, _) = SignedCagePolicyLaunchFactory::signed_route_fixture(10_000);
    super::super::artifact_reader_tests::fifo_refusal(move |path, _| {
        routes(&record(path, manifest, command, &pin)?).map(|_| ())
    })
}

#[test]
fn launch_policy_regular_control_and_bound() -> TestResult {
    let directory = tempfile::tempdir()?;
    let artifact = directory.path().join("launch.json");
    let (manifest, command, pin, bytes) =
        SignedCagePolicyLaunchFactory::signed_route_fixture(10_000);
    let server = manifest.server_id.clone();
    let record = record(&artifact, manifest, command, &pin)?;
    std::fs::write(&artifact, &bytes)?;
    let original = routes(&record)?;
    assert_eq!(original.len(), 1);
    let target = &original[&server].protocol_target;

    let (_, _, _, reissued) = SignedCagePolicyLaunchFactory::signed_route_fixture(10_000);
    let first: Value = crate::input::canonical_ijson(&bytes)?;
    let second: Value = crate::input::canonical_ijson(&reissued)?;
    assert_eq!(first["body"], second["body"]);
    assert_ne!(first["signature"], second["signature"]);
    std::fs::write(&artifact, reissued)?;
    assert_eq!(&routes(&record)?[&server].protocol_target, target);

    let (_, _, _, changed) = SignedCagePolicyLaunchFactory::signed_route_fixture(9_999);
    let mut alternate: Value = crate::input::canonical_ijson(&changed)?;
    let mut expected = first["body"].clone();
    expected["limits"]["launch_timeout_ms"] = json!(9_999);
    assert_eq!(alternate["body"], expected);
    std::fs::write(&artifact, &changed)?;
    assert_ne!(&routes(&record)?[&server].protocol_target, target);

    // A valid signature for the earlier timeout cannot authenticate a changed limit.
    alternate["signature"] = first["signature"].clone();
    std::fs::write(&artifact, canonical_json_bytes(&alternate)?)?;
    let Err(rejection) = routes(&record) else {
        return Err("accepted a substituted policy signature".into());
    };
    assert!(
        rejection
            .to_string()
            .contains("cage launch policy is not signed by the configured trust root"),
        "{rejection}"
    );

    let bound = crate::input::MAX_DOCUMENT_BYTES;
    std::fs::File::create(&artifact)?.set_len(bound as u64 + 1)?;
    let Err(CliError::Io(failure)) = routes(&record) else {
        return Err("expected bounded launch policy refusal".into());
    };
    assert_eq!(failure.kind(), std::io::ErrorKind::Other);
    assert!(matches!(
        failure.get_ref().and_then(|source| source.downcast_ref::<chio_core::canonical::UntrustedJsonError>()),
        Some(chio_core::canonical::UntrustedJsonError::TooLarge { bytes, bound: actual })
            if *bytes == bound + 1 && *actual == bound
    ));
    Ok(())
}
