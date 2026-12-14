use super::fixture_finding::{
    finding_fixture_descriptors, materialize_finding_fixture, FINDING_FIXTURE_KIND,
};
use super::*;

const AGENT_WEB_REPLAY_STORE_PATH_ENV: &str = "CHIO_AGENT_WEB_REPLAY_STORE_PATH";
const MAX_REGENERATION_PASSES: usize = 4;

/// Verifier trust the committed proof-room fixtures are generated under. The
/// signer keys belong to the fixed fixture seeds, and the clocks are pinned so
/// regeneration never reads host time.
const FIXTURE_TRUST_TEXT: &[(&str, &str)] = &[
    (
        "CHIO_AGENT_WEB_STANDARD_WEBHOOKS_SECRET",
        "chio-agent-web-standard-webhooks-fixture-secret-v1",
    ),
    (
        "CHIO_AGENT_WEB_STANDARD_WEBHOOKS_NOW_UNIX_SECONDS",
        "1770508860",
    ),
    (
        "CHIO_AGENT_WEB_STANDARD_WEBHOOKS_MAX_AGE_SECONDS",
        "360",
    ),
    (
        "CHIO_PROOF_COLLECT_BUNDLE_SIGNER_SEED_HEX",
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    ),
    (
        "CHIO_PROOF_EXPORT_BUNDLE_SIGNER_SEED_HEX",
        "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_TRUSTED_CONTRACT_PACKAGE_ID",
        "chio.official-web3-contracts",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_TRUSTED_REVIEWED_MANIFEST_HASH",
        "0x454a9a92b54a835a2776750196b171501bff6e5c02df1a192616194fc0a095cc",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ROOT_REGISTRY_RUNTIME_CODEHASH",
        "0xfc5d76d87b02096c6ae32ce644a2b98ca0bdf3c56700ad16731fad2062e6bd7f",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_TRUSTED_IDENTITY_REGISTRY_RUNTIME_CODEHASH",
        "0xd4f87cc63c00d0640c8f232c8fac5e5cb99bc6cf185ef912225e07fa438614cc",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ESCROW_RUNTIME_CODEHASH",
        "0x03d8f545c330922a33db6473430c50eafd527e04474f31abee2dc1f8c6ab2d36",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_TRUSTED_BOND_VAULT_RUNTIME_CODEHASH",
        "0x17f7936469584b38404765ac44bd7e2384337983e4bc6448a3500d0637711f09",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_ALLOWED_CHAIN_IDS",
        "eip155:8453,eip155:42161",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_MINIMUM_CONFIRMATIONS",
        "1",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON",
        "{\"chain_id\":\"eip155:8453\",\"observed_block_number\":12345678,\"observed_block_hash\":\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"latest_block_number\":12345701}",
    ),
    (
        "CHIO_PUBLIC_SETTLEMENT_VERIFIER_NOW_UNIX_SECONDS",
        "1743293560",
    ),
];

/// Pinned key sets as the fixture seeds (each seed is 32 copies of one
/// byte). The pins are their `pk1.` public keys, comma separated.
const FIXTURE_TRUST_KEY_SEEDS: &[(&str, &[u8])] = &[
    ("CHIO_AGENT_WEB_TRUSTED_KERNEL_KEYS", &[31, 43, 37, 18, 41]),
    ("CHIO_PROOF_ROOM_TRUSTED_RECEIPT_KERNEL_KEYS", &[23, 29, 53]),
    ("CHIO_PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS", &[7, 11, 13]),
    ("CHIO_TRANSACTION_TRUSTED_ROOT_KEYS", &[7, 54, 11, 13]),
    ("CHIO_ENTERPRISE_TRUSTED_RECEIPT_KERNEL_KEYS", &[23, 29, 53]),
    ("CHIO_SWARM_TRUSTED_WITNESS_KEYS", &[31]),
    (
        "CHIO_COMMERCE_TRUSTED_EVENT_AUTHORITY_RECEIPT_KERNEL_KEYS",
        &[7],
    ),
    ("CHIO_PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_SIGNER_KEYS", &[9]),
    ("CHIO_PUBLIC_SETTLEMENT_TRUSTED_ANCHOR_KERNEL_KEYS", &[7]),
    (
        "CHIO_PUBLIC_SETTLEMENT_TRUSTED_BENEFICIARY_IDENTITY_KEYS",
        &[13],
    ),
];

#[derive(serde::Serialize)]
struct ProofFixtureRegenerateReport {
    schema: &'static str,
    root: String,
    passes: usize,
    changed: Vec<String>,
}

pub(super) fn regenerate_proof_fixtures(
    root: &Path,
    check: bool,
    json_output: bool,
) -> Result<(), CliError> {
    let root = fs::canonicalize(root)?;
    let _environment = fixture_environment(&root);
    let mut descriptors = regeneration_order(proof_fixtures()?);
    descriptors.extend(finding_fixture_descriptors(&root));
    let staging = tempfile::tempdir()?;
    let staging_root = fs::canonicalize(staging.path())?;

    let mut changed = BTreeSet::new();
    let mut passes = 0;
    loop {
        passes += 1;
        let pass_changed = regenerate_pass(&root, &descriptors, &staging_root, check)?;
        if pass_changed.is_empty() {
            break;
        }
        if check {
            return Err(CliError::cli_other_error(format!(
                "proof fixtures are stale; run `chio proof fixture regenerate`: {}",
                pass_changed.join(", ")
            )));
        }
        if passes == MAX_REGENERATION_PASSES {
            return Err(CliError::cli_other_error(format!(
                "proof fixture regeneration did not converge after {passes} passes: {}",
                pass_changed.join(", ")
            )));
        }
        changed.extend(pass_changed);
    }

    let report = ProofFixtureRegenerateReport {
        schema: "chio.proof.fixture-regenerate-report.v1",
        root: root.to_string_lossy().into_owned(),
        passes,
        changed: changed.into_iter().collect(),
    };
    let mut stdout = std::io::stdout();
    if json_output {
        serde_json::to_writer(&mut stdout, &report)?;
        stdout.write_all(b"\n")?;
    } else {
        for path in &report.changed {
            writeln!(stdout, "regenerated {path}")?;
        }
        writeln!(
            stdout,
            "{} fixture directories regenerated in {} passes",
            report.changed.len(),
            report.passes
        )?;
    }
    Ok(())
}

fn fixture_environment(root: &Path) -> Vec<EnvVarOverride> {
    let mut overrides = vec![EnvVarOverride::set(PROOF_FIXTURE_ROOT_ENV, root)];
    overrides.extend(
        FIXTURE_TRUST_TEXT
            .iter()
            .map(|&(name, value)| EnvVarOverride::set(name, value)),
    );
    overrides.extend(FIXTURE_TRUST_KEY_SEEDS.iter().map(|&(name, seeds)| {
        let keys = seeds
            .iter()
            .map(|&seed| Keypair::from_seed(&[seed; 32]).public_key().to_text())
            .collect::<Vec<_>>()
            .join(",");
        EnvVarOverride::set(name, keys)
    }));
    overrides
}

/// One descriptor per fixture directory, ordered so negatives regenerate
/// before the valid bundles that embed them and generated Proof Room bundles
/// regenerate after their sources.
fn regeneration_order(descriptors: Vec<ProofFixtureDescriptor>) -> Vec<ProofFixtureDescriptor> {
    let mut seen_paths = BTreeSet::new();
    let mut ordered: Vec<ProofFixtureDescriptor> = descriptors
        .into_iter()
        .filter(|descriptor| seen_paths.insert(descriptor.path.clone()))
        .collect();
    ordered.sort_by_key(|descriptor| match descriptor.kind.as_str() {
        "negative-transaction-passport" => 0,
        "proof-room" => 2,
        _ => 1,
    });
    ordered
}

fn regenerate_pass(
    root: &Path,
    descriptors: &[ProofFixtureDescriptor],
    staging: &Path,
    check: bool,
) -> Result<Vec<String>, CliError> {
    let mut changed = Vec::new();
    for descriptor in descriptors {
        let source_bound = fixture_runtime_check::is_source_bound_runtime_fixture(descriptor)?;
        let target = root.join(installed_fixture_path(descriptor));
        if source_bound && check {
            fixture_runtime_check::verify_committed_runtime_fixture(&target)?;
            continue;
        }
        let work = tempfile::tempdir_in(staging)?;
        let _replay_store = EnvVarOverride::set(
            AGENT_WEB_REPLAY_STORE_PATH_ENV,
            work.path().join("agent-web-replay.sqlite"),
        );
        let out = if source_bound {
            staging.join("qualified-runtime-generation")
        } else {
            work.path().join(&descriptor.id)
        };
        if descriptor.kind == FINDING_FIXTURE_KIND {
            materialize_finding_fixture(descriptor, &target, &out)?;
        } else {
            let layout = if target.join("manifest.json").is_file() {
                FixtureLayout::Sealed
            } else {
                FixtureLayout::Unsealed
            };
            if !source_bound || !path_exists_or_is_symlink(&out)? {
                materialize_proof_fixture(descriptor, &out, layout)?;
            }
        }
        if directory_contents(&out)? != directory_contents(&target)? {
            changed.push(installed_fixture_path(descriptor).to_string());
            if !check {
                if path_exists_or_is_symlink(&target)? {
                    fs::remove_dir_all(&target)?;
                }
                copy_dir_contents(&out, &target)?;
            }
        }
    }
    Ok(changed)
}

fn directory_contents(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, CliError> {
    let mut contents = BTreeMap::new();
    if !path_exists_or_is_symlink(root)? {
        return Ok(contents);
    }
    crate::input::collection::walk_files(root, |path, budget| {
        let relative = path.strip_prefix(root).map_err(|source| {
            CliError::with_source(&chio_errors::_generated::error_codes::CLI_IO, source)
        })?;
        contents.insert(relative.to_path_buf(), budget.read(path)?);
        Ok(())
    })?;
    Ok(contents)
}
