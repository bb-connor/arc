use super::fixture_finding::{
    finding_fixture_descriptors, materialize_finding_fixture, FINDING_FIXTURE_KIND,
};
use super::*;

const MAX_REGENERATION_PASSES: usize = 4;
/// Generated file under the fixture root holding the fixture key pins.
const FIXTURE_TRUST_PINS_FILE: &str = "trust-pins.env";

/// Verifier trust the committed proof-room fixtures are generated under. The
/// signer keys belong to the fixed fixture seeds, and the clocks are pinned so
/// regeneration never reads host time.
const FIXTURE_TRUST_TEXT: &[(&str, &str)] = &[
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
    ("CHIO_PROOF_ROOM_TRUSTED_RECEIPT_KERNEL_KEYS", &[23, 29, 53]),
    ("CHIO_PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS", &[12]),
    ("CHIO_TRANSACTION_TRUSTED_ROOT_KEYS", &[7, 54, 11, 13]),
    ("CHIO_SWARM_TRUSTED_WITNESS_KEYS", &[31]),
    ("CHIO_PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_SIGNER_KEYS", &[9]),
    ("CHIO_PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_AUTHORITY_KEYS", &[9, 11]),
    (
        "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ANCHOR_KERNEL_KEYS",
        &[PUBLIC_SETTLEMENT_OPERATOR_CHECKPOINT_SEED[0]],
    ),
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
    if sync_fixture_trust_pins_file(&root, check)? {
        changed.insert(FIXTURE_TRUST_PINS_FILE.to_string());
    }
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
    overrides.extend(
        fixture_trust_key_pins()
            .into_iter()
            .map(|(name, keys)| EnvVarOverride::set(name, keys)),
    );
    overrides
}

/// The key pins of the fixture seeds, as `pk1.` text.
fn fixture_trust_key_pins() -> Vec<(&'static str, String)> {
    let seed_key = |seed: &[u8; 32]| Keypair::from_seed(seed).public_key().to_text();
    let mut pins: Vec<(&'static str, String)> = FIXTURE_TRUST_KEY_SEEDS
        .iter()
        .map(|&(name, seeds)| {
            let keys = seeds
                .iter()
                .map(|&seed| seed_key(&[seed; 32]))
                .collect::<Vec<_>>()
                .join(",");
            (name, keys)
        })
        .collect();
    let operator = [
        PUBLIC_SETTLEMENT_OPERATOR_SUBJECT_SEED,
        PUBLIC_SETTLEMENT_OPERATOR_RECEIPT_SEED,
        PUBLIC_SETTLEMENT_OPERATOR_CHECKPOINT_SEED,
    ]
    .iter()
    .map(seed_key)
    .collect::<Vec<_>>()
    .join(";");
    pins.push(("CHIO_PUBLIC_SETTLEMENT_TRUSTED_OPERATORS", operator));
    pins
}

/// `NAME=value` lines of the fixture key pins, which
/// `scripts/lib/chio-proof-trusted-keys.sh` exports for the shell lanes.
fn fixture_trust_pins_file_text() -> String {
    let mut text = String::from(
        "# Generated by `chio proof fixture regenerate`. Do not edit.\n\
         # Fixture key pins: the public keys of the fixed fixture seeds.\n",
    );
    for (name, keys) in fixture_trust_key_pins() {
        text.push_str(name);
        text.push('=');
        text.push_str(&keys);
        text.push('\n');
    }
    text
}

/// Write the fixture key pins file, or in check mode refuse a stale one.
/// Returns whether the file changed.
fn sync_fixture_trust_pins_file(root: &Path, check: bool) -> Result<bool, CliError> {
    let path = root.join(FIXTURE_TRUST_PINS_FILE);
    let expected = fixture_trust_pins_file_text();
    let current = match fs::read_to_string(&path) {
        Ok(current) => Some(current),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if current.as_deref() == Some(expected.as_str()) {
        return Ok(false);
    }
    if check {
        return Err(CliError::cli_other_error(format!(
            "proof fixtures are stale; run `chio proof fixture regenerate`: {FIXTURE_TRUST_PINS_FILE}"
        )));
    }
    fs::write(&path, expected)?;
    Ok(true)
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
