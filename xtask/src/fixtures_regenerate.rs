//! Regeneration of the signed three-vendor and attestation-loopback fixtures
//! through their owning generator.
//!
//! Every output is produced into a scratch directory first. Regeneration copies
//! each changed output over its committed path; `check` compares and writes
//! nothing.

use super::*;

const THREE_VENDOR_FIXTURE_DIR: &str = "examples/chio-3vendor/fixtures";
const ATTEST_LOOPBACK_FIXTURE_DIR: &str = "crates/trust/chio-attest-loopback/fixtures";

const PROOF_PACKAGE_OUTPUTS: [&str; 5] = [
    "buyer-auditor-proof-package.json",
    "selective-disclosure-proof.json",
    "verifier-trust-bundle.json",
    "verification-context.json",
    "verifier-report.json",
];

const ATTEST_LOOPBACK_OUTPUTS: [&str; 4] = [
    "buyer-auditor-proof-package.json",
    "verifier-trust-bundle.json",
    "verification-context.json",
    "verifier-report.json",
];

/// Regenerate (or, with `check`, compare) the three-vendor proof package set
/// and its attestation-loopback copy.
pub(crate) fn regenerate_three_vendor_fixtures(check: bool) -> Result<(), XtaskError> {
    let root = crate::workspace_root()?;
    let scratch = ScratchDir::new("signed-three-vendor")?;
    let three_vendor = root.join(THREE_VENDOR_FIXTURE_DIR);

    let proof = scratch.join("proof");
    let committed_disclosure = three_vendor.join("selective-disclosure-proof.json");
    generate_three_vendor(
        &root,
        &[
            "--out-dir",
            &display(&proof),
            "--keep-disclosure",
            &display(&committed_disclosure),
        ],
    )?;

    let mut outputs = Vec::new();
    for name in PROOF_PACKAGE_OUTPUTS {
        outputs.push((proof.join(name), three_vendor.join(name)));
    }
    for name in ATTEST_LOOPBACK_OUTPUTS {
        outputs.push((
            proof.join(name),
            root.join(ATTEST_LOOPBACK_FIXTURE_DIR).join(name),
        ));
    }
    sync_outputs(&outputs, check)
}

fn generate_three_vendor(root: &Path, args: &[&str]) -> Result<(), XtaskError> {
    let mut argv = vec![
        "-p",
        "chio-three-vendor-example",
        "--bin",
        "generate-chio-three-vendor-fixtures",
        "--",
    ];
    argv.extend_from_slice(args);
    require_cli(root, &argv)
}

/// Copy each generated file over its committed path when the bytes differ;
/// with `check`, report every path that would change and write nothing.
fn sync_outputs(outputs: &[(PathBuf, PathBuf)], check: bool) -> Result<(), XtaskError> {
    let mut stale = Vec::new();
    for (generated, committed) in outputs {
        let bytes = fs::read(generated).map_err(|err| XtaskError::Io(display(generated), err))?;
        let current = match fs::read(committed) {
            Ok(current) => Some(current),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(XtaskError::Io(display(committed), err)),
        };
        if current.as_deref() == Some(bytes.as_slice()) {
            continue;
        }
        if check {
            stale.push(display(committed));
        } else {
            fs::write(committed, &bytes).map_err(|err| XtaskError::Io(display(committed), err))?;
        }
    }
    if stale.is_empty() {
        Ok(())
    } else {
        Err(XtaskError::Drift(format!(
            "stale three-vendor fixtures: {}",
            stale.join(", ")
        )))
    }
}
