//! Runtime fixture-and-schema gate (`cargo xtask check fixtures <facet>`).
//!
//! Tabular per-facet data (validate pairs, fixture dirs, `cargo test`
//! invocations) lives in `ci-gates/runtime.toml`. Imperative per-facet steps
//! that the manifest cannot express live in typed handlers.
//!
//! Fail-closed contract:
//! - [`RUNTIME_KNOWN_FACETS`] enumerates every facet at compile time; the
//!   manifest must list exactly those (asserted by a unit test).
//! - An unknown facet on the CLI is an error, never a skip.
//! - `--schema-only` and `--negative-only` are mutually exclusive.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::XtaskError;

/// Relative path (from the workspace root) of the chio-runtime gate manifest.
pub(crate) const RUNTIME_MANIFEST_PATH: &str = "ci-gates/runtime.toml";

/// The eight chio-runtime facets and launch Proof Room runtime assurance
/// requirements.
/// Compile-time fail-closed enumeration: the runtime manifest must list exactly
/// these names, and the CLI rejects anything else.
pub(crate) const RUNTIME_KNOWN_FACETS: [&str; 8] = [
    "runtime-spine-fixtures",
    "runtime-spine",
    "runtime-proof-parity",
    "runtime-policy",
    "runtime-ops-hardening",
    "runtime-orchestration",
    "runtime-attack-simulation",
    "runtime-chaos",
];

#[derive(serde::Deserialize, Debug)]
pub(crate) struct ValidatePair {
    pub schema: String,
    pub doc: String,
}

// -- Runtime manifest types -----------------------------------------------

#[derive(serde::Deserialize, Debug)]
pub(crate) struct RuntimeManifest {
    pub schema_dir: String,
    pub facet: Vec<RuntimeFacet>,
}

#[derive(serde::Deserialize, Debug)]
pub(crate) struct RuntimeFacet {
    pub name: String,
    pub kind: String,
    pub fixture_dir: String,
    #[serde(default)]
    pub validate: Vec<ValidatePair>,
    #[serde(default)]
    pub cargo_tests: Vec<Vec<String>>,
}

impl RuntimeManifest {
    pub(crate) fn facet_by_name(&self, name: &str) -> Option<&RuntimeFacet> {
        self.facet.iter().find(|facet| facet.name == name)
    }
}

// -- Mode -----------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Mode {
    All,
    SchemaOnly,
    NegativeOnly,
}

impl Mode {
    pub(crate) fn from_flags(schema_only: bool, negative_only: bool) -> Result<Self, XtaskError> {
        match (schema_only, negative_only) {
            (true, true) => Err(XtaskError::Usage(
                "fixtures: --schema-only and --negative-only are mutually exclusive".into(),
            )),
            (true, false) => Ok(Mode::SchemaOnly),
            (false, true) => Ok(Mode::NegativeOnly),
            (false, false) => Ok(Mode::All),
        }
    }
}

/// Load the chio-runtime manifest from the workspace root.
pub(crate) fn load_runtime_manifest() -> Result<RuntimeManifest, XtaskError> {
    let root = crate::workspace_root()?;
    load_runtime_manifest_from(&root.join(RUNTIME_MANIFEST_PATH))
}

/// Load and parse the chio-runtime manifest from an explicit path.
pub(crate) fn load_runtime_manifest_from(path: &Path) -> Result<RuntimeManifest, XtaskError> {
    let raw = fs::read_to_string(path).map_err(|err| XtaskError::Io(display(path), err))?;
    toml::from_str(&raw)
        .map_err(|err| XtaskError::Manifest(format!("failed to parse {}: {err}", display(path))))
}

fn display(path: &Path) -> String {
    path.display().to_string()
}

// -- Entry point ----------------------------------------------------------

/// Run a fixture-and-schema gate by facet name. The chio-runtime facets resolve
/// against `ci-gates/runtime.toml`. Fail-closed: a facet outside the manifest
/// is an error, and the manifest must enumerate exactly its known facets before
/// any gate runs.
pub(crate) fn run(facet_name: &str, mode: Mode) -> Result<(), XtaskError> {
    let root = crate::workspace_root()?;
    if !RUNTIME_KNOWN_FACETS.contains(&facet_name) {
        return Err(XtaskError::Usage(format!(
            "unknown fixture facet: {facet_name}"
        )));
    }
    let manifest = load_runtime_manifest()?;
    assert_runtime_manifest_enumeration(&manifest)?;
    run_runtime_with(&root, &manifest, facet_name, mode)
}

/// Fail-closed enumeration: the runtime manifest must list exactly
/// [`RUNTIME_KNOWN_FACETS`].
fn assert_runtime_manifest_enumeration(manifest: &RuntimeManifest) -> Result<(), XtaskError> {
    let mut names: Vec<&str> = manifest.facet.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    let mut expected = RUNTIME_KNOWN_FACETS.to_vec();
    expected.sort_unstable();
    if names != expected {
        return Err(XtaskError::Manifest(format!(
            "runtime manifest must enumerate exactly the 8 known runtime facets, found {names:?}"
        )));
    }
    Ok(())
}

// -- Runtime entry point ---------------------------------------------------

/// Resolve a runtime facet and dispatch to its typed handler. The runtime
/// facets carry imperative work (multi-step admission/orchestration/ops
/// pipelines, derived-fixture generation), so the
/// manifest only supplies the tabular validate/cargo-test data and the handler
/// owns the rest.
fn run_runtime_with(
    root: &Path,
    manifest: &RuntimeManifest,
    facet_name: &str,
    mode: Mode,
) -> Result<(), XtaskError> {
    let facet = manifest
        .facet_by_name(facet_name)
        .ok_or_else(|| XtaskError::Usage(format!("unknown runtime facet: {facet_name}")))?;
    dispatch_runtime_handler(root, manifest, facet, mode)
}

/// Validate every manifest `validate` pair for a runtime facet. Both the schema
/// and the document may be root-relative (slash-bearing): a bare schema
/// filename lives in `schema_dir`, anything else is resolved from the workspace
/// root, and documents are always given as root-relative paths.
fn run_runtime_validate_pairs(
    root: &Path,
    manifest: &RuntimeManifest,
    facet: &RuntimeFacet,
) -> Result<(), XtaskError> {
    let schema_dir = root.join(&manifest.schema_dir);
    for pair in &facet.validate {
        let schema_path = resolve_schema(root, &schema_dir, &pair.schema);
        let doc_path = if pair.doc.contains('/') {
            root.join(&pair.doc)
        } else {
            root.join(&facet.fixture_dir).join(&pair.doc)
        };
        validate_document(&schema_path, &doc_path)?;
    }
    Ok(())
}

/// Run a runtime facet's manifest `cargo_tests` argv tails in order, each gated
/// to a non-zero passed count (matching the scripts' `run_cargo_test_filter`).
/// A named-filter tail that matches zero tests fails closed even though `cargo
/// test` exits 0; whole-suite tails run as-is.
fn run_runtime_cargo_tests(root: &Path, facet: &RuntimeFacet) -> Result<(), XtaskError> {
    for tail in &facet.cargo_tests {
        run_cargo_test_filtered(root, tail)?;
    }
    Ok(())
}

/// Resolve a validate schema reference. The transit/runtime facets reference a
/// chio-runtime schema by a path containing a slash; everything else names a
/// file inside `schema_dir`.
fn resolve_schema(root: &Path, schema_dir: &Path, schema: &str) -> PathBuf {
    if schema.contains('/') {
        root.join(schema)
    } else {
        schema_dir.join(schema)
    }
}

fn validate_document(schema_path: &Path, doc_path: &Path) -> Result<(), XtaskError> {
    chio_spec_validate::validate(schema_path, doc_path)
        .map_err(|err| XtaskError::Validation(format!("{err}")))
}

// -- Subprocess helpers ----------------------------------------------------

fn run_cargo_test(root: &Path, tail: &[String]) -> Result<(), XtaskError> {
    let status = Command::new("cargo")
        .arg("test")
        .args(tail)
        .current_dir(root)
        .status()
        .map_err(|err| XtaskError::Io("cargo test".into(), err))?;
    if !status.success() {
        return Err(XtaskError::Process(format!(
            "cargo test {tail:?} exited {}",
            status.code().unwrap_or(-1)
        )));
    }
    Ok(())
}

/// Run `cargo test` with the named filter the gate scripts ran through their
/// `run_cargo_test_filter` helper, then fail closed if the filter matched zero
/// tests. `cargo test` exits 0 even when a named filter selects nothing, so the
/// scripts asserted `test result: ok. [1-9][0-9]* passed;` over the captured
/// output; this reproduces that zero-run detector. Tails that carry no named
/// filter (a whole-suite run such as `-p <pkg> --tests`) are run as-is, since a
/// suite legitimately splits its output across several `test result` lines.
fn run_cargo_test_filtered(root: &Path, tail: &[String]) -> Result<(), XtaskError> {
    if !tail_has_named_filter(tail) {
        return run_cargo_test(root, tail);
    }
    let output = Command::new("cargo")
        .arg("test")
        .args(tail)
        .current_dir(root)
        .output()
        .map_err(|err| XtaskError::Io("cargo test".into(), err))?;
    if !output.status.success() {
        return Err(XtaskError::Process(format!(
            "cargo test {tail:?} exited {}",
            output.status.code().unwrap_or(-1)
        )));
    }
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output_reports_passed_tests(&combined) {
        return Err(XtaskError::Process(format!(
            "cargo test {tail:?} matched zero tests"
        )));
    }
    Ok(())
}

/// Whether a `cargo test` argv tail carries a named test filter. The filter is a
/// bare positional argument (not a flag, not the package name that follows
/// `-p`/`--package`, not the value that follows `--bin`/`--test`/`--example`).
/// Anything after a `--` separator is passed to the test harness and is ignored
/// here.
fn tail_has_named_filter(tail: &[String]) -> bool {
    const VALUE_FLAGS: [&str; 6] = [
        "-p",
        "--package",
        "--bin",
        "--test",
        "--example",
        "--features",
    ];
    let mut index = 0;
    while index < tail.len() {
        let arg = tail[index].as_str();
        if arg == "--" {
            return false;
        }
        if VALUE_FLAGS.contains(&arg) {
            index += 2;
            continue;
        }
        if arg.starts_with('-') {
            index += 1;
            continue;
        }
        return true;
    }
    false
}

/// Match the scripts' `grep -Eq 'test result: ok\. [1-9][0-9]* passed;'`: a run
/// that passed at least one test.
fn output_reports_passed_tests(output: &str) -> bool {
    for line in output.lines() {
        let Some(rest) = line.trim_start().strip_prefix("test result: ok. ") else {
            continue;
        };
        let Some(count) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(passed) = count.parse::<u64>() {
            if passed >= 1 {
                return true;
            }
        }
    }
    false
}

/// Run a `chio` CLI invocation, returning whether it succeeded. Used both for
/// positive steps (where a failure is an error) and for the deliberate negative
/// assertions (where success is the error).
fn run_cli(root: &Path, args: &[&str]) -> Result<bool, XtaskError> {
    let status = Command::new("cargo")
        .arg("run")
        .args(args)
        .current_dir(root)
        .status()
        .map_err(|err| XtaskError::Io("cargo run".into(), err))?;
    Ok(status.success())
}

fn require_cli(root: &Path, args: &[&str]) -> Result<(), XtaskError> {
    if run_cli(root, args)? {
        Ok(())
    } else {
        Err(XtaskError::Process(format!(
            "expected cargo run {args:?} to succeed"
        )))
    }
}

// -- JSON / fs helpers -----------------------------------------------------

fn load_json(path: &Path) -> Result<Value, XtaskError> {
    let raw = fs::read_to_string(path).map_err(|err| XtaskError::Io(display(path), err))?;
    serde_json::from_str(&raw).map_err(|err| XtaskError::Json(display(path), err))
}

include!("fixtures_facets.rs");
#[path = "fixtures_regenerate.rs"]
mod regenerate;
pub(crate) use regenerate::regenerate_three_vendor_fixtures;
#[path = "fixtures_runtime_policy.rs"]
mod runtime_policy;
use runtime_policy::policy_trust_floor_fixture;

include!("fixtures_runtime.rs");

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn runtime_manifest_path() -> PathBuf {
        let root = crate::workspace_root().unwrap_or_else(|err| panic!("workspace root: {err}"));
        root.join(RUNTIME_MANIFEST_PATH)
    }

    fn load_runtime() -> RuntimeManifest {
        load_runtime_manifest_from(&runtime_manifest_path())
            .unwrap_or_else(|err| panic!("runtime manifest must load: {err}"))
    }

    #[test]
    fn mode_from_flags_rejects_both() {
        match Mode::from_flags(true, true) {
            Ok(mode) => panic!("conflicting flags resolved to {mode:?}"),
            Err(XtaskError::Usage(_)) => {}
            Err(other) => panic!("expected Usage error, got {other}"),
        }
        assert_eq!(
            Mode::from_flags(true, false).unwrap_or_else(|err| panic!("{err}")),
            Mode::SchemaOnly
        );
        assert_eq!(
            Mode::from_flags(false, true).unwrap_or_else(|err| panic!("{err}")),
            Mode::NegativeOnly
        );
        assert_eq!(
            Mode::from_flags(false, false).unwrap_or_else(|err| panic!("{err}")),
            Mode::All
        );
    }

    #[test]
    fn tail_named_filter_detection() {
        // A bare positional after the package name is a named filter.
        assert!(tail_has_named_filter(&[
            "-p".into(),
            "chio-runtime-core".into(),
            "runtime_workflow_report".into(),
        ]));
        // A whole-suite run carries no named filter.
        assert!(!tail_has_named_filter(&[
            "-p".into(),
            "chio-runtime-core".into(),
            "--tests".into(),
        ]));
        // `--bin <name>` is a value flag, not a named filter; the filter here is
        // the positional `chio_runtime`.
        assert!(tail_has_named_filter(&[
            "-p".into(),
            "chio-cli".into(),
            "chio_runtime".into(),
            "--bin".into(),
            "chio".into(),
        ]));
        // Harness args after `--` are ignored.
        assert!(!tail_has_named_filter(&[
            "-p".into(),
            "chio-runtime-core".into(),
            "--".into(),
            "--test-threads=1".into(),
        ]));
    }

    #[test]
    fn passed_test_detector_requires_nonzero() {
        assert!(output_reports_passed_tests(
            "test result: ok. 3 passed; 0 failed; 0 ignored"
        ));
        // Zero-run named filter: cargo exits 0 but no test passed.
        assert!(!output_reports_passed_tests(
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 filtered out"
        ));
        assert!(!output_reports_passed_tests("no test result line here"));
    }

    #[test]
    fn runtime_manifest_enumerates_all_known_facets() {
        let manifest = load_runtime();
        let mut names: Vec<&str> = manifest.facet.iter().map(|f| f.name.as_str()).collect();
        names.sort_unstable();
        let mut expected = RUNTIME_KNOWN_FACETS.to_vec();
        expected.sort_unstable();
        assert_eq!(
            names, expected,
            "runtime manifest must list exactly the eight runtime facets"
        );
    }

    #[test]
    fn runtime_attack_and_chaos_facets_are_first_class() {
        let manifest = load_runtime();
        let workflow_path = runtime_manifest_path()
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| panic!("runtime manifest path has no workspace parent"))
            .join(".github/workflows/chio-runtime.yml");
        let workflow = fs::read_to_string(&workflow_path)
            .unwrap_or_else(|err| panic!("read chio-runtime workflow: {err}"));
        for name in ["runtime-attack-simulation", "runtime-chaos"] {
            assert!(
                manifest.facet_by_name(name).is_some(),
                "runtime manifest missing {name}"
            );
            let matrix_value = name
                .strip_prefix("runtime-")
                .unwrap_or_else(|| panic!("runtime facet {name} missing prefix"));
            assert!(
                workflow.contains(&format!("- {matrix_value}")),
                "runtime workflow missing matrix entry {matrix_value}"
            );
        }
    }

    #[test]
    fn runtime_manifest_passes_enumeration_assertion() {
        let manifest = load_runtime();
        assert_runtime_manifest_enumeration(&manifest)
            .unwrap_or_else(|err| panic!("runtime enumeration: {err}"));
    }

    #[test]
    fn every_known_runtime_facet_resolves() {
        let manifest = load_runtime();
        for name in RUNTIME_KNOWN_FACETS {
            assert!(
                manifest.facet_by_name(name).is_some(),
                "missing runtime facet {name}"
            );
        }
    }

    #[test]
    fn unknown_runtime_facet_is_an_error_not_a_skip() {
        let manifest = load_runtime();
        if let Some(found) = manifest.facet_by_name("runtime-does-not-exist") {
            panic!("unknown runtime facet resolved to {}", found.name);
        }
    }

    #[test]
    fn every_runtime_facet_kind_is_dispatchable() {
        // Fail-closed: a runtime manifest kind with no handler arm must be a
        // Manifest error, not a silent pass.
        let manifest = load_runtime();
        let known_kinds = [
            "spine_fixtures",
            "spine",
            "proof_parity",
            "policy",
            "ops_hardening",
            "orchestration",
            "attack_simulation",
            "chaos",
        ];
        for facet in &manifest.facet {
            assert!(
                known_kinds.contains(&facet.kind.as_str()),
                "runtime facet {} has unhandled kind {}",
                facet.name,
                facet.kind
            );
        }
    }

    #[test]
    fn removed_transit_facets_are_unknown() {
        // The pheromone transit and relay facets are deleted; their names must
        // never resolve, so a stale invocation fails closed.
        let manifest = load_runtime();
        for removed in ["transit", "runtime", "relay", "relay-observability"] {
            assert!(
                !RUNTIME_KNOWN_FACETS.contains(&removed),
                "removed facet {removed} is still known"
            );
            assert!(
                manifest.facet_by_name(removed).is_none(),
                "removed facet {removed} still resolves"
            );
        }
    }

    #[test]
    fn runtime_facets_carry_runtime_prefix() {
        // The CLI routes `check fixtures <facet>` to the runtime manifest only
        // when the name is in RUNTIME_KNOWN_FACETS, so every runtime facet must
        // be enumerated there; assert the prefix invariant the routing relies on.
        for name in RUNTIME_KNOWN_FACETS {
            assert!(
                name.starts_with("runtime-"),
                "runtime facet {name} must carry the runtime- prefix"
            );
        }
    }

    #[test]
    fn runtime_spine_fixtures_validate_pairs_use_root_relative_docs() {
        // The runtime-spine-fixtures static validate pairs reference documents
        // by root-relative paths (they live under examples/...). Confirm the
        // manifest carries that shape so the slash-bearing resolver applies.
        let manifest = load_runtime();
        let facet = manifest
            .facet_by_name("runtime-spine-fixtures")
            .unwrap_or_else(|| panic!("runtime-spine-fixtures facet missing"));
        assert!(
            facet.validate.iter().all(|p| p.doc.contains('/')),
            "spine-fixtures docs must be root-relative"
        );
    }

    #[test]
    fn runtime_cargo_test_tails_are_present_where_expected() {
        // Arg handling: the proof-parity facet's cargo_tests must include the
        // chio-cli runtime filter the script ran, encoded as an argv tail.
        let manifest = load_runtime();
        let facet = manifest
            .facet_by_name("runtime-proof-parity")
            .unwrap_or_else(|| panic!("runtime-proof-parity facet missing"));
        assert!(
            facet.cargo_tests.iter().any(|tail| tail
                == &vec![
                    "-p".to_string(),
                    "chio-cli".to_string(),
                    "chio_runtime".to_string(),
                    "--bin".to_string(),
                    "chio".to_string(),
                ]),
            "proof-parity must run the chio-cli chio_runtime filter"
        );
    }
}
