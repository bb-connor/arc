#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
//! Live runtime loopback harness for Chio proof regeneration.

#![forbid(unsafe_code)]

mod admission_loop;
mod evidence_io;
mod fixture_generation;
mod kernel;
mod keys;
mod proof_assembly;
mod proof_parity;
mod scenario;
mod treaty;

use std::fs;
use std::path::Path;

pub use fixture_generation::generate_runtime_loopback_fixture;

use admission_loop::execute_runtime_admission_loop;
use evidence_io::read_utf8_json_file;
use proof_assembly::{assemble_runtime_loopback_outputs, StaticProofBaseline};
#[cfg(test)]
use proof_assembly::{step_admission_binding, validate_step_admission_binding_counts};
use scenario::{normalize_runtime_loopback_steps, RuntimeLoopbackScenario};

const RUNTIME_LOOPBACK_AUTHORITY_STORE_UUID: &str = "018bcfe5-6800-7000-8000-000000000001";
const RUNTIME_LOOPBACK_AUTHORITY_LEASE_ID: &str = "018bcfe5-6800-7000-8000-000000000002";

pub use evidence_io::runtime_loopback_capability_window;

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct RuntimeLoopbackError {
    message: String,
}

impl RuntimeLoopbackError {
    fn message(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

pub fn run_runtime_loopback_scenario(
    seeds: &chio_attest_loopback::LoopbackRoleSeeds,
    scenario: &Path,
    store_dir: &Path,
    now_unix_ms: u64,
    out_dir: &Path,
) -> Result<(), RuntimeLoopbackError> {
    let static_package = chio_attest_loopback::fixture_proof_package().map_err(|error| {
        RuntimeLoopbackError::message(format!("Chio static proof package: {error}"))
    })?;
    let static_report = chio_attest_loopback::fixture_verifier_report().map_err(|error| {
        RuntimeLoopbackError::message(format!("Chio static verifier report: {error}"))
    })?;
    run_runtime_loopback_scenario_with_static_baseline(
        seeds,
        scenario,
        store_dir,
        now_unix_ms,
        out_dir,
        StaticProofBaseline {
            package: static_package,
            report: static_report,
        },
        false,
    )
}

pub fn run_runtime_loopback_scenario_with_static_artifacts(
    seeds: &chio_attest_loopback::LoopbackRoleSeeds,
    scenario: &Path,
    store_dir: &Path,
    now_unix_ms: u64,
    out_dir: &Path,
    static_package_json: &str,
    static_report_json: &str,
) -> Result<(), RuntimeLoopbackError> {
    let static_package =
        chio_attest_buyer_core::proof_package::proof_package_from_json(static_package_json)
            .map_err(|error| {
                RuntimeLoopbackError::message(format!("Chio static proof package: {error}"))
            })?;
    let static_report =
        chio_attest_buyer_core::report::verifier_report_from_json(static_report_json).map_err(
            |error| RuntimeLoopbackError::message(format!("Chio static verifier report: {error}")),
        )?;
    run_runtime_loopback_scenario_with_static_baseline(
        seeds,
        scenario,
        store_dir,
        now_unix_ms,
        out_dir,
        StaticProofBaseline {
            package: static_package,
            report: static_report,
        },
        false,
    )
}

fn run_runtime_loopback_scenario_with_static_baseline(
    seeds: &chio_attest_loopback::LoopbackRoleSeeds,
    scenario: &Path,
    store_dir: &Path,
    now_unix_ms: u64,
    out_dir: &Path,
    static_baseline: StaticProofBaseline,
    generate_fixture: bool,
) -> Result<(), RuntimeLoopbackError> {
    // Deterministic fixture runs share one artificial store and lease identity.
    // Keep their process-local operation ownership disjoint even when callers
    // request independent fixture directories concurrently.
    static AUTHORITY_RUN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _authority_run = AUTHORITY_RUN.lock().map_err(|_| {
        RuntimeLoopbackError::message("runtime loopback authority run lock poisoned")
    })?;
    let scenario: RuntimeLoopbackScenario = serde_json::from_str(&read_utf8_json_file(
        scenario,
        "Chio runtime loopback scenario",
    )?)
    .map_err(|error| {
        RuntimeLoopbackError::message(format!("Chio runtime loopback scenario parse: {error}"))
    })?;
    let (run_id, steps) = normalize_runtime_loopback_steps(scenario)?;
    let keys = keys::LoopbackStepKeys::for_run(seeds, steps.len())?;

    chio_store_sqlite::SqliteAuthorityStore::ensure_serving_supported().map_err(|error| {
        RuntimeLoopbackError::message(format!("Chio runtime loopback authority platform: {error}"))
    })?;
    create_private_directory(store_dir).map_err(|error| {
        RuntimeLoopbackError::message(format!(
            "failed to create Chio runtime store directory {}: {error}",
            store_dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(store_dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "failed to secure Chio runtime store directory {}: {error}",
                store_dir.display()
            ))
        })?;
    }
    fs::create_dir_all(out_dir).map_err(|error| {
        RuntimeLoopbackError::message(format!(
            "failed to create Chio runtime output directory {}: {error}",
            out_dir.display()
        ))
    })?;
    let authority_path = store_dir.join("kernel-authority.sqlite3");
    let authority_lock_root = store_dir.join("kernel-authority-locks");
    create_private_directory(&authority_lock_root).map_err(|error| {
        RuntimeLoopbackError::message(format!(
            "failed to create Chio runtime authority lock directory {}: {error}",
            authority_lock_root.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&authority_lock_root, fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                RuntimeLoopbackError::message(format!(
                    "failed to secure Chio runtime authority lock directory {}: {error}",
                    authority_lock_root.display()
                ))
            },
        )?;
    }
    let authority = {
        let _identity_scope = chio_store_sqlite::scope_fixed_authority_ids_for_current_thread(
            RUNTIME_LOOPBACK_AUTHORITY_STORE_UUID,
            [RUNTIME_LOOPBACK_AUTHORITY_LEASE_ID.to_string()],
        )
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback authority identity: {error}"
            ))
        })?;
        chio_store_sqlite::SqliteAuthorityStore::provision(&authority_path, &authority_lock_root)
            .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback authority provision: {error}"
            ))
        })?;
        chio_store_sqlite::SqliteAuthorityStore::open_serving_with_clock(
            &authority_path,
            &authority_lock_root,
            std::sync::Arc::new(chio_security_types::clock::FixedClock::from_millis(
                now_unix_ms,
            )),
        )
        .map_err(|error| {
            RuntimeLoopbackError::message(format!("Chio runtime loopback authority open: {error}"))
        })?
    };
    let receipt_store = std::sync::Arc::new(open_runtime_loopback_receipt_store(
        &store_dir.join("kernel-receipts.sqlite3"),
        &keys,
    )?);
    // Evaluation starts only after the receipt writer has verified its durable head.
    receipt_store
        .wait_for_writer_ready(std::time::Duration::from_secs(30))
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback receipt writer readiness: {error}"
            ))
        })?;

    // One custody of retained originals for the run, over a durable fence:
    // a binding retained by an earlier run stays fenced, never replaced.
    let fence = chio_store_sqlite::retained_origin_fence::SqliteRetainedOriginFence::open(
        store_dir.join("retained-origin-fence.sqlite3"),
    )
    .map_err(|error| {
        RuntimeLoopbackError::message(format!(
            "Chio runtime loopback retained origin fence: {error}"
        ))
    })?;
    let origins = std::sync::Arc::new(chio_kernel::admission_operation::RetainedToolOrigins::new(
        std::sync::Arc::new(chio_kernel::admission_operation::InProcessToolCustody::new(
            std::sync::Arc::new(fence),
        )),
    ));
    let admission = execute_runtime_admission_loop(
        &steps,
        &keys,
        &crate::kernel::LoopbackStores {
            authority: &authority,
            receipt_store: &receipt_store,
            origins: &origins,
        },
        now_unix_ms,
        out_dir,
    )?;
    if generate_fixture {
        fixture_generation::assemble_qualified_fixture(
            seeds,
            &run_id,
            &steps,
            out_dir,
            now_unix_ms,
            admission,
            static_baseline,
        )
    } else {
        assemble_runtime_loopback_outputs(
            seeds,
            &run_id,
            &steps,
            out_dir,
            now_unix_ms,
            admission,
            static_baseline,
        )
    }
}

/// The receipt store every step's kernel shares. It verifies receipts under
/// the steps' Receipt pins and capability lineage under their Capability pins.
fn open_runtime_loopback_receipt_store(
    path: &Path,
    keys: &[keys::LoopbackStepKeys],
) -> Result<chio_store_sqlite::SqliteReceiptStore, RuntimeLoopbackError> {
    use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
    let refused = |error: String| {
        RuntimeLoopbackError::message(format!("Chio runtime loopback receipt trust: {error}"))
    };
    let receipt_keys = keys
        .iter()
        .map(|step| keys::public_key(&step.vendor_receipt))
        .collect::<Result<Vec<_>, _>>()?;
    let capability_keys = keys
        .iter()
        .map(|step| keys::public_key(&step.capability))
        .collect::<Result<Vec<_>, _>>()?;
    let enrolled = DisjointRoleKeys::from_pins(
        receipt_keys
            .iter()
            .map(|key| (AuthorityRole::Receipt, key.clone())),
    )
    .map_err(|error| refused(error.to_string()))?;
    let trusted = chio_kernel::receipt_store::TrustedKernelKeys::new(receipt_keys, &enrolled)
        .map_err(|error| refused(error.to_string()))?;
    let lineage = DisjointRoleKeys::from_pins(
        capability_keys
            .into_iter()
            .map(|key| (AuthorityRole::Capability, key)),
    )
    .map_err(|error| refused(error.to_string()))?;
    let store = chio_store_sqlite::SqliteReceiptStore::open(
        path,
        chio_kernel::receipt_store::ReceiptTrustSource::fixed(trusted),
    )
    .map_err(|error| {
        RuntimeLoopbackError::message(format!("Chio runtime loopback receipt store open: {error}"))
    })?;
    Ok(store.with_export_signer_keys(std::sync::Arc::new(lineage)))
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

#[cfg(all(test, windows))]
mod windows_authority_tests {
    use super::run_runtime_loopback_scenario;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn runtime_loopback_rejects_authority_before_startup_mutates_paths(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "chio-runtime-harness-windows-authority-{}-{unique}",
            std::process::id()
        ));
        let store_dir = root.join("store");
        let out_dir = root.join("out");
        let scenario = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../examples/chio-3vendor/fixtures/runtime-spine/scenario.json");

        assert!(!root.exists(), "temporary test path already exists");
        let error =
            match run_runtime_loopback_scenario(&scenario, &store_dir, 1_800_000_001_000, &out_dir)
            {
                Ok(()) => {
                    return Err(std::io::Error::other(
                        "Windows runtime loopback authority startup unexpectedly succeeded",
                    )
                    .into());
                }
                Err(error) => error,
            };

        assert_eq!(
            error.to_string(),
            "Chio runtime loopback authority platform: invalid sqlite authority store: \
             sqlite authority serving requires Unix file identity and positioned I/O"
        );
        assert!(
            !store_dir.exists(),
            "authority preflight created store state"
        );
        assert!(
            !out_dir.exists(),
            "authority preflight created output state"
        );
        assert!(!root.exists(), "authority preflight created caller paths");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        run_runtime_loopback_scenario, step_admission_binding,
        validate_step_admission_binding_counts,
    };
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Deterministic loopback role seeds for these tests only.
    pub(crate) fn role_seeds(
    ) -> Result<chio_attest_loopback::LoopbackRoleSeeds, crate::RuntimeLoopbackError> {
        let hex = |byte: u8| format!("{byte:02x}").repeat(32);
        let document = serde_json::json!({
            "schema": chio_attest_loopback::LOOPBACK_ROLE_SEEDS_SCHEMA,
            "leaseAuthoritySeedHex": hex(11),
            "governanceAuthoritySeedHex": hex(12),
            "revocationAuthoritySeedHex": hex(13),
            "runtimePolicyIssuerSeedHex": hex(42),
            "buyerDsseSeedHex": hex(14),
            "buyerReceiptSeedHex": hex(15),
            "vendors": [
                {"vendorId": "vendor-a", "dsseSeedHex": hex(21), "receiptSeedHex": hex(24)},
                {"vendorId": "vendor-b", "dsseSeedHex": hex(22), "receiptSeedHex": hex(25)},
                {"vendorId": "vendor-c", "dsseSeedHex": hex(23), "receiptSeedHex": hex(26)},
            ],
        });
        chio_attest_loopback::LoopbackRoleSeeds::from_json(&document.to_string()).map_err(|error| {
            crate::RuntimeLoopbackError::message(format!("test role seeds: {error}"))
        })
    }

    pub(super) fn temp_root(label: &str) -> Result<PathBuf, crate::RuntimeLoopbackError> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| {
                crate::RuntimeLoopbackError::message(format!(
                    "runtime loopback temp clock failed: {error}"
                ))
            })?;
        Ok(std::env::temp_dir().join(format!(
            "chio-runtime-harness-{label}-{}-{}",
            std::process::id(),
            duration.as_nanos()
        )))
    }

    fn read_json(path: &Path) -> Result<serde_json::Value, crate::RuntimeLoopbackError> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            crate::RuntimeLoopbackError::message(format!(
                "failed to read runtime loopback output {}: {error}",
                path.display()
            ))
        })?;
        serde_json::from_str(&text).map_err(|error| {
            crate::RuntimeLoopbackError::message(format!(
                "failed to parse runtime loopback output {}: {error}",
                path.display()
            ))
        })
    }

    pub(super) fn write_executable_scenario(
        source: &Path,
        destination: &Path,
    ) -> Result<(), crate::RuntimeLoopbackError> {
        let mut scenario = read_json(source)?;
        let arguments = [
            serde_json::json!({
                "caseRef": "refund-250",
                "tool": "read_refund_case",
                "workflowId": "wf-chio-refund-001"
            }),
            serde_json::json!({
                "caseRef": "refund-250",
                "tool": "verify_customer",
                "workflowId": "wf-chio-refund-001"
            }),
            serde_json::json!({
                "caseRef": "refund-250",
                "tool": "stage_refund",
                "workflowId": "wf-chio-refund-001"
            }),
        ];
        let tool_arg_sha256s = [
            "3f31b68cde492ccb216e04bb62d975141dbed7b3c4f96a73d21398eaa88fb5cc",
            "5e9312cae8fac5f26d60c004f5e371a48d649b1c5fb234803727f478d18a0ccd",
            "47e6e096b5d5888a3f90d057de3bce595d8ea5dd8624ccde387bb739d5a6464b",
        ];
        let host_kernel_ids = [
            "did:chio:vendor-a",
            "did:chio:vendor-b",
            "did:chio:vendor-c",
        ];
        let capability_ids = [
            "lease-vendor-a-read",
            "lease-vendor-b-kyc",
            "lease-vendor-c-refund",
        ];
        let steps = scenario
            .get_mut("steps")
            .and_then(serde_json::Value::as_array_mut)
            .ok_or_else(|| {
                crate::RuntimeLoopbackError::message(
                    "runtime loopback fixture scenario has no steps".to_string(),
                )
            })?;
        if steps.len() != arguments.len() {
            return Err(crate::RuntimeLoopbackError::message(format!(
                "runtime loopback fixture has {} steps, expected {}",
                steps.len(),
                arguments.len()
            )));
        }
        for (index, step) in steps.iter_mut().enumerate() {
            let step_object = step.as_object_mut().ok_or_else(|| {
                crate::RuntimeLoopbackError::message(format!(
                    "runtime loopback fixture step {index} is not an object"
                ))
            })?;
            step_object.insert("arguments".to_string(), arguments[index].clone());
            let request = step_object
                .get_mut("request")
                .and_then(serde_json::Value::as_object_mut)
                .ok_or_else(|| {
                    crate::RuntimeLoopbackError::message(format!(
                        "runtime loopback fixture step {index} has no request"
                    ))
                })?;
            request.insert(
                "toolArgsSha256".to_string(),
                serde_json::Value::String(tool_arg_sha256s[index].to_string()),
            );
            request.insert(
                "hostKernelId".to_string(),
                serde_json::Value::String(host_kernel_ids[index].to_string()),
            );
            request.insert(
                "capabilityId".to_string(),
                serde_json::Value::String(capability_ids[index].to_string()),
            );
            let binding = step_object
                .get_mut("admissionBundle")
                .and_then(serde_json::Value::as_object_mut)
                .and_then(|bundle| bundle.get_mut("binding"))
                .and_then(serde_json::Value::as_object_mut)
                .ok_or_else(|| {
                    crate::RuntimeLoopbackError::message(format!(
                        "runtime loopback fixture step {index} has no admission bundle binding"
                    ))
                })?;
            binding.insert(
                "toolArgsSha256".to_string(),
                serde_json::Value::String(tool_arg_sha256s[index].to_string()),
            );
            binding.insert(
                "hostKernelId".to_string(),
                serde_json::Value::String(host_kernel_ids[index].to_string()),
            );
            binding.insert(
                "capabilityId".to_string(),
                serde_json::Value::String(capability_ids[index].to_string()),
            );
            let profile = step_object
                .get_mut("admissionProfile")
                .and_then(serde_json::Value::as_object_mut)
                .ok_or_else(|| {
                    crate::RuntimeLoopbackError::message(format!(
                        "runtime loopback fixture step {index} has no admission profile"
                    ))
                })?;
            profile.insert(
                "localKernelId".to_string(),
                serde_json::Value::String(host_kernel_ids[index].to_string()),
            );
            profile.insert(
                "issuedAtUnixMs".to_string(),
                serde_json::Value::from(1_700_000_000_000_u64),
            );
            profile.insert(
                "expiresAtUnixMs".to_string(),
                serde_json::Value::from(1_900_000_000_000_u64),
            );
        }
        let scenario_text = serde_json::to_string_pretty(&scenario).map_err(|error| {
            crate::RuntimeLoopbackError::message(format!(
                "runtime loopback executable scenario JSON failed: {error}"
            ))
        })?;
        std::fs::write(destination, format!("{scenario_text}\n")).map_err(|error| {
            crate::RuntimeLoopbackError::message(format!(
                "failed to write runtime loopback executable scenario {}: {error}",
                destination.display()
            ))
        })
    }

    #[test]
    fn step_admission_binding_rejects_more_workflow_steps_than_admission_ids() {
        let error = match validate_step_admission_binding_counts(2, 1) {
            Ok(()) => panic!("accepted mismatched workflow/admission id counts"),
            Err(error) => error,
        };

        assert!(error
            .to_string()
            .contains("workflow step count 2 did not match admission id count 1"));
    }

    #[test]
    fn step_admission_binding_uses_exact_index_without_fallback(
    ) -> Result<(), crate::RuntimeLoopbackError> {
        let ids = ["admission-a".to_string(), "admission-b".to_string()];

        let binding = step_admission_binding(1, &ids)?;

        assert_eq!(binding, "admission-b");
        Ok(())
    }

    fn read_receipt(
        path: &Path,
    ) -> Result<chio_core::receipt::body::ChioReceipt, crate::RuntimeLoopbackError> {
        serde_json::from_value(read_json(path)?).map_err(|error| {
            crate::RuntimeLoopbackError::message(format!(
                "failed to decode runtime loopback receipt {}: {error}",
                path.display()
            ))
        })
    }

    /// The runtime spine's third step is a destructive refund. No
    /// destructive admission gate exists, so the kernel refuses it and no
    /// proof package is regenerated. The routine steps before it are
    /// admitted under the seeded vendor Receipt keys.
    #[test]
    fn runtime_loopback_refuses_destructive_admission_before_proof_regeneration(
    ) -> Result<(), crate::RuntimeLoopbackError> {
        let root = temp_root("destructive-refusal")?;
        let store_dir = root.join("store");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&root).map_err(|error| {
            crate::RuntimeLoopbackError::message(format!(
                "failed to create runtime loopback temp root {}: {error}",
                root.display()
            ))
        })?;
        let fixture_scenario = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../examples/chio-3vendor/fixtures/runtime-spine/scenario.json");
        let scenario = root.join("scenario.json");
        write_executable_scenario(&fixture_scenario, &scenario)?;
        let seeds = role_seeds()?;

        let error = match run_runtime_loopback_scenario(
            &seeds,
            &scenario,
            &store_dir,
            1_800_000_001_000,
            &out_dir,
        ) {
            Ok(()) => panic!("destructive runtime admission must be refused"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "Chio runtime loopback rejected request: destructive_admission_gate_unavailable"
        );

        for (index, name) in [
            "runtime-admission-receipt-1.json",
            "runtime-admission-receipt-2.json",
        ]
        .into_iter()
        .enumerate()
        {
            let receipt = read_receipt(&out_dir.join(name))?;
            assert!(
                matches!(
                    receipt.decision,
                    Some(chio_core::receipt::decision::Decision::Allow)
                ),
                "{name} was not admitted"
            );
            let vendor_receipt = seeds.vendor_receipt_signer(index).map_err(|error| {
                crate::RuntimeLoopbackError::message(format!("vendor receipt seed: {error}"))
            })?;
            assert_eq!(
                receipt.signer,
                crate::keys::public_key(&vendor_receipt)?.id()
            );
        }
        let refused = read_json(&out_dir.join("runtime-admission-receipt-3.json"))?;
        assert_eq!(
            refused
                .pointer("/metadata/chio_runtime/failure_code")
                .and_then(serde_json::Value::as_str),
            Some("destructive_admission_gate_unavailable")
        );
        let proof_report = read_json(&out_dir.join("proof-regeneration-report.json"))?;
        assert_eq!(
            proof_report
                .get("accepted")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert_eq!(
            proof_report
                .get("failureCode")
                .and_then(serde_json::Value::as_str),
            Some("destructive_admission_gate_unavailable")
        );
        for absent in [
            "proof-package.json",
            "verifier-report.json",
            "runtime-proof-parity-report.json",
            "runtime-proof-regeneration-input.json",
        ] {
            assert!(!out_dir.join(absent).exists(), "{absent} was written");
        }

        std::fs::remove_dir_all(&root).map_err(|error| {
            crate::RuntimeLoopbackError::message(format!(
                "failed to remove runtime loopback temp output {}: {error}",
                root.display()
            ))
        })?;
        Ok(())
    }
}
