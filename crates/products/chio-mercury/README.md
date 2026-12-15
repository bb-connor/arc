# chio-mercury

`chio-mercury` provides the `mercury` binary for packaging release-control
workflow evidence. It loads Chio evidence exports, adds the contracts from
`chio-mercury-core`, and writes proof, inquiry, reviewer, and distribution
artifacts to local files.

## Usage

Run this offline example from the workspace root with Bash. The built-in
`MercuryPilotScenario::gold_release_control()` fixture supplies the workflow;
all generated databases and JSON files stay in a fresh temporary directory.
Commands that sign a run need operator role custody: `--role-seed-dir` holds
private `chio-seed.v1` files (mode 0600) for the Capability, Receipt and
Checkpoint roles, and `--authority-pins` names the `capability`, `subject`,
`receipt` and `checkpoint` public keys (`pk1.` text), supplied independently
of the seeds. Verification pins the Receipt and Checkpoint keys from the same
registration, never from the run.

```bash
mercury_example_dir="$(mktemp -d "${TMPDIR:-/tmp}/chio-mercury-example.XXXXXX")"
trap 'rm -rf -- "$mercury_example_dir"' EXIT
# Provision $seeds and $pins from your custody process first.
cargo run -p chio-mercury -- pilot export \
  --role-seed-dir "$seeds" --authority-pins "$pins" \
  --output "$mercury_example_dir/pilot"
jq '{schema: "chio.verifier-trust.v1", kernels: [{receipt: .receipt, checkpoint: .checkpoint}], exchange_keys: [], root_policy_keys: []}' \
  "$pins" > "$mercury_example_dir/verifier-trust.json"
cargo run -p chio-mercury -- --json verify \
  --input "$mercury_example_dir/pilot/primary/proof-package.json" \
  --trust "$mercury_example_dir/verifier-trust.json"
```

The export includes primary and rollback receipt databases, evidence exports,
proof packages, and a primary inquiry package. The JSON verification report
has `verifierEquivalent: false`.

| Command | Inputs and result |
| --- | --- |
| `proof export` | Evidence directory, bundle manifests, and a `chio.verifier-trust.v1` trust file (`--trust`); writes a `chio.mercury.proof_package.v1` package. Every `--bundle-manifest` must match a bundle reference signed into the receipts and every signed reference must have its manifest, and every packaged receipt needs exactly one checkpoint inclusion proof. |
| `inquiry export` | Proof package, audience, and a trust file (`--trust`); writes a `chio.mercury.inquiry_package.v1` package with a deterministic rendered projection. |
| `verify` | Current proof or inquiry JSON and a trust file (`--trust`); prints the verification steps with `--explain`. |
| `pilot export` | Built-in scenario; creates signed synthetic receipts and checkpoints. |
| `supervised-live export` | Typed capture JSON; requires export-ready control state. |
| `supervised-live qualify` | Built-in capture and pilot; writes fixture qualification artifacts. |

Review and distribution subcommands also expose `export` and `validate`.
They assemble local packages through the shared workflow, including governance,
assurance, OEM, trust-network, account, and portfolio contracts. `validate`
writes a validation report and a decision record with predefined scope text.
These records describe the fixture exercise.

## Guarantees

- `build_proof_package` verifies evidence through `chio-bundle-verify` with the
  verifier-owned trust file.
- Every CLI verdict and export calls `verify_with_trusted_kernel_keys` with
  independent Receipt and Checkpoint pins: `verify`, `proof export`, and
  `inquiry export` take them from the `--trust` file, and the pipeline exports
  from the `--authority-pins` registration. A run never pins the keys it signed
  with. The core integrity-only check selects no trusted keys.
- Pipeline exports sign capabilities, receipts and checkpoints with distinct
  Capability, Receipt and Checkpoint seeds. A missing seed, a seed that does not
  match its registered pin, or one key registered for two purposes refuses the
  export before anything is signed.
- Mercury enforces the trust file's `kernels[].receipt` and `kernels[].checkpoint`
  keys and requires a Checkpoint pin for every kernel. A trust file that sets
  `exchange_keys`, `root_policy_keys`, `idp_keys`, `pep_keys`,
  `checkpoint_trust_anchor` or `required_columns` is refused with
  `bundle-feature-unsupported`, so a Mercury verdict never accepts a trust file
  `chio-verify` would refuse. An unpinned signer is refused with
  `bundle-trust-missing`, as in `chio-verify`.
- `proof export` refuses a bundle manifest without a signed receipt reference,
  a signed reference without its manifest, and a receipt without exactly one
  checkpoint inclusion proof; no output is written.
- `read_json_file` rejects duplicate keys through `decode_signed` and refuses
  input larger than `MAX_JSON_INPUT_BYTES` (16 MiB).
- `ensure_empty_directory` rejects nonempty export directories.
  `write_json_file` creates parent directories and can overwrite an individual
  file selected by the caller.

## Status

Implemented as a local evidence CLI with synthetic pilot and capture exports.
`populate_mercury_receipt_store` signs modeled events directly; it does not run
an external trading tool through kernel admission. The supervision mode and
release gates are supplied capture data. Product package names and generated
qualification decisions do not establish deployment acceptance.

There are no package-defined Cargo features. CLI tests exercise filesystem
exports, verification, duplicate-key rejection, and package validation.

## Related

- [Architecture](ARCHITECTURE.md)
- [Receipt contract](../../../spec/PROTOCOL.md#6-receipt-contract)
- [Mercury core](../chio-mercury-core/README.md)
- [Control plane](../../platform/chio-control-plane/README.md)
- [License](../../../LICENSE)
