# Architecture

## Responsibility and boundary

`QuoteVerifier` binds a TEE quote to a kernel `KeyId` and a receipt root.
Verification errors remain typed through `AttestError`. Consumers decide
whether the returned evidence meets their local admission policy.

## Structure

| Module | Responsibility |
| --- | --- |
| `quote` | TEE families, TCB status, 64-byte report-data binding |
| `tdx`, `sev_snp`, `nitro`, `tee_signature` | Optional quote parsing, collateral checks, ECDSA |
| Kani modules | Direct report-data harnesses and separate quote outcome models |

## Trust and invariants

`expect_report_data` hashes the domain string `chio.tee.report-data.v1\0`,
the 32-byte kernel `KeyId` and the 32-byte receipt root, then zero-pads to
64 bytes. Quote verifiers compare all 64 bytes. SEV-SNP adds a 48-byte
launch digest pin; Nitro adds PCR0 and a five-minute timestamp skew check.
TDX checks header vendor/key type and TCB recovery id, without an explicit
expected workload measurement.

Quote collateral is caller-supplied: chain helpers require nonempty links,
at least two entries, a distinct leaf, and root-byte equality. They do not
verify certificate-link signatures. TCB status and validity windows are
supplied values. Raw SEC1 fixture leaf keys are accepted by ECDSA helpers.
These checks support deterministic corpora; they do not establish vendor
endorsement authenticity or real hardware attestation by themselves.

## Dependencies

Optional P-256/P-384 and COSE dependencies implement quote signature checks.
Core types supply the `KeyId` and hashing.

## Verification

Run `cargo test -p chio-attest-verify` and
`cargo test -p chio-attest-verify --features tee-quotes`.
Quote integration tests hash-pin synthetic corpora and exercise malformed,
measurement, binding, signature, and root-rotation failures.
Kani quote models cover their local outcome logic; runtime quote implementations
are exercised by tests.

[README](README.md) | [Serialization](../../../spec/PROTOCOL.md#41-canonical-json)
