# chio-appraisal architecture

## Responsibility and boundary

This crate owns appraisal projections, attestation-record authentication,
import policy
reports, and marketplace invocation pricing. It stores no evidence and performs
no network I/O. Applications supply evidence, authority pins, policy, and time.

An appraisal's projected verdict describes carried fields. Only the explicit
signed-record boundary can authenticate an authority's assertions for local
assurance promotion. Hardware evidence verification, authority authorization,
revocation, and live challenge binding are supplied by the surrounding system.

## Structure

| Module | Responsibility |
| --- | --- |
| `types` | Schema constants, appraisal/import records, descriptors and errors. |
| `appraisal` | Claim projection, result IDs, vocabulary helpers and import evaluation. |
| `attestation_verification` | Unsigned observation and pinned signed-record boundaries. |
| `artifact_inventory` | Supported bridges, claim vocabulary and reason taxonomy. |
| `marketplace_pricing` | Checked invocation prices and fiscal discount adapters. |

`marketplace_pricing` is a public module. Other modules expose their public
items through root re-exports. Shared canonical, capability, crypto, receipt,
and error APIs come from `chio-core-types`.

## Data and control flow

`derive_runtime_attestation_appraisal` dispatches on the four supported schemas.
Each projection copies selected vendor claims into normalized assertions and
retains vendor-specific claims. Unknown schemas return `UnsupportedSchema`.
Derivation itself performs no authority-signature or hardware-quote check.

`verify_signed_runtime_attestation_record` compares the envelope signer to a
caller-provided key ID, resolves it under `AttestationAuthority`, verifies the
envelope and builds the record from the verified body.
Record construction derives claims, projects workload identity, and evaluates
local trust policy. Without configured rules, valid evidence remains locally
unaccepted with effective tier `None`. The unsigned entry point rejects a
record that would become locally accepted.

Imported results pass through `evaluate_imported_runtime_attestation_appraisal`.
The independent resolver must enroll the signer under `TrustServiceAttestation`.
Authentication failure returns an error before policy evaluation. For verified
results the evaluator collects reasons from schema/family mismatches, age limits,
exporter acceptance, and populated local policy restrictions. Any rejection
reason sets tier `None`; a maximum-tier cap can instead produce `Attenuate`.
Result IDs derive from SHA-256 over canonical result content.

## Trust and invariants

An empty or mismatched local signer ID set rejects the import. Issuer,
verifier family, age and claim restrictions can further narrow acceptance.
Callers must supply trusted policy and resolver configuration independently
of the exporter. Age calculations use saturating subtraction.

`compute_checked_marketplace_invocation_price` validates nonblank, unpadded
tenant IDs and three uppercase ASCII currency letters, then applies the fixed
0/5/10/20 percent tier discounts with integer truncation. Zero prices remain
zero. Currency validation checks shape rather than membership in a currency
registry. Fiscal pricing resolves governed discounts, explicit fallback, or
denial and uses checked arithmetic. The compatibility helper relies on caller
validation; callers establish the reputation tier and persist pricing evidence.

## Dependencies

`chio-core-types` supplies canonical signing, attestation/workload evidence,
trust policy, and `SignedExportEnvelope`. `chio-fiscal` resolves governed
marketplace discounts. Serde defines portable records; `serde_json` carries
vendor claim values and canonical ID inputs. `thiserror` defines typed pricing
and attestation verification errors. No Cargo features are declared.

## Verification

Use `cargo test -p chio-appraisal`.
`tests/authentication.rs` checks unsigned promotion rejection, signer pins,
field tampering, freshness, and identity binding. `tests.rs` covers all four
claim projections, local attenuation, and age
limits. Pricing tests cover tier discounts, zero prices, upper monetary bounds,
input validation, and fiscal discount arithmetic. The public integration smoke
test checks the vocabulary schema contract.

[README](README.md) · [Underwriting](../chio-underwriting/README.md)
