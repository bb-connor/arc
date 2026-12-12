# skel-w4-platform (part): `chio-http-core` (owner card `w4-platform`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: only `chio-http-core`, the one `w4-platform` crate in this brief. `crate-migration-order.md` gives `w4-platform` ten crates; the other nine (`chio-config`, `chio-finding-hosted-edge`, `chio-http-session`, `chio-transaction-passport`, `chio-risk-comptroller`, `chio-commerce-order`, `chio-enterprise-export`, `chio-trust-market-context`, `chio-agent-web-interop`) are not read here. `chio-http-serve` is not included: it has no `chio-*` dependency and `chio-http-core` does not depend on it (both `Cargo.toml` files), and the map assigns it to `w1-sweep`; its facts are in `skel-w4-protocol.md` section 2b. Read with `git show` and `git grep` on `origin/main` in this one crate folder. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | owning card | other cards that touch it |
|---|---|---|---|
| `crates/platform/chio-http-core` | "Protocol-agnostic HTTP security types for the Chio kernel" | `w4-platform` (map line 193) | Phase A: a1a (`src/receipt.rs` floor call at 380-386), a1b (test at 701-718), a8a (capability handles, `present_capability`), a8g (execution nonce), a8i-1a (verified caller type), a8i-1b, a8i-2 (subject proof), a8n, a8n-2 (handle store); w3a names it as a downstream `KernelConfig` builder |

Dependencies that matter here: `chio-core`, `chio-core-types`, `chio-kernel`, `chio-cross-protocol`, `chio-egress-contract`, `chio-store-sqlite` (dev, back edge to `w5-store-sqlite`). No direct `ed25519-dalek`, `p256`, `ring` or `jsonwebtoken`. Dependents in the brief's scope: `chio-tower` and `chio-openapi` (`w4-protocol`).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

### `crates/platform/chio-http-core`

Counts: 33 production rows, 182 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/authority.rs:401` | `build` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/authority.rs:402` | `build` | key-encoding | subject.to_hex |  |
| `src/authority.rs:573` | `assemble` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/authority.rs:574` | `assemble` | key-encoding | subject.to_hex |  |
| `src/authority.rs:663` | `evaluate` | sign | sign_decision_receipt |  |
| `src/authority.rs:893` | `sign_decision_receipt` | sign | sign_decision_receipt |  |
| `src/authority.rs:897` | `sign_decision_receipt` | sign | sign_receipt |  |
| `src/authority.rs:913` | `finalize_receipt` | sign | sign_receipt |  |
| `src/authority.rs:931` | `sign_transport_deny_receipt` | sign | sign_transport_deny_receipt |  |
| `src/authority.rs:969` | `sign_transport_deny_receipt` | sign | sign |  |
| `src/authority.rs:995` | `finalize_decision_receipt` | sign | sign |  |
| `src/authority.rs:1096` | `kernel_capability_for_nonce_retry` | sign | sign |  |
| `src/authority.rs:1100` | `sign_receipt` | sign | sign_receipt |  |
| `src/authority.rs:1135` | `sign_receipt` | sign | sign |  |
| `src/authority.rs:1373` | `validate_capability_token` | verify | verify_integrity_embedded_key |  |
| `src/evaluation.rs:50` | `from_http_receipt` | verify | verify_integrity_embedded_key |  |
| `src/evaluation.rs:72` | `from_http_receipt` | key-encoding | _key.to_hex |  |
| `src/identity.rs:19` |  | hash-for-id | key_hash |  |
| `src/receipt.rs:25` |  | schema | _SCHEMA: &str =,"chio.http-receipt.v1" | `chio.http-receipt.v1` |
| `src/receipt.rs:196` | `sign` | sign | sign_wrapped | `chio.http-receipt.v1` |
| `src/receipt.rs:260` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:268` | `verify_integrity_embedded_key` | verify | verify_wrapped | `chio.http-receipt.v1` |
| `src/receipt.rs:362` | `to_chio_receipt_with_keypair` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:368` | `to_chio_receipt_with_keypair` | sign | sign |  |
| `src/receipt.rs:373` | `verify_chio_receipt_projection` | verify | verify_chio_receipt_projection |  |
| `src/receipt.rs:377` | `verify_chio_receipt_projection` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:381` | `verify_chio_receipt_projection` | verify | verify_signature,verify_signature_with_floor |  |
| `src/regulatory_api.rs:25` |  | schema | _SCHEMA: &str =,"chio.regulatory.receipt-export.v1" | `chio.regulatory.receipt-export.v1` |
| `src/regulatory_api.rs:233` | `handle_regulatory_receipts_signed` | sign | sign_regulatory_export |  |
| `src/regulatory_api.rs:240` | `sign_regulatory_export` | sign | sign_regulatory_export |  |
| `src/regulatory_api.rs:244` | `sign_regulatory_export` | sign | sign |  |
| `src/regulatory_api.rs:252` | `verify_regulatory_export` | verify | verify_regulatory_export | `chio.regulatory.receipt-export.v1` |
| `src/regulatory_api.rs:270` | `verify_regulatory_export` | verify | verify_signature |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/authority/tests.rs` | test | 7 | 1 | 0 | 12 | 1 | 0 |  |
| `src/compliance.rs` | test (inline mod) | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `src/identity.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 |  |
| `src/receipt.rs` | test (inline mod) | 26 | 22 | 0 | 2 | 0 | 0 | `chio.http-receipt.v1`, `chio.receipt.v1` |
| `src/regulatory_api.rs` | test (inline mod) | 0 | 1 | 0 | 3 | 0 | 0 |  |
| `tests/approvals_endpoints.rs` | test | 11 | 0 | 0 | 21 | 0 | 0 | `chio.threshold-approval-proposal.v1` |
| `tests/approvals_endpoints/schema_refusal.rs` | test | 1 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/authority_input.rs` | test | 3 | 0 | 2 | 0 | 0 | 0 |  |
| `tests/compliance_score_endpoint.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/emergency_endpoints.rs` | test | 0 | 0 | 0 | 3 | 1 | 0 |  |
| `tests/evaluate_plan_endpoint.rs` | test | 0 | 0 | 0 | 6 | 5 | 0 |  |
| `tests/execution_nonce.rs` | test | 2 | 3 | 0 | 5 | 2 | 1 | `chio.execution_nonce.v1` |
| `tests/receipt_evidence.rs` | test | 4 | 5 | 1 | 0 | 0 | 0 |  |
| `tests/regulatory_api.rs` | test | 1 | 2 | 0 | 5 | 0 | 0 |  |
| `tests/security_binding.rs` | test | 4 | 6 | 4 | 0 | 4 | 0 |  |

Read by hand [R]:
- One key per authority. `HttpAuthority` holds `keypair: Arc<Keypair>` (`src/authority.rs:81`), passed in by the caller (`new`, `new_ephemeral` `:465, 479`; builder `build`/`assemble` `:389, 561`). The builder adds that key's public key to `trusted_capability_issuers` (`:396-399`, `:569-572`) and hands a clone to `ChioKernel` as its kernel key (`:406`, `:577`).
- The same key signs `HttpReceipt` (`chio.http-receipt.v1`; `:969`, `:995`, `:1135` via `HttpReceipt::sign`, which calls `keypair.sign_wrapped` at `src/receipt.rs:196`) and a `CapabilityToken` for the nonce retry path (`kernel_capability_for_nonce_retry`, `:1077-1097`; issuer `self.keypair.public_key()`, signed at `:1096`).
- `src/authority.rs:401` and `:573`: `Keypair::generate().public_key()` makes the kernel subject (`kernel_subject`, `kernel_agent_id` from `to_hex()` at `:402`, `:574`); the secret half is dropped.
- `src/receipt.rs:362-368` `to_chio_receipt_with_keypair` verifies the HTTP receipt, then signs a `ChioReceipt` (`chio.receipt.v1`) with the given keypair; `:373-381` `verify_chio_receipt_projection` calls `verify_signature_with_floor(&self.kernel_key, ReceiptCryptoFloor::AllowHybrid)` (a1a's target, still present, so a1a is not merged at `2949907fc5`).
- `src/authority.rs:1373` `validate_capability_token` checks `verify_integrity_embedded_key` on the presented capability.
- `src/regulatory_api.rs:25` `REGULATORY_RECEIPT_EXPORT_SCHEMA`; `sign_regulatory_export` `:240-244` (`SignedExportEnvelope::sign`), caller `handle_regulatory_receipts_signed` `:233`; `verify_regulatory_export` `:252-270` (`verify_signature(expected_signer)`). Role table: no caller outside the file's `#[cfg(test)]` module (`:274`).
- `src/evaluation.rs:50` `from_http_receipt` verifies the receipt with its embedded key.
- `src/identity.rs:19` `key_hash: String` is a hashed API key field of a caller identity, not a key id.
- DPoP: `authority.rs:1047` sends `dpop_proof: None` to the kernel; `:304, 348-352, 431-433` wire a `DpopReplayAuthority`. No DPoP proof is verified in this crate.
- No `caller_proof`, `present_capability` or capability-handle code is on `2949907fc5` (search for `caller_proof` in `src/` finds nothing): cards a8a and a8i-2 are not merged.

## 3. `cutover-wave-items.md` entries naming this crate

- Line 7: "**Presentation envelope gains `keys`** (wave 3, with `chio-http-core`). `CapabilityPresentationRequest` accepts `{"capability": "<token JSON string>", "caller_proof": "<proof>"}` only before the cutover and refuses `keys`. The wave that moves tokens to key ids adds `keys` to the envelope. Source: `a8a-capability-by-reference.md`." (The item says wave 3; the map puts `chio-http-core` in wave 4.)
- Line 198 (hedged signing rule): applies to every wave. Not checked against this crate.
- No other entry names `chio-http-core` (search for `http-core`).

## 4. Role-table ids

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.http-receipt.v1` | `Receipt` | `src/authority.rs:969, 995, 1135`; `src/receipt.rs:196` | `src/authority.rs:1373` is the capability check; receipt verify `src/receipt.rs:260-268`, `:362`, `:377`, `src/evaluation.rs:50` | RT line 109 ("Kernel receipt key of the HTTP authority"); spec 9.1 lines 556-561; registry dump role `none` |
| `chio.receipt.v1` | `Receipt` | `src/receipt.rs:368` | `src/receipt.rs:381` | w1b line 136 |
| capability token (`CHIO_CAPABILITY_SCHEMA`) | `Capability` | `src/authority.rs:1096` (nonce retry, with the same key that signs receipts) | `src/authority.rs:1373` | w1b line 138 |
| `chio.execution_nonce.v1` | `Dispatch` | none in production | test files only (section 2 counts) | w1b line 137; registry dump `dispatch` |

- delete: `chio.regulatory.receipt-export.v1` (`src/regulatory_api.rs:25` schema, `:233-244` sign, `:252-270` verify). RT line 183 (DELETE D1); spec 9.34 line 1331.

## 5. Doc references

- `deleted-id-doc-references.md:272`: `spec/CHIO-PQ-1.md:1352:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:533`: `spec/schemas/chio-wire/v1/README.md:346:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:637`: `spec/schemas/chio-wire/v1/regulatory/receipt-export.schema.json:142:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:823`: `spec/schemas/registry.json:4097:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:977`: `spec/schemas/signed-artifact-examples/chio.regulatory.receipt-export.v1/captured-1.json:61:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:978`: `spec/schemas/signed-artifact-examples/chio.regulatory.receipt-export.v1/captured-2.json:5:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:1151`: `spec/schemas/signed-artifact-schemas.json:3482:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:1291`: `spec/wire-schemas.lock:4983:chio.regulatory.receipt-export.v1`

## 6. Facts the skeleton could not settle

- `HttpAuthority` signs `chio.http-receipt.v1` (Receipt) and a `CapabilityToken` (Capability) with one `Keypair` (`authority.rs:1096`). Under one key per role these are two roles on one key; which key signs the nonce-retry capability after the cutover is not stated in RT or w1b.
- `authority.rs:401, 573` draw `Keypair::generate()` only for a public key (the pattern card a8c fixes elsewhere). a8c does not list `chio-http-core`.
- `cutover-wave-items.md` line 7 places the presentation envelope `keys` in "wave 3, with `chio-http-core`"; the map places the crate in wave 4 (`w4-platform`).
- The order of a8a, a8i-2, a8n against this crate's cutover: none is merged at `2949907fc5`; how much of their code the `w4-platform` card will find on the cutover branch depends on the sync.
- `src/receipt.rs:381` uses `ReceiptCryptoFloor::AllowHybrid`; a1a deletes floors. Not merged at `2949907fc5`.
- `chio-http-core` test targets need `chio-store-sqlite` (`w5-store-sqlite`; map back edge, rule 4).
- Callers of `PublicKey::to_hex` in production (`authority.rs:402, 574`) are not in `cutover-wave-items.md` lines 169-176.
