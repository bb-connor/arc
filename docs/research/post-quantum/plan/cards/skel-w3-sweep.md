# skel-w3-sweep: wave 3 sweep of eight protocol, platform, security, trust and SDK crates

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the eight crates that `crate-migration-order.md` assigns to `w3-sweep` (wave 3, 8 crates, 140 hits, size M, "to write"; map line 29). Read with `git show`, `git ls-tree` and `git grep` on `origin/main`, one crate folder at a time. Nothing was built or run. "RT" is `cards/role-table-ruled.md`; "CWI" is `cards/cutover-wave-items.md`; "map" is `crate-migration-order.md`.

## 1. Crates

Card `w3-sweep`, wave 3. Map hit count for the card: 140.

| crate path | purpose (`Cargo.toml` description) | map line, hits | owning card | written cards that touch it (what they cover) |
|---|---|---|---|---|
| `crates/protocol/chio-ag-ui-proxy` | "AG-UI proxy for Chio -- capability-validated interception of agent-to-UI event streams" | 146, 7 | `w3-sweep` | a1a (Phase A: deletes the `CapabilityCryptoFloor` import and argument, `proxy/core.rs:4, 211`, and the `CryptoFloorRejected` arm, `proxy/helpers.rs:12`). Not covered: the receipt signer and verifier, the `Keypair` the proxy holds, `issuer.to_hex()` trust lookup, and the deletion of `chio.ag-ui-receipt.v1` (CWI line 295 gives it to this card). |
| `crates/platform/chio-manifest` | "Chio tool server manifest format: definitions, signing, verification" | 149, 52 | `w3-sweep` | f2-edge-guards section 3.8 (body freeze for `chio.manifest.v1`: role `Manifest`, `public_key` member becomes `signer: KeyId`, `signer_key` leaves `SignedManifest`, F-E8, F-E9 `signed_manifest_digest` over the signature, five negative tests; it names "the wave 5 card for `chio-manifest`"). Not covered: the Rust migration of `sign_manifest`, `verify_manifest`, `PublicKey::from_hex` in `load_existing_verified_manifest_registry` and the 131 test sites. |
| `crates/security/chio-cage` | "Verified manifest admission and retained-resource boundary for native tools" | 155, 19 | `w3-sweep` | f2-edge-guards (names "wave 5 (`chio-manifest`, `chio-cage`, ...)" as the wave that changes the Rust, line 332); a8e-2 (Phase A, openssl plumbing; no crypto site here). Not covered: the cage receipt signer (`SigningBackend`), the embedded-key verifies with a pinned-key equality, the launch-receipt digest over a signed receipt. |
| `crates/trust/chio-selective-disclosure` | "Real BBS selective disclosure projections and proof packages for Chio receipts" | 156, 37 | `w3-sweep` | a8p (Phase A: says `kernel_key` stays a disclosed message, line 61); security-properties-tests N6 (`chio.sd.presentation.v1`, "disclosure logic is WS4"); RT rows 41, 49, 69, 221, 223 (delete ids); BBS deletion ruling (`ASSUMPTIONS.md:59`; MASTER-PLAN lines 13 and 182). No written card owns the code removal. |
| `crates/protocol/chio-tool-call-fabric` | "Provider-agnostic tool-call fabric for Chio LLM adapter integrations" | 157, 10 | `w3-sweep` | a8s (Phase A: adds `src/bedrock_iam.rs` with `chio.bedrock.iam-principals.v1`, role `OperatorConfig`; table row "4 (protocol adapters)" at a8s line 176); f2-edge-guards section 3.9 (that body). Not covered: `sign_provenance` / `verify_signed_provenance` and the deletion of `chio.provenance-stamp.v1` (CWI line 295). |
| `crates/trust/chio-attest-buyer-core` | "Offline Chio proof package verifier" | 159, 1 | `w3-sweep` | a8p (Phase A: deletes `report.rs:143-156`, the workflow kernel-signature check); a8p-1 (Phase A: refuse an empty vendor signer list at `report.rs:164-173`); f2-proof-bundles (line 200 names "wave 3 `chio-attest-buyer-core`"; P3 at line 304); w1b (DSSE read, lines 356, 376); w2d (line 214: `chio-federation-authority` frontier waits for this crate). Not covered: revocation checkpoint verify, lease and governance receipt key pins, bilateral DSSE call, BBS proof verify, `Keyid::from_public_key` fingerprints, trust bundle key text. |
| `crates/sdk/chio-bindings-ffi` | "C ABI bindings for deterministic Chio SDK invariant helpers" | 160, 14 | `w3-sweep` | w1a (line 210: "Wave 3 fixes ... the FFI error code 31 mapping in `chio-binding-helpers` and `chio-bindings-ffi`"); CWI line 129. Not covered: the Ed25519-named C exports and the C header. Depends only on `chio-binding-helpers` (`Cargo.toml:16`), owned by `w3x`. |
| `crates/protocol/chio-provider-adapter-core` | "Shared provider-adapter primitives for Chio native tool adapters" | 162, 0 | `w3-sweep` | a7e (Phase A: reqwest TLS client in `src/http.rs`). No crypto site (section 2). |

Workspace dependencies (map): `chio-ag-ui-proxy` on `chio-core`, `chio-kernel-core`; `chio-manifest` on `chio-cage-plan`, `chio-core`, `chio-security-types`; `chio-cage` on `chio-cage-init`, `chio-cage-plan`, `chio-core`, `chio-manifest`; `chio-selective-disclosure` on `chio-core-types`, `chio-disclosure-lineage`, `chio-workflow`; `chio-tool-call-fabric` on `chio-core-types`, `chio-manifest`, `chio-security-types`; `chio-attest-buyer-core` on `chio-core-types`, `chio-federation`, `chio-governance`, `chio-selective-disclosure` (feature `bbs`), `chio-workflow`; `chio-bindings-ffi` on `chio-binding-helpers`; `chio-provider-adapter-core` on `chio-core-types`, `chio-tool-call-fabric`. Inside the card, `chio-manifest` comes before `chio-cage` and `chio-tool-call-fabric`; `chio-tool-call-fabric` before `chio-provider-adapter-core`; `chio-selective-disclosure` before `chio-attest-buyer-core`. Outside it, `chio-workflow` is `w3-platform` and `chio-binding-helpers` is `w3x`, both wave 3.

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` and `.inc` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, CWI lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names. Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature. "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions. Production rows are listed one per line and include function definitions as well as call sites. Test sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows and notes marked [R] were read by hand. The brief's own pattern (`sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema`) was also run with `git grep -i` in each folder to catch what the script misses (the BBS rows below).

None of the eight crates uses `ed25519_dalek`, `p256`, `p384`, `ecdsa` or `ring::` directly; all Ed25519 work goes through `chio_core::crypto` (`Keypair`, `PublicKey`, `SigningBackend`, `sign_wrapped`, `verify_wrapped`, `verify_integrity_embedded_key`). The one other signature scheme is BBS through `affinidi-bbs =0.1.0` (optional, feature `bbs`) in `chio-selective-disclosure`.

### `crates/protocol/chio-ag-ui-proxy`

Counts: 10 production rows, 64 test rows.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/proxy/core.rs:200` | `decide_capability_bound_event` | key-encoding | issuer.to_hex |  |
| `src/proxy/core.rs:207` | `decide_capability_bound_event` | verify | verify_capability_full_with_root |  |
| `src/proxy/core.rs:322` | `build_receipt` | sign | sign |  |
| `src/receipt.rs:18` |  | schema | _SCHEMA: &str =,"chio.ag-ui-receipt.v1" | `chio.ag-ui-receipt.v1` |
| `src/receipt.rs:95` | `sign` | sign | sign_wrapped | `chio.ag-ui-receipt.v1` |
| `src/receipt.rs:122` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:139` | `verify_integrity_embedded_key` | verify | verify_wrapped | `chio.ag-ui-receipt.v1` |
| `src/receipt.rs:152` | `verify_with_trusted_kernel_keys` | verify | verify_with_trusted_kernel_keys |  |
| `src/receipt.rs:156` | `verify_with_trusted_kernel_keys` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:159` | `verify_with_trusted_kernel_keys` | key-encoding | _key.to_hex |  |

[R] notes:
- `src/proxy/core.rs:31, 46, 63`: `AgUiProxy` holds `signing_key: Keypair`, passed in by `new` and `try_new`; `:319` writes `kernel_key: self.signing_key.public_key()` into the body; `:322` signs with `AgUiReceipt::sign` (`Keypair::sign_wrapped` under `AG_UI_RECEIPT_SCHEMA`, `src/receipt.rs:95-98`).
- `src/proxy/core.rs:199-201`: the capability trust-root lookup is keyed by `issuer.to_hex()`; `:207-211` calls `verify_capability_full_with_root` with `CapabilityCryptoFloor::AllowClassical` (a1a deletes the floor argument).
- `src/receipt.rs:122-144`: `verify_integrity_embedded_key` verifies under the receipt's own `kernel_key`. `:152-160` `verify_with_trusted_kernel_keys` runs that, then compares `to_hex()` of each trusted key with `kernel_key.to_hex()`; it reports `signature_valid` and `signer_trusted` as two booleans rather than refusing.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/proxy.rs` | test (inline mod) | 12 | 1 | 0 | 42 | 0 | 0 |  |
| `src/receipt.rs` | test (inline mod) | 3 | 5 | 0 | 2 | 0 | 0 |  |

### `crates/platform/chio-manifest`

Counts: 11 production rows, 131 test rows. `src/lib_parts/part_01.inc` is pulled into `src/lib.rs` by `include!` (`lib.rs:43-46`); it holds the manifest types, `sign_manifest` and the crate's main test module.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/admission.rs:347` | `authorize_cage_manifest` | schema | "chio.manifest.cage-authorization.v1" | `chio.manifest.cage-authorization.v1` |
| `src/admission.rs:402` | `registry_digest` | schema | "chio.manifest.verified-registry.v1" | `chio.manifest.verified-registry.v1` |
| `src/admission.rs:449` | `register` | verify | verify_manifest |  |
| `src/admission.rs:755` | `load_existing_verified_manifest_registry` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/input_schema.rs:4` |  | schema | _SCHEMA_CATALOG_VERSION: &str = | `SERVER_TOOL_INPUT_SCHEMA_CATALOG_VERSION` |
| `src/lib.rs:22` | `verify_manifest` | verify | verify_manifest |  |
| `src/lib.rs:31` | `verify_manifest` | verify | verify_wrapped | `TOOL_MANIFEST_SCHEMA` |
| `src/lib_parts/part_01.inc:20` |  | schema | _SCHEMA: &str = | `TOOL_MANIFEST_SCHEMA,chio.manifest.v1` |
| `src/lib_parts/part_01.inc:568` | `sign_manifest` | sign | sign_manifest |  |
| `src/lib_parts/part_01.inc:575` | `sign_manifest` | sign | sign_wrapped | `TOOL_MANIFEST_SCHEMA` |
| `src/lib_parts/part_01.inc:599` | `embedded_public_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |

[R] notes:
- `TOOL_MANIFEST_SCHEMA` (`part_01.inc:20`) is `chio_core::signed_artifact::CHIO_TOOL_MANIFEST_SCHEMA`, value `chio.manifest.v1`.
- `sign_manifest` (`part_01.inc:568-584`) takes `&Keypair` and signs with `sign_wrapped`; the doc comment says "Sign a manifest with an Ed25519 keypair". `ensure_embedded_public_key_matches` and `embedded_public_key` (`:586-600`) parse the manifest's `public_key` text with `PublicKey::from_hex` and require it to equal the signer.
- `verify_manifest` (`src/lib.rs:21-41`) requires `signed.signer_key == *public_key` (the caller's registered key), then `verify_wrapped` under that key. Its caller `register` (`src/admission.rs:449`) takes `registered_key: &PublicKey`. `load_existing_verified_manifest_registry` (`admission.rs:755`) builds that key from `registered_public_key_hex` with `PublicKey::from_hex`.
- The crate doc (`src/lib.rs:5`) says manifests "are signed by the tool server's Ed25519 key".

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lib_parts/part_01.inc` | test (inline mod) | 10 | 8 | 1 | 10 | 6 | 0 |  |
| `tests/input_schema.rs` | test | 1 | 0 | 2 | 0 | 1 | 0 |  |
| `tests/integration_smoke.rs` | test | 1 | 2 | 1 | 0 | 1 | 0 |  |
| `tests/manifest_admission.rs` | test | 19 | 3 | 20 | 5 | 28 | 1 | `chio.manifest.v0`, `chio.manifest.v2` |
| `tests/manifest_admission/json_boundary.rs` | test | 2 | 0 | 2 | 0 | 4 | 0 |  |
| `tests/server_tools.rs` | test | 2 | 1 | 4 | 0 | 4 | 0 |  |

### `crates/security/chio-cage`

Counts: 39 production rows from the script; 24 of them are not signature checks [R] and are left out of the table: src/launch/linux.rs:194, src/launch/linux.rs:209, src/launch/linux.rs:422, src/launch/linux.rs:528, src/launch/linux.rs:637, src/launch/linux.rs:666, src/launch/linux.rs:779, src/launch/linux.rs:1065, src/launch/linux.rs:1259, src/lib.rs:562, src/lib.rs:700, src/lib.rs:703, src/lib.rs:704, src/lib.rs:706, src/lib.rs:709, src/lib.rs:1029, src/lib.rs:1030, src/lib.rs:1033, src/linux.rs:1090, src/linux.rs:1149, src/linux.rs:1162, src/linux.rs:1167, src/linux.rs:1179, src/linux.rs:1185. These are resource, descriptor-table, process-image and stdio checks (`verify_admitted_resources`, `verify_runtime_resources`, `verify_broker_ipc`, `verify_resource`, `verify_retained_bindings`, `verify_live_process_image`, `verify_bootstrap_fd_capacity`, `verify_descriptor_table`, `stdio.verify()`). 75 test rows.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/confinement.rs:57` | `bound_launch_is_fully_enforced` | verify | verify_integrity_embedded_key |  |
| `src/confinement.rs:75` | `bound_launch_is_fully_enforced` | verify | verify_signed_cage_receipt_with_trusted_key |  |
| `src/lib.rs:66` |  | schema | _SCHEMA: &str =,"chio.cage.compiled-sandbox-profile.v1" | `chio.cage.compiled-sandbox-profile.v1` |
| `src/lib.rs:146` | `digest` | schema | "chio.cage.operator-ceilings.v1" | `chio.cage.operator-ceilings.v1` |
| `src/receipt.rs:22` |  | schema | _SCHEMA: &str =,"chio.cage.receipt-body.v1" | `chio.cage.receipt-body.v1,chio.cage.receipt-metadata.v1` |
| `src/receipt.rs:23` |  | schema | _SCHEMA: &str =,"chio.cage.receipt-metadata.v1" | `chio.cage.receipt-metadata.v1` |
| `src/receipt.rs:293` | `sign` | sign | sign_with_backend_using_handle |  |
| `src/receipt.rs:294` | `sign` | verify | verify_signed_cage_receipt |  |
| `src/receipt.rs:365` | `sign_cage_receipt` | sign | sign_cage_receipt |  |
| `src/receipt.rs:370` | `sign_cage_receipt` | sign | sign |  |
| `src/receipt.rs:373` | `verify_signed_cage_receipt` | verify | verify_signed_cage_receipt |  |
| `src/receipt.rs:438` | `verify_signed_cage_receipt_with_trusted_key` | verify | verify_signed_cage_receipt_with_trusted_key |  |
| `src/receipt.rs:445` | `verify_signed_cage_receipt_with_trusted_key` | verify | verify_signed_cage_receipt |  |
| `src/receipt.rs:458` | `persist_signed_cage_receipt` | verify | verify_signed_cage_receipt |  |
| `src/receipt.rs:467` | `persist_signed_cage_receipt_with_trusted_key` | verify | verify_signed_cage_receipt_with_trusted_key |  |

[R] notes:
- `src/receipt.rs:9`: imports `PublicKey`, `SigningBackend` from `chio_core::crypto`. Cage receipts are `ChioReceipt`s (schema `chio.receipt.v1`) carrying `CageReceiptMetadata` (`chio.cage.receipt-metadata.v1`) in `metadata`.
- `PreparedCageReceipt::sign` (`:292-296`) calls `ChioReceipt::sign_with_backend_using_handle`, then re-verifies with `verify_signed_cage_receipt`. `sign_cage_receipt` (`:365-371`) builds the body with `backend.public_key()?` as `kernel_key`.
- `verify_signed_cage_receipt` (`:373-436`) checks `receipt.verify_integrity_embedded_key()` (embedded `kernel_key`) and `action.verify_hash()`, with no trusted key. `verify_signed_cage_receipt_with_trusted_key` (`:438-447`) first requires `receipt.kernel_key == trusted_kernel_key`. `persist_signed_cage_receipt` (`:454-460`) persists after the embedded-key check only; `persist_signed_cage_receipt_with_trusted_key` (`:462-471`) with the pin.
- `src/confinement.rs:51-80` `bound_launch_is_fully_enforced`: pinned-key equality on `kernel_key`, then `verify_integrity_embedded_key`; then `reference.receipt_sha256 == sha256_hex(canonical_json_bytes(launch))` (`:71-73`), a digest of the whole launch `ChioReceipt`, signature included; then the launch receipt is verified against `trusted_launch_signer`.
- Production `chio-cage` builds no key; `Keypair::from_seed` appears only in the `src/lib.rs` test module (`:1703, 1720, 1740, 1910`) and in `tests/`.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/launch/linux.rs` | test (inline mod) | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/lib.rs` | test (inline mod) | 1 | 0 | 4 | 0 | 1 | 0 |  |
| `tests/cage_receipt_projection.rs` | test | 0 | 2 | 0 | 0 | 0 | 1 | `chio.cage.receipt-metadata.v2` |
| `tests/enforcement_evidence.rs` | test | 10 | 10 | 10 | 0 | 0 | 0 |  |
| `tests/linux_compile.rs` | test | 2 | 0 | 22 | 0 | 2 | 0 |  |
| `tests/linux_enforcement.rs` | test | 2 | 0 | 4 | 0 | 1 | 0 |  |
| `tests/support/broker_status.inc` | test | 1 | 0 | 1 | 0 | 0 | 0 |  |

### `crates/trust/chio-selective-disclosure`

Counts: 27 production rows from the script, plus 7 BBS rows added by hand [R]. 73 test or example rows. Every BBS function is behind `#[cfg(feature = "bbs")]`; the feature is off by default (`Cargo.toml:19-21`) and turned on by `chio-attest-buyer-core` (its `Cargo.toml:18`).

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/crypto_context.rs:27` | `verify_selective_disclosure_with_context` | verify | verify_selective_disclosure_with_context |  |
| `src/crypto_context.rs:33` | `verify_selective_disclosure_with_context` | verify | verify_selective_disclosure_proof |  |
| `src/crypto_context/types.rs:10` |  | schema | "chio.crypto.verification-context.v1" | `chio.crypto.verification-context.v1,chio.trust.key-state.v1,chio.trust.revocation-snapshot.v1` |
| `src/crypto_context/types.rs:11` |  | schema | "chio.trust.key-state.v1" | `DISCLOSURE_CRYPTO_CONTEXT_REPORT_SCHEMA_V1,chio.trust.key-state.v1,chio.trust.revocation-snapshot.v1` |
| `src/crypto_context/types.rs:12` |  | schema | "chio.trust.revocation-snapshot.v1" | `DISCLOSURE_CRYPTO_CONTEXT_REPORT_SCHEMA_V1,chio.trust.revocation-snapshot.v1` |
| `src/lib.rs:60` |  | schema | "chio.bbs-projection.receipt.v1" | `chio.bbs-projection.receipt.v1,chio.bbs-projection.step.v1,chio.bbs-projection.workflow.v1` |
| `src/lib.rs:62` |  | schema | "chio.bbs-projection.workflow.v1" | `chio.attest.selective-disclosure-proof.v1,chio.bbs-projection.step.v1,chio.bbs-projection.workflow.v1` |
| `src/lib.rs:64` |  | schema | "chio.bbs-projection.step.v1" | `SIGNED_PROJECTION_SCHEMA_V1,chio.attest.selective-disclosure-proof.v1,chio.bbs-projection.step.v1` |
| `src/lib.rs:66` |  | schema | "chio.attest.selective-disclosure-proof.v1" | `SIGNED_PROJECTION_SCHEMA_V1,chio.attest.selective-disclosure-proof.v1,chio.attest.selective-disclosure-signed-projection.v1` |
| `src/lib.rs:69` |  | schema | "chio.attest.selective-disclosure-signed-projection.v1" | `chio.attest.selective-disclosure-signed-projection.v1` |
| `src/lib.rs:74` |  | schema | "chio.bbs.message.v1" | `chio.bbs.header.v1,chio.bbs.message.v1` |
| `src/lib.rs:76` |  | schema | "chio.bbs.header.v1" | `chio.bbs.header.v1` |
| `src/lib.rs:104` |  | schema | "chio.transparency.inclusion-proof.v1" | `chio.transparency.inclusion-proof.v1` |
| `src/lib.rs:608` | `verify_bbs_projection_manifest` | verify | verify_bbs_projection_manifest | `BBS_PROJECTION_MANIFEST_SCHEMA_V1` |
| `src/lib.rs:739` | `verify_transparency_inclusion_proof` | verify | verify_transparency_inclusion_proof | `chio.transparency.inclusion-proof.v1` |
| `src/lib.rs:975` | `public_key` | key-load | PublicKey,PublicKey::from_ |  |
| `src/lib.rs:986` | `sign_projection` | sign | sign_projection |  |
| `src/lib.rs:1000` | `sign_projection` | sign | sign | `SIGNED_PROJECTION_SCHEMA_V1` |
| `src/lib.rs:1024` | `verify_signed_projection` | verify | verify_signed_projection |  |
| `src/lib.rs:1040` | `verify_signed_projection` | verify | verify |  |
| `src/lib.rs:1087` | `sign_chio_receipt_with_bbs` | sign | sign_chio_receipt_with_bbs |  |
| `src/lib.rs:1104` | `sign_chio_receipt_with_bbs` | sign | sign_projection |  |
| `src/lib.rs:1106` | `sign_chio_receipt_with_bbs` | sign | sign_prepared_with_bbs_using_handle |  |
| `src/lib.rs:1122` | `receipt_signed_projection` | verify | verify_integrity_embedded_key |  |
| `src/lib.rs:1170` | `derive_selective_disclosure_proof` | verify | verify_signed_projection |  |
| `src/lib.rs:1226` | `verify_selective_disclosure_proof` | verify | verify_selective_disclosure_proof | `chio.attest.selective-disclosure-proof.v1` |
| `src/projection_manifest.rs:4` |  | schema | "chio.bbs-projection.manifest.v1" | `chio.bbs-projection.manifest.v1` |

BBS sites the script does not match [R]:

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:949` | `generate_bbs_keypair` | key-gen | `affinidi_bbs::keygen` (`:956`), `sk_to_pk` (`:957`); doc "deterministic BBS issuer keypair for fixtures"; fingerprint is `sha256_hex_bytes(public key)` (`:960`) | |
| `src/lib.rs:967` | `secret_key` | key-load | `affinidi_bbs::SecretKey::from_bytes` (`:969`) from `BbsKeyPair.secret_key_hex` | |
| `src/lib.rs:973` | `public_key` | key-load | `affinidi_bbs::PublicKey::from_bytes`, 96 bytes | |
| `src/lib.rs:1000` | `sign_projection` | sign | `affinidi_bbs::sign` | `chio.attest.selective-disclosure-signed-projection.v1` |
| `src/lib.rs:1040` | `verify_signed_projection` | verify | `affinidi_bbs::verify`, under `signed.issuer_public_key_hex` (the key the artifact carries) | |
| `src/lib.rs:1193` | `derive_selective_disclosure_proof` | sign (proof) | `affinidi_bbs::proof_gen` | `chio.attest.selective-disclosure-proof.v1` |
| `src/lib.rs:1286` | `verify_selective_disclosure_proof` | verify | `affinidi_bbs::proof_verify`; issuer key from `InMemoryIssuerRegistry` by fingerprint, must equal `proof.issuer_public_key_hex` (`:1236-1247`) | `chio.attest.selective-disclosure-proof.v1` |

[R] notes:
- `sign_chio_receipt_with_bbs` (`src/lib.rs:1087-1113`) takes `receipt_keypair: &chio_core_types::crypto::Keypair` and a `BbsKeyPair`, and calls `ChioReceipt::sign_prepared_with_bbs_using_handle` (`:1106`): one Ed25519 receipt signature plus BBS material in `bbs_signature`. Doc: "Sign a receipt body with Ed25519 and embed BBS material".
- `receipt_signed_projection` (`:1118-1128`) checks `receipt.verify_integrity_embedded_key()` with no trusted key.
- The receipt projection puts `kernel_key` in the message list as a hashed message (`:254-256`, `:355-357`) and classes it `runtime_assurance` (`:581`, `:598`).
- `verify_bbs_projection_manifest` (`:608`) and `verify_transparency_inclusion_proof` (`:739`) compare schema and ids; no signature [R].
- `examples/chio_fixture.rs` is a fixture generator (1 sign, 1 key-gen).

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `examples/chio_fixture.rs` | example | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/bbs_selective_disclosure.rs` | test | 11 | 19 | 0 | 14 | 0 | 6 | `chio.attest.selective-disclosure-proof.v1`, `chio.bbs-projection.manifest.v1`, `chio.crypto.verification-context.v1`, `chio.disclosure.crypto-context-report.v1`, `chio.disclosure.verifier-privacy-profile.v1`, `chio.trust.key-state.v1`, `chio.trust.revocation-snapshot.v1` |
| `tests/disclosure_lineage.rs` | test | 2 | 7 | 1 | 0 | 0 | 2 | `chio.receipt-lineage-statement.v1`, `chio.receipt.v1` |
| `tests/projection_manifest.rs` | test | 0 | 8 | 0 | 0 | 0 | 1 | `chio.bbs-projection.manifest.v2` |

### `crates/protocol/chio-tool-call-fabric`

Counts: 5 production rows, 11 test rows (all in the `src/provenance.rs` test module). `src/bedrock_iam.rs` (card a8s) is not on `origin/main` at this ref.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/provenance.rs:26` |  | schema | _SCHEMA: &str =,"chio.provenance-stamp.v1" | `chio.provenance-stamp.v1` |
| `src/provenance.rs:88` | `sign_provenance` | sign | sign_provenance |  |
| `src/provenance.rs:93` | `sign_provenance` | sign | sign_wrapped | `chio.provenance-stamp.v1` |
| `src/provenance.rs:113` | `verify_signed_provenance` | verify | verify_signed_provenance |  |
| `src/provenance.rs:120` | `verify_signed_provenance` | verify | verify_wrapped,verify_wrapped_bytes | `chio.provenance-stamp.v1` |

[R] notes: `sign_provenance` (`src/provenance.rs:88-101`) takes `&dyn SigningBackend` and stores `outcome.public_key` in the envelope; `verify_signed_provenance` (`:113-131`) re-canonicalizes the stamp, verifies with `verify_wrapped_bytes` under the envelope's own `public_key`, and returns that key for the caller to judge. Both are re-exported from `src/lib.rs:30`.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/provenance.rs` | test (inline mod) | 6 | 6 | 0 | 0 | 0 | 0 |  |

### `crates/trust/chio-attest-buyer-core`

Counts: 45 production rows, 38 test or bench rows. The script also matched two "Sigstore" lines, `src/report.rs:179-180`; they are the check name `workflow.vendor_cosignatures`, not Sigstore [R], and are dropped. Most `verify_*` rows are this crate's own check steps inside `verify_package_inner`; the signature checks among them are listed in the notes.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/claims.rs:9` |  | schema | _SCHEMA: &str =,"chio.attest.workflow-intersection.v1" | `chio.attest.workflow-intersection.v1,chio.federation.lease-scope-binding.v1` |
| `src/claims.rs:10` |  | schema | _SCHEMA: &str =,"chio.federation.lease-scope-binding.v1" | `chio.federation.lease-scope-binding.v1` |
| `src/context.rs:8` |  | schema | _SCHEMA: &str =,"chio.federation.verification-context.v1" | `chio.federation.verification-context.v1` |
| `src/disclosure.rs:164` | `receipt_projection_for_proof` | verify | verify_signed_projection |  |
| `src/disclosure.rs:178` | `verify_disclosure_contract` | verify | verify_disclosure_contract |  |
| `src/issuer.rs:8` |  | schema | _SCHEMA: &str =,"chio.attest.trusted-issuer-registry.v1" | `chio.attest.trusted-issuer-registry.v1` |
| `src/proof_package.rs:17` |  | schema | _SCHEMA: &str =,"chio.attest.proof-package.v1" | `chio.attest.proof-package.v1` |
| `src/proof_package.rs:51` | `verify_claims` | verify | verify_claims |  |
| `src/report.rs:31` |  | schema | _SCHEMA: &str =,"chio.attest.verifier-report.v1" | `chio.attest.verifier-report.v1` |
| `src/report.rs:76` | `verify_package` | verify | verify_package |  |
| `src/report.rs:82` | `verify_package` | verify | verify_package_inner |  |
| `src/report.rs:88` | `verify_package_report` | verify | verify_package_report |  |
| `src/report.rs:94` | `verify_package_report` | verify | verify_package_inner |  |
| `src/report.rs:111` | `verify_package_inner` | verify | verify_package_inner |  |
| `src/report.rs:120` | `verify_package_inner` | verify | verify_claims |  |
| `src/report.rs:145` | `verify_package_inner` | verify | verify_integrity_embedded_key |  |
| `src/report.rs:158` | `verify_package_inner` | verify | verify_package_hints_match_trust |  |
| `src/report.rs:161` | `verify_package_inner` | verify | verify_workflow_intersection |  |
| `src/report.rs:175` | `verify_package_inner` | verify | verify_vendor_signatures |  |
| `src/report.rs:183` | `verify_package_inner` | verify | verify_step_links |  |
| `src/report.rs:190` | `verify_package_inner` | verify | verify_lease_scope_bindings |  |
| `src/report.rs:215` | `verify_package_inner` | verify | verify_trusted_capability_lease |  |
| `src/report.rs:234` | `verify_package_inner` | verify | verify_trusted_governance_receipt |  |
| `src/report.rs:241` | `verify_package_inner` | verify | verify_destructive_steps |  |
| `src/report.rs:266` | `verify_package_inner` | verify | verify_chio_bilateral_invocation |  |
| `src/report.rs:308` | `verify_package_inner` | verify | verify_disclosure_contract |  |
| `src/report.rs:323` | `verify_package_inner` | verify | verify_selective_disclosure_proof |  |
| `src/report.rs:418` | `verify_package_hints_match_trust` | verify | verify_package_hints_match_trust |  |
| `src/report.rs:495` | `verify_workflow_intersection` | verify | verify_workflow_intersection |  |
| `src/report.rs:641` | `verify_step_links` | verify | verify_step_links |  |
| `src/report.rs:846` | `verify_lease_scope_bindings` | verify | verify_lease_scope_bindings |  |
| `src/report.rs:991` | `verify_trusted_capability_lease` | verify | verify_trusted_capability_lease |  |
| `src/report.rs:1044` | `verify_trusted_capability_lease` | verify | verify_capability_lease |  |
| `src/report.rs:1048` | `verify_trusted_governance_receipt` | verify | verify_trusted_governance_receipt |  |
| `src/report.rs:1101` | `verify_trusted_governance_receipt` | verify | verify_step_governance_boundary |  |
| `src/report.rs:1105` | `verify_destructive_steps` | verify | verify_destructive_steps |  |
| `src/report.rs:1168` | `verify_destructive_steps` | verify | verify_capability_lease |  |
| `src/report.rs:1182` | `verify_destructive_steps` | verify | verify_destructive_authorization |  |
| `src/revocation.rs:9` |  | schema | _SCHEMA: &str =,"chio.federation.revocation-checkpoint.v1" | `chio.federation.revocation-checkpoint.v1` |
| `src/revocation.rs:48` | `validate_revocation_checkpoint` | verify | verify_signature |  |
| `src/trust_bundle.rs:25` |  | schema | _SCHEMA: &str =,"chio.federation.verifier-trust-bundle.v1" | `chio.federation.verifier-trust-bundle.v1` |
| `src/trust_bundle.rs:385` | `ensure_public_key_not_revoked` | hash-for-id | fingerprint |  |
| `src/trust_bundle.rs:428` | `validate_authority_lifecycle` | hash-for-id | fingerprint |  |
| `src/validation.rs:105` | `key_fingerprint` | hash-for-id | PublicKey,fingerprint |  |
| `src/validation.rs:106` | `key_fingerprint` | key-load | from_public_key |  |

[R] signature checks inside those rows:
- `src/report.rs:143-156`: `package.workflow_receipt.verify_integrity_embedded_key()` (schema `chio.workflow-receipt.v1`, embedded kernel key) and the check entry `workflow.kernel_signature`. Card a8p deletes these lines.
- `src/report.rs:164-176`: `verify_vendor_signatures` on the workflow receipt with requirements built from `package.workflow_intersection.required_vendor_signers` (vendor id and `public_key`).
- `src/report.rs:1029, 1044`: capability lease: `lease.signer_key != authority.public_key` refuses, then `verify_capability_lease` (schema `chio.capability-lease.v1`, dump role `capability`).
- `src/report.rs:1086, 1101`: governance receipt: same equality, then `verify_step_governance_boundary` (schema `chio.governance-receipt.v1`, role `GovernanceAuthority`).
- `src/report.rs:266`: `verify_chio_bilateral_invocation` (`chio_federation::bilateral_verifier`), the bilateral DSSE statement; peers' keys from the trust bundle (`:253-257`).
- `src/report.rs:295-326`: BBS issuer key from the trust bundle by `issuer_fingerprint`, must equal the proof's key, then `verify_selective_disclosure_proof` (`:323`).
- `src/revocation.rs:28-55`: `validate_revocation_checkpoint` calls `checkpoint.verify_signature(&checkpoint.signer_key)` (`:47-48`) on a `SignedExportEnvelope<ChioRevocationCheckpoint>` (schema `chio.federation.revocation-checkpoint.v1`, `:9`): the key is the envelope's own. It is called from `VerifierTrustBundle::from_document` (`src/trust_bundle.rs:170`).
- `src/validation.rs:105-107` `key_fingerprint` is `Keyid::from_public_key(public_key).0`; used for revocation (`trust_bundle.rs:385`) and `keyId` checks (`trust_bundle.rs:428`).

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `benches/buyer_verify.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/tests.rs` | test | 5 | 22 | 4 | 0 | 0 | 7 | `chio.attest.trusted-issuer-registry.v0`, `chio.attest.verifier-report.v1`, `chio.bbs-projection.receipt.v0`, `chio.bbs-projection.workflow.v0` |

### `crates/sdk/chio-bindings-ffi`

Counts: 15 production rows, 13 test rows. One source file (`src/lib.rs`) plus the generated C header `include/chio/chio_ffi.h` and `cbindgen.toml`.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:277` |  | key-load | ed25519,from_seed,seed_hex |  |
| `src/lib.rs:278` | `chio_public_key_from_seed_ed25519` | key-load | seed_hex |  |
| `src/lib.rs:282` | `chio_public_key_from_seed_ed25519` | key-load | ed25519,from_seed |  |
| `src/lib.rs:289` | `chio_sign_wrapped_json_ed25519` | key-load | seed_hex |  |
| `src/lib.rs:299` | `chio_sign_wrapped_json_ed25519` | key-load | seed_hex |  |
| `src/lib.rs:313` |  | verify | verify_wrapped,verify_wrapped_json |  |
| `src/lib.rs:336` | `chio_verify_wrapped_json` | verify | verify_wrapped,verify_wrapped_json |  |
| `src/lib.rs:342` |  | verify | verify_capability_json |  |
| `src/lib.rs:357` | `chio_verify_capability_json` | verify | verify_capability_json |  |
| `src/lib.rs:364` |  | verify | verify_receipt_json |  |
| `src/lib.rs:369` | `chio_verify_receipt_json` | verify | verify_receipt_json |  |
| `src/lib.rs:373` |  | verify | verify_receipt_json_with_trusted_signers |  |
| `src/lib.rs:388` | `chio_verify_receipt_json_with_trusted_signers` | verify | verify_receipt_json_with_trusted_signer_hex |  |
| `src/lib.rs:397` |  | verify | verify_manifest_json |  |
| `src/lib.rs:402` | `chio_verify_manifest_json` | verify | verify_signed_manifest_json |  |

[R] notes:
- C exports with an algorithm in the symbol name: `chio_public_key_from_seed_ed25519` (`src/lib.rs:277`) and `chio_sign_wrapped_json_ed25519` (`:286`), both taking `seed_hex` and calling `chio_binding_helpers::public_key_from_seed_ed25519` and `sign_wrapped_json_ed25519`.
- Verify exports take `public_key_hex` (`chio_verify_wrapped_json`, `:313`) or a JSON list of trusted signer hex strings (`chio_verify_receipt_json_with_trusted_signers`, `:373-391`, via `verify_receipt_json_with_trusted_signer_hex`).
- ABI constants: `CHIO_FFI_ABI_VERSION = 1` (`:14`); error codes 0 to 33 (`:22-55`), among them `CHIO_FFI_ERROR_INVALID_PUBLIC_KEY = 1`, `CHIO_FFI_ERROR_INVALID_SIGNATURE = 3`, `CHIO_FFI_ERROR_SIGNATURE_VERIFICATION_FAILED = 12`, `CHIO_FFI_ERROR_SIGNATURE_ALGORITHM_MISMATCH = 31` (w1a removes or renames the core variant behind 31), `CHIO_FFI_ERROR_SIGNATURE_REJECTED = 32`, `CHIO_FFI_ERROR_SIGNER_KEY_MISMATCH = 33`.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lib.rs` | test (inline mod) | 0 | 6 | 3 | 0 | 0 | 4 | `chio.capability.v1`, `chio.receipt.v1`, `chio.unregistered-fixture.v1` |

### `crates/protocol/chio-provider-adapter-core`

No crypto sites. Patterns: the script patterns above, and `git grep -n -i 'sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema'` in `crates/protocol/chio-provider-adapter-core/`. The only hits are prose (`ARCHITECTURE.md:9, 60`, `README.md:39`), the Gemini path `generateContent` in `src/http.rs:1319, 1331`, `String::` and `UntrustedJsonError::SignedInput` (`src/sse.rs:289`). Its HTTP client TLS is card a7e.

## 3. `cutover-wave-items.md` entries naming these crates

- Line 9, "**Workflow receipt carries no kernel signature**" (chio-lead ruling on CR-2, option C): says "Card `a8p` already removed the verifier's check on `main`". Sub-item line 12, "**The waves that hold the trust crates**": "`crates/trust/chio-attest-buyer-core` (`src/report.rs`: `workflow.vendor_cosignatures` stays and needs at least one required signer, as `a8p` set); ... `crates/trust/chio-selective-disclosure` (`src/lib.rs:254-256, 355-357, 581, 598`: remove `kernel_key` from the message list)". Sub-item line 13 (wave 8): regenerate "the BBS fixtures over a workflow receipt".
- Line 50, "**Body freeze: the bilateral DSSE statement changes form**": "The three DSSE users verify one envelope, the bilateral in-toto statement" (w1b line 376 names the users as `chio-runtime-core` and `chio-attest-buyer-core`); the predicate's `alg` `"ed25519"`, `passport_key_fingerprint` and the trust bundle's hex keys change form at the freeze.
- Line 51, "**Body freeze: a dedicated `ExemptDsse` key for the bilateral signer**": "verifier trust bundles (`peers[].publicKey`) must list that dedicated key". Sub-item line 54, "**The buyer's verifier trust bundle is not signed.**": "`chio.federation.verifier-trust-bundle.v1` (`crates/trust/chio-attest-buyer-core/src/trust_bundle.rs:25, 103-116`; `peers[].publicKey` is `PeerLadderBinding.public_key`, `claims.rs:35-39`) is an operator input file. ... It stays an unsigned operator input and gets no role row; its key text changes to `pk1.` and its fingerprints to `KeyId` at the freeze. Not read: `from_document` lines 147-310 in full, and the callers that load the file."
- Line 127, "## SDK wave: bindings error codes", line 129: "`crates/sdk/chio-binding-helpers/src/error.rs` (about lines 92 to 117) matches `chio_core::Error` exhaustively, so wave 1 breaks it ... The SDK wave card adds the `ErrorCode` arms and the FFI constants in `chio-bindings-ffi` for every variant added or removed in wave 1 ... New FFI constants are an ABI decision and are made once, here."
- Line 196, "## Hedged signing breaks identity hashes that include a signature": applies to every wave. Sites in this card that hash a signed artifact: `chio-cage/src/confinement.rs:71-73` (launch receipt) and `chio-manifest/src/admission.rs:342-343, 387-388` (f2-edge-guards F-E9).
- Lines 169-176, "## Callers of the removed `PublicKey` hex and Ed25519 API": applies to every owner card. `to_hex()` / `from_hex` callers here: `chio-ag-ui-proxy` (`proxy/core.rs:200`, `receipt.rs:159`), `chio-manifest` (`admission.rs:755`, `part_01.inc:599`).
- Line 291, "## Wave 4 findings from the chio-docs skeletons", line 295: "**Deleted protocol ids** `chio.ag-ui-receipt.v1` and `chio.provenance-stamp.v1` are deleted by w3-sweep, which owns their crates."

No other line names `chio-manifest`, `chio-cage`, `chio-tool-call-fabric`, `chio-bindings-ffi` or `chio-provider-adapter-core` (grep of the file for each name and for "BBS", "selective", "provenance", "cage", "bindings").

## 4. Role-table ids

Roles: RT (ruled) where the id is in RT section 1, else `role-table-registry-dump.txt` (w1b roles) or w1b section 3.4.

**`chio-ag-ui-proxy`**
- delete: `chio.ag-ui-receipt.v1` (`src/receipt.rs:18` constant; sign `src/receipt.rs:95`, called at `src/proxy/core.rs:322`; verify `src/receipt.rs:122-160`). RT line 34, DELETE (D1): "Library only: the crate has no binary and no dependent".
- Verified, not signed: capability token (`chio.capability.v1`, `Capability`) via `verify_capability_full_with_root` (`src/proxy/core.rs:207`).

**`chio-manifest`**

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.manifest.v1` | `Manifest` | `src/lib_parts/part_01.inc:568-584` | `src/lib.rs:21-41`, via `src/admission.rs:449` | dump line 251; w1b line 151; f2-edge-guards 3.8 |

Other schema strings, not in the registry dump: `chio.manifest.cage-authorization.v1` (`src/admission.rs:347`) and `chio.manifest.verified-registry.v1` (`:402`), both digest domains; `chio.manifest.v0`, `chio.manifest.v2` (tests only).

**`chio-cage`**

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.receipt.v1` | `Receipt` | `src/receipt.rs:293` (`sign_with_backend_using_handle`), `:365-371` | `src/receipt.rs:373-447`; `src/confinement.rs:57, 75` | dump line 331; w1b line 136 |

Other schema strings, not in the registry dump: `chio.cage.compiled-sandbox-profile.v1` (`src/lib.rs:66`), `chio.cage.operator-ceilings.v1` (`src/lib.rs:146`), `chio.cage.receipt-body.v1` (`src/receipt.rs:22`), `chio.cage.receipt-metadata.v1` (`src/receipt.rs:23`, `src/receipt/projection.rs:250`), `chio.cage.receipt-metadata.v2` (tests).

**`chio-selective-disclosure`**

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.receipt.v1` | `Receipt` | `src/lib.rs:1106` (with BBS material) | `src/lib.rs:1122` (embedded key) | dump line 331 |
| `chio.trust.revocation-snapshot.v1` | `Revocation` | none (constant only, `src/crypto_context/types.rs:12`) | none | dump line 434; w1b line 145 |

- delete: `chio.attest.selective-disclosure-proof.v1` (`src/lib.rs:66` constant; proof generated `:1193`, verified `:1226-1300`). RT line 41, DELETE (not a wrapper): "BBS proof; BBS is deleted by ruling (`ASSUMPTIONS.md:59`)".
- delete: `chio.bbs-projection.manifest.v1` (`src/projection_manifest.rs:4`; `verify_bbs_projection_manifest` `src/lib.rs:608`). RT line 49, DELETE (not a wrapper).
- delete: `chio.crypto.verification-context.v1` (`src/crypto_context/types.rs:10`; policy `src/crypto_context/policy.rs:19` per RT). RT line 69, DELETE (unsigned).
- delete: `chio.transparency.inclusion-proof.v1` (`src/lib.rs:104`; `verify_transparency_inclusion_proof` `:739-800`). RT line 221, DELETE (unsigned).
- delete: `chio.trust.key-state.v1` (`src/crypto_context/types.rs:11`; RT cites `:56-57`). RT line 223, DELETE (unsigned).
- Re-exported here, code in `chio-disclosure-lineage` (`w2-trust`): `chio.disclosure.crypto-context-report.v1` (RT line 72, DELETE (D2); the report is built here by `verify_selective_disclosure_with_context`, `src/crypto_context.rs:27-60`) and `chio.disclosure.verifier-privacy-profile.v1` (RT line 75, DELETE (unsigned)).
- Not in RT and not in the registry dump (BBS internals): `chio.attest.selective-disclosure-signed-projection.v1` (`src/lib.rs:69`), `chio.bbs-projection.receipt.v1` (`:60`), `chio.bbs-projection.workflow.v1` (`:62`), `chio.bbs-projection.step.v1` (`:64`), `chio.bbs.message.v1` (`:74`), `chio.bbs.header.v1` (`:76`); tests: `chio.bbs-projection.manifest.v2`, `chio.federation-bbs-audit-view.v1`, `chio.receipt-lineage-statement.v1`.
- New id with no code on main: `chio.sd.presentation.v1`, `Subject` (RT line 238; shape in `ws4-transport-identity.md:348`), the replacement presentation under the BBS ruling.

**`chio-tool-call-fabric`**
- delete: `chio.provenance-stamp.v1` (`src/provenance.rs:26` constant, `:50`; sign `:93`; verify `:119-124`). RT line 171, DELETE (D1): "No caller outside own tests".
- `chio.bedrock.iam-principals.v1` (`OperatorConfig`, a8s, f2-edge-guards 3.9): not on `origin/main` in this crate.

**`chio-attest-buyer-core`** (verifier only; signs nothing in production)

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.workflow-receipt.v1` | `Subject` (vendor co-signatures only, CR-2) | none | `src/report.rs:145` (kernel signature, deleted by a8p), `:175` (vendors) | dump line 447; w1b line 177 |
| `chio.capability-lease.v1` | `Capability` | none | `src/report.rs:1044, 1168` | dump line 42 |
| `chio.governance-receipt.v1` | `GovernanceAuthority` | none | `src/report.rs:1101` | dump line 230; w1b line 139 |
| `chio.federation.revocation-checkpoint.v1` | `Revocation` | none | `src/revocation.rs:48` | dump line 143; w1b line 145 |
| bilateral DSSE statement | `ExemptDsse` | none | `src/report.rs:266` | w1b line 376; CWI line 50 |

- delete: `chio.attest.selective-disclosure-proof.v1` is verified here too (`src/report.rs:323`), code in `chio-selective-disclosure`.
- Unsigned operator input with no role row: `chio.federation.verifier-trust-bundle.v1` (`src/trust_bundle.rs:25`; CWI line 54).
- Other schema strings, not in the registry dump: `chio.attest.proof-package.v1` (`src/proof_package.rs:17`), `chio.attest.trusted-issuer-registry.v1` (`src/issuer.rs:8`), `chio.attest.verifier-report.v1` (`src/report.rs:31`), `chio.attest.workflow-intersection.v1` (`src/claims.rs:9`), `chio.federation.lease-scope-binding.v1` (`src/claims.rs:10`), `chio.federation.verification-context.v1` (`src/context.rs:8`); tests: `chio.attest.trusted-issuer-registry.v0`, `chio.bbs-projection.receipt.v0`, `chio.bbs-projection.workflow.v0`.

**`chio-bindings-ffi`**: no schema id in production code. The signer takes the schema id from the caller (`chio_sign_wrapped_json_ed25519(schema_id, ...)`). Tests use `chio.capability.v1`, `chio.receipt.v1` and `chio.unregistered-fixture.v1`.

**`chio-provider-adapter-core`**: none.

## 5. Doc references

`chio.ag-ui-receipt.v1`:
- `deleted-id-doc-references.md:271`: `spec/CHIO-PQ-1.md:1355:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:456`: `spec/schemas/chio-wire/v1/README.md:73:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:735`: `spec/schemas/registry.json:2321:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:1022`: `spec/schemas/signed-artifact-schemas.json:33:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:1150`: `spec/wire-schemas.lock:208:chio.ag-ui-receipt.v1`

`chio.provenance-stamp.v1`:
- `deleted-id-doc-references.md:283`: `spec/CHIO-PQ-1.md:1367:chio.provenance-stamp.v1`
- `deleted-id-doc-references.md:518`: `spec/schemas/chio-wire/v1/README.md:329:chio.provenance-stamp.v1`
- `deleted-id-doc-references.md:797`: `spec/schemas/registry.json:3988:chio.provenance-stamp.v1`
- `deleted-id-doc-references.md:1109`: `spec/schemas/signed-artifact-schemas.json:3280:chio.provenance-stamp.v1`
- `deleted-id-doc-references.md:1242`: `spec/wire-schemas.lock:4543:chio.provenance-stamp.v1`

`chio.attest.selective-disclosure-proof.v1`:
- `deleted-id-doc-references.md:56`: `docs/security/toolchain/wire-schema-duplicates.md:317:chio.attest.selective-disclosure-proof.v1`
- `deleted-id-doc-references.md:248`: `spec/CHIO-PQ-1.md:1337:chio.attest.selective-disclosure-proof.v1`
- `deleted-id-doc-references.md:367`: `spec/schemas/chio-attest/v1/selective-disclosure-proof.schema.json:21:chio.attest.selective-disclosure-proof.v1`
- `deleted-id-doc-references.md:684`: `spec/schemas/registry.json:74:chio.attest.selective-disclosure-proof.v1`
- `deleted-id-doc-references.md:1157`: `spec/wire-schemas.lock:353:chio.attest.selective-disclosure-proof.v1`

`chio.bbs-projection.manifest.v1`:
- `deleted-id-doc-references.md:57`: `docs/security/toolchain/wire-schema-duplicates.md:322:chio.bbs-projection.manifest.v1`
- `deleted-id-doc-references.md:249`: `spec/CHIO-PQ-1.md:1338:chio.bbs-projection.manifest.v1`
- `deleted-id-doc-references.md:371`: `spec/schemas/chio-disclosure/v1/bbs-projection-manifest.schema.json:17:chio.bbs-projection.manifest.v1`
- `deleted-id-doc-references.md:721`: `spec/schemas/registry.json:1251:chio.bbs-projection.manifest.v1`
- `deleted-id-doc-references.md:1165`: `spec/wire-schemas.lock:448:chio.bbs-projection.manifest.v1`

`chio.crypto.verification-context.v1`:
- `deleted-id-doc-references.md:58`: `docs/security/toolchain/wire-schema-duplicates.md:507:chio.crypto.verification-context.v1`
- `deleted-id-doc-references.md:250`: `spec/CHIO-PQ-1.md:1338:chio.crypto.verification-context.v1`
- `deleted-id-doc-references.md:369`: `spec/schemas/chio-crypto/v1/verification-context.schema.json:29:chio.crypto.verification-context.v1`
- `deleted-id-doc-references.md:718`: `spec/schemas/registry.json:1221:chio.crypto.verification-context.v1`
- `deleted-id-doc-references.md:1172`: `spec/wire-schemas.lock:1363:chio.crypto.verification-context.v1`

`chio.transparency.inclusion-proof.v1`:
- `deleted-id-doc-references.md:25`: `docs/architecture/transparency/README.md:177:chio.transparency.inclusion-proof.v1`
- `deleted-id-doc-references.md:26`: `docs/architecture/transparency/README.md:208:chio.transparency.inclusion-proof.v1`
- `deleted-id-doc-references.md:54`: `docs/security/toolchain/wire-schema-duplicates.md:271:chio.transparency.inclusion-proof.v1`
- `deleted-id-doc-references.md:258`: `spec/CHIO-PQ-1.md:1344:chio.transparency.inclusion-proof.v1`
- `deleted-id-doc-references.md:312`: `spec/PROTOCOL.md:3369:chio.transparency.inclusion-proof.v1`
- `deleted-id-doc-references.md:436`: `spec/schemas/chio-transparency/v1/inclusion-proof.schema.json:21:chio.transparency.inclusion-proof.v1`
- `deleted-id-doc-references.md:725`: `spec/schemas/registry.json:1275:chio.transparency.inclusion-proof.v1`
- `deleted-id-doc-references.md:1273`: `spec/wire-schemas.lock:5823:chio.transparency.inclusion-proof.v1`

`chio.trust.key-state.v1`:
- `deleted-id-doc-references.md:91`: `docs/security/toolchain/wire-schema-duplicates.md:1022:chio.trust.key-state.v1`
- `deleted-id-doc-references.md:260`: `spec/CHIO-PQ-1.md:1345:chio.trust.key-state.v1`
- `deleted-id-doc-references.md:370`: `spec/schemas/chio-crypto/v1/verification-context.schema.json:59:chio.trust.key-state.v1`
- `deleted-id-doc-references.md:440`: `spec/schemas/chio-trust/v1/key-state.schema.json:9:chio.trust.key-state.v1`
- `deleted-id-doc-references.md:719`: `spec/schemas/registry.json:1227:chio.trust.key-state.v1`
- `deleted-id-doc-references.md:1275`: `spec/wire-schemas.lock:5838:chio.trust.key-state.v1`

Listed for completeness; the code of these two ids is in `chio-disclosure-lineage` (`w2-trust`), and this crate only re-exports and fills them:

`chio.disclosure.crypto-context-report.v1`:
- `deleted-id-doc-references.md:60`: `docs/security/toolchain/wire-schema-duplicates.md:517:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:252`: `spec/CHIO-PQ-1.md:1339:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:373`: `spec/schemas/chio-disclosure/v1/crypto-context-report.schema.json:21:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:472`: `spec/schemas/chio-wire/v1/README.md:156:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:552`: `spec/schemas/chio-wire/v1/disclosure/disclosure-crypto-context-report-body.schema.json:4:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:553`: `spec/schemas/chio-wire/v1/disclosure/disclosure-crypto-context-report-body.schema.json:67:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:751`: `spec/schemas/registry.json:2865:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:854`: `spec/schemas/signed-artifact-examples/chio.disclosure.crypto-context-report.v1/captured-1.json:13:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:1042`: `spec/schemas/signed-artifact-schemas.json:740:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:1043`: `spec/schemas/signed-artifact-schemas.json:744:chio.disclosure.crypto-context-report.v1`
- `deleted-id-doc-references.md:1175`: `spec/wire-schemas.lock:1408:chio.disclosure.crypto-context-report.v1`

`chio.disclosure.verifier-privacy-profile.v1`:
- `deleted-id-doc-references.md:63`: `docs/security/toolchain/wire-schema-duplicates.md:532:chio.disclosure.verifier-privacy-profile.v1`
- `deleted-id-doc-references.md:255`: `spec/CHIO-PQ-1.md:1342:chio.disclosure.verifier-privacy-profile.v1`
- `deleted-id-doc-references.md:376`: `spec/schemas/chio-disclosure/v1/verifier-privacy-profile.schema.json:30:chio.disclosure.verifier-privacy-profile.v1`
- `deleted-id-doc-references.md:720`: `spec/schemas/registry.json:1245:chio.disclosure.verifier-privacy-profile.v1`
- `deleted-id-doc-references.md:1178`: `spec/wire-schemas.lock:1423:chio.disclosure.verifier-privacy-profile.v1`

## 6. Facts the skeleton could not settle

- BBS is deleted by lead ruling (`ASSUMPTIONS.md:59`, MASTER-PLAN lines 13 and 182), conditional on three unread BBS users. No written card owns removing the `bbs` feature and `affinidi-bbs` from `chio-selective-disclosure`, `chio-attest-buyer-core`'s BBS issuer check (`report.rs:295-326`) or `sign_chio_receipt_with_bbs`. Whether `chio-selective-disclosure` survives in part (projection without BBS, `crypto_context`) or is deleted whole is not stated.
- CWI line 12 says remove `kernel_key` from the selective-disclosure message list (`lib.rs:254-256, 355-357, 581, 598`); a8p line 61 says "`kernel_key` stays a disclosed message". The two disagree; neither is marked as superseding the other.
- f2-edge-guards names "the wave 5 card for `chio-manifest`" (3.8 (g)), "wave 5 (`chio-manifest`, `chio-cage`, ...)" and "wave 4 (... `chio-tool-call-fabric` ...)" (line 332). The map (rules of 2026-12-12) puts all three in `w3-sweep`, wave 3.
- At `2949907fc5`, `chio-attest-buyer-core/src/report.rs:143-156` still has the workflow kernel-signature check, while CWI line 9 says a8p "already removed the verifier's check on `main`"; and `chio-tool-call-fabric/src/bedrock_iam.rs` (a8s) is absent. Which later commits carry a8p and a8s was not checked.
- f2-proof-bundles P3 (line 304): vendor keys for `verify_vendor_signatures` come from `package.workflow_intersection.required_vendor_signers` (`report.rs:164-172`). Whether `verify_workflow_intersection` (`report.rs:161, 495`) ties each of them to the trust bundle's `vendors` was not read.
- `validate_revocation_checkpoint` (`revocation.rs:47-48`) verifies the checkpoint under its own `signer_key`; no pin against a configured `Revocation` key was found in this crate. Who signs the checkpoint on main was not searched (outside this card's folders).
- RT line 34 says `chio-ag-ui-proxy` has no binary and no dependent, and line 171 says `chio.provenance-stamp.v1` has no caller outside its own tests [R2]. Not re-checked here: that needs searches outside these crate folders. Whether `chio-ag-ui-proxy` is deleted whole or keeps its capability check without a receipt is not stated.
- `chio-cage` cage receipts are `chio.receipt.v1` signed by the caller's `SigningBackend`; which production caller supplies that backend and the trusted launch signer was not searched (outside this card).
- CWI line 129 gives the FFI constants to "the SDK wave card"; the map gives `chio-bindings-ffi` to `w3-sweep` and `chio-binding-helpers` to `w3x`. Which of the two cards adds the new FFI error constants is not stated. The C header `include/chio/chio_ffi.h` exports the two `_ed25519` symbols; the SDKs that call them were not read.
- The shared site script originally skipped `.inc` files; this skeleton re-ran it with `.inc` (adds `chio-manifest/src/lib_parts/part_01.inc` and `chio-cage/tests/support/broker_status.inc`).
