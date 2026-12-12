# skel-w3-platform: chio-workflow (owner card `w3-platform`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the one crate that `crate-migration-order.md` assigns to `w3-platform` (wave 3, 1 crate, 19 hits). Read with `git ls-tree`, `git show` and `git grep` on `origin/main`, in this crate folder only. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | map line, level, hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `crates/platform/chio-workflow` | "Skill and workflow authority for Chio -- multi-step skill composition, manifests, and workflow receipts" | 153, 10, 19 | `w3-platform` | CR-2 workflow receipt (`cutover-wave-items.md` lines 9-14; w1b line 177): the body freeze writes the new schema, this crate's wave deletes the kernel signature; a8p (removed the kernel-signature check in `chio-attest-buyer-core`; this crate not edited); a8p-1 line 7 (`verify_vendor_signatures` returns true for an empty requirement list; "`chio-workflow` is not edited", line 22); f2-proof-bundles (section 7.3 `chio.workflow-receipt.v1`; line 4 lists `chio-workflow` under wave 5); `skel-w5-store-sqlite.md` line 178 (`chio.work-dispatch-permit.v1` signer is here); w2d line 419 (`chio-federation-authority` depends on `chio-attest-buyer-core`, which depends on this crate) |

Workspace dependencies (map): `chio-core` (`w3d`) and `chio-workflow-preflight` (`w1-sweep`, map line 80). Dependents (map): `chio-selective-disclosure` and `chio-attest-buyer-core` (`w3-sweep`), `chio-runtime-core` (`w4-kernel`), `chio-attest-loopback` (`w4-trust`), `chio-store-sqlite` (`w5-store-sqlite`), `chio-conformance` (`w5-tooling`), `chio-cli` (`w6-cli`). No dev-dependency back edge. No direct crypto dependency; signatures go through `chio-core` (`Keypair`, `sign_wrapped`, `verify_wrapped`).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time (the script of the wave 4 skeletons, with one change: files named `tests_*.rs` or `test_*.rs` count as test, because each is included only from a test module). Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`, `from_sec1`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `Signature::from_hex`, `SigningAlgorithm::Ed25519`, `is_weak_ed25519`; w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`, `key_id()`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; `verify_*` functions that check no signature (hash, digest, inclusion proof, OTS). "prod" means `src/` (and `build.rs`) outside `#[cfg(test)]` modules and functions and outside test-only files. Production rows are listed one per line and include function definitions as well as call sites; many `verify` rows are validators that call `verify_signature` on a signed envelope, and some are not signature checks at all (the "API or type" column is the matched tokens, not a reading of the types). Test sites are counted per file. Notes marked [R] were read by hand. Extra counts, by `git grep -c` per crate folder: `frost` (case-insensitive; w2d deletes the FROST dependency), `secp256k1|k256|ecrecover|eip712` (EVM), and `CryptoFloor|crypto_floor|hybrid` (a1a).

Extra counts: `frost` 0, EVM 0, `CryptoFloor|crypto_floor|hybrid` 0.

### `crates/platform/chio-workflow`

Counts: 30 production rows, 48 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/authority.rs:480` | `finalize` | sign | sign |  |
| `src/delegation/transition.rs:57` | `allocation_digest` | schema | "chio.work-allocation.v1" | `chio.work-allocation.v1` |
| `src/delegation/transition.rs:99` | `subdivide` | verify | verify_integrity_embedded_key |  |
| `src/delegation/transition.rs:162` | `select` | verify | verify_integrity_embedded_key |  |
| `src/delegation/transition.rs:164` | `select` | verify | verify_integrity_embedded_key |  |
| `src/delegation/transition.rs:244` | `seal` | sign | sign |  |
| `src/delegation/transition.rs:258` | `seal` | verify | verify_dispatch_permit |  |
| `src/delegation/transition.rs:264` | `verify_historical_permit` | verify | verify_historical_permit |  |
| `src/delegation/transition.rs:271` | `verify_historical_permit` | verify | verify_integrity_embedded_key |  |
| `src/delegation/types.rs:200` | `validate` | schema | "chio.work-subdivision.v1" | `chio.work-offer.v1,chio.work-subdivision.v1` |
| `src/delegation/types.rs:203` | `validate` | schema | "chio.work-offer.v1" | `chio.work-offer.v1,chio.work-selection.v1` |
| `src/delegation/types.rs:206` | `validate` | schema | "chio.work-selection.v1" | `chio.work-selection.v1` |
| `src/delegation/types.rs:221` | `validate` | schema | "chio.work-dispatch-permit.v1" | `chio.work-dispatch-permit.v1` |
| `src/delegation/types.rs:235` | `sign` | sign | sign_wrapped |  |
| `src/delegation/types.rs:245` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  |
| `src/delegation/types.rs:246` | `verify_integrity_embedded_key` | verify | verify_wrapped,verify_wrapped_bytes |  |
| `src/delegation/types.rs:301` | `verify_dispatch_permit` | verify | verify_dispatch_permit |  |
| `src/delegation/types.rs:307` | `verify_dispatch_permit` | verify | verify_integrity_embedded_key |  |
| `src/delegation/types.rs:318` | `verify_dispatch_permit` | verify | verify_integrity_embedded_key |  |
| `src/delegation/types.rs:319` | `verify_dispatch_permit` | verify | verify_integrity_embedded_key |  |
| `src/delegation/types.rs:387` | `binding_digest` | schema | "chio.work-binding.v1" | `chio.work-binding.v1` |
| `src/grant.rs:12` |  | schema | _SCHEMA: &str =,"chio.skill-grant.v1" | `chio.skill-grant.v1` |
| `src/manifest.rs:13` |  | schema | _SCHEMA: &str =,"chio.skill-manifest.v1" | `chio.skill-manifest.v1` |
| `src/receipt.rs:13` |  | schema | _SCHEMA: &str =,"chio.workflow-receipt.v1" | `chio.workflow-receipt.v1` |
| `src/receipt.rs:185` | `sign` | sign | sign_wrapped | `chio.workflow-receipt.v1` |
| `src/receipt.rs:234` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key | `chio.workflow-receipt.v1` |
| `src/receipt.rs:238` | `verify_integrity_embedded_key` | verify | verify_wrapped | `chio.workflow-receipt.v1` |
| `src/receipt.rs:257` | `add_vendor_signature` | sign | sign_wrapped | `chio.workflow-receipt.v1` |
| `src/receipt.rs:268` | `verify_vendor_signatures` | verify | verify_vendor_signatures |  |
| `src/receipt.rs:286` | `verify_vendor_signatures` | verify | verify_wrapped | `chio.workflow-receipt.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/authority.rs` | test (inline mod) | 0 | 2 | 0 | 20 | 0 | 0 |  |
| `src/receipt.rs` | test (inline mod) | 8 | 10 | 0 | 8 | 0 | 1 | `chio.workflow-receipt.v0`, `chio.workflow-receipt.v1` |

Read by hand [R]:
- Workflow receipt: `WorkflowAuthority::finalize` sets `kernel_key: self.signing_key.public_key()` and signs with `WorkflowReceipt::sign(body, &self.signing_key)` (`src/authority.rs:477-481`); `WorkflowReceipt::sign` (`src/receipt.rs:183-~200`, `sign_wrapped` under `chio.workflow-receipt.v1`, constant `:13`); `verify_integrity_embedded_key` (`:234-248`) verifies under the embedded `kernel_key`. CR-2 deletes all three.
- Vendor co-signatures (kept by CR-2): `add_vendor_signature` (`src/receipt.rs:257`, `sign_wrapped` under the same id) and `verify_vendor_signatures` (`:268-300`): for each required vendor, the carried `public_key` must equal the required one, then `verify_wrapped`. With an empty `required` list the loop does not run (a8p-1 line 7).
- Work delegation: generic `Signed<T>::sign` (`src/delegation/types.rs:235`, `sign_wrapped(T::DOMAIN, ..)`) for `chio.work-subdivision.v1` (`:200`), `chio.work-offer.v1` (`:203`), `chio.work-selection.v1` (`:206`), `chio.work-dispatch-permit.v1` (`:221`); `verify_integrity_embedded_key` (`:245-246`) uses the key in the artifact; `verify_dispatch_permit` (`:301-319`) also takes a trusted issuer list. `seal` signs the permit (`src/delegation/transition.rs:244`) and checks it against `&[issuer.public_key()]` (`:258`). All four ids are deleted (section 4); RT line 232 says `seal_dispatch` has no caller outside tests.
- `chio.work-allocation.v1` (`src/delegation/transition.rs:57`) and `chio.work-binding.v1` (`src/delegation/types.rs:387`) are digest domain strings, not signed ids.

## 3. `cutover-wave-items.md` entries naming this crate

- Line 9, "**Workflow receipt carries no kernel signature**" (chio-lead ruling on CR-2, option C, 2026-12-11): "`chio.workflow-receipt.v1` is authenticated only by pinned vendor co-signatures under the `Subject` role. Card `a8p` already removed the verifier's check on `main`".
- Line 11, "**The wave that holds `chio-workflow`**": "delete `signature` and `kernel_key` from `WorkflowReceipt` and `WorkflowReceiptBody` (`src/receipt.rs`), delete `WorkflowReceipt::sign` and `verify_integrity_embedded_key` (`src/receipt.rs:183-248`), and delete `WorkflowAuthority::signing_key` and the signing step (`src/authority.rs:477-481`). `add_vendor_signature` and `verify_vendor_signatures` stay; a receipt with no required vendor signature is unauthenticated."
- Line 10 (body freeze: the schema file without `kernel_key`), line 12 (trust crates: `chio-attest-buyer-core`, `chio-attest-loopback`, `chio-selective-disclosure`, conformance test) and line 13 (wave 8 regeneration of `captured-1.json` to `captured-4.json` and fixtures) are other owners' parts of the same item.
- Line 14: "Not checked: which generator rewrites each generated file, and the depth of each crate (the frontier file settles the wave numbers)."
- Line 196, "**Hedged signing breaks identity hashes that include a signature**": rule for every wave; not checked here.

## 4. Role-table ids

| id | class or role | constant or site in these crates | source |
|---|---|---|---|
| `chio.work-dispatch-permit.v1` | DELETE (section 9.34) | `chio-workflow/src/delegation/types.rs:221` | RT line 232 |
| `chio.work-offer.v1` | DELETE (section 9.34) | `chio-workflow/src/delegation/types.rs:203` | RT line 233 |
| `chio.work-selection.v1` | DELETE (section 9.34) | `chio-workflow/src/delegation/types.rs:206` | RT line 234 |
| `chio.work-subdivision.v1` | DELETE (section 9.34) | `chio-workflow/src/delegation/types.rs:200` | RT line 235 |
| `chio.workflow-receipt.v1` | Subject (vendor co-signatures only, CR-2) | `chio-workflow/src/receipt.rs:13` | w1b lines 156, 177 |

Delete (spec `CHIO-PQ-1.md` section 9.34, "Work delegation") with code in this crate:
- delete: `chio.work-dispatch-permit.v1` (`src/delegation/types.rs:221`; signer `:235` via `src/delegation/transition.rs:244`; verifier `src/delegation/types.rs:301-319`; also `chio-store-sqlite/src/delegation_store.rs:268, 303`). RT line 232.
- delete: `chio.work-offer.v1` (`src/delegation/types.rs:203`), `chio.work-selection.v1` (`:206`), `chio.work-subdivision.v1` (`:200`); verifiers at `src/delegation/transition.rs:99, 162-164`. RT lines 233-235.
- Not here: `chio.workflow.preflight-plan.v1` and `chio.workflow.preflight-report.v1` (deleted, RT lines 236-237) are in `chio-workflow-preflight` (`w1-sweep`).

Schema strings not in the registry dump: `chio.skill-grant.v1` (`chio-workflow/src/grant.rs:12`), `chio.skill-manifest.v1` (`chio-workflow/src/manifest.rs:13`), `chio.work-allocation.v1` (`chio-workflow/src/delegation/transition.rs:57`), `chio.work-binding.v1` (`chio-workflow/src/delegation/types.rs:387`).

## 5. Doc references

The 20 lines of `deleted-id-doc-references.md` for the four deleted work-delegation ids, grouped by file, with the matching line range of that file in parentheses.

- `spec/CHIO-PQ-1.md` lines 1334, 1334, 1335, 1335: `chio.work-dispatch-permit.v1`, `chio.work-offer.v1`, `chio.work-selection.v1`, `chio.work-subdivision.v1` (`deleted-id-doc-references.md:245-248`)
- `spec/schemas/chio-wire/v1/README.md` lines 401, 402, 403, 404: `chio.work-dispatch-permit.v1`, `chio.work-offer.v1`, `chio.work-selection.v1`, `chio.work-subdivision.v1` (`deleted-id-doc-references.md:544-547`)
- `spec/schemas/registry.json` lines 4449, 4455, 4461, 4467: `chio.work-dispatch-permit.v1`, `chio.work-offer.v1`, `chio.work-selection.v1`, `chio.work-subdivision.v1` (`deleted-id-doc-references.md:825-828`)
- `spec/schemas/signed-artifact-schemas.json` lines 3935, 3942, 3949, 3956: `chio.work-dispatch-permit.v1`, `chio.work-offer.v1`, `chio.work-selection.v1`, `chio.work-subdivision.v1` (`deleted-id-doc-references.md:1145-1148`)
- `spec/wire-schemas.lock` lines 6028, 6033, 6038, 6043: `chio.work-dispatch-permit.v1`, `chio.work-offer.v1`, `chio.work-selection.v1`, `chio.work-subdivision.v1` (`deleted-id-doc-references.md:1289-1292`)

## 6. Facts the skeleton could not settle

- Wave: the map puts `chio-workflow` in wave 3 (level 10, after `chio-core`); `f2-proof-bundles.md` line 4 lists it under wave 5. The map is the ownership rule (map rules 1-2).
- After CR-2 the receipt is authenticated only by `verify_vendor_signatures`, which accepts an empty requirement list (a8p-1 line 22: "whether it should itself refuse an empty list is a cutover question (see `cutover-wave-items.md`, CR-2)"). `cutover-wave-items.md` line 11 says such a receipt "is unauthenticated"; no card states whether the function refuses it.
- Which key `WorkflowAuthority::signing_key` is loaded from, and who constructs `WorkflowAuthority` in production, was not traced.
- Whether `Signed<T>::verify_integrity_embedded_key` (self-key check) has production callers other than the deleted delegation ids was not traced.
