# C8: the project key directory (cold project root, release key enrolment, retire and revoke, root pin)

Master plan section 6, Phase C ("project root ceremony"), and section 5.6 ("Project key directory, owned by WS6: a flat file"). Size M (a new crate module of about 900 lines with its tests, three CLI subcommands, one runbook). Owner WS6, one worker.

Evidence tags: **[V]** read by the card author with `git show origin/main:<path>` or `git grep ... origin/main` on arc at `2949907fc5`; **[P]** a plan or card file in this folder; **[U]** not verified (section 9). Nothing was built.

## 1. Goal

On this branch a new crate `chio-release` holds the project key directory: one RFC 8785 JSON body, `chio.project-key-directory.v1`, that lists every release key (the ML-DSA-87 release-builder keys and the SLH-DSA-SHA2-256s release-seal keys) with its purpose, scope and status, and one SLH-DSA seal by the cold project root over that body's own 152-byte wrapper. A verifier pins the cold root by `KeyId`, verifies the seal, refuses a directory older than the newest it has accepted, and answers one question for the release manifest verifier (card c9): "is key K enrolled for purpose P at directory version V". The cold root signs on an offline host through OpenSSL 3.5, and `chio release directory seal` makes it impossible to seal a body that has not first passed every check. The ceremony runbook exists with the custody fields left blank, because who holds the root is not decided (owner decision 7).

## 2. Branch

`pq/c8-project-key-directory`, from arc `main` after the cutover merge (`project/pq-cutover` merged; w1a and w1b types are on main). Phase C, before the mirror. Merges to `main`.

## 3. Files and crates

### 3.0 Findings on main: works, but not correct by construction

Each is fixed by this card or by c9 to c12 and has a named negative test.

| # | Where [V] | What merely works |
|---|---|---|
| F1 | `scripts/verify-release-identity.py:23-35, 53-56`; `docs/install/VERIFY.md` "Exact signer policy" | The release identity is derived from the tag the consumer types. An older, genuinely signed release passes for its own tag. Rollback protection rests on the consumer "independently" pinning the source SHA, which is a procedure, not a property of the tool. Fixed by the sequence number and the persisted high-water mark (c9) and the directory version high-water mark (this card). |
| F2 | `release-binaries.yml:553-582` (archives), `:1067-1082` (checksum index); `release-npm.yml:774`; `release-pypi.yml:434`; `sbom.yml:191-210`; `sidecar-image.yml:326-329` | Every tag push yields valid cosign signatures inside the build jobs, before any human acceptance. A signature means "a workflow ran on a tag", not "the project released this". VERIFY.md says so: "signature verification alone does not establish operator publication approval". Fixed by the offline release seal (c9, c10). |
| F3 | `sidecar-image.yml:119-126, 224-231` | The image is pushed with `{{version}}` and `{{major}}.{{minor}}` tags at tag push, before acceptance; the comment says "we have no version-ordering check", so an older patch tagged later moves `major.minor` back. Fixed in c10 (tags only after the sealed manifest verifies, and the manifest sequence orders releases). |
| F4 | `release-npm.yml:801-905`, `release-pypi.yml:463-535` | `npm publish` and the PyPI upload are gated only by a GitHub environment and GitHub OIDC (classical, register row 8). Nothing Chio-signed is checked before the registry has the bytes. Fixed in c12. |
| F5 | `crates/tooling/chio-release-evidence/src/main.rs:138-141, 170, 284-287` | `chio.release-qualification-manifest.v1` is signed with a per-run seed and verified under the `signer_key` embedded in the same envelope, with no pin. The signature proves integrity against accident only, never origin. Not a release-signing artifact; recorded for the body freeze owner (it is already in `role-table-part2.md` row 12 as `Subject`). This card changes nothing there. |
| F6 | Master plan 5.6 text ("for each release key: the enrolment statement bytes, and the cold project root's SLH-DSA signature over its wrapper") [P] | A directory made of independently signed per-key statements cannot carry a revocation that survives stripping: whoever ships the file deletes the revocation statement and every remaining statement still verifies. Fixed here by making the unit the root signs one versioned directory body (plan correction C8-1 in section 4). |

### 3.1 The directory body, `chio.project-key-directory.v1`

The shipped file `chio-project-keys.json` is the RFC 8785 canonical body, byte for byte. Nobody re-canonicalises before hashing (ws6 section 9 item 4, settled). The root seal is the raw 29,792-byte SLH-DSA signature in `chio-project-keys.json.root-seal`.

Members (canonical order is the sort order below; no other member is allowed):

| Member | Type and rule |
|---|---|
| `keys` | Array of entries, strictly ascending by `key_id`, no duplicate `key_id`, at least one `release-builder` and one `release-seal` entry with status `active`. |
| `root_key` | The cold root public key, `rpk1.` text (w1b `SealPublicKey`, 64 bytes). |
| `root_key_id` | 64 lowercase hex. Must equal `KeyId` of `root_key` (kind constant `"rpk1\0"`, w1b 3.1) and must equal the verifier's pin. |
| `version` | Integer, `1 <= version <= 2^53 - 1` (I-JSON safe range, which `canonical_json_bytes_from_str` enforces [V `crates/core/chio-core-types/src/canonical.rs:140-175`]). |

Entry members:

| Member | Rule |
|---|---|
| `enrolled_at_version` | Integer, `1 <= enrolled_at_version <= version`. |
| `key` | `pk1.` text when `purpose` is `release-builder`; `rpk1.` text when `purpose` is `release-seal`. Any other pairing is refused. |
| `key_id` | Must equal `KeyId` of `key` (kind constant `"pk1\0"` or `"rpk1\0"` by label). Must differ from `root_key_id`. |
| `purpose` | `release-builder` or `release-seal`. Closed. |
| `scope` | Present only for `release-seal`, and then exactly `["chio.release-manifest.v1"]`. Absent for `release-builder`. An empty set, a superset or another id is refused. This mirrors w2a's closed, exact scope rule for the checkpoint-seal key [P `w2a` B3 ruling]. |
| `status` | `active`, `retired` or `revoked`. |
| `retired_at_version` | Present only when `status` is `retired`; `enrolled_at_version < retired_at_version <= version`. |
| `revoked_at_version` | Present only when `status` is `revoked`; `enrolled_at_version <= revoked_at_version <= version`. |

Character rule (normative; this is what lets c11 check the grammar with POSIX tools and no JSON parser): every string value matches `[A-Za-z0-9._+/-]*`. `pk1.` and `rpk1.` text is base64url without padding [P w1a], which fits. No string can contain `"`, `\`, `,`, `{`, `}`, `[`, `]`, `:` or whitespace, so the canonical text has exactly one parse. The verifier refuses any other byte.

Key status, as the manifest verifier asks it (`manifest_directory_version` is the `key_directory_version` the manifest names, card c9):

- `active`: valid when `enrolled_at_version <= manifest_directory_version`.
- `retired` (routine rotation): valid when `enrolled_at_version <= manifest_directory_version < retired_at_version`. A manifest made under the key before it was retired stays valid.
- `revoked` (compromise): never valid, for any manifest. Releases that must stay installable are re-signed and re-sealed under the new keys; the runbook says so.

A key, once listed, stays in every later version. `chio release directory seal --previous` refuses a body that drops or changes one (3.7). The verifier cannot check this itself, because it keeps no old bodies, only the version and digest of the newest.

### 3.2 Root pin and trust mode

- The cold project root is pinned by `KeyId` (64 hex). The pin reaches users through the docs and installers served over WebPKI, register row 16 [P master plan 5.6].
- `chio release directory verify` and `chio release verify` (c9) take `--root-key-id <hex>` as a **required** argument with no default and no environment fallback. Missing is `project_root_unpinned`. The docs and installers print the value. `verify-release.sh` (c11) takes the same argument. One mechanism in both tools; no compiled-in constant, because the root does not exist yet and a placeholder constant is a state that can ship by mistake.
- In-repo copy for CI: `release/project-root-key-id` (one line, 64 hex) and `release/chio-project-keys.json` with `.root-seal`. This card adds no such file (the root does not exist, section 9 B1). c10 reads them.

### 3.3 High-water mark state file (shared with c9 and c11)

For a release state record apply the exact C9 section 3.1 release-line grammar. Preserve the ASCII colon inside the npm or pypi field. The directory character rule is unchanged.

One text file, default `${XDG_STATE_HOME:-$HOME/.local/state}/chio/release-state`, overridable by `--state <path>`. Line grammar, one record per line, LF, no blank lines, sorted by the first two fields:

```
directory <root_key_id> <version> <directory_digest>
release <root_key_id> <release_line> <sequence> <manifest_digest>
```

- `directory_digest` = SHA-256(`"chio.project-key-directory.digest.v1\0"` ‖ shipped directory bytes); `manifest_digest` = SHA-256(`"chio.release-manifest.digest.v1\0"` ‖ shipped manifest bytes) (c9). Both are hash domains, not registry ids; OpenSSL computes them as `{ printf '<domain>\000'; cat file; } | openssl dgst -sha256`.
- The record is keyed by root, so a verifier that is moved to a new root pin starts clean for that root and keeps the old records.
- A file that does not match the grammar is `state_invalid`: the verifier refuses and does not rewrite it. Missing file means empty state.
- Directory rule: a directory whose `version` is below the stored version is `directory_rollback`. Equal version with a different digest is `directory_equivocation`. Equal version, same digest: accepted, no write. Higher: accepted, written.
- Writes happen once, after every check of the whole command has passed (directory and, in c9, manifest and artifacts), by writing `<path>.tmp` then `rename` over `<path>` in the same directory. A refused verification never writes.
- Two verifiers running at once on one state file may lose an update; the docs say so. No lock is added.

### 3.4 `crates/tooling/chio-release` (new; no such path on main [V `git ls-tree origin/main crates/tooling/`])

| Path | Content |
|---|---|
| `Cargo.toml` | `name = "chio-release"`, `publish = false`, workspace version, edition, rust-version, license, `[lints] workspace = true`, in the shape of `crates/tooling/chio-release-evidence/Cargo.toml` [V path exists]. Dependencies: `chio-core-types` (path), `serde`, `serde_json`, `thiserror`, `hex`, `sha2` (all workspace). Dev-dependencies: `chio-test-support`, `slh-dsa = "=0.2.0"` with its signing feature for test seals only (w1b section 7 does the same in test code), `proptest`, `tempfile`. No `openssl` crate (banned by `deny.toml` per master plan 8). |
| `src/lib.rs` | `#![forbid(unsafe_code)]`; modules; re-exports. |
| `src/text.rs` | The character rule of 3.1 and the strict grammar check shared by the directory and the manifest: `fn check_shipped_bytes(bytes) -> Result<(), ReleaseError>` = valid UTF-8, no byte outside the rule inside strings (only manifest `release_line` has the separate C9 grammar), and `canonical_json_bytes_from_str(text)? == bytes` (duplicate keys, non-I-JSON numbers and any non-canonical layout fail there [V `canonical.rs:140-175`]). |
| `src/directory.rs` | Types and verification below. |
| `src/state.rs` | The state file of 3.3: `ReleaseState::load(path)`, `StagedStateUpdate`, `commit(self)`. |
| `src/reason.rs` | `ReasonId`, a closed enum whose `as_str()` is the first token of every refusal message. The list is shared with c9 and c11 and is normative there. This card adds: `project_root_unpinned`, `input_missing`, `state_invalid`, `directory_not_canonical`, `directory_root_mismatch`, `directory_seal_invalid`, `directory_invalid`, `directory_rollback`, `directory_equivocation`. |
| `src/openssl_seal.rs` | The one place that runs OpenSSL to make a seal (3.6). Shared with c9. |
| `src/error.rs` | `ReleaseError { reason: ReasonId, detail: String }`; `Display` prints `<reason> <detail>`. |
| `tests/directory.rs`, `tests/state.rs`, `tests/directory_seal_command.rs` | Section 7. |
| `vectors/directory/` | Generated by `examples/write_release_vectors.rs` (added by c9, which owns the vector set; this card adds the directory cases to it). |

Public API (design; nothing compiled):

```rust
pub const DIRECTORY_SCHEMA_ID: &str = "chio.project-key-directory.v1";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DirectoryVersion(u64);            // 1..=2^53-1, constructed only by the parser

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose { ReleaseBuilder, ReleaseSeal }

/// Parsed and grammar-checked, not yet authenticated. Private fields; no `Deserialize` from outside.
pub struct UnverifiedDirectory { /* shipped bytes, parsed body */ }
impl UnverifiedDirectory {
    pub fn from_shipped_bytes(bytes: Vec<u8>) -> Result<Self, ReleaseError>;
    /// Every check of 3.1 except the seal. Used by `directory seal` before signing.
    pub fn check_for_sealing(self, pinned_root: &KeyId) -> Result<DirectoryReadyToSeal, ReleaseError>;
    pub fn verify(self, pinned_root: &KeyId, root_seal: &SealSignature) -> Result<VerifiedDirectory, ReleaseError>;
}

/// The only type that yields the 152-byte wrapper the root signs. No `Clone`.
pub struct DirectoryReadyToSeal { /* private */ }
impl DirectoryReadyToSeal { pub fn wrapper(&self) -> &SigningWrapper; }

/// Private fields; no `Clone`, no `Deserialize`, no public constructor.
pub struct VerifiedDirectory { /* version, digest, entries */ }
impl VerifiedDirectory {
    pub fn version(&self) -> DirectoryVersion;
    pub fn digest(&self) -> [u8; 32];
    pub fn release_builder(&self, id: &KeyId, manifest_version: DirectoryVersion) -> Result<&PublicKey, ReleaseError>;
    pub fn release_seal(&self, id: &KeyId, manifest_version: DirectoryVersion) -> Result<&SealPublicKey, ReleaseError>;
    /// Stages the state change; nothing is written until `StagedStateUpdate::commit`.
    pub fn stage_state(&self, state: &ReleaseState) -> Result<StagedStateUpdate, ReleaseError>;
}
```

`release_builder` and `release_seal` return `release_key_unenrolled`, `release_key_retired` or `release_key_revoked` (reason ids owned by c9) and never return a key of the other purpose: the two maps are separate and typed (`PublicKey` versus `SealPublicKey`, w1b 3.1).

Verification order (normative; c11 follows it so both tools report the same first reason):

1. `--root-key-id` present and 64 lowercase hex, else `project_root_unpinned`.
2. Files present and readable, else `input_missing`. State file grammar, else `state_invalid`.
3. Grammar and canonical bytes (`text.rs`), else `directory_not_canonical`; member set, types and ranges of 3.1, else `directory_invalid`.
4. `root_key_id` equals the pin, and `KeyId(root_key)` equals `root_key_id`, else `directory_root_mismatch`.
5. Root seal: `verify_seal(root_key, wrapper(DIRECTORY_SCHEMA_ID, bytes), seal)` (w1b `verify_seal`), else `directory_seal_invalid`.
6. Entry rules of 3.1 (ordering, ids recomputed from key bytes, purpose and label pairing, scope set, status members, at least one active key of each purpose, no entry with the root's id), else `directory_invalid`.
7. State rule of 3.3, else `directory_rollback` or `directory_equivocation`.

Steps 3 and 6 are both structural, but step 6 runs after the seal so that an unauthenticated body is only parsed for the root key, never acted on.

### 3.5 Registry and roles (no role is invented)

- `chio.project-key-directory.v1` is **not** in the registry [V: absent from `cards/role-table-registry-dump.txt`]. It needs registration: a `(id, None)` row in `crates/core/chio-core-types/src/signed_artifact/schema_specs/pq_cutover.rs` beside the seven w1b ids [P w1b 3.4], or, if the body freeze has already moved those rows to generated schema files, a generated schema file through `scripts/gen-signed-artifact-schemas.py` [V path exists]. **No role row.** Seals have no role (w1b "Not roles, by ruling") and the cold root is not a `Signer`. This card adds the test `every_role_signer_refuses_the_project_key_directory_schema` to `crates/core/chio-core-types/tests/role_signer.rs`, so no ML-DSA key of any role can ever produce a wrapper under this id.
- Registration is a request to the plan steward, not an edit this card may make unilaterally: if the steward rules the id differently (for example one shared id with w2a's seal-delegation statement, w2a item B1), stop and follow the ruling. Author's recommendation: a distinct id, because the deployment cold root (w2a) and the project cold root are different trust domains and nothing should be able to present one's statement as the other's.
- The two digest domains of 3.3 are hash prefixes, not schema ids, and need no registry row.
- Vector completeness against `registry.json` [P master plan 8] then requires a vector for the new id; c9's vector set supplies it (section 5).

### 3.6 Sealing through OpenSSL, `src/openssl_seal.rs`

The seal is made by OpenSSL 3.5 on the sealing host (master plan section 3, "OpenSSL 3.5 signs"; lead decision D3). Rust never holds a seal secret.

```rust
/// Closed: no field, builder or setter can add an argument.
pub(crate) struct OpenSslSealCommand { openssl: PathBuf, key_pem: PathBuf }
impl OpenSslSealCommand {
    pub(crate) fn new(openssl: PathBuf, key_pem: PathBuf) -> Result<Self, ReleaseError>; // checks `openssl version` >= 3.5.0
    /// argv is exactly: pkeyutl -sign -inkey <key_pem> -in <tmp wrapper> -out <tmp seal>
    pub(crate) fn sign(&self, wrapper: &SigningWrapper) -> Result<SealSignature, ReleaseError>;
}
```

- The argument vector is fixed in code. There is no `-pkeyopt`, no `-rawin`, no `-digest`, so `deterministic:1` cannot be passed (A0 row 18: OpenSSL SLH-DSA signing is hedged by default; `deterministic:1` must never be passed [P]). The environment of the child is cleared except `PATH` and `HOME`, so `OPENSSL_CONF` cannot inject a provider option.
- Tests do not run OpenSSL. The signing step is reached through a private trait `SealBackend` with two implementations: `OpenSslSealCommand` and, under `#[cfg(test)]` only, a backend that signs with `slh-dsa`'s hedged entry point. The trait is not exported.

### 3.7 CLI (`crates/products/chio-cli`)

A new top-level `Release` variant in `Commands` (`src/cli/types.rs:664` [V]) with a `ReleaseCommands` enum in a new `src/cli/types/release.rs`, dispatched from a new `src/cli/dispatch/release.rs` (pattern of `dispatch/attest.rs` [V]). This card adds the `directory` subcommands; c9 adds `verify`, `seal` and `manifest`.

| Command | Behaviour |
|---|---|
| `chio release directory verify --root-key-id <hex> --directory <file> [--state <file>] [--no-state-update]` | Order of 3.4. On success prints `release directory verified: version <v> root <id>` and commits the state. `--no-state-update` still reads and enforces the state, and does not write. |
| `chio release directory seal --root-key-id <hex> --directory <body file> --root-key-pem <file> [--previous <file>] --openssl <path>` | Runs steps 1 to 6 except 5 on the body (`check_for_sealing`), then, with `--previous`, verifies the previous directory fully and refuses if the new `version` is not exactly previous + 1, or if any previous `key_id` is missing, or if any previous entry's `enrolled_at_version`, `purpose`, `key` or `scope` changed, or a `revoked` entry became anything else. Prints a summary (version, every entry with id prefix, purpose, status) and requires the operator to type the version number and the first 16 hex of the directory digest. Then signs through `OpenSslSealCommand`, verifies the seal with `verify_seal` under `root_key`, and only then writes `<body file>.root-seal`. Refuses when stdin is not a terminal. Without `--previous` it seals version 1 only. |

The root host runs a trusted `chio` build. How that build reaches an offline host is part of the custody decision (section 9 B1).

### 3.8 Runbook, `docs/install/RELEASE-KEYS.md` (new)

Sections, with the custody fields written as `BLOCKED: owner decision 7` and no invented answer:

1. Roles of the three key kinds (cold project root; release-seal key, delegated; release-builder key, in KMS) and what each signs, from master plan 5.1 and 5.6.
2. Root generation: `openssl genpkey -algorithm SLH-DSA-SHA2-256s -out root.pem` on the offline host; `KeyId` computation with `openssl pkey -pubout` and the raw-key extraction (3.2 and c11 share the DER prefix, section 9 U2); how the pin is published (docs and installers, register row 16). Custody, copies, places, who may run the ceremony: BLOCKED.
3. Release-seal key generation, same algorithm, on the sealing host. Custody: BLOCKED (owner decision 7 covers the release-seal key too).
4. Release-builder key: created in KMS; public key exported with `aws kms get-public-key`; raw key and `KeyId`. KMS account: BLOCKED: owner decision 6.
5. Directory edits: enrol, retire, revoke; the `--previous` rule; one PR per version to `release/chio-project-keys.json`; every seal verified before the file leaves the host.
6. What revoke means (every manifest under the key refused; re-sign and re-seal releases that must stay installable) and what retire means.
7. What is not protected: a forged copy of the pin on a compromised docs site (row 16); no expiry, so a frozen mirror that serves the newest release a user has seen is not detected (section 9 U5).

### 3.9 Docs that change

`docs/install/VERIFY.md` is rewritten by c11, not here. This card adds only `RELEASE-KEYS.md` and a pointer line in `docs/install/README.md`.

## 4. Plan corrections that apply

- Master plan 5.1: the cold root signs only delegation of scoped seal keys, enrolment, and suite succession. The directory body is exactly enrolment (builder keys) plus delegation (seal keys, scope set `{chio.release-manifest.v1}`). The sealer rule: the subject comes from a human for releases and operator keys; every seal is verified before release (3.6, 3.7).
- Master plan section 3: seals are SLH-DSA-SHA2-256s over the subject's own 152-byte wrapper; no `RootSealBody`, no `chio.root-seal.v1` (w1b). ws6 2.5's "release seal: a WS1 `RootSeal` (`chio.root-seal.v1`)" is superseded (master plan section 12, ws6 row).
- Master plan section 12, ws6 row: release keys are enrolled in the flat project key directory that WS6 owns, not in WS2's deployment directory. ws6 2.5 "Both keys are entries in WS2's key directory" is superseded.
- ws6 2.5 "Revocation takes effect on its ML-DSA signature alone" does not apply here: the directory is signed only by the SLH-DSA cold root.
- **C8-1 (correction proposed by this card; needs a steward ruling before the worker starts).** Master plan 5.6 describes the directory as per-key enrolment statements each with its own root signature. This card makes the unit the root signs one versioned body listing every key and status (finding F6): per-key statements cannot carry a revocation that survives a stripped file, and ws6 2.5 already requires "directory-root monotonicity", which needs a version under the root's signature. The file stays flat and verify-release.sh needs one SLH-DSA verification for it instead of one per key.
- **C8-2.** Master plan 5.6 names `sha256sum`. `sha256sum` is not on a default macOS install; c11 uses `openssl dgst` only, so OpenSSL 3.5 is the single required tool.

## 5. Dependencies and overlaps

- Needs on main: w1a (`KeyId`, `PublicKey`, wrapper v2), w1b (`SealPublicKey`, `SealSignature`, `verify_seal`, `ensure_schema_role`, `chio.release-manifest.v1` registered under `ReleaseBuilder` [P registry dump line 360]).
- c9 (manifest, `chio release verify`, `chio release seal`) builds on this crate and owns the shared vector set and `examples/write_release_vectors.rs`; this card's directory vectors are written by that example. If c8 merges first, its tests use in-test fixtures and c9 adds the vector files.
- c11 implements the same grammar and order in POSIX shell; any change to 3.1, 3.3 or the order in 3.4 is a change to c11.
- w2a item B1 (seal-delegation id for the deployment cold root): separate id recommended (3.5).
- Shared file: `crates/products/chio-cli/src/cli/types.rs` (one enum variant); `crates/core/chio-core-types/tests/role_signer.rs` (one test).
- Lockfile rule of `cards/README.md`: new crate and new `.rs` files, so re-pin the three lockfile digests and run `cargo xtask gen proof-coverage` last.

## 6. Must not change

- `chio-core-types` seal and wrapper code (w1b): used as is.
- The role enum (closed at 30) and every role row; no `ReleaseSeal` or `ProjectRoot` role.
- The release workflows and `scripts/verify-release-*.py` (c10, c11).
- `chio-release-evidence` and `chio.release-qualification-manifest.v1` (F5 is recorded only).

## 7. Tests

`crates/tooling/chio-release/tests/directory.rs` (SLH-DSA verification runs inside `chio_test_support::stack::on_big_stack`, as w1b's seal tests do):

- `valid_directory_verifies_under_the_pinned_root`
- `missing_root_pin_is_refused_as_project_root_unpinned`
- `directory_sealed_by_another_root_is_refused` (`directory_seal_invalid`; the body names the pinned root, the seal is by another key)
- `directory_naming_another_root_is_refused` (`directory_root_mismatch`)
- `root_key_bytes_that_do_not_hash_to_root_key_id_are_refused`
- `field_flip_after_sealing_is_refused`: one case per member (version, root_key, each entry member), each `directory_seal_invalid` or, where the flip breaks the grammar, `directory_not_canonical`
- `root_seal_over_the_same_bytes_under_another_schema_id_is_refused` (the root seals the wrapper built with `chio.release-manifest.v1` over the directory bytes; domain separation)
- `non_canonical_directory_bytes_are_refused`: whitespace, member order, duplicate member, trailing LF, leading-zero integer, integer above 2^53 - 1, float token
- `string_outside_the_character_rule_is_refused` (a comma, a quote escape, a space, a non-ASCII byte)
- `release_seal_scope_must_be_exactly_the_release_manifest_id` (absent, empty, superset, other id)
- `builder_entry_with_a_seal_key_and_seal_entry_with_a_builder_key_are_refused`
- `entry_key_id_not_matching_its_key_is_refused`
- `unsorted_or_duplicate_entries_are_refused`
- `entry_with_the_root_key_id_is_refused`
- `status_members_must_match_the_status` (retired without `retired_at_version`, revoked with `retired_at_version`, out-of-range versions)
- `directory_without_an_active_builder_or_seal_key_is_refused`
- `revoked_key_is_refused_for_every_manifest_version`
- `retired_key_is_valid_only_below_its_retired_at_version`
- `key_enrolled_after_the_manifest_directory_version_is_refused`
- `release_builder_lookup_never_returns_a_seal_key_and_the_reverse`
- `every_role_signer_refuses_the_project_key_directory_schema` (in `crates/core/chio-core-types/tests/role_signer.rs`)

`tests/state.rs`:

- `directory_rollback_below_the_high_water_mark_is_refused`
- `same_directory_version_with_different_bytes_is_refused_as_equivocation`
- `same_directory_bytes_reverify_without_a_write`
- `newer_directory_raises_the_high_water_mark_only_after_full_verification`
- `refused_verification_never_writes_the_state_file`
- `malformed_state_file_is_refused_and_left_unchanged`
- `records_are_kept_per_root`
- `state_write_is_a_rename_of_a_complete_file` (the temp file is in the same directory)

`tests/directory_seal_command.rs` (the test `SealBackend`; no OpenSSL):

- `seal_command_never_signs_a_body_that_fails_a_check` (for each failure class of steps 1 to 6 except 5, assert the backend was not called and no `.root-seal` exists)
- `seal_command_verifies_the_seal_before_writing_it` (a backend that returns a seal under another key: refused, no file)
- `seal_command_requires_exactly_previous_plus_one_and_keeps_every_previous_entry`
- `seal_command_refuses_to_unrevoke_or_change_an_entry`
- `seal_command_refuses_without_a_terminal_and_on_a_wrong_typed_confirmation`
- `openssl_seal_argv_is_fixed_and_has_no_pkeyopt` (asserts the exact argv and that `deterministic` appears nowhere in it)
- `openssl_seal_refuses_openssl_below_3_5` (stub `openssl version` output)
- `openssl_seal_child_environment_has_no_openssl_conf`
- `ready_to_seal_cannot_be_built_from_an_unverified_directory` (compile-fail doctest on `DirectoryReadyToSeal`)

CLI snapshot (`crates/products/chio-cli`, the existing `main_tests_surfaces.rs` pattern [V file exists]): `chio release directory --help` lists exactly `verify` and `seal`; `--root-key-id` has no default.

No test is deleted.

## 8. Acceptance evidence

```
cargo test -p chio-release --test directory --test state --test directory_seal_command
cargo test -p chio-core-types --test role_signer every_role_signer_refuses_the_project_key_directory_schema
cargo test -p chio-cli --test '*' release_directory
cargo clippy -p chio-release --all-targets -- -D warnings
git grep -nE 'deterministic' HEAD -- crates/tooling/chio-release/src   # prints only the comment in openssl_seal.rs that says it is never passed
git grep -n $'\u2014' -- crates/tooling/chio-release docs/install/RELEASE-KEYS.md   # prints nothing
python3 scripts/check-security-ci-contract.py   # after the re-pin
```

Each `cargo test` prints `test result: ok` with 0 failed and 0 ignored.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | The root seals only the wrapper of `chio.project-key-directory.v1` (new id, registration requested, 3.5). The two state digests carry versioned `\0`-terminated prefixes. Key ids use the w1a/w1b kind constants. Test `root_seal_over_the_same_bytes_under_another_schema_id_is_refused`. |
| 2 | Identity over bodies | Directory identity is `directory_digest` over the body bytes; the seal is never hashed or used as a key. |
| 3 | Hedged signing | OpenSSL hedged default; argv fixed; no test compares two seals' bytes. |
| 4 | Constant time, zeroize, `Debug` | No secret in Rust: the root and seal private keys stay in PEM files that only OpenSSL reads. Comparisons are of public ids and digests. Not applicable beyond that. |
| 5 | Fail closed | Every step refuses with a closed reason id; unpinned root refuses; malformed state refuses and is not rewritten. |
| 6 | Negative test per property | Section 7, one named test per rule of 3.1, 3.3, 3.4 and 3.6. |
| 7 | Illegal states unrepresentable | `VerifiedDirectory` and `DirectoryReadyToSeal` have private fields, no `Clone`, no `Deserialize`; builder and seal keys in separate typed maps; `KeyPurpose` closed; versions only from the parser. Still a runtime check, flagged: the entry status rules are checked on parse, not encoded as one enum with data in the wire form, because the wire form must stay a flat grammar for c11. |
| 8 | No TOCTOU | The verified value owns the bytes it was built from; the state update is staged from the verified value and committed once. |
| 9 | Replay, downgrade, confused deputy | Replay of an old directory: version high-water mark. Equivocation: same version, other digest refused. Confused deputy: a seal key cannot be used as a builder key or the reverse (types), the root never appears as a release key, and the release-seal scope is closed to one id. |

## 9. Unverified and blocked

**Blocked (owner decisions; no answer is invented here):**

- **B1. Owner decision 7: who holds the cold project root and the release-seal key, how many copies, and where.** Blocks the ceremony, the first directory body, the root pin value, `release/project-root-key-id`, and every real-artifact acceptance in c10 and c11. Exact questions for the owner: (a) the named holder or holders of the cold root; (b) the number of copies and the medium (ws6 section 7 recommends at least two encrypted offline copies in separate places); (c) whether opening the root needs more than one person; (d) the holder of the release-seal key and whether it may live on the same host as the root (the plan keeps them separate: the root is cold, the seal key is used every release); (e) how a trusted `chio` build and OpenSSL 3.5 reach the offline hosts; (f) who may approve a directory change PR.
- **B2. Owner decision 6: the KMS account for the release-builder key.** Blocks enrolment of the first builder key, so the first directory version cannot be sealed until both B1 and B2 are answered.
- **B3. Plan correction C8-1** needs the steward's ruling.
- **B4. Registration of `chio.project-key-directory.v1`** needs the steward's acceptance (3.5).

**Not verified:**

- U1. That `canonical_json_bytes_from_str` refuses every non-canonical layout listed in section 7 (read in its doc comment only, `canonical.rs:140-175`).
- U2. The DER prefix that turns a raw 64-byte SLH-DSA-SHA2-256s public key into an SPKI that `openssl pkey -pubin` accepts. A0 row 18 measured the ML-DSA-87 prefix (22 bytes) only. The worker generates a key with OpenSSL 3.5, extracts the prefix, and records it in `RELEASE-KEYS.md` and c11.
- U3. Whether `chio_test_support::stack::on_big_stack` is still the helper name after the cutover.
- U4. Whether the body freeze delivered a schema file for `chio.release-manifest.v1` that conflicts with c9's body; the freeze owner checks c9 against it.
- U5. Freeze attacks are not addressed: there is no expiry on a directory or a manifest. Proposed to the steward as an accepted residual for `0.2.0-alpha.1`.
- U6. The CLI dispatch layout after wave 6 (the file names under `src/cli/dispatch/` are main's).
- No em dash in this file (checked by the grep in section 8 applied to this file).

## Steward rulings on the paused draft (2026-12-12)

- **C8-1: accepted.** The cold root seals one versioned directory body. A revocation in a per-key statement could be deleted from the file, so one sealed body closes that.
- **C8-2: accepted.** Use `openssl dgst -sha256` instead of `sha256sum`.
- **`chio.project-key-directory.v1`** is registered at the freeze as a seal schema with no role, beside `chio.seal.key-delegation.v1` and `chio.seal.operator-enrolment.v1`.
- **Satellite conflict:** `chio-ci-actions` loses its cosign steps, per the lead's Sigstore ruling (row 44, crate ban, cosign only as boundary rows 8 and 9 where a third party requires it). ws7's "no change" is superseded.
- This card stays a paused draft. Phase C resumes after the cutover's freeze tranche 1 is reviewed (lead priority, 2026-12-12).

**Known gaps on main until this card lands (lead, 2026-12-12):** section 3.0's findings are listed on the security-properties page as known main gaps. No release ships from main, and `0.2.0-alpha.1` is not cut, until c8 to c12 land (MASTER-PLAN Phase C).
