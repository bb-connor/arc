# A8s: operator-authored files leave Sigstore

Size M. Owner WS6. Ruling: chio-lead and steward, 2026-12-12: a file the operator or Chio authors is a Chio-signed artifact, never a Sigstore bundle. Only files a third party signs stay classical, as boundary register rows.

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read, or a choice the author confirms against the code.

## 1. Goal

The Bedrock adapter's IAM principals file is a Chio-signed artifact with its own schema id, accepted only when its signer is one of the configured trusted signer keys. An empty set refuses everything. The adapter no longer depends on `chio-attest-verify`.

The tenant policy surface in `chio-attest-verify` (an operator-authored file whose only content is Sigstore identity pins, with no caller) is deleted.

Why: on `main` the IAM principals file is authenticated by a Sigstore bundle beside the TOML (`crates/protocol/chio-bedrock-converse-adapter/src/iam_principals.rs:196-227` [V]). The operator writes that file, so it fails the plan's third-party test, and the plan deletes sigstore-rs and Rekor. The file decides which AWS caller becomes which Chio principal.

What the read found behind `verify_bundle` and `verify_bytes`, and where each goes:

| Site on `main` [V] | Artifact | Author | Outcome |
|---|---|---|---|
| `chio-bedrock-converse-adapter/src/iam_principals.rs:214` | IAM principals file | Operator | **This card**, part A |
| `chio-attest-verify/src/policy_loader.rs` (`TenantPolicyLoader::load_signed`), `src/policy.rs` | Tenant policy: Fulcio identity regexes and OIDC issuers per tenant | Operator; the bootstrap one is Chio's | **This card**, part B: deleted. Nothing outside the crate calls it |
| `chio-guard-registry/src/verify.rs:273-295,332-339`, `src/pull.rs:141`; `chio-cli/src/guard/publish.rs:197-235`; `chio-cli/src/doctor/cosign.rs` | Guard module | Guard publisher | Cutover, the wave that holds guards: ML-DSA publisher signature under `GuardModule` only (WS6 item 11) |
| `chio-cli/src/cli/dispatch/attest.rs:83-123` | Any file plus bundle; meant for Chio release binaries | Chio | Cutover, wave 6: deleted; `chio release verify` against the manifest replaces it |
| `chio-anchor/src/witness/rekor.rs` | Chio's anchor batch in Rekor | Chio | Cutover, wave 4: deleted (master plan 5.6) |
| `chio-weights/src/bundle.rs:79`, `chio-cli/src/commands/bind.rs:112-119` | Model card | Model publisher; the ruling was reopened on 2026-12-12 and model cards become a Chio-signed artifact (`chio.weights.model-card.v1` under `OperatorConfig`, pinned publisher keys) | Cutover; the item is in `cutover-wave-items.md`. Not in this card |

`integrations/` and `sdks/` hold no Sigstore, cosign or DSSE bundle verification [V by grep of each folder].

## 2. Branch

`pq/a8s`, from `main`.

## 3. Files and crates

`BA` = `crates/protocol/chio-bedrock-converse-adapter`. `TF` = `crates/protocol/chio-tool-call-fabric`. `CT` = `crates/core/chio-core-types`. `CLI` = `crates/products/chio-cli`. `AV` = `crates/trust/chio-attest-verify`.

### Proposed identifiers (the steward takes these to chio-lead)

| Item | Value |
|---|---|
| Schema id | `chio.bedrock.iam-principals.v1` |
| Role at the cutover | `OperatorConfig` (a seventh id on that row; change request to w1b) |
| File | `config/iam_principals.json`: one file, a `SignedExportEnvelope` in JSON. No sidecar. TOML is no longer read |
| Signing command | `chio runtime bedrock-iam-principals sign --body <PATH> --signing-seed-file <PATH> --out <PATH>` |
| Trusted set | Type `TrustedIamPrincipalsKeys`, constructor parameter `trusted_iam_principals_keys`. A host binary exposes it as the repeatable flag `--trusted-bedrock-iam-principals-key` (hex), the pattern of card a8q |
| Errors | `IamPrincipalConfigError::TrustedSignerSetEmpty`, `::SignerNotTrusted`, `::SignatureRejected`, `::Envelope`; `::Unsigned`, `::Utf8` and `::Toml` are deleted. The messages of the first two start with the stable identifiers `bedrock_iam_principals_trusted_signers_unconfigured` and `bedrock_iam_principals_signer_untrusted`, the form of cards a8o and a8q |

No host binary wires the adapter on `main`: no crate outside `BA` calls any of its four signed constructors [V by grep of `crates`, `integrations`, `sdks`, `xtask`]. So the flag in the table is a name reserved for the first host, not code in this card.

### Part A: the IAM principals file

**Design.**

The body type moves to `TF`, because the CLI must sign through the same Rust type the adapter verifies with, and the CLI must not take the AWS SDK. `TF` already owns `Principal::BedrockIam` (`TF/src/types.rs:28` [V]), and both `BA` and `CLI` already depend on it [V].

```rust
// TF/src/bedrock_iam.rs (new)
pub const CHIO_BEDROCK_IAM_PRINCIPALS_SCHEMA: &str = "chio.bedrock.iam-principals.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IamPrincipalsConfig {
    pub config_version: u8,          // 1
    pub default_action: String,      // "deny"
    pub mapping: Vec<IamPrincipalMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IamPrincipalMapping {
    #[serde(rename = "match")]
    pub match_pattern: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl IamPrincipalsConfig {
    /// The checks `validate` makes on main, unchanged.
    pub fn validate(&self) -> Result<(), IamPrincipalsInvalid>;
}

impl chio_core::receipt::lineage::SignedExportPayload for IamPrincipalsConfig {
    const SCHEMA_ID: &'static str = CHIO_BEDROCK_IAM_PRINCIPALS_SCHEMA;
}

pub type SignedIamPrincipalsConfig =
    chio_core::receipt::lineage::SignedExportEnvelope<IamPrincipalsConfig>;
```

`mapping` loses `#[serde(default)]`: a missing member is an error, as an empty list already is. `skip_serializing_if` on `notes` is required: the signature is over the canonical JSON of the typed body, so a body with no `notes` member must serialise with none.

```rust
// BA/src/iam_principals.rs
pub struct TrustedIamPrincipalsKeys(Vec<chio_core::PublicKey>); // deduplicated, order kept
impl TrustedIamPrincipalsKeys {
    pub fn new(keys: Vec<chio_core::PublicKey>) -> Self;
    pub fn is_empty(&self) -> bool;
    pub fn contains(&self, key: &chio_core::PublicKey) -> bool;
}

pub fn load_signed_from_path(
    path: impl AsRef<Path>,
    trusted: &TrustedIamPrincipalsKeys,
) -> Result<IamPrincipalsConfig, IamPrincipalConfigError>;

pub fn resolve(
    config: &IamPrincipalsConfig,
    identity: &BedrockCallerIdentity,
) -> Result<ResolvedBedrockPrincipal, IamPrincipalConfigError>;
```

`load_signed_from_path` does these steps in this order and stops at the first failure:

1. `trusted.is_empty()` returns `TrustedSignerSetEmpty`. This comes before any file read.
2. Read the file. Not found returns `MissingConfig`; any other failure returns `Io`.
3. Parse the bytes as `SignedIamPrincipalsConfig`. Failure returns `Envelope`. The file is bounded to 1 MiB before parsing.
4. `trusted.contains(&envelope.signer_key)` false returns `SignerNotTrusted`.
5. `envelope.verify_signature(&envelope.signer_key)` not `Ok(true)` returns `SignatureRejected`.
6. `envelope.body.validate()` failure returns `Invalid`.

Step 4 before step 5 is deliberate: a signature is never evaluated under a key the operator did not configure.

| Path | Change |
|---|---|
| `TF/src/bedrock_iam.rs` (new) | The block above, with `IamPrincipalsInvalid(String)` as the validation error. |
| `TF/src/lib.rs` | `pub mod bedrock_iam;` |
| `BA/src/iam_principals.rs` | Delete the two config structs, `validate`, `load_signed_from_path` and `parse_verified_str` as methods, `sigstore_bundle_path`, `SIGSTORE_BUNDLE_SUFFIX`, `MissingKind::Bundle`, and the `chio_attest_verify` import (`:7`, `:15`, `:89-116`, `:196-241`, `:273-316`, `:318-345` [V]). Add `TrustedIamPrincipalsKeys`, the two free functions, and `pub use chio_tool_call_fabric::bedrock_iam::{IamPrincipalsConfig, IamPrincipalMapping}`. `DEFAULT_IAM_PRINCIPALS_CONFIG_PATH` becomes `"config/iam_principals.json"`. Error enum: delete `Unsigned`, `Utf8`, `Toml`; add `TrustedSignerSetEmpty`, `SignerNotTrusted { signer_key: String }`, `Envelope { path: String, source: serde_json::Error }`; `SignatureRejected` keeps its name with no `detail` taken from Sigstore. |
| `BA/src/lib.rs` | The four constructors at `:173-272` [V] take `trusted_iam_principals_keys: &TrustedIamPrincipalsKeys` in place of `verifier: &dyn AttestVerifier, expected_identity: &ExpectedIdentity`. Delete the `chio_attest_verify` import (`:21`). Export `TrustedIamPrincipalsKeys`. Call `iam_principals::resolve(&iam_config, &caller_identity)`. |
| `BA/Cargo.toml` | Delete `chio-attest-verify` (`:38` area [V]) and `toml`. |
| `BA/config/iam_principals.toml`, `BA/config/iam_principals.example.toml` | Deleted. |
| `BA/config/iam_principals.example.json` (new) | The unsigned body of the old example, as JSON. A header comment is not possible in JSON; the README carries the explanation. No signed sample ships: a signed file with a published seed would be a trusted key in waiting. |
| `BA/README.md`, `BA/ARCHITECTURE.md` | The signing command, the trusted set, the six load steps, and the sentence "an empty trusted set refuses every file". |
| `CT/src/signed_artifact.rs` | `pub const CHIO_BEDROCK_IAM_PRINCIPALS_V1_SCHEMA: &str = "chio.bedrock.iam-principals.v1";` beside the runtime ids. `TF` uses this constant; the literal appears once. |
| `CT/src/signed_artifact/schema_specs/ecosystem_artifacts.rs` | One registry row for the id, next to `chio.runtime.verifier-trust-bundle.v1` (`:697` [V]). `verify_wrapped` refuses an unregistered id (`CT/src/crypto.rs:972-982` [V]). Whether the row may carry `None` or needs a generated schema entry is [U]; see section 9. |
| `CLI/src/cli/chio/types/runtime.rs` | New variant `BedrockIamPrincipals { command: ChioRuntimeBedrockIamPrincipalsCommands }` with one subcommand `Sign { body, signing_seed_file, out }`, the shape of `Policy { Sign }` (`:21-25` [V]). |
| `CLI/src/cli/dispatch/runtime.rs` | Dispatch arm. |
| `CLI/src/cli/chio/dispatch/runtime/signing.rs` | `cmd_chio_runtime_sign_bedrock_iam_principals(body, signing_seed_file, out)`: read the body JSON as `IamPrincipalsConfig`, call `validate()` and refuse on failure, load the key with `crate::load_existing_authority_keypair`, `SignedExportEnvelope::sign`, `write_pretty_json`. Same shape as `cmd_chio_runtime_sign_policy` (`:21-37` [V]). The schema id is fixed by the type; the command takes no schema argument (card a8m's rule). |
| `CLI/src/main_tests_surfaces.rs` | The surface assertion list near `:620` [V] gains the new function name if that test enumerates the signing commands [U]. |
| `crates/protocol/chio-provider-conformance` | Calls `BedrockAdapter` constructors [V `src/replay/bedrock.rs:111-115`]. It uses the mock-transport constructors, not the signed ones [U]; if it does call a signed one, update the call. |

### Part B: delete the tenant policy surface

Nothing outside `AV` names `TenantPolicy`, `TenantPolicyLoader`, `TenantPolicyResolver`, `StaticTenantPolicyMap`, `expected_for_tenant` or `BOOTSTRAP_TENANT_ID`, apart from one comment in `BA/tests/principal.rs:79` that part A removes [V by grep of `crates`, `xtask`, `scripts`, `docs`, `.github`, `spec`]. `AV/src/sigstore/` does not use them [V].

| Path | Change |
|---|---|
| `AV/src/policy.rs`, `AV/src/policy_loader.rs` | Deleted. |
| `AV/src/lib.rs` | Delete `pub mod policy; pub mod policy_loader;` (`:34-35`), the two `pub use` lines (`:48-49`), `TenantPolicyResolver` and `StaticTenantPolicyMap` with their impls (`:94-190` area [V for the start, U for the end]). `ExpectedIdentity` and `doc_hidden_inline` stay: the guard registry and the CLI use them until the cutover. |
| `AV/schema/tenant-policy.schema.json` | Deleted. |
| `AV/tests/policy_loader.rs`, `AV/tests/policy_schema.rs`, `AV/tests/fixtures/policies/bootstrap.toml` | Deleted, #2054. |
| `AV/README.md`, `AV/ARCHITECTURE.md` | Remove the tenant policy lines (`README.md:24,44`, `ARCHITECTURE.md:7,21,42` [V]). |
| `AV/Cargo.toml` | Remove `toml` and `regex` only if nothing else in the crate uses them [U]. |
| `AV/mutants.toml`, `AV/src/kani_public_harnesses.rs`, `.kani/harnesses.toml` | Remove any entry that names the deleted modules [U: not read]. |
| `docs/security/expected-identity-migration.md` | Deleted. It documents the tenant policy as the future source of every `ExpectedIdentity`; that future is cancelled. Overlap with chio-docs: see section 5. |

## 4. Plan corrections that apply

- Master plan section 1: only what a third party controls stays classical.
- Master plan 5.6: Sigstore, cosign and Rekor are deleted. This card removes two users ahead of the cutover; the Sigstore module itself goes in the cutover (section 5).
- Master plan 3.1 and card w1b section 3.4: `OperatorConfig` signs operator configuration. The role does not exist on `main`; on `main` the pin is the trusted set alone, exactly as for the four `chio.runtime.*` ids today.
- Card a8q: the trusted-set shape and the wording "absent or empty refuses".
- Card a8m: a CLI signer takes a fixed schema id.

## 5. Dependencies and overlaps

- No card must merge first.
- **a1a** edits `AV/Cargo.toml` and deletes `AV/tests/v318_migration.rs` and `AV/tests/migration.rs`. This card touches `AV/Cargo.toml` only for `toml` and `regex`; whichever merges second rebases.
- **a2** routes signers in `CLI/src/cli/chio/dispatch/runtime/signing.rs` [U whether that file is among its 36]. If it is, a2 owns the file and this card adds its function after a2 merges.
- The change removes a dependency edge and adds and deletes workspace `.rs` files, so the lockfile-pin rule in `README.md` applies.

Cutover follow-on, written here so the wave cards carry it:

| Wave | Crate | What changes |
|---|---|---|
| 1 (w1b, change request) | `chio-core-types` | `chio.bedrock.iam-principals.v1` joins the `OperatorConfig` row in `src/signed_artifact/roles.rs`. |
| 4 (protocol adapters) | `chio-bedrock-converse-adapter`, `chio-tool-call-fabric` | Step 5 of the load verifies with `ensure_schema_role(AuthorityRole::OperatorConfig, ..)` and `verify_wrapped`; `TrustedIamPrincipalsKeys` holds `KeyId` values and the envelope carries `signer: KeyId` resolved through the trusted set, per the body freeze. |
| 4 (guards) | `chio-guard-registry` | `GuardSigstoreVerifier`, `verify_dual_mode`, the OCI Sigstore referrer path and the three cosign test files go; `GuardModule` signature only. |
| 4 | `chio-anchor` | `witness/rekor.rs` goes. |
| 6 | `chio-cli` | The signing command signs through an `OperatorConfig` `RoleSigner`. `chio attest supply-chain verify`, the cosign doctor probe and the Sigstore flags of `chio guard` go. |
| 6, last | `chio-attest-verify`, `third_party/sigstore-*`, root `Cargo.toml` | The Sigstore module and its vendored forks go, after the last caller. The last caller is `chio-weights/src/bundle.rs`, which moves to an ML-DSA publisher signature by the reopened model-card ruling (item in `cutover-wave-items.md`), so nothing blocks the deletion. |

**Overlap with chio-docs.** The docs agent edited `docs/security/expected-identity-migration.md` on its branch on 2026-12-12. This card deletes the file. The two must agree before either merges: if `pq/a8s` merges first, chio-docs drops its edit to the file; if the docs branch merges first, this card deletes the edited file. Neither keeps a copy.

## 6. Must not change

- Resolution: first match wins, wildcard semantics, assumed-role normalisation, `PrincipalUnknown` for an unmapped caller, `default_action` must be `deny`, `config_version` must be 1, at least one mapping.
- `ResolvedBedrockPrincipal`, `BedrockCallerIdentity`, `AwsStsCallerIdentityProvider`, and every constructor that does not load the signed file.
- `AV/src/sigstore/`, `SigstoreVerifier`, `AttestVerifier`, `ExpectedIdentity`, the guard registry, `chio-weights`, and every CLI command other than the one added.
- The wrapper format and `SignedExportEnvelope`.
- No reader for the TOML file or the Sigstore bundle remains, and none is added behind a flag.

## 7. Tests

`BA/tests/principal.rs` is rewritten around a real key pair and a real envelope. The two fake `AttestVerifier` types are deleted. Helper `write_signed_config(name, &config, &keypair) -> PathBuf` signs with `SignedExportEnvelope::sign`.

Kept, with the new helper: `exact_role_match_resolves_principal_owner`, `account_wildcard_match_resolves_caller`, `assumed_role_session_match_preserves_role_and_session_arns`, `unmapped_caller_fails_closed`, `missing_config_fails_closed`, `invalid_config_fails_closed`.

Deleted: `unsigned_config_fails_closed` and `signature_rejection_fails_closed` in `BA/tests/principal.rs`, #2054. They test the Sigstore sidecar and a fake verifier.

Added in `BA/tests/principal.rs`:

| Test | Asserts |
|---|---|
| `config_signed_by_trusted_key_loads` | A file signed by key K loads when the set is `[K]`, and the caller resolves. |
| `empty_trusted_set_refuses_before_reading` | Set `[]` and a path that does not exist returns `TrustedSignerSetEmpty`, not `MissingConfig`. |
| `signer_outside_trusted_set_is_refused` | Signed by K2, set `[K1]`: `SignerNotTrusted`. |
| `body_changed_after_signing_is_refused` | Change one `owner` in the JSON file after signing: `SignatureRejected`. |
| `signer_key_swapped_to_trusted_key_is_refused` | Signed by K2, then `signer_key` in the file replaced by K1, set `[K1]`: `SignatureRejected`. |
| `signature_under_another_schema_id_is_refused` | Sign the same canonical body with `keypair.sign_wrapped("chio.runtime.pheromone-policy.v1", ..)`, assemble the envelope by hand, set `[K]`: `SignatureRejected`. |
| `unknown_member_is_refused` | An extra member in the body or in a mapping: `Envelope`. |
| `toml_file_is_refused` | The old TOML text at the path: `Envelope`. |
| `absent_notes_round_trips` | A mapping with no `notes` signs and loads; the canonical body has no `notes` member. |

Added in `TF/src/bedrock_iam.rs` unit tests: one test per `validate` rule (five on `main`: version, default action, empty mapping list, empty pattern, empty owner).

Added in `CLI`: `runtime_bedrock_iam_principals_sign_round_trip` in the test file that covers `chio runtime policy sign` [U which file]: run the command on the example body, read the output as `SignedIamPrincipalsConfig`, check `verify_signature` under the seed's public key; and `runtime_bedrock_iam_principals_sign_refuses_invalid_body` (empty mapping list exits non-zero and writes no file).

## 8. Acceptance evidence

Run on the build lane.

```
cargo test -p chio-tool-call-fabric bedrock_iam
cargo test -p chio-bedrock-converse-adapter --test principal
cargo test -p chio-attest-verify
cargo test -p chio-provider-conformance --features fixtures-bedrock
cargo test -p chio-cli runtime_bedrock_iam_principals
cargo clippy -p chio-bedrock-converse-adapter -p chio-tool-call-fabric -p chio-attest-verify -p chio-cli --all-targets -- -D warnings
```

Each must pass. Then:

```
cargo tree -p chio-bedrock-converse-adapter -e normal | grep -c -E 'chio-attest-verify|sigstore|tough'
```

must print `0`.

```
git grep -n -i -E 'sigstore|ExpectedIdentity|AttestVerifier' -- crates/protocol/chio-bedrock-converse-adapter
git grep -n -E 'TenantPolicy|policy_loader|expected_for_tenant' -- crates xtask docs/security
```

must each print nothing.

```
python3 scripts/check-security-ci-contract.py
bash scripts/check-regression-tests.sh
```

must pass after the re-pin.

## 9. Unverified

- Nothing was compiled or run.
- Whether a registry row on `main` may be `(id, None)` or must name a generated schema, and whether a registry test requires a schema file under `spec/` for every id. If a generated schema is required, stop and report before inventing one: the body-freeze owners decide the schema file.
- `Keypair` construction in tests (`Keypair::generate()` or the `chio-test-support` helper) was not read.
- The exact end line of the tenant policy block in `AV/src/lib.rs`, and whether `AV` kani harnesses, `mutants.toml`, `.kani/harnesses.toml` or `xtask/src/proof_coverage/` name the deleted modules.
- Whether `toml` and `regex` have other users in `AV`.
- Whether `chio-provider-conformance` calls a signed constructor.
- Which `CLI` test file covers the runtime signing commands, and whether card a2 owns `runtime/signing.rs`.
- Whether `chio-arena/src/scenario.rs:28`, which names the adapter crate as a string, reads its config files.
- The role name, the schema id and the flag name are proposals until chio-lead accepts the change to the `OperatorConfig` row.

## Found by the worker after release (2026-12-12), ruled by the plan steward

- **Registration on main.** A registry row needs a generated schema file and a recorded example body (`signed_artifact_registration.rs`, `scripts/gen-signed-artifact-schemas.py`). a8s registers `chio.bedrock.iam-principals.v1` on main through that generator: the worker writes the control row in `spec/schemas/signed-artifact-schemas.json` and one example body serialized from the real body type with fake values; the build lane runs the generator and the related regeneration tools. `artifactKind`, `introducedBy` and the schema path follow the runtime operator-file ids. The id is not an uncaptured id. w1b does not register the id; it adds only the OperatorConfig role row at the sync from main.
- **Card gap.** `crates/trust/chio-attest-verify/tests/tenant_policy_resolver.rs` tests the deleted resolver types and is deleted too.
