# A8q: federation policies and passport verifier policies are accepted only from pinned signer keys

Security fix, fast-tracked. Size M. Owner WS1, with WS2 reviewing the control-plane parts. Sibling of `a8o-certify-signer-pin.md`: same shape, same wording, one pattern for operators.

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read, or a choice the author confirms against the code.

## 1. Goal

Three signed artifacts are trusted only when their signer is one of the operator's configured trusted signer keys. An empty or missing set refuses everything.

| Artifact | Schema id | What trusts it on `main` |
|---|---|---|
| Federation open-admission policy | `chio.federation-open-admission-policy.v1` | The trust service stores it and evaluates admission requests against it |
| Federation policy | `chio.federation-policy.v1` | Evidence export bounds its query by it; evidence import records its signer as the signer of the federated share |
| Passport verifier policy, registry path | `chio.passport-verifier-policy.v1` | Passport challenges name it by `policy_id` and presentations are checked against it |

Why: on `main` each of these is verified only under the key carried inside the artifact, and no caller compares that key to anything [V]:

- `crates/platform/chio-control-plane/src/federation_policy.rs:189`: `record.policy.verify_signature(&record.policy.signer_key)`.
- `crates/tooling/chio-bundle-verify/src/federation.rs:25-30`: `verify_wrapped(&policy.body.signer_public_key, ...)`.
- `crates/trust/chio-credentials/src/registry.rs:26-38`: `verify_wrapped(&document.body.signer_public_key, ...)`.

A signature verified only under its own embedded key authenticates nothing. Today the only protection is the caller scope on the write routes (`FederationWrite`, `PassportWrite`) and file permissions. The federation policy case reaches further. The import records the policy signer as the share signer (`build_federated_share_import`, `evidence_export.rs:850` [V]), and multi-hop issuance later requires the delegation policy to be signed by that recorded key (`trust_control/passport_handlers.rs:1592` [V]). So an unpinned policy signer becomes a trusted delegation signer downstream.

The delegation-policy path is already pinned and is not changed (section 6).

## 2. Branch

`pq/a8q`, from `main`.

## 3. Files and crates

`CP` = `crates/platform/chio-control-plane/src`. `CLI` = `crates/products/chio-cli/src`. `BV` = `crates/tooling/chio-bundle-verify/src`. `CT` = `crates/core/chio-core-types`.

### Design the author implements

**The sets.** Three types with the same shape as `TrustedCertifierKeys` in card a8o. They are separate types so a set for one artifact cannot be passed where another is expected.

```rust
pub struct TrustedFederationAdmissionPolicyKeys(Vec<chio_core::PublicKey>);   // CP/federation_policy.rs
pub struct TrustedFederationPolicyKeys(Vec<chio_core_types::PublicKey>);      // BV/federation.rs
pub struct TrustedPassportVerifierPolicyKeys(Vec<chio_core::PublicKey>);      // CP/passport_verifier.rs
// each: deduplicated, order kept
impl _ {
    pub fn new(keys: Vec<PublicKey>) -> Self;
    pub fn is_empty(&self) -> bool;
    pub fn contains(&self, key: &PublicKey) -> bool;
}
```

**Configuration keys.** Three repeatable flags, each taking one public key in the same key text form every other public-key flag takes on `main` (hex). There is no environment variable, no file form for the flags and no default.

| Flag | `TrustServiceConfig` field (new, next to the registry file fields at `CP/trust_control/service_types/config.rs:93-95`, defaults at `:359-361` [V]) | Also read by |
|---|---|---|
| `--trusted-federation-admission-policy-key` | `trusted_federation_admission_policy_keys` | `chio trust federation-policy upsert`, local mode |
| `--trusted-federation-policy-key` | `trusted_federation_policy_keys` | `chio evidence export`, when `--federation-policy-file` is given |
| `--trusted-passport-verifier-policy-key` | `trusted_passport_verifier_policy_keys` | every `chio passport` command that takes `--verifier-policies-file` and stores or applies a registry policy |

`chio trust serve` declares the flags in `CLI/cli/types/trust.rs` beside `--federation-policies-file` (`:73`) and `--verifier-policies-file` (`:81`) [V].

With `--control-url` a CLI command that only forwards an artifact to the service does not need the flag: the service's own set decides. `chio evidence export` is the exception; see below.

**One trust-file member for the offline verifier.** Evidence import and `chio-verify` take their keys from the verifier trust file, not from flags. `VerifierTrust` (`CT/src/root_authority/verifier_trust.rs:58-76` [V]) gains:

```rust
#[serde(default, skip_serializing_if = "Vec::is_empty")]
pub federation_policy_keys: Vec<PublicKey>,
```

It is checked by `check_keys("federation_policy_keys", .., 0)` (0 to 64 keys, no duplicate) and joins the `roles` array at `:186-191` [V], so one key cannot be both a federation policy key and a kernel, exchange, root-policy or checkpoint key. Ruled by chio-lead, 2026-12-12, with the condition "optional must never mean unpinned": the member is optional in the schema, and a trust file without it still loads, but an absent or empty member makes offline import of any package that carries a federation policy fail with `federation_policy_trusted_signers_unconfigured`. It is a trust-file member and not a flag because the trust file is where the offline verifier gets every other key it accepts (`verifier_trust.rs:1-2` [V]); the export side has no trust file, so it takes a flag. New method `pub fn is_federation_policy_key(&self, key: &PublicKey) -> bool`.

**The two checks, three times.** Each verifier ends with an integrity function and a pinned function. The pinned function is the only one that may be called to accept an artifact. In each, the order is: (1) empty set refuses; (2) signer not in the set refuses; (3) integrity. The pin runs before the signature check so an untrusted key costs no verification work.

| Artifact | Integrity function (today's body, unchanged) | Pinned function |
|---|---|---|
| Admission policy | `verify_federation_admission_policy_record_integrity(record)`, `CP/federation_policy.rs:180-` [V], private to the crate | `verify_federation_admission_policy_record(record, trusted: &TrustedFederationAdmissionPolicyKeys)` |
| Federation policy | `verify_federation_policy_integrity(policy)`, `BV/federation.rs:11-` [V], `pub` | `verify_federation_policy(policy, trusted: &TrustedFederationPolicyKeys)` |
| Passport verifier policy | `chio_credentials::verify_signed_passport_verifier_policy(document)`, `crates/trust/chio-credentials/src/registry.rs:26-38` [V], not renamed and not edited | `verify_trusted_passport_verifier_policy(document, trusted: &TrustedPassportVerifierPolicyKeys)`, new in `CP/passport_verifier.rs` |

**Error identifiers.** Six stable strings, each the first token of the error message so logs and HTTP bodies can be matched on it. Same form as a8o.

- `federation_admission_policy_trusted_signers_unconfigured: no --trusted-federation-admission-policy-key is configured; every federation admission policy is refused`
- `federation_admission_policy_signer_untrusted: federation admission policy signer <key> is not a trusted signer`
- `federation_policy_trusted_signers_unconfigured: no trusted federation policy key is configured; every federation policy is refused`
- `federation_policy_signer_untrusted: federation policy signer <key> is not a trusted signer`
- `passport_verifier_policy_trusted_signers_unconfigured: no --trusted-passport-verifier-policy-key is configured; every registry verifier policy is refused`
- `passport_verifier_policy_signer_untrusted: passport verifier policy signer <key> is not a trusted signer`

The two federation policy strings do not name a flag because the set comes from a flag on export and from the trust file on import. In `BV` both are `BundleVerifyError::trust_missing(..)` (`BV/error.rs:119` [V]), the constructor already used for an unpinned kernel signer (`BV/verify.rs:86-93` [V]). In `CP` and `CLI` they keep the `CliError` constructor each call site uses today.

**Existing registry files: no migration.** As in a8o. `FederationAdmissionPolicyRegistry::load` and `VerifierPolicyRegistry::load` keep doing integrity checks only, so an operator can still list, get and delete what is in a registry file, including a policy from a signer that is not pinned. Nothing is rewritten and no marker is stored. Trust is decided from the configured set every time a policy is stored or applied.

### Federation open-admission policy

| File | Change |
|---|---|
| `CP/federation_policy.rs` | `TrustedFederationAdmissionPolicyKeys`; the two functions. `load` (`:127-153` [V]) calls the integrity function. `upsert(&mut self, record, trusted)` (`:167-173` [V]) calls the pinned function. |
| `CP/trust_control/authority_handlers.rs` | `handle_upsert_federation_policy` (`:446-476` [V]) passes `&state.config.trusted_federation_admission_policy_keys` to `registry.upsert`. The `FederationWrite` caller check stays first. List, get and delete (`:407-444`, `:478-` [V]) are unchanged. |
| `CP/trust_control/service_runtime/issuance.rs` | `evaluate_federation_policy_request` (`:559-571` [V]) calls the pinned function with the config set in place of the call at `:571`. This is the reader: a policy from an unpinned signer that is already in the file is never evaluated. |
| `CP/trust_control/service_types/config.rs` | The three new fields; each defaults to the empty set. |
| `CLI/admin.rs` | `cmd_trust_federation_policy_upsert` (`:299-` [V]) takes the set and passes it to the local `registry.upsert` (`:315`). The `--control-url` branch is unchanged. |
| `CLI/cli/types/trust.rs` | The flag on `TrustFederationPolicyCommands::Upsert` (`:524-531` [V]) and the three flags on `trust serve`. |
| `CLI/cli/dispatch/trust.rs` | Parse and pass at `:194-203` [V]; carry the three sets into `TrustServiceConfig` where `federation_policies_file` and `verifier_policies_file` are threaded (`:50-52`, `:77-79` [V]). |

### Federation policy

The four callers of `verify_federation_policy` on `main` [V]: `CP/evidence_export.rs:250` (file read), `:361` (`prepare_evidence_export`), `:469` (self-check after signing) and `BV/verify.rs:291` (import).

| File | Change |
|---|---|
| `BV/federation.rs` | `TrustedFederationPolicyKeys`; the two functions. |
| `BV/lib.rs` | No change: `pub mod federation;` (`:18` [V]) already exposes the module, and callers use `chio_bundle_verify::federation::..` (`CP/evidence_export.rs:269` [V]). |
| `BV/verify.rs` | At `:290-291` [V] build the set from `trust.federation_policy_keys` and call the pinned function. A package with no federation policy is unaffected. |
| `CT/src/root_authority/verifier_trust.rs` | The new member, its `check_keys` call, its place in the two-roles check, `is_federation_policy_key`. Update the doc comment at `:53-56`. |
| `spec/schemas/chio-wire/v1/root_authority/verifier-trust.schema.json` | Add optional `federation_policy_keys` with the same item schema and bounds as `checkpoint_keys`. |
| Generated and pinned files | Regenerate, do not hand-edit: `CT/src/_generated/chio_wire_v1.rs`, `sdks/python/chio-sdk-python/src/chio_sdk/_generated/root_authority/verifier_trust_schema.py`, `sdks/typescript/packages/conformance/src/_generated/index.ts`, `spec/wire-schemas.lock`, `spec/schemas/MANIFEST.sha256` [U: the exact commands; card a3 names `cargo xtask codegen --lang <lang>` and `make codegen-check`]. `sdks/go/chio-go-http/types.go` mentions `root_policy_keys` [V by grep, not read]: add the member there if that file is hand-written. |
| `CP/evidence_export.rs` | `read_federation_policy` (`:246-252`) calls the integrity function: it only reads a file. `prepare_evidence_export(query, require_proofs, federation_policy, trusted: &TrustedFederationPolicyKeys)` (`:355-`) calls the pinned function at `:361`. `cmd_evidence_federation_policy_create` (`:469`) calls the integrity function: it checks the document it has just signed. The local wrapper at `:268-272` is replaced by the two calls. `cmd_evidence_export` (`:489-`) takes the set and passes it at `:515`. |
| `CP/trust_control/receipt_handlers.rs` | `handle_evidence_export` (`:350-`) passes `&state.config.trusted_federation_policy_keys` at `:369` [V]. |
| `CLI/cli/types/receipt.rs` | `--trusted-federation-policy-key` on `EvidenceCommands::Export` (`:205-` [V]). clap `requires` is not used; the check is the pinned function, so the identifier is the same everywhere. |
| `CLI/cli/dispatch/receipt_evidence.rs` | Parse and pass at `:195` [V]. |

`chio evidence export` needs the flag in both modes when `--federation-policy-file` is given, because the CLI itself narrows the query by the policy (`prepare_evidence_export`, `:361-366` [V]) before it calls the store or the service. The service then checks again against its own set.

`chio evidence federation-policy create` prints the signer key (`:480-481` [V]). Add one line to its output: the key must be given to importers for `federation_policy_keys` and to exporters for `--trusted-federation-policy-key`.

### Passport verifier policy, registry path

| File | Change |
|---|---|
| `CP/passport_verifier.rs` | `TrustedPassportVerifierPolicyKeys`; `verify_trusted_passport_verifier_policy`. `VerifierPolicyRegistry::load` (`:98-119` [V]) is unchanged (integrity). `active_policy(&self, policy_id, now, trusted)` (`:153-168` [V]) calls the pinned function in place of the call at `:163`. `upsert(&mut self, document, trusted)` (`:170-176` [V]) calls it in place of `:171`. |
| `CP/trust_control/passport_handlers.rs` | The upsert handler (`:534-566` [V]) passes the config set; the direct call at `:558` goes, because `upsert` now does the pinned check. Challenge creation (`:633-640` [V]) passes the set to `active_policy`. |
| `CP/trust_control/config_and_public.rs` | The policy-reference resolver (`:636-649` [V]) takes the set and passes it to `active_policy`. `validate_verifier_policy_registry` (`:357-` [V]) is unchanged. |
| `CLI/passport/verifier.rs` | `cmd_passport_policy_create` (`:34`) and `cmd_passport_policy_upsert` (`:164-172`) pass the set to the local `registry.upsert`; the `--control-url` branches are unchanged. The local challenge path (`:261-262`) passes it to `active_policy`. `cmd_passport_policy_verify` (`:59-70`) checks one file the operator names and stays integrity only. [V] |
| `CLI/passport.rs` | The local policy-reference resolver (`:1244-1257` [V]) passes the set to `active_policy`. |
| `CLI/cli/types/passport.rs` | The flag on each variant that has `verifier_policies_file` and reaches one of the call sites above (`:166, 214, 337, 354, 364, 374, 384` [V the field is there; U which variants only list, get or delete, which do not need the flag]). |
| `CLI/cli/dispatch/did_passport.rs` | Parse and pass (`:115`, `:152` [V]). |

Every `TrustServiceConfig { .. }` literal gains the three fields. On `main` they are in `CP/trust_control/service_types/config.rs`, `CP/trust_control/service_runtime/init.rs`, `CP/trust_control/config_and_public.rs`, `CP/trust_control/underwriting_and_support.rs`, `CP/trust_control/finding_status_handlers.rs`, `CLI/cli/runtime.rs`, `CLI/cli/dispatch/finding/operator.rs` and about ten test modules [V by count of `TrustServiceConfig {`]. Each gets the empty set unless the test stores or applies one of the three artifacts.

### Docs

| File | Change |
|---|---|
| `docs/cli/bundle-verify.md` | The trust file section gains `federation_policy_keys`: optional, 0 to 64 keys, a key in it may not be in another role, and a package that carries a federation policy is refused when its signer is not listed. |
| `docs/reference/IDENTITY_FEDERATION_GUIDE.md` | New section "Trusted policy signer keys": the three flags, the trust-file member, fail closed on an empty set, the six identifiers, and that registry entries from an unpinned signer stay readable and deletable but are never applied. Use a8o's wording for the shared sentences. Add the flags to each example that stores a policy or exports with one [U: lines not read]. |
| `crates/products/chio-mercury/README.md` | Line 21 shows a trust file literal [V]. Leave it as it is unless the example imports a package with a federation policy [U]. |

No dependency is added, so `Cargo.lock` is unchanged and the lockfile-pin rule in `cards/README.md` does not fire. No `.rs` file is added or removed. New tests go in existing test modules.

## 4. Plan corrections that apply

- chio-lead ruling of 2026-12-12 on the freeze-list read: the two federation policy ids take the `FederationIdentity` role and the passport verifier policy takes `Subject` at the cutover (card `w1b-keyset-roles-seal.md`, section 3.4). The missing pins are defects on `main` and are fixed now, separately from the roles.
- Fail closed (cards `README.md` house rules): an unknown key is an error, never a fallback; an empty set accepts nothing.
- No backward compatibility: no flag that restores embedded-key acceptance, no migration of registry files, and a trust file without `federation_policy_keys` accepts no federation policy.
- The lead's addition, runtime configuration artifacts: **split out as card a8r**, not in this card. Reason, from the code: no production code loads operator-supplied copies of the four artifacts. The process host installs the hook with none of them (`CLI/cli/process_host/swarm.rs:352-358` [V]); the only other non-test site is the loopback harness, which makes the artifacts and the keys itself (`crates/kernel/chio-runtime-harness/src/kernel.rs:146-160, 461-470` [V]). So there is no configuration key, no loader and no startup path to add a check to. Card `a8r-runtime-config-requires-verifier-keys.md` makes the hook refuse construction when an artifact is set without trusted verifier keys. A production loader is not designed and is on the owner's list.

## 5. Dependencies and overlaps

Must merge first: none.

| Other card | Shared files | Owner and order |
|---|---|---|
| `a8o-certify-signer-pin.md` | `CP/trust_control/service_types/config.rs` (new fields side by side), `CLI/cli/types/trust.rs`, `CLI/cli/dispatch/trust.rs`, every `TrustServiceConfig` literal, `docs/reference/IDENTITY_FEDERATION_GUIDE.md` | Either order. The second to merge rebases; the conflicts are adjacent added lines. Flag and identifier wording is agreed with the a8o author. |
| `a3-encodings-schema-ref.md` | `spec/schemas/MANIFEST.sha256`, `spec/wire-schemas.lock`, generated files | Whichever merges second regenerates. This card edits one schema file a3 does not name [U: a3 was read for its regeneration commands only]. |
| `a4-regen-signed.md` | none expected: no signed example changes, because the trust file is unsigned and no signed body changes | no order |
| `a8j-cluster-peer-signed-envelope.md`, `a8f-federation-derivation-secret.md` | Possibly files under `CP/trust_control` [U: not compared file by file] | The steward checks before release. |
| `w1a-core-suite-types.md` | `CT/src/root_authority/verifier_trust.rs`, `CT/tests/verifier_trust.rs` (W1a deletes the weak-key checks there) | This card merges to `main` first; W1a is on the cutover lane and rebases. The new member takes no weak-key check of its own beyond what `check_keys` does today, so W1a's deletion covers it. |
| Cutover waves | The three flags' key text form; the trust-file member | At the cutover the flags and the member take `pk1.` text and the checks go through the role resolver. The pins stay. |

## 6. Must not change

- The delegation-policy path, which is already pinned. Its artifact is `chio.federated-delegation-policy.v1` (`CP/trust_control/service_types/requests.rs:230-290` [V]), a different artifact from the three in this card: the signer must be one of the local capability authority's trusted keys (`CP/trust_control/passport_handlers.rs:1787-1796` [V]) and must equal the signer of the imported upstream share (`:1592` [V]). Do not route it through the new set and do not weaken it.
- The signed bodies, schema ids and signing paths of all three artifacts (`create_signed_passport_verifier_policy`, `cmd_evidence_federation_policy_create`), Ed25519 and wrapper v1.
- `crates/trust/chio-credentials`: no edit. Its verify function stays the integrity check.
- The registry file formats and both `load` functions: no new member, no stored trust marker, no rewrite.
- The caller scopes `FederationWrite`, `FederationRead` and `PassportWrite` on the routes. The pin is added to them, not in place of them.
- List, get and delete over both registries.
- Loading a verifier policy from a file the operator names directly (`CLI/passport.rs:1226-1240`, `CP/reputation.rs:322-345` [V]). Those paths also accept an unsigned policy file, so the signature is not their trust boundary; the operator's choice of file is.
- The kernel-key pin on the evidence envelope (`BV/verify.rs:369-374` [V]) and every other member of `VerifierTrust`.
- `chio-runtime-core` and the process host: card a8r.

## 7. Tests

For each verifier, three cases at each call site that stores or applies the artifact: trusted signer accepted, untrusted signer refused, empty set refused. Each refusal asserts the identifier.

| File | Tests |
|---|---|
| `CP/federation_policy.rs` tests (existing module, `:355-400` [V]) | `upsert_accepts_trusted_signer`, `upsert_refuses_untrusted_signer`, `upsert_refuses_when_no_signer_is_trusted` (each refusal asserts the registry is unchanged); `pin_is_checked_before_signature` (untrusted signer with a corrupt signature reports `federation_admission_policy_signer_untrusted`); `load_keeps_policies_from_unpinned_signer_readable_and_deletable`. |
| `CP/trust_control/service_runtime/router_tests/federation_reputation_trust.rs` (builds a registry at `:100` [V]) | `evaluate_accepts_policy_from_trusted_signer`, `evaluate_refuses_policy_from_untrusted_signer_already_in_registry`, `evaluate_refuses_when_no_signer_is_trusted`, `upsert_route_refuses_untrusted_signer_with_valid_caller_credential`. |
| `crates/tooling/chio-bundle-verify/tests/federation.rs` (existing, calls the verifier at `:81-101` [V]) | `federation_policy_accepts_trusted_signer`, `federation_policy_refuses_untrusted_signer`, `federation_policy_refuses_when_no_signer_is_trusted`, `federation_policy_pin_is_checked_before_signature`, `integrity_check_alone_does_not_trust`. The existing calls gain the fixture key. |
| `crates/tooling/chio-bundle-verify/tests/cli.rs` or `tests/support/mod.rs` | `package_with_federation_policy_is_refused_for_unlisted_signer`, `package_with_federation_policy_verifies_for_listed_signer`, `package_without_federation_policy_is_unaffected`. |
| `CT/tests/verifier_trust.rs` | `federation_policy_keys_default_to_empty`, `import_with_federation_policy_fails_unconfigured_when_member_is_absent`, `import_with_federation_policy_fails_unconfigured_when_member_is_empty` (both assert `federation_policy_trusted_signers_unconfigured`; they build a package through the existing test support, so they may sit in `crates/tooling/chio-bundle-verify/tests` beside the package tests if `CT` cannot build one), `federation_policy_key_in_another_role_refuses`, `duplicate_federation_policy_key_refuses`, `more_than_64_federation_policy_keys_refuses`. Add a valid example with the member under `spec/schemas/chio-wire/v1/root_authority/examples/valid/` if the example tests enumerate that folder [U]. |
| `CP/evidence_export/tests.rs` | `export_accepts_policy_from_trusted_signer`, `export_refuses_policy_from_untrusted_signer`, `export_refuses_policy_when_no_signer_is_trusted`, `policy_create_self_check_needs_no_trusted_set`. |
| `CP/passport_verifier/tests/adjacent_registry_transactions.rs` (existing, upserts at `:26, 54, 157, 168` [V]) and the module's unit tests | `upsert_accepts_trusted_signer`, `upsert_refuses_untrusted_signer`, `upsert_refuses_when_no_signer_is_trusted`, `active_policy_accepts_trusted_signer`, `active_policy_refuses_untrusted_signer_already_in_registry`, `active_policy_refuses_when_no_signer_is_trusted`, `load_keeps_policies_from_unpinned_signer_readable`. |
| `CP/trust_control` passport route tests [U: which module holds them] | `verifier_policy_upsert_route_refuses_untrusted_signer_with_valid_caller_credential`, `challenge_with_policy_id_refuses_policy_from_untrusted_signer`. |
| A delegation-policy test that exists on `main` [U: name] | Unchanged and still passing with all three sets empty: proof that the delegation path does not use them. |

Fixtures that sign a federation policy with the same key as a kernel key in the trust file must use a second key, because of the two-roles check [U: `CLI/tests/evidence_export`, `CLI/tests/federated_issue/evidence_fixtures.rs` and `crates/products/chio-mercury/tests/cli/evidence_fixture.rs` build trust files; whether any carries a federation policy was not read].

No test is deleted, so no `#2054` line is needed. No guarded `regression_*.rs` file is touched [U: the author confirms with `scripts/check-regression-tests.sh`].

## 8. Acceptance evidence

The build lane runs these on the branch (not on the Mac).

1. `git grep -nE 'verify_federation_admission_policy_record\(|verify_federation_policy\(|verify_trusted_passport_verifier_policy\(' -- crates/platform/chio-control-plane/src crates/tooling/chio-bundle-verify/src crates/products/chio-cli/src | grep -v 'trusted'`
   Expected: no output (every call passes a set; a definition line names `trusted` in its parameter list).
2. `git grep -nE 'verify_signed_passport_verifier_policy\(' -- crates/platform/chio-control-plane/src crates/products/chio-cli/src | grep -vE 'tests?(/|\.rs)'`
   Expected: only the call inside `verify_trusted_passport_verifier_policy`, the one in `VerifierPolicyRegistry::load`, and the named-file loaders listed in section 6 (`CLI/passport.rs`, `CP/reputation.rs`, `CLI/passport/verifier.rs` `cmd_passport_policy_verify`).
3. `git grep -nE '_trusted_signers_unconfigured|_signer_untrusted' -- crates/platform/chio-control-plane/src/federation_policy.rs crates/platform/chio-control-plane/src/passport_verifier.rs crates/tooling/chio-bundle-verify/src/federation.rs`
   Expected: the six identifiers, each defined once, two per file.
4. `git grep -n 'federation_policy_keys' -- spec/schemas/chio-wire/v1/root_authority/verifier-trust.schema.json crates/core/chio-core-types/src/root_authority/verifier_trust.rs`
   Expected: the schema property; in the Rust file the member, the `check_keys` call, the roles array entry and `is_federation_policy_key`.
5. `make codegen-check`
   Expected: exit 0 with no regenerated file left uncommitted.
6. `cargo test -p chio-core-types --test verifier_trust`, `cargo test -p chio-bundle-verify`, `cargo test -p chio-control-plane --lib -- federation_policy passport_verifier evidence_export trust_control`, `cargo test -p chio-cli evidence_export passport federated_issue`
   Expected: all pass, including the tests named in section 7.
7. `git diff --stat main -- Cargo.lock` and `git diff --name-status main -- '*.rs' | grep -v '^M'`
   Expected: no output from either.
8. `git diff --stat main -- crates/trust/chio-credentials crates/kernel`
   Expected: no output.
9. `python3 scripts/check-trust-boundaries.py`
   Expected: exit 0. If it reports a changed pinned digest for a handler this card edits, stop and report; do not refresh digests under this card.
10. `cargo clippy -p chio-core-types -p chio-bundle-verify -p chio-control-plane -p chio-cli --all-targets -- -D warnings`
    Expected: clean.

## 9. Unverified

- Whether a deployment on `main` signs federation policies with the kernel's own seed. `cmd_evidence_federation_policy_create` uses `load_or_create_authority_keypair(args.signing_seed_file)` (`evidence_export.rs:417` [V]); the default seed path was not read. If it is the kernel seed, the two-roles check makes operators create a separate federation policy key, which is also what the `FederationIdentity` role requires at the cutover.
- The regeneration commands and the full list of generated or pinned files that change with one optional schema member (`spec/schemas/registry.json`, `spec/schemas/COVERAGE.md` and SDK fixtures were not checked).
- `sdks/go/chio-go-http/types.go`: whether it is generated, and whether it models `VerifierTrust`.
- Whether `PublicKey` in `chio_core` and in `chio_core_types` is one type for the purposes of `TrustedFederationPolicyKeys` (it is re-exported on `main` as far as the imports read show).
- The HTTP status each handler returns for the new refusals. Keep what the existing error path yields and say so in the PR; a8o maps its identifiers to 403 where it can.
- Which `chio passport` subcommands with `--verifier-policies-file` store or apply a policy (they need the flag) and which only list, get or delete (they do not).
- Whether any `chio-cli` integration test drives the affected commands through a subprocess; each such test gains the flag.
- `CP/trust_control/health.rs:209-240` loads both registries for a summary [V]. It is left on the integrity check. Whether the summary should also count policies from unpinned signers is not decided here.
- The public read routes for both registries still return a policy from an unpinned signer that was already in the file. This card stops new ones entering and stops all of them being applied. The same open question is in a8o, section 9.
- The exact module paths accepted by the `cargo test` filters; the build lane adjusts the filter, not the tests.
