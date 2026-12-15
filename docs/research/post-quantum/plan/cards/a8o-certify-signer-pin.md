# A8o: certification checks are accepted only from pinned certifier keys

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read, or a choice the author confirms against the code.

## 1. Goal

A signed certification check (`chio.certify.check.v1`) is trusted only when its signer is one of the operator's configured trusted certifier keys. An empty or missing set refuses everything: registry publish, network publish and file load all fail closed. The public listing builder re-verifies each registry entry against the same set and builds no listing for an entry that does not pass, so a signed public listing can never say "certified" on the strength of an arbitrary key.

Why: on `main` the only signature check verifies the check under the key embedded in the check itself (`certify/verify.rs:12-27` [V]), and no caller compares that key to anything. A signature verified only under its own embedded key authenticates nothing.

## 2. Branch

`pq/a8o`, from `main`.

## 3. Files and crates

`CP` = `crates/platform/chio-control-plane/src`. `CLI` = `crates/products/chio-cli/src`.

### Design the author implements

**The set.** A new type in `CP/certify/verify.rs`:

```rust
pub struct TrustedCertificationKeys(Vec<chio_core::PublicKey>);   // deduplicated, order kept
impl TrustedCertificationKeys {
    pub fn new(keys: Vec<PublicKey>) -> Self;
    pub fn is_empty(&self) -> bool;
    pub fn contains(&self, key: &PublicKey) -> bool;
}
```

**Configuration key.** One repeatable flag, `--trusted-certification-key <public key>`, in the same key text form every other public-key flag takes on `main` (hex). It is read in three places:

| Where | Carries the set to |
|---|---|
| `chio trust serve` | `TrustServiceConfig::trusted_certification_keys: TrustedCertificationKeys` (new field next to `certification_registry_file`, `CP/trust_control/service_types/config.rs:102` and the default at `:366` [V]) |
| `chio certify verify` | `cmd_certify_verify` |
| `chio certify registry publish`, `publish-network` and `consume`, local mode only | `cmd_certify_registry_publish_local`, `cmd_certify_registry_publish_network`, `cmd_certify_registry_consume` |

There is no environment variable, no file form and no default. With `--control-url` the CLI sends the check to the service and the service's own set decides; the CLI flag is then not required and is ignored with no effect on the server.

**The two checks.** `CP/certify/verify.rs` ends with two functions in place of today's one:

- `verify_certification_check_integrity(artifact)`: today's body (`:12-27` [V]) unchanged. Private to the certify module. It proves only that the bytes were not altered after signing. Used by `CertificationRegistry::load` through `verify_certification_registry_entry` (`:37-41` [V]).
- `verify_signed_certification_check(artifact, trusted: &TrustedCertificationKeys)`: (1) `trusted.is_empty()` refuses with `certification_trusted_signers_unconfigured`; (2) `!trusted.contains(&artifact.signer_public_key)` refuses with `certification_signer_untrusted`; (3) integrity. The pin runs before the signature check so an untrusted key costs no verification work. This is the only function that may be called to accept a check.

**Error identifiers.** Two stable strings, each the first token of the `CliError::attest_error` message so logs and HTTP bodies can be matched on it:

- `certification_trusted_signers_unconfigured: no --trusted-certification-key is configured; every certification check is refused`
- `certification_signer_untrusted: certification check signer <key> is not a trusted certifier`

If `CliError` has a structured code field for attest errors [U], put the identifier there as well.

**Existing registry entries: no migration.** `CertificationRegistry::load` keeps doing integrity checks only, so an operator can still list, get and revoke what is already in a registry file, including entries from a signer that is not (or is no longer) pinned. Nothing is rewritten and no marker is stored. Trust is decided again, from the configured set, every time an entry is used to make a claim: at publish, and at listing time. An entry whose signer is not in the set is never listed. There is no stored "verified" flag, so a publisher has nothing to set.

**Listing time.** `build_signed_generic_listing_from_certification_entry` (`CP/trust_control/config_and_public/generic_listing.rs:145-191` [V]) takes `trusted: &TrustedCertificationKeys` and calls `verify_signed_certification_check(&entry.artifact, trusted)` first; it returns the error unchanged. Its one caller, the loop in `build_public_generic_listing_report` (`:353-369` [V]), skips an entry on exactly those two error identifiers, logs one `warn!` with the artifact id and the identifier, and continues; any other error still fails the report. Skipping, not failing, is deliberate: the same report also carries the issuer, verifier and liability-provider listings (`:372-385` [V]), and one unpinned certification entry must not take those down. With an empty set every certification entry is skipped.

**Consume (steward ruling, 2026-12-11).** An "admitted" decision is a claim made on the strength of the check, exactly like a listing. `consume_public_certification_across_network` (`CP/certify/network.rs:325-465` [V]) fetches each operator's current resolution and today decides on state, verdict, dispute and profiles only (`:372-440` [V]); it never verifies `current.artifact` at all, not even its integrity [V: the function is not among the callers of the signature check]. After this card it takes `trusted: &TrustedCertificationKeys` and, as the first check after `current` is known (`:385-391` [V]), calls `verify_signed_certification_check(&current.artifact, trusted)`. On failure it sets `accepted = false` and pushes the error text, which starts with `certification_signer_untrusted` or `certification_trusted_signers_unconfigured`, onto `decision.reasons`. The artifact id is never pushed to `admitted_artifact_ids`. The function still returns `Ok` with a per-operator decision, as it does for every other refusal reason. It must never admit on integrity alone.

### `chio-control-plane`

| File | Change |
|---|---|
| `CP/certify/verify.rs` | `TrustedCertificationKeys`; the two functions above; `verify_certification_registry_entry` calls the integrity function. |
| `CP/certify/mod.rs` | Re-export `TrustedCertificationKeys` next to the existing public certify items [U: the exact re-export list was not read]. |
| `CP/certify/registry.rs` | `publish(&mut self, artifact, trusted: &TrustedCertificationKeys)` (`:103-108` [V]) calls the pinned check. `load` (`:51-73` [V]) is unchanged apart from the helper's new name. |
| `CP/certify/helpers.rs` | `load_signed_certification_check(path, trusted)` (`:50-56` [V]). |
| `CP/certify/network.rs` | `publish_certification_across_network(network, artifact, operator_ids, trusted)` (`:467-472` [V]); `cmd_certify_registry_publish_network` (`:591-610` [V]) takes and passes the set. `consume_public_certification_across_network(network, request, trusted)` as described under "Consume". |
| `CP/certify/commands.rs` | `cmd_certify_verify` (`:29-30` [V]) and `cmd_certify_registry_publish_local` (`:121-128` [V]) take and pass the set. `cmd_certify_registry_consume` (`:358-382` [V]) takes the set and passes it in the local branch (`:379-381`); the `--control-url` branch is unchanged. `cmd_certify_check` (`:59-95` [V]) signs and does not verify: unchanged. |
| `CP/trust_control/service_types/config.rs` | New field `trusted_certification_keys` (`:102`, `:366` [V]); default is the empty set. |
| `CP/trust_control/certification_handlers.rs` | `handle_publish_certification` (`:48-70` [V]) passes `&state.config.trusted_certification_keys` into `registry.publish`. `handle_publish_certification_network` (`:345-362` [V]) passes it into the network publish. `handle_consume_certification_marketplace` (`:422-438` [V]) passes it into the consume call. All three keep the `certifications:write` caller check first. Map the two identifiers to HTTP 403 [U: which status the existing error path yields for `attest_error`; if it is already 4xx, keep it and say so in the PR]. |
| `CP/trust_control/config_and_public/generic_listing.rs` | As described under "Listing time". |

### `chio-cli`

| File | Change |
|---|---|
| `CLI/cli/types/receipt.rs` | Add `#[arg(long = "trusted-certification-key")] trusted_certification_keys: Vec<String>` to `CertifyCommands::Verify` (`:344-348` [V]), `CertifyRegistryCommands::Publish` (`:360-367` [V]), `PublishNetwork` (`:370` onward [V]) and `Consume` (`:455-471` [V]). |
| `CLI/cli/dispatch/certify_cert.rs` | Parse the strings into `TrustedCertificationKeys` (a malformed key is an argument error) and pass them at `:33`, `:35-44`, `:45-55` and the `Consume` arm [V the first three; U the line of the `Consume` arm]. |
| `CLI/admin.rs` | `cmd_certify_registry_publish` (`:415-442` [V]) passes the set to the local branch (`:439-440`). The `--control-url` branch is unchanged. |
| `CLI/cli/types/trust.rs`, `CLI/cli/dispatch/trust.rs`, `CLI/cli/runtime.rs` | The `trust serve` arguments are declared in `cli/types/trust.rs`; `certification_registry_file` is at `:101` [V the declaration; the a8q author confirms this is the `trust serve` argument block, with `federation_policies_file` at `:73` and `verifier_policies_file` at `:81`]. Add the flag beside it, thread it through `dispatch/trust.rs` (`:57, 84` [V]) into `cmd_trust_serve` (`runtime.rs:1474` [V]), and set the new config field where `certification_registry_file` is set (`runtime.rs:1490, 1576` [V]). The same argument name appears in eleven other `trust` subcommands in `cli/types/trust.rs` (`:831` to `:1551` [V]) that read a registry for reports; they do not publish, load a check file or consume, and do not get the flag. The four literal `certification_registry_file: None` config builders at `trust.rs:379, 414, 450, 489` [V] get the empty set. `CLI/cli/dispatch/finding/operator.rs:1215` [V] likewise. |

### Docs

| File | Change |
|---|---|
| `docs/reference/CHIO_CERTIFY_GUIDE.md` | New section "Trusted certifier keys": the flag, the three commands and the service, fail-closed on an empty set, the two error identifiers, that existing registry entries from an unpinned signer stay readable and revocable but are never listed, and that there is no migration. Update every `certify verify` and `certify registry publish` example to carry the flag. |
| `docs/release/OPERATIONS_RUNBOOK.md`, `docs/reference/IDENTITY_FEDERATION_GUIDE.md` | Both mention the certify registry commands or `--certification-registry-file` [V by grep, lines not read]. Add the flag to each example that verifies or publishes. |

No file is added or removed, so the set of workspace `.rs` files is unchanged; no dependency is added, so `Cargo.lock` is unchanged. The lockfile-pin rule in `cards/README.md` does not fire. New tests go in existing test modules or inline `#[cfg(test)]` blocks, not new files.

## 4. Plan corrections that apply

- chio-lead ruling of 2026-12-11 on the freeze-list read: `chio.certify.check.v1` takes the `Subject` role at the cutover, and the missing pin is a defect on `main` fixed now, separately from the role.
- chio-lead's added requirement: the listing builder refuses an entry whose check does not pass the pin.
- Fail closed (cards `README.md` house rules): an unknown key is an error, never a fallback; an empty set accepts nothing.
- No backward compatibility: no flag that restores embedded-key acceptance, and no migration of registry files.

## 5. Dependencies and overlaps

Must merge first: none.

| Other card | Shared files | Owner and order |
|---|---|---|
| `a8j-cluster-peer-signed-envelope.md` | none (`a8j` edits other files under `CP/trust_control`) | no order |
| `a7h-ureq3-direct-users.md` | none found by grep of the cards folder for the files above | no order |
| `a8q-federation-passport-signer-pins.md` | `CP/trust_control/service_types/config.rs` (both add fields at `:93-102` and defaults at `:359-366`), every `TrustServiceConfig { .. }` literal, `CLI/cli/types/trust.rs`, `CLI/cli/dispatch/trust.rs`, `CLI/cli/runtime.rs`, `docs/reference/IDENTITY_FEDERATION_GUIDE.md` | Either order; the second to merge rebases over adjacent added lines. The two cards use one pattern, agreed between their authors: flag `--trusted-<artifact family>-key` (repeatable, hex), type `Trusted<Family>Keys`, identifiers `<family>_trusted_signers_unconfigured` and `<family>_signer_untrusted`, empty set refuses, pin before signature. |
| Wave work on `Subject` and key text | `CP/certify/verify.rs`, the flag's key text form | At the cutover the flag takes `pk1.` text and the check goes through the role resolver. The pin stays. |

## 6. Must not change

- The signed body of a certification check, its schema id, the signing path (`sign_artifact`, `cmd_certify_check`), Ed25519 and wrapper v1.
- The registry file format and `CertificationRegistry::load`: no new member, no stored trust marker, no rewrite of existing entries.
- List, get, resolve, search, transparency, dispute and revoke over an existing registry. They return stored data and keep reading every entry that passes the integrity check. Consume is not in this list: it changes as described in section 3. (See section 9 for the verdict-like fields these routes return.)
- The `certifications:write` caller credential on both publish routes.
- The issuer, verifier and liability-provider listings in the public listing report.
- `crates/economy/chio-listing`: it consumes a certification only by reference. `GenericListingCompatibilityReference` carries `source_schema`, `source_artifact_id` and `source_artifact_sha256`, validated as non-empty and well formed (`crates/economy/chio-listing/src/listing.rs:180-191` [V]). `crates/economy/chio-listing/src/discovery.rs:694` is a test helper (`sample_listing`) [V]. Nothing in that crate verifies or pins the certifier, which is why the pin belongs where the listing is built.

## 7. Tests

For each of the three callers, three cases. Use the existing fixture signer (`CP/certify/registry/fixtures.rs:70-72` [V]) as the trusted key and a second generated key as the untrusted one.

| File | Tests |
|---|---|
| `CP/certify/registry.rs` tests (or the existing `registry/*.rs` test modules) | `publish_accepts_trusted_certifier`, `publish_refuses_untrusted_certifier`, `publish_refuses_when_no_certifier_is_trusted`. Each refusal asserts the identifier and that the registry is unchanged. |
| `CP/certify/network.rs` tests | `network_publish_accepts_trusted_certifier`, `network_publish_refuses_untrusted_certifier`, `network_publish_refuses_when_no_certifier_is_trusted`. The refusals assert no operator was contacted. `consume_admits_pinned_certifier`; `consume_does_not_admit_unpinned_certifier` (decision `accepted == false`, `reasons` contains a string starting `certification_signer_untrusted`, `admitted_artifact_ids` empty); `consume_does_not_admit_when_no_certifier_is_trusted` (same with the unconfigured identifier); `consume_does_not_admit_tampered_check_from_pinned_certifier` (integrity still enforced). |
| `CP/certify/helpers.rs` tests | `file_load_accepts_trusted_certifier`, `file_load_refuses_untrusted_certifier`, `file_load_refuses_when_no_certifier_is_trusted`. |
| `CP/certify/verify.rs` tests | `pin_is_checked_before_signature` (an untrusted signer with a corrupt signature reports `certification_signer_untrusted`, not the signature error); `integrity_check_alone_does_not_trust` (a self-signed check from an unpinned key passes integrity and fails the pinned check). |
| `CP/certify/registry.rs` tests | `load_keeps_entries_from_unpinned_signer_readable_and_revocable`: a registry file written with a key that is then left out of the set still loads, lists and revokes. |
| `CP/trust_control/config_and_public/generic_listing.rs` tests (existing module, or `cluster_and_reports_tests/governance_authority.rs`, which already builds a certification listing at `:192` [V]) | `listing_is_built_for_pinned_certifier`; `listing_is_skipped_for_unpinned_certifier` (the report still contains the issuer and verifier listings and no listing whose `source_artifact_id` is the unpinned entry); `listing_is_skipped_when_no_certifier_is_trusted`; `listing_builder_propagates_other_errors`. |
| `CP/trust_control/service_runtime/router_tests/adjacent_registry_races.rs`, `registry_revocation_capacity.rs` | Existing tests publish certifications [V by grep]; give their service config the fixture key. Add `publish_route_refuses_untrusted_certifier_with_valid_caller_credential` asserting the status and identifier. |

Every existing test that calls `publish`, `load_signed_certification_check` or `publish_certification_across_network` gains the fixture key in its set. No test is deleted. No guarded `regression_*.rs` file is touched [U: the author confirms with `scripts/check-regression-tests.sh`].

## 8. Acceptance evidence

The build lane runs these on the branch (not on the Mac).

1. `git grep -nE 'verify_certification_check_integrity\(' -- crates/platform/chio-control-plane/src`
   Expected: the definition, the call inside `verify_signed_certification_check`, and the call inside `verify_certification_registry_entry`; test lines aside, nothing else.
2. `git grep -nE 'verify_signed_certification_check\(' -- crates/platform/chio-control-plane/src | grep -v 'trusted'`
   Expected: no output (every call passes a set).
3. `git grep -nE 'certification_trusted_signers_unconfigured|certification_signer_untrusted' -- crates/platform/chio-control-plane/src/certify/verify.rs`
   Expected: both identifiers, defined once each.
4. `cargo test -p chio-control-plane --lib -- certify trust_control::config_and_public trust_control::service_runtime::router_tests`
   Expected: all pass, including the 21 tests named in section 7.
5. `cargo test -p chio-cli certify`
   Expected: all pass.
6. `git diff --stat main -- Cargo.lock` and `git diff --name-status main -- '*.rs' | grep -v '^M'`
   Expected: no output from either.
7. `python3 scripts/check-trust-boundaries.py`
   Expected: exit 0. If it reports a changed pinned digest for a certification handler, stop and report; do not refresh digests under this card.
8. `cargo clippy -p chio-control-plane -p chio-cli --all-targets -- -D warnings`
   Expected: clean.

## 9. Unverified

- **Verdict-like fields on the read routes: follow-up, not this card.** Resolve, search and transparency stay as they are (ruled: they return stored data and make no trust statement of their own). They do return fields that read as a verdict derived from the check, for entries whose signer is not pinned: `verdict` (pass or fail, copied from the check body) and `status` (active, superseded, revoked) on a registry entry (`CP/certify/types.rs:191, 194` [V]) and on a public search result (`:411-412` [V]), and `state` on a resolution (`:228` [V]). Dropping those fields for an unpinned entry would change three response shapes, so they are not dropped here. The three routes (`CP/trust_control/certification_handlers.rs:16-127` [V they load the registry]) go to card `a8o-2-certification-read-routes.md`, which adds a response-only `signerPinned` flag to every returned entry and drops no stored data; `CP/trust_control/underwriting_and_support/policy_support.rs:188` and `CP/trust_control/health.rs:338` [V they load the registry; U what they do with it] are read in that follow-up too.
- The file that declares the `chio trust serve` arguments, and every place a `TrustServiceConfig` literal is built in tests. The compiler finds the latter; each gets the empty set unless the test publishes a certification.
- Whether any `chio-cli` integration test drives `certify verify` or `certify registry publish` through a subprocess; if so it gains the flag.
- The HTTP status the handlers return for a `CliError::attest_error` from `registry.publish` today.
- Whether `PublicKey` implements `Ord` or `Hash`; the card uses a `Vec` and `==` so it does not matter.
- The exact module paths accepted by the `cargo test` filters; the build lane adjusts the filter, not the tests.
- The lines in `OPERATIONS_RUNBOOK.md` and `IDENTITY_FEDERATION_GUIDE.md` that need the flag.

## Amendment by lead ruling (2026-12-12, raised by the a8o-2 worker)

This card ruled that the eleven local `chio trust` report subcommands do not get `--trusted-certification-key`. That is reversed. Card a8o-2 threads the trusted certification keys into underwriting, and those subcommands (underwriting input, decision and simulation, credit facility and bond, capital allocation) reach the same code without `--control-url`. Without the flag they would pass the empty set and every local report would treat a passing certification as unavailable: wrong, not safe. So each of them takes the same repeatable `--trusted-certification-key`, parsed by `TrustedCertificationKeys::from_flag_values`, used only without `--control-url`; with `--control-url` the service's own set decides and the flag is not consulted, as for the five commands of this card. The flag lands in card a8o-2.
