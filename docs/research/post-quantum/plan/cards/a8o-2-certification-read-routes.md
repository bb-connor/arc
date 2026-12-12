# A8o-2: certification read routes say whether the signer is pinned

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read, or a choice the author confirms against the code.

## 1. Goal

Every certification entry a trust-control node returns carries `signerPinned`: whether the entry's check passes the pinned check of card `a8o` against this node's trusted certification keys, computed when the response is built. No stored data is dropped or hidden, so an operator can still see and revoke everything; a reader can now tell an entry the node vouches for from one it merely stores. The one internal reader that acts on an entry, underwriting evidence, stops treating an unpinned entry as certification evidence.

Why: after `a8o`, list, get, resolve, search and transparency still return `verdict`, `status` and `state` for entries whose signer nobody pinned (they were stored before `a8o`, or their key was later removed from the set). Those fields read as a verdict.

## 2. Branch

`pq/a8o-2`, from `pq/a8o` (or from `main` once `a8o` is merged). It uses `TrustedCertificationKeys`, `verify_signed_certification_check(artifact, trusted)` and `TrustServiceConfig::trusted_certification_keys` from `a8o`.

## 3. Files and crates

`CP` = `crates/platform/chio-control-plane/src`.

### Design the author implements

**The flag is response-only and is never stored.** `CertificationRegistryEntry` (`CP/certify/types.rs:185-207` [V]) is also the registry file's on-disk type (`CertificationRegistry.artifacts`, `:211-215` [V]). It gets no new member. If it did, a publisher or anyone with write access to the file could set it, which `a8o` forbids. The flag lives in new response types and is computed from the configured set on every response.

**What `signerPinned` means.** `true` exactly when `verify_signed_certification_check(&entry.artifact, trusted)` returns `Ok`. An empty or missing set gives `false` for every entry. It is this node's statement about its own configuration; it says nothing about any other node.

**A remote node's flag is never trusted.** The clients that read another operator's responses for the consume and discovery paths (`CP/trust_control/service_runtime/public_registry.rs:19, 66, 79` [V]) keep deserialising into the existing internal types, which have no such member, so a remote `signerPinned` is dropped on parse. The consume decision keeps running its own pinned check (`a8o`). A test pins this.

New response types in `CP/certify/types.rs`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationEntryView {
    #[serde(flatten)]
    pub entry: CertificationRegistryEntry,
    pub signer_pinned: bool,
}
```

and one constructor, `CertificationEntryView::new(entry, trusted: &TrustedCertificationKeys)`, which is the only place the flag is computed. `Deserialize` is derived only so this node's own CLI client can parse a response; no server path deserialises a view.

| Route (path constant in `CP/trust_control/service_types/paths.rs:23-40` [V]) | Handler (`CP/trust_control/certification_handlers.rs`) | Today returns | After |
|---|---|---|---|
| `CERTIFICATIONS_PATH` GET | `handle_list_certifications` (`:8-24` [V]) | `CertificationRegistryListResponse { artifacts: Vec<CertificationRegistryEntry> }` | `artifacts: Vec<CertificationEntryView>` |
| `CERTIFICATION_PATH` GET | `handle_get_certification` (`:26-46` [V]) | one entry | one `CertificationEntryView` |
| `CERTIFICATION_RESOLVE_PATH`, `PUBLIC_CERTIFICATION_RESOLVE_PATH` | `handle_resolve_certification`, `handle_public_resolve_certification` (`:72-96` [V]) | `CertificationResolutionResponse { state, current: Option<entry> }` | a new `CertificationResolutionView` with the same members and `current: Option<CertificationEntryView>` |
| `PUBLIC_CERTIFICATION_SEARCH_PATH` | `handle_public_search_certifications` (`:106-120` [V]) | `CertificationPublicSearchResponse` whose results hold `entry: CertificationRegistryEntry` (`types.rs:361-365` [V]) | results hold `entry: CertificationEntryView` (a view form of the result and response types) |
| `PUBLIC_CERTIFICATION_TRANSPARENCY_PATH` | `handle_public_certification_transparency` (`:122-135` [V]) | events with `verdict` and `status` (`types.rs:403-416` [V]) | each event gains `signer_pinned: bool` |

All additions are new JSON members (`signerPinned`); no existing member is renamed, removed or changes type. `state`, `verdict` and `status` keep their stored values.

The registry methods `get`, `resolve`, `search_public` and `transparency` (`CP/certify/registry.rs:99, 146, 264, 323` [V]) keep returning the internal types. Each handler maps the result to the view type with `&state.config.trusted_certification_keys`. `transparency` is the exception [U]: its events are flat, so either it takes the set as an argument or the handler recomputes the flag per event from the registry entry with the same `artifact_id`; the author picks whichever does not change the listing builder's use of `search_public` (`CP/trust_control/config_and_public/generic_listing.rs:357-361` [V]).

### `chio-control-plane`

| File | Change |
|---|---|
| `CP/certify/types.rs` | `CertificationEntryView` and its constructor; `CertificationResolutionView`; view forms of `CertificationRegistryListResponse`, `CertificationPublicSearchResult` and `CertificationPublicSearchResponse`; `signer_pinned` on `CertificationTransparencyEvent` with `#[serde(default)]` so an event read from a peer that omits it parses as `false`. |
| `CP/certify/registry.rs` | Only if `transparency` takes the set (see above). |
| `CP/trust_control/certification_handlers.rs` | The six read handlers above map to views. Publish, revoke, dispute and consume handlers are not touched. |
| `CP/trust_control/service_runtime/client/operations.rs` | The CLI-facing client methods `list_certifications`, the get at `:221`, the resolve at `:239` [V] return the view types so the CLI can show the flag. The search and transparency client methods (`:268, :275` [V]) and everything in `public_registry.rs` keep the internal types, for the reason in "A remote node's flag is never trusted". |
| `CP/certify/commands.rs` | `cmd_certify_registry_list_local`, `get_local`, `resolve_local` (`:136-209` [V]) read a local registry file with no service: they take the `--trusted-certification-key` set that `a8o` added to the certify CLI and print `signer pinned: yes/no` per entry (and `signerPinned` in `--json` output). With no key given, every entry prints `no`. |
| `CP/trust_control/underwriting_and_support/policy_support.rs` | See below. |

**Underwriting evidence (the one reader that acts).** `policy_support.rs:180-200` [V] loads the registry, resolves the tool server and copies `state` and `verdict` into `UnderwritingCertificationEvidence`. That is a claim used for a decision, like a listing or a consume admission. After this card the function takes the trusted set; when the current entry is not pinned it returns the same value it returns when no registry is configured: `state: UnderwritingCertificationState::Unavailable` with `artifact_id`, `verdict`, `checked_at` and `published_at` all `None` (`:180-186` [V]). No new enum variant and no shape change. [U: the function's name, its callers and how they reach a `TrustServiceConfig`; the compiler shows the callers.]

`CP/trust_control/health.rs:336-348` [V] counts entries by stored `status` for the health summary. It makes no claim about any one tool server and is not changed.

### `chio-cli`

| File | Change |
|---|---|
| `crates/products/chio-cli/src/cli/types/receipt.rs`, `cli/dispatch/certify_cert.rs`, `admin.rs` | Add the `a8o` flag to the `List`, `Get` and `Resolve` registry subcommands (`receipt.rs:380-410` [V the neighbouring declarations at `:386, :396, :406`]) and pass it to the local branches. With `--control-url` the service's set decides and the flag is not needed. |

### Docs

| File | Change |
|---|---|
| `docs/reference/CHIO_CERTIFY_GUIDE.md` | In the section `a8o` adds: what `signerPinned` means, that it is the answering node's statement only, that `verdict`, `status` and `state` are stored values and are not a statement of trust without it, and that underwriting ignores an unpinned entry. |

### Does the response-shape change break an SDK type?

No. Searched `sdks`, `spec/schemas`, `spec`, `docs/reference`, `crates/economy` and `crates/products/chio-cli/src`, each on its own, for the response type names and route paths [V]:

- `sdks`: no match. No SDK models these responses.
- `spec/schemas`: no JSON schema for them. `spec/wire-schemas.lock` and `spec/wire-schemas-unpinned.md` pin only the id strings `chio.certify.search.v1` and `chio.certify.transparency.v1` (`wire-schemas-unpinned.md:97-98` [V]), not their shape.
- `spec/PROTOCOL.md` and `docs/reference/CHIO_CERTIFY_GUIDE.md` name the routes or types [V by grep; lines not read]: update any example response.
- `crates/economy/chio-listing/src/tests.rs` matches one of the names [V by grep; not read]: a test, expected to need no change.

The change is additive, so a reader that ignores unknown members keeps working. A reader that rejects unknown members would break; none was found in the repository.

`Cargo.lock` does not change and no `.rs` file is added or removed; the lockfile-pin rule in `cards/README.md` does not fire.

## 4. Plan corrections that apply

- Steward ruling, 2026-12-11: resolve, search and transparency keep returning stored data; a field that reads as a verdict for an unpinned entry is either dropped or flagged. This card flags, and never drops.
- `a8o`: no stored trust marker; nothing a publisher can set.
- Fail closed: with no trusted key configured, every entry is `signerPinned: false` and underwriting sees no certification evidence.

## 5. Dependencies and overlaps

Must merge first: `a8o-certify-signer-pin.md`.

| Other card | Shared files | Owner and order |
|---|---|---|
| `a8o` | `CP/certify/types.rs`, `registry.rs`, `commands.rs`, `CP/trust_control/certification_handlers.rs`, the three `chio-cli` files, `CHIO_CERTIFY_GUIDE.md` | `a8o` first; this card is stacked on it. |
| `a8q-federation-passport-signer-pins.md` | none found | no order |

## 6. Must not change

- The registry file format and `CertificationRegistryEntry`. No member is added to any stored type.
- The stored values of `verdict`, `status` and `state` in every response. No entry is omitted from list, get, resolve, search or transparency.
- Publish, network publish, consume, revoke and dispute (all as `a8o` left them).
- The public listing builder (as `a8o` left it).
- The JSON member names and types that exist today on every response.
- The health summary counts.

## 7. Tests

| File | Name | Asserts |
|---|---|---|
| `CP/certify/types.rs` tests (inline or the existing certify test modules) | `entry_view_is_pinned_only_for_a_trusted_signer` | `true` for the fixture key in the set; `false` for another key; `false` for an empty set; `false` for a trusted signer whose check bytes were altered. |
| same | `entry_view_serialises_stored_fields_unchanged_plus_signer_pinned` | The view's JSON equals the entry's JSON plus exactly one member, `signerPinned`. |
| `CP/certify/registry.rs` tests | `registry_file_cannot_set_signer_pinned` | A registry file whose entry carries `"signerPinned": true` and an unpinned signer: after load, the view for that entry is `false`. (If the stored type rejects unknown members, the load fails instead; assert whichever the type does and say so in the PR.) |
| `CP/trust_control/service_runtime/router_tests` (existing certification route tests) | `list_get_resolve_report_signer_pinned`, `public_search_and_transparency_report_signer_pinned` | With one pinned and one unpinned entry stored: both are returned by each route, with `true` and `false` respectively, and `verdict`, `status`, `state` unchanged. |
| same | `read_routes_report_unpinned_for_every_entry_when_no_key_is_configured` | Empty set: every entry `false`; nothing omitted. |
| `CP/certify/network.rs` tests | `consume_ignores_remote_signer_pinned` | A remote resolution that claims `"signerPinned": true` for an unpinned signer is not admitted. |
| `CP/trust_control/underwriting_and_support` tests | `underwriting_evidence_is_unavailable_for_unpinned_certification`, `underwriting_evidence_is_present_for_pinned_certification` | The first returns `Unavailable` with every optional member `None`; the second returns today's values. |

No test is deleted. No guarded `regression_*.rs` file is touched [U: the author confirms].

## 8. Acceptance evidence

The build lane runs these on the branch (not on the Mac).

1. `git grep -n 'signer_pinned' -- crates/platform/chio-control-plane/src/certify/types.rs`
   Expected: the member on `CertificationEntryView` and on `CertificationTransparencyEvent`; no line inside `CertificationRegistryEntry` or `CertificationRegistry`.
2. `git grep -nE 'signer_pinned *[:=] *true' -- crates/platform/chio-control-plane/src | grep -v test`
   Expected: no output (the flag is only ever computed).
3. `cargo test -p chio-control-plane --lib -- certify trust_control::service_runtime::router_tests trust_control::underwriting_and_support`
   Expected: all pass, including the nine tests named in section 7.
4. `cargo test -p chio-cli certify`
   Expected: all pass.
5. `git diff --stat pq/a8o -- Cargo.lock spec sdks` and `git diff --name-status pq/a8o -- '*.rs' | grep -v '^M'`
   Expected: no output from either, apart from `spec/PROTOCOL.md` if an example response there was updated.
6. `python3 scripts/check-trust-boundaries.py`
   Expected: exit 0. If a pinned digest of a certification handler changed, stop and report.
7. `cargo clippy -p chio-control-plane -p chio-cli --all-targets -- -D warnings`
   Expected: clean.

## 9. Unverified

- **Stop and report.** Whether any reader of these responses in the repository rejects unknown JSON members. The internal types in `CP/certify/types.rs` carry no `deny_unknown_fields` attribute [V: grep of the file], so the existing clients ignore the new member. If the registry's stored type is decoded by a strict reader (`crate::signed_input::decode`, `registry.rs:54` [V the call; U its strictness]), that only affects the `registry_file_cannot_set_signer_pinned` test, as noted there.
- The name and callers of the underwriting function in `policy_support.rs`, and whether an existing underwriting test stores a certification from an unpinned fixture key and expects `Active`. If one does, give its config the fixture key.
- Whether `Unavailable` is the right underwriting state for an unpinned entry, or the lead wants a distinct state. `Unavailable` was chosen because it adds no variant and already means "no certification evidence to use".
- Lines in `spec/PROTOCOL.md` and `CHIO_CERTIFY_GUIDE.md` that show an example response.
- Whether `transparency` should take the set or the handler should compute the flag; either satisfies the tests.
- The exact module paths accepted by the `cargo test` filters; the build lane adjusts the filter, not the tests.

## Found by the worker before any code (2026-12-12), ruled by the plan steward

The card said an unpinned current entry reports `Unavailable` to underwriting. Read downstream, that weakens a decision: `Active` with verdict fail and `Revoked` map to Deny today (`chio-underwriting/src/decision.rs:589-639`), while `Unavailable` maps to StepUp under the default policy and to no finding when `require_active_tool_certification` is false. Ruling, replacing that line:

- An unpinned current entry loses only positive evidence. `Active` with verdict pass, and `Superseded`, become `Unavailable` with every optional field `None`.
- `Revoked`, and `Active` with verdict fail, are reported as they are on main. Revocation is the local operator's act; a fail from an unknown key can only make a decision stricter.
- No new `UnderwritingCertificationState` variant and no wire change.
- Required test, table-driven over every (state, verdict, pinned or unpinned, policy flag) combination: the underwriting outcome for an unpinned entry is never less strict than the outcome main gives for the same entry, and never Approve on the strength of an unpinned pass.
- Docs: one sentence in the certify guide that a stored failing check from a signer that is no longer pinned still denies, and that publishing a new check from a pinned certifier supersedes it. The worker confirms by reading `publish` that a pinned publish does supersede an unpinned current entry; if it does not, stop and report.
- The credit facility caller (`credit_and_loss.rs:340-365`) counts only `Active`; it gets stricter and needs no change.
