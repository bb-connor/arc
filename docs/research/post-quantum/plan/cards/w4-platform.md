# W4 platform | HTTP authority, proof admission and retired claims

ARC #2054. Owner card for all ten `w4-platform` crates. Author review against ARC `2949907fc5`, the migration map, the registry decisions and the 40-role target. Design only. The five slices below can move separately once their own dependencies clear. B1 to B4 in section 9 are holds on the affected paths.

## 1. Goal

Use the kernel's role-specific authorities for HTTP admission, capability issuance and receipt evidence. Verify passports and retained receipt and checkpoint members under independent pins. Remove obsolete proof profiles together with their authority claims, preserving unsigned bodies only where explicitly retained. A removed required claim must never turn a failed verification into success.

## 2. Branch

Use `pq/w4-platform-1` through `pq/w4-platform-5` on the integrated `project/pq-cutover` stack. Refresh the parent after each dependency lands. Record parent SHA, pins, exact package set and the Step 1 ledger before authoring. Each slice owns both mechanical and semantic work in its crates. One owner edits a shared file at a time. No branch here owns the spec, shared registry, CLI, release or merge.

## 3. Files and crates

Paths are under `crates/platform/<crate>/`. Evidence [V] is a scoped read of source or manifests at the baseline. [R] is a named card or ruling. Line numbers point to baseline files. The changes and test names are requirements, not existing results. The inventory in `skel-w4-platform.md` sections 2 and 5 is a path index. Its provisional roles and deletion list are superseded here.

**Step 1 for every deletion** [R, cards README]. Before touching each id, read its row in `../deleted-id-reachability.md`, its definitions, API callers including aliases and re-exports, consumers in each SDK, examples, demos, deploy and release scripts and workflows. Record exact file, caller, key source, decision, replacement or removal owner and regression in the PR. Production signer or outside authorized signer stops deletion. A production verifier stops D1. D2 requires a verified absence of production signing, including configuration. Escalate a caller-controlled trust input gating a decision immediately. Record every public cut in OWNER-QUESTIONS 19 with the docs and CLI owners. If any body survives, register `unsigned-body` through the registry owner, preserve its shape checks and deny every signing entry point. No automatic promotion of unsigned data to evidence.

**Registry delta [V].** At `c18fb537ed`, `crates/core/chio-core-types/src/signed_artifact/roles.rs` still gives Subject to all 11 commerce removals, four risk removals and the hosted API key lifecycle. These 16 ids need coordinated role-row removal, not just a pending-list edit. The same table assigns DPoP to Subject, HTTP receipts to Receipt, checkpoint statements to Checkpoint, and passport and first-run roots to ProofBundleIssuer. In `tests/support/ids_deleted_pending_removal.rs` the old wave 5 labels for the enterprise, trust-market and Agent Web paths must follow the wave 4 map. The web3 execution receipt is already unsigned in the registry. The proof bundle is still pending deletion at that revision and needs the w2e-4 correction before acceptance.

### w4-platform-1 | Level 13

- **chio-config** [V]. `src/schema.rs:68-95,128-133` builds a kernel from a single key and generates one for the literal `generate`. Remove `signing_keypair` and inline seed parsing. Replace the `keypair` field at construction with w3a authorities. See B1 for the injection boundary. Require preprovisioned per-process directories, independent revocation roots and no random kernel authority. Share a bounded zeroizing reader below the platform consumers without a dependency cycle. In `src/validation.rs:128-151`, `src/loader.rs`, `src/schema.rs` and `src/lib.rs` reject old keys and stale config examples, including environment-interpolated seeds. A missing role seed must name `chio key generate --role <role> --out <path>` without echoing the secret. Preserve deadline floors, checkpoint cadence, retention, empty external issuer set and durable-store defaults. Keep unrelated interpolation tests on nonsecret fields.
- **chio-finding-hosted-edge** [V]. In `src/auth.rs:94,392-437,585-650` and `src/server.rs:121-122` replace Ed25519 predicates and hex public-key fields with typed KeyId lookups against enrolled keys. Pin the issuer under Capability, verify delegation and restrictions, then verify `chio.dpop_proof.v1` under Subject with `agent_key_id` equal to the token subject and the configured principal binding. Keep replay authority, tenant, capability id, server, action, action hash, nonce, TTL and skew checks. Consume durable replay state only after the checks succeed. Coordinate the principal field with the market-port and store owners. In `src/lifecycle.rs:71-78,181,204,259,287-289` and `src/lib.rs` remove the hosted API key lifecycle signer, verifier and exports under D1. The constructor calls at 480 and 519 are tests [R, reachability]. Preserve unrelated API key authentication and denial paths.
- **chio-http-session** [V]. Zero mechanical hits. Keep `src/lib.rs:90-112,187` journal hashing, length prefixes, bounded state and eviction semantics. Exercise it with a KeyId-form agent identity. No role, signature, dependency or wire format addition.

### w4-platform-2 | Level 14, HTTP

- **chio-http-core** [V]. In `src/authority.rs:387-444,561-591` both construction paths must take or resolve the same immutable w3a authority snapshot. Require distinct Receipt and Capability keys. Remove both throwaway key generations. See B2 for the stable local subject. Initial issuance at 1013-1022 and nonce retry at 1081-1096 must bind the same local subject, scope and issuer. Retry remains bound to the original authorization and nonce. Validate Dispatch independently. Do not mint a privileged retry from an arbitrary caller-supplied nonce. Keep the request's actual caller binding independent of the internal subject.
- At `src/authority.rs:969,995,1135,1373`, `src/receipt.rs:196,260-278,362-405` and `src/evaluation.rs:50-72`, use Receipt for denial, decision, final and projected receipts. Require a pinned resolver before projecting or evaluating. Verify the source, bind the projection to the source body and verify it under `chio.receipt.v1`. No embedded-key trust or crypto floors. Implement `f2-edge-guards.md` 3.2 verbatim for `chio.http-receipt.v1`: closed body, signer KeyId, no key table, SHA-256 of domain `chio.http.receipt.body-digest.v1`, one zero byte and JCS body without id or signature. Include signer. Preserve the final-to-decision reference and status scope.
- Locate `CapabilityPresentationRequest` on the integrated a8a/a8i-2 branch. Add the f1-kernel-artifacts `keys` table to the presentation envelope only. Validate exact coverage, key-to-id equality, issuer pin, subject possession and delegation under the frozen rules. Resolve a handle only for the original authenticated binding, unexpired token and persisted state. Preserve a8ae restrictions and a8n replay enforcement. Do not add a second presentation path if prerequisite patches are absent.
- `src/regulatory_api.rs:203-270`, `src/lib.rs:71`: remove the signed handler, signer, verifier, schema and exports of `chio.regulatory.receipt-export.v1` after D1 Step 1. Scoped checks in control-plane, CLI, API Protect and Tower found no production caller [V]. Preserve authorization and time-window validation for any retained query interface. Never substitute unsigned success for an authenticated export.

### w4-platform-3 | Level 14, passport

- **chio-transaction-passport** [V]. `src/minimal.rs:153-226,314-558`, `src/evidence_graph.rs:714-753,1149-1160,1241`, `src/types.rs`, `src/verifier_policy.rs`: apply `f2-proof-bundles.md` 3.2 and 3.3. Only `chio.transaction-passport.v1` and `chio.proof.first-run.trust-roots.v1` use ProofBundleIssuer. Require the resolved pinned issuer and fixed expected schema at each verify. The issuer DID contains a KeyId. Parse roots once into the closed type. Preserve exact graph, claim-set and policy file-byte pins and scoped subset checks. The five `chio.transaction.*` bodies in P1 remain unsigned. Recompute accepted claims from verified inputs, reject a conflicting supplied report.
- `src/minimal.rs:498` exposes an unchecked-signature path called by `crates/products/chio-proof-room/src/source_verifier.rs:1082` [V]. Require an already verified passport bound to these same bytes or verify again before any positive claim. Migrate the consumer with w5-sweep. Never derive trust from a parser or a report flag.
- `src/minimal.rs:812-814,1057-1145`: retain unsigned `chio.transparency.receipt-inclusion-proof.v1`, verify the receipt, Checkpoint signature, expected log, leaf, path, size and root. Reject a stale or substituted checkpoint. Remove the separate selective disclosure `chio.transparency.inclusion-proof.v1` branch only in lockstep with w3-sweep-3. A required proof that cannot be evaluated fails.
- `src/evidence_graph.rs`: remove capability-proof and guard-decision nodes, both first-run aliases and the proof-room receipt-evidence node per the governed-action ruling. A reduced graph may establish only the claims its retained verified evidence supports. `src/runtime_security.rs`, `src/runtime_security/{artifacts,claims,evidence,policy}.rs`, `src/runtime_security/artifacts/attestations.rs`, `src/ids.rs`, `src/lib.rs`: retire the runtime-security verification family and its fixture signer at `artifacts.rs:1728`. The CLI fixture re-signer calls it at `proof/fixture_resign.rs:273,473` [V]. Include the policy activation pair, trust root, all eight runtime pairs and the route-plan receipt signature alias listed in skeleton section 4. Preserve the distinct live Swarm receipt, request/response digest bodies and policy bundle per registry. Audit `src/cognition_market.rs:119` with the status-operator authorization removal. No deletion of the general claim evaluator.

### w4-platform-4 | Levels 15 and 16, risk, commerce and evidence profiles

Run the level 15 change before level 16. Keep the following changes on one reviewed stack with the consumers in section 5. Hold profile teardown for B3 and B4. In each case remove the legacy authenticated profile as a unit. Do not remove a condition and continue returning the same verified result.

- **chio-risk-comptroller** [V]. `src/lib.rs:264,315-376` distinguishes structural report validation, signed verification and portfolio checks. Remove the signed report API, key-text parser and paths that produce verified claims from the four D2 risk ids in `f2-proof-bundles.md` P1. Preserve portfolio arithmetic, exposure and lifecycle constraints wherever retained. A shape-valid report alone cannot authorize a decision. Coordinate the control-plane risk path before removal.
- **chio-commerce-order** [V]. `src/lib.rs:66-120` requires the payment lifecycle, provider passport, reputation snapshot, federation bundle and settlement packet even before replay. `src/payment.rs:199-219`, `src/provider.rs:90,152,206,261`, `src/escrow.rs:318,464,629,661,716,827,889`: remove D1 reservation, acceptance and settlement signer paths plus D2 signed evidence per `f2-commerce-finding.md` 5.2. Do not retain a permissive order verifier. Keep its five unsigned bodies where still consumed, body and file digest comparisons, mandate arithmetic and replay constraints. Resolve any retained receipt check at `src/replay.rs:307`, `src/settlement.rs:170` and `src/fuzz.rs:281` through a pinned Receipt verifier. No implicit signer from the receipt. Escrow ledger verification cannot accept an unregistered id as wrapper authority.
- **chio-enterprise-export** [V]. `src/lib.rs:70-183` requires the approval case, export bundle, telemetry, control map and data governance. Remove the D2 approval path, `src/artifacts.rs:487-580`, and pins together with the dependent profile and claims in `src/{claims,evidence,policy}.rs`. Keep the three registered unsigned enterprise bodies. The export bundle is subject to B4. Replace embedded-key verification for surviving telemetry at `artifacts.rs:428-452` with a tenant-scoped Receipt pin and recheck the referenced body. At 878-891 handle the web3 execution receipt and proof bundle as unsigned composites only after w2e-4 registers the latter. Verify signed members and finalized evidence independently per the settlement owners. Never infer settlement from a schema string.
- **chio-trust-market-context** [V]. `src/lib.rs:80-175` requires ten signed inputs, including four commerce, two trust and four risk ids. All ten are D2 under the current rulings. Remove the whole authenticated path including `src/evidence.rs:287-308`, trust-key loading for this profile, and positive claims in `src/{artifacts,claims,policy}.rs`. A graph containing only a valid passport or an empty input set must never establish market authority. Coordinate crate disposition under B4.

### w4-platform-5 | Level 17, Agent Web

- **chio-agent-web-interop** [V]. `src/artifacts.rs:85,206-295`, `src/interop.rs:69,446-505,752-782`: remove the D2 Chio envelope sidecar, its signer list, parser and dependent claim path. Preserve protocol-specific external checks in `src/artifacts/` where a retained consumer needs them. An external signature never satisfies the missing Chio claim. Retain unsigned projection manifest and verifier report bodies at `interop.rs:722-728,879-889` as data. Refuse mismatched recomputed results. At `interop.rs:703-705,968-975` require independent ProofBundleIssuer and Receipt pins before relying on retained evidence. Never accept an empty envelope loop as proof of compliance. If a supported path depends on a removed schema, apply B4.

## 4. Plan corrections that apply

- MASTER-PLAN sections 3, 5.1, 5.2, 5.5 and 12 govern. Follow the versioned wrapper and suite in w1a, independent trust and integrity results in w2c and w3a authorities. Closed target **40** after the 23:43 ET EconomicAnchor decision. `9897f9d648` is the 36-role checkpoint only. The subsequent `c18fb537ed` declares 39 roles. This card adds zero roles. Enforce the current expected role, never infer it from a supplied id or key. Each other role must fail even if the bytes are valid.
- `role-table-ruled.md`, latest reachability corrections, f1 and f2 freeze decisions supersede the skeleton's dump. The map places HTTP and the proof crates here in wave 4. `cutover-wave-items.md` names four legacy text parsers for migration. Their ids have since been assigned to D2. See B3 before replacing or deleting them.
- The workflow receipt D2 case is separate. Apply `w3-sweep.md` section 5 if any graph references the workflow. Require the independently pinned vendor set, threshold, expected workflow and capability and canonical result without signatures or sidecars. Old workflow deletion stays held until the buyer proof passes.
- Use the committed `../tools/codemods/{backend_to_signer,ed25519_predicates,key_hex}.py` scripts on the owned crate directories only. Run with `--check --repo <cutover-worktree> <crate-path>` first. Resolve refusals by hand. KeyId is 64 lowercase hex, actual public keys use `pk1.`, signatures use `sig1.`. For live codecs require encoded length, exact label, canonical unpadded base64url including tail bits, decoded length, then key validity. No normalization or fallback. Digest identities exclude hedged signatures. No compatibility readers or feature gates.

## 5. Dependencies and overlaps

| Slice | Required inputs | Consumers and handoff |
|---|---|---|
| 1 | w1a/b, w1-sweep, w2-sweep market-port, w2e finding, w2c, w3d core, w3a-0 and w3a authorities, frozen DPoP and capability bodies | w5-control-plane and w8k own production source and seed loading. Do not depend on control-plane from config. |
| 2 | Slice 1's kernel inputs, w2-sweep egress, **w4-protocol chio-cross-protocol first**, a8a, a8i-2, a8ae, f1-kernel-artifacts and f2-edge-guards 3.2 | Then w4-protocol Tower. w5-control-plane migrates `evidence_export.rs:589`. Reconcile a8n durable state without overwriting it. w5-store-sqlite owns the committed-tree rerun. |
| 3 | w1a/b, w2e finding and open-market, w2-trust revocation oracle, **w4-trust chio-finding-verifier first**, w3-sweep-3, f2-proof-bundles | w5-sweep Proof Room, w6 CLI, wave 8 fixtures. |
| 4 | Slice 3, w2e credit, w2e-4 web3, w3e settlement, f2-commerce-finding 5.2 and the D2 ledger | w5-control-plane risk and profile entry points. w6 CLI, w7 fuzz/examples and docs owners remove retired profiles and related config. |
| 5 | Slices 3 and 4 plus retained Agent Web policy and evidence definitions | w5-control-plane and w6 CLI remove the retired verification path. |

[V] `crates/products/chio-cli/src/cli/dispatch/proof.rs` dispatches runtime-security at 905 and 1060, trust-market at 948, risk at 985, Agent Web at 1018, enterprise at 1042 and commerce at 1228. Coordinate actual caller changes and rejected legacy bundles with w6. Inventory the control-plane re-exports, both proof fixture builders, source verifier, schema generator, wire locks, published examples and release scripts before closing. Coordinate role-row, pending-list and tombstone edits with the registry owner on the same integration stack. Wave 8 alone regenerates baselines. A lock change or workspace Rust file addition/removal requires the three pins and coverage regeneration under cards README.

## 6. Must not change

Apply these W5 consumer constraints at handoff. Persist only atomic generation and KeyId for an externally enrolled Capability handle. Keep AuthorityRecovery offline. Resolve a fresh signer and independently verified head per batch across rotations. Require the outer Receipt and separate verified KeyLogOperator sidecar, retaining first-write canonical body identity. Replay only verified covered mediated Allow and Deny outcomes. Exclude failure evidence until native signed support. Require broker retry reauthorization.

Keep native receipt, nonce and capability domains distinct, role and tenant isolation, revocation and durable replay behavior, bounded evidence parsing, deadlines, retention, per-request identity checks and public transport boundaries. No extra data in headers, no secrets in config errors and no blanket deletion of external protocol verification. Never weaken a required claim into an optional hint. Do not change a separate team's branch, merge, release or regenerate baselines here.

## 7. Tests

Add or update the named cases in the listed package-relative files. For every surviving signed path include a positive pinned example, wrong schema, unknown and revoked key, empty trust set and wrong role. Each removed family must have a negative case at its surviving consumer, including a valid unrelated passport plus the removed required claim.

| Package and file | Required test names or obligations |
|---|---|
| chio-config `src/schema.rs`, `src/loader.rs` | `kernel_refuses_inline_or_generated_signing_key`, `missing_role_seed_reports_command_without_secret`, `authority_injection_preserves_durable_defaults` |
| chio-finding-hosted-edge `src/auth.rs` | `dpop_refuses_unpinned_issuer_and_swapped_subject`, `dpop_wrong_tenant_action_or_clock_fails_before_consume`, `dpop_replay_is_refused_after_restart` |
| chio-http-session `src/lib.rs` | `key_id_journal_roundtrip_and_eviction_preserve_chain`, plus existing `serde_roundtrip` |
| chio-http-core `src/authority/tests.rs` | `http_authority_refuses_one_key_for_receipt_and_capability`, `http_authority_generates_no_key`, `nonce_retry_keeps_subject_and_capability_issuer` |
| chio-http-core `tests/receipt_evidence.rs` | All seven named f2-edge-guards 3.2(g) cases plus `projection_refuses_untrusted_source_receipt` |
| chio-http-core `tests/authority_input.rs`, `tests/execution_nonce.rs` | `presentation_rejects_missing_extra_duplicate_or_substituted_keys`, `nonce_retry_refuses_other_dispatch_or_scope` |
| chio-transaction-passport `tests/transaction_passport.rs`, `tests/claim_set_digest.rs` | Passport and trust roots verification cases from f2-proof-bundles 7.1 and 7.2, `required_removed_claim_is_not_satisfied_by_passport_alone`, `unchecked_input_cannot_emit_verified_claims` |
| chio-transaction-passport `tests/transaction_passport/transparency_anchor_tests.rs` | `receipt_proof_requires_matching_pinned_checkpoint_and_log`, `selective_disclosure_proof_cannot_satisfy_receipt_inclusion` |
| chio-risk-comptroller `tests/risk_comptroller.rs` | `structural_validation_cannot_authorize_a_risk_decision` |
| chio-commerce-order `tests/commerce_order.rs`, `tests/order_passport_escrow_replay.rs` | `removed_payment_evidence_cannot_validate_an_order`, `receipt_from_an_unpinned_kernel_cannot_settle` |
| chio-enterprise-export `tests/enterprise_export.rs` | `missing_approval_cannot_grant_enterprise_claims`, `telemetry_refuses_a_self_signed_kernel` |
| chio-trust-market-context `tests/trust_market_context.rs` | `retired_market_profile_cannot_report_success` |
| chio-agent-web-interop `tests/agent_web_interop.rs` | `unsigned_projection_or_empty_envelope_list_cannot_grant_claims`, `tampered_verdict_in_an_unsigned_report_is_not_trusted` |

If a profile API is removed, exercise the refusal at its surviving dispatch boundary instead. Record its exact new file and owning card. Never add a stub verifier for a test.

- #2054 `chio-http-core/src/regulatory_api.rs`, `chio-http-core/tests/regulatory_api.rs`: remove signed-export-specific tests after D1. Replace authentication and time-window checks at the surviving boundary or require absence of the route if completely removed.
- #2054 `chio-finding-hosted-edge/src/lifecycle.rs`: retire signed lifecycle construction tests only with D1 and retain replay and custody tests for surviving APIs.
- #2054 `chio-transaction-passport/tests/transaction_passport/runtime_security_support.rs`, `chio-commerce-order/src/escrow_tests.rs`, `chio-agent-web-interop/tests/agent_web_interop/envelopes.rs`: remove only confirmed dead helpers or tests for retired APIs. Preserve refusal coverage at each consumer. List each further test deletion with #2054 on its path line before editing.

## 8. Acceptance evidence

On workstation2 only, in the selected lane, record exact commit, package set, toolchain, test counts, failures, skips and exit statuses. Run relevant packages per slice. The full committed-tree closeout below is required after SQLite lands. Any approved whole-crate deletion first requires an amended map, dependent manifests and replacement gate. Missing packages are failures until then.

```bash
set -euo pipefail
for package in chio-config chio-finding-hosted-edge chio-http-session chio-http-core \
  chio-transaction-passport chio-risk-comptroller chio-commerce-order \
  chio-enterprise-export chio-trust-market-context chio-agent-web-interop
do
  cargo fmt -p "$package" -- --check
  cargo test --locked -p "$package" --all-features
  cargo clippy --locked -p "$package" --all-targets --all-features -- -D warnings
done
cargo test --locked -p chio-http-core
cargo test --locked -p chio-core-types --test role_signer
cargo test --locked -p chio-core-types --test signed_artifact_registration
python3 scripts/gen-signed-artifact-schemas.py --check
python3 scripts/check-schema-examples.py
python3 scripts/check-security-ci-contract.py
```

Before SQLite, the HTTP **committed** lane runs:

```bash
cargo check --locked -p chio-http-core --lib --all-features
cargo clippy --locked -p chio-http-core --lib --all-features -- -D warnings
```

Then use map rule 4 in a disposable lane copy. Remove only `chio-store-sqlite` from the HTTP dev dependencies there. Run `cargo test -p chio-http-core --all-features --test "$target"` once per independent integration target from `tests/*.rs`, recording each invocation. The baseline unit module `src/authority/tests.rs:266-275,709-712` requires SQLite. No baseline integration file imports it directly [V]. Recheck indirect dependencies and actual target inventory. No committed manifest bypass. The probe does not satisfy the full rerun.

All applicable commands must exit zero. Require positive and negative named tests actually executed, no unexplained filtered or ignored checks, no stale registry rows or wrapper signers, all-role refusal for unsigned ids and all cross-role negatives against the final 40-role table (39 wrong roles per signed id). Recheck independent CLI refusals and the per-id ledger at integration. Record unmet prerequisites as holds.

## 9. Unverified and decision gates

- **B1, config injection.** Proposed `ChioConfig::to_kernel_config` receives `&dyn AuthoritySeedSource` and `AuthorityProfile` and builds `KernelAuthorities::from_seeds`. The deployment owner supplies the source. Confirm the public configuration contract and update all affected examples before removal of `kernel.signing_key`. No control-plane dependency.
- **B2, local HTTP subject.** Proposed independently enrolled Subject identity, distinct from Capability and Receipt. Pin the same local subject in both constructors and retries. Confirm with w3a and lead before freezing the constructor and key custody.
- **B3, legacy parser conflict.** Confirm D2 retirement instead of a new signing format for `risk-comptroller/src/lib.rs:338`, `enterprise-export/src/artifacts.rs:558`, `trust-market-context/src/evidence.rs:287`, `agent-web-interop/src/artifacts.rs:264` (paths under `crates/platform/chio-*`). Any retained signed path requires a separately approved live id, holder, pinned resolver and strict codec. Never keep the legacy parser.
- **B4, public profiles and package disposition.** Confirm the dependent CLI and SDK cuts in OQ 19. Obtain lead approval before dropping an orphaned crate or public profile. The old enterprise export bundle body is required at `src/lib.rs:126` and `src/artifacts.rs:802,878,889`. If still consumed, the registry owner must reclassify it as unsigned before teardown. Resolve any other unregistered surviving body discovered by Step 1 the same way.
- **[U]** Integrated a8a, a8i-2, a8ae, a8n and wave heads, exact final API names, non-Rust reachability on that head, proof-fixture regeneration and all builds and tests remain unverified. No implementation or verification result is claimed by this card.
