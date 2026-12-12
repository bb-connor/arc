# a8ae: every enforcement point enforces or refuses each capability restriction

Phase A fast-track (chio-lead ruling, 2026-12-12: "Fail-open on restrictions is never acceptable"). Size **M**, in three commits by language. Owner WS4, with WS5 for the Go and SDK commits. Branch `pq/a8ae` from `origin/main`. Source: the steward's survey of `origin/main` `2949907fc5`, read only. The facts and lines below come from it.

## 1. Rule

A capability token's restrictions are part of what its issuer granted. An enforcement point that admits a token must do one of two things with each restriction member it receives: **enforce** it, rejecting a request the restriction forbids, or **refuse the token**. An unknown restriction kind means deny. A verification helper that does not authorize must never return a result that reads as authorization while restrictions went unexamined.

Restriction members:
- top level: `caveats`, `scope_attenuations`, `attenuation_proof`, `aggregate_invocation_budget`, `budget_share_bps`, `delegation_chain`, `root_anchor`, `parameter_binding`;
- per grant: `constraints`, `dpop_required`, `max_invocations`, `max_cost_per_invocation`, `max_total_cost`.

## 2. Gaps on main and the change for each

| # | Enforcement point | Gap on main | Change |
|---|---|---|---|
| 1 | **kernel-core portable evaluate** (`chio-kernel-core/src/evaluate.rs:416-515`), used by kernel-browser (`pure.rs:63-125`) and cpp-kernel-ffi (`lib.rs:452-457`) | Grant `dpop_required`, `max_invocations`, `max_cost_per_invocation` and `max_total_cost` are never read, so a capped or DPoP-bound grant is allowed with no proof and no count. Mobile alone denies (`chio-kernel-mobile/src/lib.rs:357-364`). | kernel-core's stateless evaluate **denies** a matched grant that carries any stateful restriction, with reason `stateful_restriction_not_enforceable_here`. Mobile's local gate moves into kernel-core, so all three adapters get it from one place, and mobile's copy is deleted. `NoopBudgetRegistry` is not a production choice. A non-zero `budget_share_bps` under it is denied, never skipped. |
| 2 | **k8s webhook** (`sdks/k8s/webhooks/capability.go:21-69, 235-240, 53-57, 215-226`) | Only scope and `parameter_binding` are enforced. Caveats (including kinds the kernel refuses), budgets, attenuations, `delegation_chain` (typed `[]any`), grant `constraints`, `dpop_required` and `max_*` are accepted and ignored. `ToolGrant` drops unknown grant fields. | The webhook cannot hold state or check DPoP, so it **refuses** any token carrying `caveats`, `scope_attenuations`, `attenuation_proof`, `aggregate_invocation_budget`, `budget_share_bps`, a non-empty `delegation_chain`, or any grant with `constraints`, `dpop_required` or `max_*`. `ToolGrant` decoding refuses unknown grant members. `root_anchor` is refused, matching the Rust token, which does not decode it. `parameter_binding` is deleted from the accepted members: the kernel cannot emit it, so it is schema drift, and a token carrying it is refused. |
| 3 | **HTTP authority** (`chio-http-core/src/authority.rs:1359-1447`; api-protect proxy and `/chio/evaluate`) | `aggregate_invocation_budget` is shape-checked but never counted. Grant `max_*` are not charged, because the embedded kernel evaluates an internal capability with no limits (`:57-67, 1013-1071`). Delegation-chain link signatures and shape are unchecked (only revocation ids, `:1260-1275`). Cumulative approval is unchecked. | Refuse a presented token carrying `aggregate_invocation_budget`, grant `max_*`, or cumulative approval, with reason `restriction_not_enforced_on_this_route`. Operators who need them use the mediated `/v1/evaluate`, which goes to the full kernel. A non-empty `delegation_chain` is verified with kernel-core's chain verification (`capability_verify.rs:646-716`: link signatures, final delegatee equals subject, chain binding), or refused. |
| 4 | **`/v1/capabilities/validate`** (`chio-api-protect/src/proxy/sidecar.rs:664-820`) | Returns `valid: true` for tokens carrying a security-binding caveat, an unbound `attenuation_proof`, an aggregate budget, `dpop_required` or `max_*`. | The response replaces `valid` with `checked: ["signature", "revocation", "time", "scope"]` and `not_evaluated: [<restriction members present>]`. The route never returns a boolean that reads as authorization. A token with any member in `not_evaluated` gets status 200 with `authorizes: "not-evaluated"`. The route's doc and the SDK callers are updated in the same PR. |
| 5 | **SDK invariant checkers** (Go `invariants/capability.go:205-249`, Python `capability.py:189-213`, TS `capability.ts:243+`) | They return `signature_valid` and `time_valid` for tokens with unexamined restrictions. They do not check that the final delegatee equals the subject. | They add the final-delegatee check. The result type gains `restrictions_not_evaluated: [...]`, and the doc states they never authorize. `root_anchor` is refused, as in the Rust token. |

Mediated `/v1/evaluate` delegates to the full kernel and inherits the refusal below. MCP wrap mints its own capability. Keep the same admission checks for any presented token.

### A8AE-2 full-kernel disposition, 00:41 ET ruling

W4D owns implementation. Refuse any **nonempty top-level** `scope_attenuations` with the existing typed attenuation error before authority or effects. Keep portable paths closed. Support requires independent review of complete enforcement against the authenticated parent and child for every restriction. Signing the list, triggering chain binding, checking a subset witness or verifying `link.attenuations` cannot establish that result. For example, `ShortenExpiry` concerns token time outside the scope hash.

W4C static producer audit on `32cd20d7a62fc033c143e2b51baac67b62c7991a`, based on `adedc17ad6`, found 44 Rust `CapabilityToken::sign_attenuated` calls and 42 body literals. Of those literals, 39 explicitly supply empty lists, one copies the parent and two supply test inputs. The two calls outside tests are below.

| Producer | Required disposition |
|---|---|
| `chio-cli/src/cli/process_host/provision.rs:65–111,169–207` and `lifecycle.rs:147–162` | Ordinary and aggregate roots omit the list. Static provisioning and dynamic spawn share a signer that copies the parent list and defaults absence to empty. Preserve valid narrowing, links and budget splits. Refuse inherited nonempty lists before granting child authority. Never strip them. |
| `chio-conformance/src/native_suite.rs:870–887` | Preserve the empty-list, linked, proof-bearing child with a 10,000 bps share as a control on a route that enforces its budget. |

The public signer also accepts caller-supplied bodies. Treat persisted and external tokens as inputs independent of current producers. `chio-core-types/src/capability/token.rs:142–143,185–186` omits absent and empty lists from both wire and signing bodies. Exercise both representations before and after round trip. The new check must treat them identically. Preserve independent route restrictions and explicitly review stricter presence checks at `recovery_actor.rs:106`, hosted-edge `auth.rs:402` and webhook `3e9c78b0d9` (`restrictions_test.go:93`). No implicit widening.

**Required regression evidence**

- Check direct and delegated leaves, authenticated roots and signed ancestors. Trace `capability_verify.rs:510–544` and `capability_verify/lineage.rs:49–55`. Exercise mismatched top-level and link restrictions and a valid link-only control. Cover cached and resumed decisions before any charge, reservation, child attachment or tool execution.
- `chio-process/src/store/children.rs:82–102` can return stored work before the issuance callback at line 126. Prove upstream refusal on replay as well as fresh submission. A signer-only check cannot cover this path. Verify unchanged persisted state and no newly granted authority.
- In `chio-kernel/src/kernel/tests/durable_admission/recovery_actor.rs:248–291`, retain `verified_then_denied` for the proof-only empty case. Assert typed pre-admission refusal separately for `cap-recovery-narrowed` (nonempty RemoveOperation) and `cap-recovery-shared` (root share, already refused by Q3(ii) at `capability_verify.rs:240–247`). Keep the recovery-specific denial for all three.
- Preserve integrity-only coverage in `chio-core-types/src/capability/tests.rs:307–350`, the `chio.capability.v1/captured-2.json` shape example and the signed `scope-attenuations` ShortenExpiry vector. Distinguish diagnostic checks from authorization. Require an isolated nonempty-list refusal with an otherwise valid proof, trusted root and no confounding budget rejection.

Hold landing for reviewed implementation and exact runtime receipts on the integrated stack. The inventory covers the pinned sources and fixtures. Recheck producer changes on rebase.

## 3. Tests (each kind gets one negative test at each point that refuses or enforces it)

- kernel-core, through browser, mobile and C ABI: `grant_with_dpop_required_is_denied_by_stateless_evaluate`, `grant_with_max_invocations_is_denied_by_stateless_evaluate`, `grant_with_max_cost_per_invocation_is_denied_...`, `grant_with_max_total_cost_is_denied_...`, `budget_share_under_noop_registry_is_denied`.
- webhook: one test per refused member (`webhook_refuses_token_with_<member>`, 12 tests), plus `webhook_refuses_unknown_grant_member` and `webhook_refuses_unknown_caveat_kind`.
- HTTP authority: `presented_token_with_aggregate_budget_is_refused_on_the_proxy_route`, `presented_token_with_grant_max_invocations_is_refused_on_the_proxy_route`, `delegated_token_with_a_bad_link_signature_is_refused`, `delegated_token_whose_final_delegatee_is_not_the_subject_is_refused`.
- validate route: `validate_never_returns_a_bare_valid_boolean`, `validate_lists_every_restriction_not_evaluated`.
- SDK checkers (Go, Python, TS): `checker_reports_restrictions_not_evaluated`, `checker_refuses_root_anchor`, `checker_refuses_chain_whose_final_delegatee_is_not_the_subject`.
- One cross-implementation vector file: a token per restriction kind. Every enforcement point's test suite loads it and asserts enforce-or-refuse. Each new restriction kind added later must add a vector, or the vector test fails on an unlisted member of the token schema.

## 4. Commits

1. Rust: kernel-core (row 1), http-core (row 3), api-protect validate (row 4), and the vector file.
2. Go: the webhook (row 2) and the Go checker (row 5).
3. Python and TS checkers (row 5).

## 5. Interaction with the cutover

w3c (adapters) builds on row 1: the stateful-restriction deny stays in kernel-core. w2c and the wave 7 SDK cards carry the vector file forward under ML-DSA. The webhook moves to ML-DSA in wave 7 with these refusals intact.

## Review bar

Each item of the cards/README review bar applies. In particular:
- No restriction member is silently ignored anywhere.
- An unknown kind means deny.
- No result reads as authorization when it is not.
- The PR body uses hardening language only (public repository).

## Split (chio-lead, 2026-12-12): three PRs, worst first, all at a8ab priority

This replaces section 4.

**a8ae-1, URGENT. HTTP authority and the validate route (rows 3 and 4). WS4.**
- **Delegation links.** The HTTP authority (proxy, `/chio/evaluate`, chio-tower) refuses every nonempty chain before grant matching per Q5. The diagnostic `/v1/capabilities/validate` checks each link signature, each delegator against the previous delegatee, final delegatee against the subject and chain binding through kernel-core (`capability_verify.rs:646-716`).
- **Limits.** The HTTP authority refuses aggregate budgets and grant `max_*` per R1. Run the mediated `/v1/evaluate` budget checks separately. Its reserve/settle path is outside this change (`chio-api-protect/src/proxy/mediated.rs:82-83`).
- **`/v1/capabilities/validate`.** It checks every restriction it can and lists the rest as `not_evaluated`. Use the Q1 typed report for every outcome. It never returns a bare `valid: true`.
- **The cross-implementation restriction vector file lands here,** with its runner. A gate checks that every restriction kind in the kernel's enum has vectors, so a new kind cannot be added without them.
- **Tests:**
  - `forged_link_signed_by_a_non_delegator_and_appended_to_a_genuine_token_is_refused` at each HTTP entry point;
  - `delegated_token_whose_final_delegatee_is_not_the_subject_is_refused`;
  - `presented_token_aggregate_budget_is_charged_or_refused`;
  - `presented_grant_max_invocations_is_charged_or_refused`;
  - `validate_never_returns_a_bare_valid_boolean`.

**a8ae-2. Portable kernel-core evaluate (row 1). WS4.** Minimal, and it lands on main now. A matched grant with `dpop_required` or any `max_*` is enforced, or denied by the stateless evaluate, with mobile's gate moved into kernel-core and the duplicate deleted. A non-zero `budget_share_bps` under `NoopBudgetRegistry` is denied. It adds the kernel-core implementation to the vector runner. w3c later builds DPoP possession on top of it.

**a8ae-3. The k8s webhook and the SDK checkers (rows 2 and 5). WS5.** The webhook enforces each restriction kind it can, refuses the rest, and treats an unknown kind as deny. The SDK checkers add the final-delegatee check and report `restrictions_not_evaluated`. Each adds its implementation to the vector runner.

**Step 1 for all three:** read `chio-kernel/src` for the same members, and report any the full kernel ignores. That goes to the steward as a further card.

## Steward rulings on the Step 1 matrix (2026-12-12)
- **Q1, the validate response shape.** APPROVED: always 200, `{capability_id, expires_at, outcome: "rejected"|"checks_passed", reason?, checked, not_evaluated, authorizes: "not-evaluated"}`. The Python `validate_capability` returns a typed result. Test: `validate_never_reports_authorization`.
- **Q4, deferred restriction kinds on HA.** APPROVED, and in a8ae-1's scope. A matched grant that carries a deferred kind is refused with `restriction_not_enforced_on_this_route`: GovernedIntentRequired, RequireApprovalAbove, RequireCumulativeApprovalAbove, SellerExact, MinimumRuntimeAssurance, MinimumAutonomyTier, OutputDigestSha256, or a RequireFinding*. With no tool named, any grant that carries a stateful or deferred kind is refused. Test: `deferred_restriction_on_the_proxy_route_is_refused`.
- **Q5, delegation chains on HA.** HA refuses every non-empty `delegation_chain` with `delegated_capability_not_supported_on_this_route`, unless HA's embedded kernel has a budget registry that enforces the sibling sum. a8ae-1's "charge through the embedded kernel" applies only if it does, and Step 1 says which. Verify-and-accept without the sibling sum is refused, because a share with no `budget_share_bps` claims the whole parent. The forged-link test still runs: the refusal must happen before any grant matching.
- **Q6, vectors.** APPROVED: `restrictions-v1.json` in MANIFEST, generated by a single-file script with a deterministic seed. The Ed25519 signatures are fine on main; the cutover regenerates them.
- **Q2, root_anchor.** (a) now: WH and the SDKs refuse it. The schema member is deleted in the freeze (tranche 1 shared step, VERSION 2.0.0), not in a8ae.
- **Q3 (a8ae-2).** (i) APPROVED: a required `BudgetRegistry::enforces_sibling_sum()`. Under Noop, KC denies a non-zero share. (ii) `budget_share_bps` on a token with an empty `delegation_chain` is denied as unenforceable, in KC AND in the full kernel. That is one check in a shared validator, added to a8ae-2's scope. Test: `budget_share_on_a_root_token_is_refused`.
- **Mobile's post-verdict gate** moves into kernel-core `finish_verified_evaluation` in a8ae-2. APPROVED.

## Steward rulings, round 2 (2026-12-12)
- **R1. ACCEPTED.** The HTTP authority route evaluates a self-minted capability and has no reserve or settle step, so aggregate budget and `max_*` restrictions are refused there with `restriction_not_enforced_on_this_route`, and the reason names `/v1/evaluate`. Charging them on that route is not in scope.
- **R2.**
  - `budget_share_bps` on an empty chain is denied in KC and the full kernel (Q3 ii, a8ae-2).
  - `max_*` defaulting to `InMemoryBudgetStore` is an a8ae-2 item: the kernel builder has no default budget store, and a kernel holding grants with `max_*` refuses to build without an explicit store. Test: `kernel_without_a_budget_store_refuses_max_restricted_grants`. An in-memory store stays available for tests and single-process use, by explicit choice only.
- **D1:** accepted (as Q4).
- **D2:** ACCEPTED. `verify_delegation_chain_shape` becomes `pub`, and api-protect depends directly on chio-kernel-core for validation. The HTTP authority rejects delegated input before validation. The local implementation at `adedc17ad6` adds only the api-protect dependency. Record the lock delta and verify the regenerated lock on the lane.
- **D3:** accepted (as Q1).
- **D4:** ACCEPTED. The closed `CapabilityRestriction` enum is destructured exhaustively with no `..`, and comes with the vector file, the coverage gate and the Python generator.
