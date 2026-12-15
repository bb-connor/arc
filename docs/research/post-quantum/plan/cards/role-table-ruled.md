# Role table and registry reconciliation

## Effective decisions for ARC #2054

The approved enum has **40 roles**. The channel checkpoint at `c18fb537ed` has **39 roles**. The recovery checkpoint at `9897f9d648` has **36 roles**. The local implementation snapshot at `4a714068aa` has **33**. Use the snapshot as the baseline and apply the deltas here and the later per-wave decisions before freezing. The numbered sections below preserve the first investigation of 206 unassigned ids and its decision history. Their earlier totals, DELETE entries, OPEN rows and role proposals do not override this reconciliation or the later rulings.

### Baseline checked from source

| Source | Roles in `AuthorityRole::ALL` | Single-role ids | Any-role custody ids | Unassigned | Pending deletion | Unsigned bodies | Total wrapper catalog |
|---|---:|---:|---:|---:|---:|---:|---:|
| `274aff99bd` | 33 | 296 | 2 | 0 | 144 | 6 | 448 |
| `4a714068aa` | 33 | 286 | 2 | 0 | 121 | 39 | 448 |

The 286 rows use 31 roles. `ExemptJws` and `ExemptDsse` are separate external-format roles without native wrapper rows. The two custody statements are restricted to the signing key's own custody and exclude the exempt roles. The four decision ids listed at the end of this file moved from TrustServiceAttestation to Capability (29 to 25 and 17 to 21 respectively). Ten Subject rows became unsigned (141 to 131). Together with 23 formerly pending deletions they add 33 to the original six unsigned bodies. Keep all 39 live for the w9 check and refuse them at every signing entry point. See [deletion inventory](../deleted-id-reachability.md) for exact membership and separate downstream deletion decisions.

Static check at both pins, without executing Rust: resolve `src/signed_artifact/schema_specs/{core_artifacts,ecosystem_artifacts,pq_cutover}.rs` in `crates/core/chio-core-types` and compare the 448 distinct ids with the disjoint union of `SCHEMA_ROLES`, `ANY_ROLE_SCHEMAS`, `IDS_WITHOUT_ROLE`, `IDS_DELETED_PENDING_REMOVAL` and `UNSIGNED_BODY_SCHEMAS`. The sets match. Within each snapshot, unsigned ids equal exactly the `kind=unsigned-body` rows of `spec/schemas/registry.json`. The JSON catalog is broader (706 entries). The seven wrapper ids absent there equal `PENDING_BODY_FREEZE_IDS` in `tests/support/pending_body_freeze.rs`. This comparison records draft state. Require the worker's compiled `role_rows_and_lists_partition_the_registry` and registry parity tests on the integrated ref.

### Approved changes beyond the baseline

CR-2 replaces the one shared `Recovery` role with three roles, yielding 35. CR-7 adds `AuthorityRecovery` for the offline kernel root, yielding 36 (34 wrapper roles and two exempt). Remove the shared variant and wire name. Keep the other 32 baseline variants. The 20 existing rows move exactly once each. The final row below is new.

| Schema | Role | Wire name |
|---|---|---|
| `chio.recovery-setup-probe.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery-setup-report.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.grant.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-archive-manifest.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-artifact-certificate.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-authority-coverage.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-confined-disclosure.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-confined-endorsement.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-explanation-report.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-explanation-view.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-policy-deployment-change.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.recovery.signed-provider-finality.v1` | `FlowRecovery` | `flow_recovery` |
| `chio.key-log.event.v1` | `KeyLogRecovery` | `key_log_recovery` |
| `chio.recovery.signed-scoped-endorsement.v1` | `SemanticRootRecovery` | `semantic_root_recovery` |
| `chio.recovery.signed-semantic-annotation.v1` | `SemanticRootRecovery` | `semantic_root_recovery` |
| `chio.recovery.signed-semantic-audience.v1` | `SemanticRootRecovery` | `semantic_root_recovery` |
| `chio.recovery.signed-semantic-deployment.v1` | `SemanticRootRecovery` | `semantic_root_recovery` |
| `chio.recovery.signed-semantic-package.v1` | `SemanticRootRecovery` | `semantic_root_recovery` |
| `chio.recovery.signed-semantic-prerequisite.v1` | `SemanticRootRecovery` | `semantic_root_recovery` |
| `chio.recovery.signed-semantic-transformation.v1` | `SemanticRootRecovery` | `semantic_root_recovery` |
| `chio.authority-recovery.v1` | `AuthorityRecovery` | `authority_recovery` |

- **CR-2.** `SemanticRootRecovery` (7) retains the semantic operator, publisher and annotation trust constraints. `FlowRecovery` (12) covers the flow and recovery artifacts. `KeyLogRecovery` (1) is confined to the recovery signatures on the key-log event. Bootstrap, old-key and new-key custody signatures still use the key-authorization schema under the applicable key role. A role match never substitutes for the holder's scope, pinned root, quorum or purpose checks.
- **CR-7.** Only `AuthorityRecovery` signs a kernel `Recover` transition under `chio.authority-recovery.v1`. Resolve against the pinned offline authority recovery root. Reject `Recover` under `chio.authority-lifecycle.v1` even with a valid Capability signature. Refuse fallback to a lifecycle key or to a key drawn from any other recovery set.
- **CR-1.** Before w3d-2, T2-7 registers `chio.holder-key-binding.v1` under Subject. The verified native holder binds its separate `ExemptJws` public key. Both issuance and verification must validate holder identity and the binding against `cnf.jwk`. Reject a substituted holder or key, a shared key and use of either signing role in the other's format. No new role is created.
- **Count test.** Applied alone to the pin, CR-2 changes no row count, CR-7 adds one and CR-1 adds one. That projection has 288 single-role ids (Subject 132), 450 total. Recompute the actual totals on each integration, including other new ids and deletions. Neither projection is an end-state schema count.
- **Refusal matrix.** Give each recovery role a distinct resolver set and signer. Check every mapped id with its own role as a positive control. For each of the four recovery roles and Capability, require all 20 ordered cross-role combinations to refuse both signing and verification on representative native ids, including valid signatures presented under the wrong role. Reject an aliased key in two recovery sets, a missing root, a removed `recovery` wire value and an unknown role. Include `capability_key_cannot_sign_authority_recovery` and `lifecycle_schema_refuses_recover_transition`. Require exactly 36 distinct names and wire values and no empty wrapper role.

### B3 channel layer after recovery (lead 23:29 ET)

Preserve the 36-role checkpoint. Apply this as one separate worker change. The three new wire names are `channel_funding`, `channel_reservation` and `channel_release_publisher`. No role alias or fallback. Use distinct pinned holders and resolver sets. Recheck the exact table after generation.

| Channel schema | Role or kind |
|---|---|
| `chio.channel.funding-evidence.v1` | `ChannelFunding` |
| `chio.channel.funding-acknowledgement.v1` | `ChannelFunding` |
| `chio.channel.reservation-authority.v1` | `ChannelReservation` |
| `chio.channel.release-authorization.v1` | `ChannelReleasePublisher` |
| `chio.channel.reservation-payer.v1` | `Subject` |
| `chio.channel.open-intent.v1` | `Subject` |
| `chio.channel.open.v1` | `Subject` |
| `chio.channel.state.v1` | `Subject` |
| `chio.channel.close.v1` | `Subject` |
| `chio.channel.dispute.v1` | `Subject` |
| `chio.channel.terminal-outcome-commitment.v1` | `Receipt` |
| `chio.channel.reservation.v1` | `unsigned-body` |

Both reservation wrappers cover identical canonical unsigned body bytes with ordered signer bindings. Require both signatures, distinct keys and parties, independent slot verification, exact replay context and correct payer. Reject a missing half, swapped domain, substituted payer, cross-role signing or inconsistent body. The terminal signer must be the frozen Receipt authority used by the corresponding receipt. Reuse no other kernel key.

**Count deltas.** The recovery checkpoint has 287 single-role rows, 2 custody rows, 121 pending and 39 unsigned, total 449. Move one reservation id to unsigned and add two signed ids. The isolated B3 result has 288 single-role rows, 2 custody, 121 pending and 40 unsigned, total 451. The independent D2 vendor and CR-1 holder additions each add one Subject row. The ten w2e changes below are additional moves, never new ids. Count only applied changes at each ref.

**Other transitions.** D2 requires `chio.workflow.vendor-attestation.v1` under Subject and full proof of replacement before deleting the prior receipt path. The historical OperatorConfig assignments for `chio.runtime.pheromone-policy.v1`, `chio.runtime.peer-weights.v1` and `chio.pheromone.query-report.v1` leave with the pheromone cut. Keep destructive admission refused pending its replacement gate.

### B2 economic anchor layer (lead 23:43 ET)

Preserve both validated static checkpoints. Add only `EconomicAnchor` (wire `economic_anchor`) after B3. Move exactly these existing ids out of the pending deletion set:

| Economic schema | Role |
|---|---|
| `chio.economy.anchor-view.v1` | `EconomicAnchor` |
| `chio.economy.state-batch.v1` | `EconomicAnchor` |
| `chio.economy.effect-dispatch-commit.v1` | `EconomicAnchor` |

The isolated result has 291 single-role ids, 2 custody, 118 pending, 40 unsigned and 451 total. No new metadata exception. Verify the independently configured anchor, namespace, key and epoch for each artifact. Each id has its own signature domain. Follow [the economic review](w3e-economic-review.md) for checkpoint identity, nested evidence and compare-and-swap replay tests. The historical D2 cuts below are superseded for all three.

### w2e-4 surviving bodies

The Web3 settlement proof bundle and the nine autonomy bodies listed in w2e-4 retain their validators. Move all ten from pending deletion to unsigned-body in that implementation change. Against the baseline alone this gives 49 unsigned and 111 pending, preserving 448 total. Require refusal at all signing entry points and test the retained validators. This is an additional planned delta, not a count observed at `4a714068aa`.

## Historical evidence for the 206 unassigned ids and `chio.sd.presentation.v1`


- **Date:** 2026-12-12. **Author:** fresh card author for the plan steward (chio-research).
- **Ref read:** arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073`, read with `git show` and `git grep` in named folders. Nothing was built, run or checked out.
- **Sources:** `role-table-part1.md` and `role-table-part2.md` (per-id evidence), `role-table-rediff.md` (D1 to D6), `role-table-registry-dump.txt`, `w1b-keyset-roles-seal.md` sections 3.4 and 11, and the lead rulings of 2026-12-12 (D1 to D6, B1, B2, part 1 Q2, the evidence follow-ups).
- **New reads for this card** are tagged [R2]. Every other line is the part 1 or part 2 author's [V] read, re-used.
- **Classes.** DELETE (with the rule that deletes it), a role name, or OPEN. OPEN means the id is in `role-table-questions.md` with a recommendation. No row is conditional.
- **Column 5** names the signer or verifier branch the worker removes. For a kept id it names a signing path that must stop (D5), or is empty.

**Path abbreviations.**
- `SB` = `crates/security/chio-secret-broker/src`
- `NB` = `crates/products/chio-cli/src/cli/process_host/native_broker`
- `TC` = `crates/platform/chio-control-plane/src/trust_control`
- `LM` = `crates/platform/chio-store-sqlite/src/receipt_store`
- `MK` = `crates/economy/chio-market/src`
- `AR` = `crates/platform/chio-control-plane/src/security/active_response_authority`
- `CR` = `crates/trust/chio-credentials/src`
- `SD` = `crates/trust/chio-selective-disclosure/src`
- `DL` = `crates/trust/chio-disclosure-lineage/src`
- `PF` = `crates/products/chio-cli/src/cli/dispatch/proof` (`PF/fixture*.rs` are fixture generators)
- `EG` = `crates/platform/chio-transaction-passport/src/evidence_graph.rs`
- `ART` = `crates/platform/chio-transaction-passport/src/runtime_security/artifacts.rs`
- `ATT` = `crates/platform/chio-transaction-passport/src/runtime_security/artifacts/attestations.rs`
- `CA` = `crates/core/chio-core-types/src/economic_continuity/anchor.rs`
- `PH` = `crates/trust/chio-pheromone/src`
- `PR` = `crates/trust/chio-pheromone-relay/src`

## 1. Ruled table

| id | initial class | holder or reason | evidence (origin/main) | for DELETE: branch to remove (or signing path to stop) |
|---|---|---|---|---|
| `chio.active-response-policy-authority-request.v1` | DELETE (D2) | No production signer: `ProductionActiveResponseAuthorityClient::new` is called only in tests; the orchestration takes the planner as an injected `dyn` [R2] | sign `AR/client.rs:195-207`; only constructor `crates/security/chio-active-response-authority/src/runtime.rs:654` (tests from :328); planner field `crates/platform/chio-control-plane/src/security/orchestration.rs:89` [R2] | verifier `AR/validation.rs:71` (daemon request check); signer `AR/client.rs:195-207` |
| `chio.active-response-policy-authority-response.v1` | DELETE (D1, flow whole) | Signed by the daemon only in reply to the request above; its only verifier is the client, which no production code builds. Part 1 had ActiveResponse | sign `AR/protocol.rs:295-306`; verify `AR/client.rs:234-252` | signer `AR/protocol.rs:295-306`; verifier `AR/client.rs:234-252` |
| `chio.ag-ui-receipt.v1` | DELETE (D1) | Library only: the crate has no binary and no dependent [R2] | sign `crates/protocol/chio-ag-ui-proxy/src/proxy/core.rs:322`; verify `.../src/receipt.rs:152`; only reference is workspace `Cargo.toml:58` [R2] | signer `proxy/core.rs:322`; verifier `receipt.rs:152` |
| `chio.agent-web-proof-envelope.v1` | DELETE (D2) | Verified in production, signed only by a fixture; no named outside signer | sign `PF/fixture_agent_web.rs:410`; verify `crates/platform/chio-agent-web-interop/src/artifacts.rs:280-290` via `PF.rs:1018` (`crates/products/chio-cli/src/cli/dispatch/proof.rs:1018`) | verifier `chio-agent-web-interop/src/artifacts.rs:280-290` and `trusted_envelope_sidecar_keys` (`interop.rs:446-481`) |
| `chio.agent-web.external-projection-manifest.v1` | DELETE (unsigned) | Body tag, no wrapper signature | `chio-agent-web-interop/src/interop.rs:722-728` | registry row only |
| `chio.agent-web.interop-verifier-report.v1` | DELETE (unsigned) | Report built with no signature field | `chio-agent-web-interop/src/interop.rs:879-889` | registry row only |
| `chio.anchor_batch.v1` | DELETE (D1) | `build_anchor_batch` called only in tests | `crates/economy/chio-anchor/src/batch.rs:72` sign, `:81` verify | `AnchorBatch::sign` `batch.rs:72`; `verify_integrity_embedded_key` `batch.rs:81` |
| `chio.anchor-inclusion-proof.v1` | DELETE (unsigned) | Unsigned container | `chio-anchor/src/lib.rs:207-215` | registry row only |
| `chio.anchor-proof-bundle.v1` | DELETE (unsigned in production) | Only the fixture signs; production checks the schema only | `PF/fixture.rs:2785-2822`; `chio-anchor/src/bundle.rs:73` | registry row; fixture signer |
| `chio.attest.selective-disclosure-proof.v1` | DELETE (not a wrapper) | BBS proof; BBS is deleted by ruling (`ASSUMPTIONS.md:59`) | `SD/lib.rs:1190-1200, 1226` | registry row |
| `chio.autonomous-comparison-report.v1` | DELETE (no signer) | Type alias only | `crates/economy/chio-autonomy/src/model.rs:498` | registry row and alias |
| `chio.autonomous-drift-report.v1` | DELETE (no signer) | Type alias only | `chio-autonomy/src/model.rs:530` | registry row and alias |
| `chio.autonomous-execution-decision.v1` | DELETE (no signer) | Type alias only | `chio-autonomy/src/model.rs:452` | registry row and alias |
| `chio.autonomous-pricing-authority-envelope.v1` | DELETE (no signer) | Type alias only | `chio-autonomy/src/model.rs:284` | registry row and alias |
| `chio.autonomous-pricing-decision.v1` | DELETE (no signer) | Type alias only | `chio-autonomy/src/model.rs:321` | registry row and alias |
| `chio.autonomous-pricing-input.v1` | DELETE (no signer) | Type alias only | `chio-autonomy/src/model.rs:251` | registry row and alias |
| `chio.autonomous-rollback-plan.v1` | DELETE (no signer) | Type alias only | `chio-autonomy/src/model.rs:470` | registry row and alias |
| `chio.bbs-projection.manifest.v1` | DELETE (not a wrapper) | BBS; deleted by ruling | `SD/lib.rs:986-1000, 612` | registry row |
| `chio.behavioral-feed.v1` | Capability (D4) | Trust-service authority key | `TC/reports.rs:118`; key `TC/underwriting_and_support/policy_support.rs:655-683` | |
| `chio.broker-admin-control-receipt.v1` | SecretBroker | Broker daemon sealed identity key | `SB/provision.rs:219` via `SB/daemon.rs:462`; key `SB/daemon_runtime.rs:585-593, 713` | |
| `chio.broker-admin-mutation-receipt.v1` | SecretBroker | Broker daemon sealed identity key | `SB/provision.rs:100` via `SB/daemon.rs:547` | |
| `chio.broker-audit-comparison.v1` | SecretBroker | Broker daemon sealed identity key | `SB/audit.rs:791` via `SB/service/authorization.rs:322-345` | |
| `chio.broker-audit-runner-authorization.v1` | AuditRunner | External audit runner key, pinned as `trusted_audit_runner`, required independent of every broker and operator key | verify `SB/audit.rs:439-457` via `SB/daemon_runtime.rs:927-939`; independence `SB/daemon_runtime.rs:293-300` [R2 re-read] | |
| `chio.broker-authority-request.v1` | SecretBroker | Broker daemon sealed identity key | `SB/authority_ipc.rs:668` via `:303`; key `SB/daemon_runtime.rs:644-652` | |
| `chio.broker-authority-response.v1` | Dispatch | Host broker authority seed `native_broker.authority_seed_file`, pinned as `authority_public_key`. It is not the capability seed (part 1 Q2 settled, section 6) | sign `SB/authority_ipc.rs:757` via `:598`; signer bound `NB/authority.rs:92-98`, `NB/config.rs:11-12, 228-229` [R2] | |
| `chio.broker-capability.v1` | Capability | Per-route broker capability issuer seed (`issuer_seed_file`) | sign `SB/capability.rs:18` via `NB/preparation.rs:206-245` (key `:82-83`); verify `SB/kernel_admission.rs:156` | |
| `chio.broker-execution-failure-receipt.v1` | SecretBroker | Broker daemon sealed identity key | `SB/receipt.rs:382` via `SB/service/failure.rs:708-725` | |
| `chio.broker-execution-receipt.v1` | SecretBroker | Broker daemon sealed identity key | `SB/receipt.rs:313` via `SB/service/custody/execution.rs:693` | |
| `chio.broker-privileged-audit-challenge.v1` | SecretBroker | Broker daemon sealed identity key | `SB/privileged_audit.rs:313` via `:834-844`; key `SB/daemon_runtime.rs:737-755` | |
| `chio.broker-register-attempt-authorization.v1` | Dispatch | Same host broker authority seed as the authority response | sign `SB/registration.rs:179` via `SB/ipc_client.rs:140`; signer `crates/products/chio-cli/src/cli/process_host/native_broker.rs:220, 248` (`config.authority_signer()`) [R2]; verify `SB/daemon.rs:609` | |
| `chio.broker-request-proof.v1` | Subject | Caller's own subject key, equal to `capability.body.proof.caller_public_key` | `SB/proof.rs:47-51, 68`; verify `SB/kernel_admission.rs:165` | |
| `chio.call_chain_continuation.v1` | DELETE (D1) | Sign and verify called only in tests | `crates/core/chio-core-types/src/capability/governance.rs:474-485, 511-525` | `CallChainContinuationToken::sign` and its verifier |
| `chio.capability.proof.v1` | DELETE (D2) | No producer: `chio proof assemble` reads external artifact files and only maps the schema to a role (`PF/assemble.rs:308-336`); only fixtures write it [R2]. Fold target of the first-run alias below | verify `EG:714-721` (node check), schema list `EG:1149-1152` [R2] | `verify_signed_role_artifact(.., Capability, ..)` `EG:714-721`; `CAPABILITY_ROLE_SCHEMAS` `EG:1149-1152` |
| `chio.capital-pool-optimization.v1` | DELETE (no signer) | Type alias only | `chio-autonomy/src/model.rs:378` | registry row and alias |
| `chio.capital-pool-simulation-report.v1` | DELETE (no signer) | Type alias only | `chio-autonomy/src/model.rs:406` | registry row and alias |
| `chio.comptroller.surface-report.v1` | DELETE (D1) | Signer called only by a test; the live handler returns the report unsigned | `TC/reports.rs:292-293` (test caller `:1023`); `TC/receipt_handlers.rs:561` | signer `TC/reports.rs:292-293` |
| `chio.cross-issuer-migration.v1` | DELETE (D1) | No caller | `CR/cross_issuer.rs:147, 151-170, 213` | signer `:147`; verifier `:151-170` |
| `chio.crypto.verification-context.v1` | DELETE (unsigned) | Policy body | `SD/crypto_context/policy.rs:19` | registry row only |
| `chio.declassification-grant.v1` | DELETE (D2) | Signed only in tests; verified against `trusted_authorities`; no named outside signer. Part 1 had GovernanceAuthority | sign `crates/core/chio-core-types/src/declassification.rs:32-50`; verify `crates/security/chio-flow/src/declassification.rs:305-311` via `engine.rs:714` and `crates/platform/chio-control-plane/src/security/adapters/flow_policy.rs:96` | verifier `chio-flow/src/declassification.rs:305-311` and the grant path in `flow_policy.rs:96` |
| `chio.disclosure.capsule.v1` | DELETE (unsigned) | Schema check only | `DL/verifier.rs:252` | registry row only |
| `chio.disclosure.crypto-context-report.v1` | DELETE (D2) | Only the fixture signs | sign `DL/verifier.rs:162-170` (callers `PF/fixture.rs:1239, 3535`); verify `DL/verifier.rs:513` via `crates/products/chio-proof-room/src/crypto_context.rs:46` | verifier `DL/verifier.rs:513` and `chio-proof-room/src/crypto_context.rs:46`; signer `DL/verifier.rs:162-170` |
| `chio.disclosure.leakage-ledger.v1` | DELETE (unsigned) | | `DL/verifier.rs:747` | registry row only |
| `chio.disclosure.lineage-verifier-report.v1` | DELETE (unsigned) | | `DL/verifier.rs:236` | registry row only |
| `chio.disclosure.verifier-privacy-profile.v1` | DELETE (unsigned) | | `DL/verifier.rs:881` | registry row only |
| `chio.economy.anchor-view.v1` | DELETE (D2) | Every `seal` call is in a test or `chio-credit/tests` [R2]; pinned anchor signer has no production holder | sign `CA:249-256`; verify `CA:275, 477` via `crates/economy/chio-settle/src/channel/replay.rs:873` | verifier `CA:275, 477`; `replay.rs:873` |
| `chio.economy.effect-dispatch-commit.v1` | DELETE (D2) | Signed only in a test | sign `CA:1021-1055`; verify `CA:1095-1108` | verifier `CA:1095-1108`; signer `CA:1021-1055` |
| `chio.economy.state-batch.v1` | DELETE (D2) | Signed only in tests | sign `crates/core/chio-core-types/src/economic_continuity.rs:909-916`; verify `CA:625` via `chio-settle/src/channel/replay.rs:503` | verifier `CA:625`; `replay.rs:503` |
| `chio.econsim.qualification-matrix.v1` | OPEN (rec DELETE) | CI conformance binary signs it with a seed file; nothing verifies it | `crates/tooling/chio-conformance/src/bin/chio_econsim_runner.rs:18, 149-178` | see questions |
| `chio.enterprise.approval-case.v1` | DELETE (D2) | Signed only by the fixture; no named outside signer. Part 1 had Subject | sign `PF/fixture.rs:5167`; verify `crates/platform/chio-enterprise-export/src/artifacts.rs:556-580` via `proof.rs:1042-1051` | verifier `artifacts.rs:556-580` and `trusted_approval_signer_keys`; `proof.rs:1042-1051` |
| `chio.enterprise.control-evidence-map.v1` | DELETE (unsigned) | | `chio-enterprise-export/src/lib.rs:138` | registry row only |
| `chio.enterprise.data-governance-report.v1` | DELETE (unsigned) | | `chio-enterprise-export/src/lib.rs:121` | registry row only |
| `chio.enterprise.evidence-export-bundle.v1` | DELETE (ruled, w1b 3.4) | Refused with no row by earlier ruling | `chio-enterprise-export/src/lib.rs:126` | registry row only |
| `chio.enterprise.telemetry-projection.v1` | DELETE (unsigned) | | `chio-enterprise-export/src/lib.rs:131` | registry row only |
| `chio.federated-delegation-policy.v1` | FederationIdentity (CR-9) | Already ruled, w1b section 11 | `TC/passport_handlers.rs:1591-1599` (w1b read) | |
| `chio.federation-activation-exchange.v1` | DELETE (ruled, w1b 3.4) | Federation export, no signer | `crates/trust/chio-federation/src/tests.rs` only | types, registry entry, spec |
| `chio.federation-qualification-matrix.v1` | DELETE (ruled, w1b 3.4) | As above | as above | as above |
| `chio.federation-quorum-report.v1` | DELETE (ruled, w1b 3.4) | As above | as above | as above |
| `chio.federation-reputation-clearing.v1` | DELETE (ruled, w1b 3.4) | As above | as above | as above |
| `chio.financial-agent-passport-presentation-challenge.v1` | DELETE (D1, flow whole) | No caller; the response has no production producer either (section 5) | sign `CR/financial/agent_passport.rs:325`; verify `:622-625`; response `:507`, `:551`, no callers [R2] | signer `:302-329`; verifier `:622-625` |
| `chio.financial-agent-passport.source-manifest.v1` | DELETE (D1) | No caller | `CR/financial/agent_passport.rs:7, 95, 196-202` | signer `:95`; verifier `:196-202` |
| `chio.financial.cross-issuer-entry-activation-decision.v1` | DELETE (D1) | No caller | `CR/financial/authority/trust/artifacts.rs:47`; `CR/financial/authority/evaluation.rs:211` | both |
| `chio.financial.cross-issuer-migration.v1` | DELETE (D1) | No caller | `trust/artifacts.rs:135, 161` | both |
| `chio.financial.cross-issuer-trust-pack.v1` | DELETE (D1) | No caller | `trust/artifacts.rs:79, 98` | both |
| `chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1` | DELETE (D1) | No caller | `CR/financial/authority/lifecycle.rs:404, 438` | both |
| `chio.financial.cross-issuer.lifecycle-checkpoint.v1` | DELETE (D1) | No caller | `lifecycle.rs:309, 438` | both |
| `chio.financial.cross-issuer.lifecycle-generation-pin.v1` | DELETE (D1) | No caller | `lifecycle.rs:375, 438` | both |
| `chio.financial.cross-issuer.lifecycle-result.v1` | DELETE (D1) | No caller | `lifecycle.rs:309-353, 438, 703` | both |
| `chio.finding-pool.store-identity-proof.v1` | DELETE (D1) | `open_qualified` has no caller | `crates/platform/chio-store-sqlite/src/finding_pool_ledger/qualification.rs:546-549` | `derive_ledger_store_binding` sign and round trip |
| `chio.finding-status-operator-authorization.v1` | DELETE (D2) | Production builds the authorization unsigned from config pins; only the proof verifier checks a signed envelope. Part 1 had GovernanceAuthority | unsigned build `TC/finding_status_verifier.rs:85-105` [R2]; verify `PF/env.rs:529-538` [R2], field `crates/platform/chio-transaction-passport/src/cognition_market.rs:119` | verifier `PF/env.rs:529-538`; envelope field `cognition_market.rs:119` |
| `chio.frost.authorization-slot-checkpoint.v1` | DELETE (WS3) | FROST removal | `crates/trust/chio-federation/src/frost/verify.rs:19` | WS3 wave |
| `chio.frost.authorization.v1` | DELETE (WS3) | FROST removal | `frost/verify.rs:18` | WS3 wave |
| `chio.frost.dkg-package.v1` | DELETE (WS3) | FROST removal (sixth id) | `crates/trust/chio-federation-authority/src/frost_ceremony.rs:13` | WS3 wave |
| `chio.frost.dkg-round2-sealed.v1` | DELETE (WS3) | FROST removal | `frost_ceremony/sealing.rs:13` | WS3 wave |
| `chio.frost.epoch-checkpoint.v1` | DELETE (WS3) | FROST removal | `frost/roster.rs:16` | WS3 wave |
| `chio.frost.roster.v1` | DELETE (WS3) | FROST removal | `frost/roster.rs:15` | WS3 wave |
| `chio.governed-upstream-call-chain-proof.v1` | DELETE (D2) | Signed only in tests; the upstream delegator runs Chio code that has no signer. Part 1 had Subject | sign `crates/core/chio-core-types/src/capability/tests.rs:949` only; verify `crates/kernel/chio-kernel/src/kernel/governed_validation.rs:1053-1083` | verifier `governed_validation.rs:1053-1083`; `GovernedUpstreamCallChainProof::sign` |
| `chio.guard.decision.v1` | DELETE (D2) | No producer (as for the capability proof) [R2] | verify `EG:730-742`; schema list `EG:1155-1158` | `verify_signed_role_artifact(.., GuardDecision, ..)` `EG:730-742`; `GUARD_DECISION_ROLE_SCHEMAS` |
| `chio.http-receipt.v1` | Receipt | Kernel receipt key of the HTTP authority | sign `crates/platform/chio-http-core/src/authority.rs:969, 995, 1135`; built by `chio-tower/src/evaluator.rs:91`, `chio-api-protect/src/evaluator.rs:111`; verify `authority.rs:1373` | |
| `chio.idp-key-snapshot.v1` | DELETE (D1) | `from_providers` has no caller | sign `crates/protocol/chio-mcp-remote/src/remote_mcp/idp_keys/source.rs:96-108`; builder `lookup.rs:43`; verify `chio-core-types/src/root_authority/idp_key_snapshot.rs:142-160` | signer and verifier |
| `chio.iroh.revocation-signer-endorsement.v1` | DELETE (D2) | Only examples sign it [R2]; the endorsing peer would run Chio code, and none exists. Part 1 had FederationIdentity | sign `crates/trust/chio-federation-transport-iroh/src/identity.rs:110-123` (caller `examples/revocation_catchup.rs:43` only) [R2]; verify `identity.rs:713-735` via `chio-cli/.../pheromone/iroh_mount.rs:354` | verifier loop over `entry.revocation_signers` `identity.rs:713-735`; signer `:110-123` |
| `chio.lineage.frontier-signature.v1` | DELETE (D1) | Signed only in tests | `crates/observability/chio-lineage/src/anchor.rs:343, 398, 601-635` | signer and verifier |
| `chio.lineage.signed-subgraph.v1` | DELETE (D2) | Only the fixture signs | sign `DL/verifier.rs:140-153` (caller `PF/fixture.rs:5410`); verify `DL/verifier.rs:459-472` via `proof.rs:1240`, `chio-proof-room/src/source_verifier.rs:528` | verifier `DL/verifier.rs:459-472` and both callers |
| `chio.market.auto-bind.v1` | Capability (D4) | Trust-service authority key | `TC/capital_and_liability/liability.rs:476, 538` | |
| `chio.market.bound-coverage.v1` | Capability (D4) | Trust-service authority key | `liability.rs:343, 526` | |
| `chio.market.claim-adjudication.v1` | Capability (D4) | Trust-service authority key | `liability.rs:629, 632` | |
| `chio.market.claim-dispute.v1` | Capability (D4) | Trust-service authority key | `liability.rs:607, 610` | |
| `chio.market.claim-package.v1` | Capability (D4) | Trust-service authority key | `liability.rs:565, 568` | |
| `chio.market.claim-payout-instruction.v1` | Capability (D4) | Trust-service authority key | `liability.rs:651, 655` | |
| `chio.market.claim-payout-receipt.v1` | Capability (D4) | Trust-service authority key | `liability.rs:673, 676` | |
| `chio.market.claim-response.v1` | Capability (D4) | Trust-service authority key | `liability.rs:586, 589` | |
| `chio.market.claim-settlement-instruction.v1` | Capability (D4) | Trust-service authority key | `liability.rs:696, 705` | |
| `chio.market.claim-settlement-receipt.v1` | Capability (D4) | Trust-service authority key | `liability.rs:723, 727` | |
| `chio.market.placement.v1` | Capability (D4) | Trust-service authority key | `liability.rs:188, 191, 499` | |
| `chio.market.pricing-authority.v1` | Capability (D4) | Trust-service authority key | `liability.rs:244, 247` | |
| `chio.market.provider.v1` | Capability (D4) | Trust-service authority key | `TC/capital_and_liability/liability/providers.rs:12-19` | |
| `chio.market.quote-request.v1` | Capability (D4) | Trust-service authority key | `liability.rs:50, 53` | |
| `chio.market.quote-response.v1` | Capability (D4) | Trust-service authority key | `liability.rs:106, 109` | |
| `chio.marketplace.accepted-bid.v1` | DELETE (D1) | `accept` has no caller | `crates/economy/chio-open-market/src/bidding.rs:536-538` | signer and self-check |
| `chio.marketplace.ask-response.v1` | DELETE (D1) | `bid` has no caller | `bidding.rs:465, 483` | both |
| `chio.marketplace.bid-request.v1` | DELETE (D1) | No signer; verifier has no caller | `bidding.rs:334-337` | verifier |
| `chio.marketplace.listing-pricing-hint.v1` | DELETE (D1) | Signed only in tests; `search` has no caller | `crates/economy/chio-listing/src/discovery.rs:315, 772` | verifier `discovery.rs:315` |
| `chio.marketplace.reservation-receipt.v1` | DELETE (D1) | No signer; verifier has no caller | `bidding.rs:269-279` | verifier |
| `chio.mcp.operator-approval.v1` | Receipt | Kernel key of the remote MCP runtime; signed at store, and verified at load under the same pinned key (`approvals/records.rs:30-56`, integrity of the runtime's own store; corrected 2026-12-12 from chio-docs) | `crates/protocol/chio-mcp-remote/src/remote_mcp/approvals.rs:144-151` | |
| `chio.mcp.session-credential-call.v1` | Receipt | Hosted MCP edge kernel key (self-attested storage row) | `chio-mcp-remote/src/remote_mcp/session_credentials.rs:166, 576-588, 617-626` | |
| `chio.mcp.session-credential.v1` | Receipt | Same kernel key | `session_credentials.rs:325-334, 379-399` | |
| `chio.obligation.status-proof.v1` | DELETE (D1) | Signer and the only verifier entry are reached only from tests | sign `crates/economy/chio-credit/src/obligation/status.rs:572-581`; verify `:737-753` via `chio-store-sqlite/src/admission_operation_store/factor_assignment.rs:649, 1116, 1805` | signer, verifier and `commit_factor_assignment` path |
| `chio.oracle-conversion-evidence.v1` | DELETE (D2; no PriceOracle role) | The production oracle bridge builds the evidence unsigned and says signing "happens downstream"; no downstream signer exists [R2]. Only the fixture signs | `crates/economy/chio-link/src/lib.rs:7, 190-191` [R2]; sign `crates/economy/chio-web3/src/anchors.rs:217-226` (callers: `chio-web3/src/tests.rs:281`, `PF/fixture.rs:2994`) [R2]; verify `crates/economy/chio-web3/src/settlement_proof.rs:110-116` [R2] | branch `settlement_proof.rs:110-116`; `anchors.rs:217-263`; `oracle_public_key`, `signature` and `trusted_oracle_keys` |
| `chio.parametric.contest.v1` | DELETE (D1) | Reached only from `chio-market` tests | `MK/parametric/claim.rs:644-657` | verifier |
| `chio.parametric.evidence-source-checkpoint.v1` | DELETE (D1) | As above | `MK/parametric/evidence.rs:608-616` | verifier |
| `chio.parametric.payout-intent.v1` | DELETE (D1) | As above | `MK/parametric/claim.rs:1144-1165` | verifier |
| `chio.parametric.policy.v1` | DELETE (D1) | As above | `MK/parametric.rs:478-489` | verifier |
| `chio.passkey-capability.v1` | DELETE (D1) | `IssuerService::with_signer` and `PasskeyCapabilityVerifier` built only in tests | `crates/trust/chio-custody-hw/src/mint.rs:38-49, 74-86`; `crates/kernel/chio-kernel/src/custody.rs:103` | signer `mint.rs:38-49`; verifier `mint.rs:74-86`, `custody.rs:103` |
| `chio.pheromone-deposit.v1` | OPEN (rec Subject) | No producer in crates, sdks or tools [R2]; D2 would delete `chio pheromone receive` | `PH/lib.rs:490-497`; `PH/validation.rs:119-166` | see questions |
| `chio.pheromone-observation-cost-statement.v1` | OPEN (rec Subject) | Never signed in the tree; on the deposit admission path | `PH/validation.rs:640-712` [R2] | see questions |
| `chio.pheromone-observation-cost-verifier-root.v1` | OPEN (rec OperatorConfig) | No production signer; verified against runtime policy issuers | `PH/validation.rs:657-672` [R2] | see questions |
| `chio.pheromone-transit-policy.v1` | OPEN (rec OperatorConfig) | Required by `chio pheromone receive`; no command signs it | `crates/trust/chio-pheromone-runtime/src/lib.rs:36-45, 305-351` [R2]; `crates/products/chio-cli/src/cli/chio/dispatch/pheromone/runtime.rs:8-31` [R2] | see questions |
| `chio.pheromone.peer-directory-bundle.v1` | OPEN (rec DirectoryIssuer) | `sign_peer_directory_bundle` has no caller; the production relay profile requires a signed bundle | `PR/directory.rs:263-281, 292-345`; CLI `.../pheromone/directory.rs:180-196` [R2] | see questions |
| `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1` | TransportAuth (follow-up applied) | Relay signing key file, the same key as relay HTTP requests | `PR/archive/package.rs:23, 175-180` via CLI `assurance/archive.rs:136-137`; key `.../pheromone/io.rs:44-62` | |
| `chio.pheromone.relay-alert-assurance-export-manifest.v1` | TransportAuth (follow-up applied) | Relay signing key file | `PR/assurance/export.rs:146-150` via CLI `assurance/package.rs:134-135` | |
| `chio.pheromone.relay-http-request.v1` | TransportAuth | Relay node key, published per kernel in the peer directory | sign `PR/http_signing.rs:138-158` via `client.rs:57`; verify `PR/http_signing.rs:51-90`, `service.rs:474, 556` | |
| `chio.policy.activation-receipt-signature.v1` | DELETE (D2) | Only the fixture re-signer signs | sign `ART:1728, 1801-1812` (caller `PF/fixture_resign.rs:273`); verify `ART:1350-1355` via `:856-862` | verifier `ART:1350-1355`; `validate_policy_activation_receipt` signature step `ART:856-862` |
| `chio.policy.activation-receipt.v1` | DELETE (body tag) | Body schema of the id above | `ART:809, 1496-1500` | registry row only |
| `chio.policy.bundle.v1` | DELETE (unsigned) | Label map only | `crates/core/chio-core-types/src/signed_artifact/schema_specs/core_artifacts.rs:514`; `PF/assemble.rs:329` | registry row only |
| `chio.portable-agent-passport.v1` | DELETE (ruled, w1b 3.4) | Refused with no row; no signer outside tests | verify `crates/kernel/chio-kernel-core/src/passport_verify.rs:207-213` | verifier `passport_verify.rs:207-213` |
| `chio.portable-negative-event.v1` | Capability (D4, reputation) | Trust-service authority key | `TC/service_runtime/reputation.rs:65-77`; verify `CR/portable_reputation.rs:672` | |
| `chio.portable-reputation-summary.v1` | Capability (D4, reputation) | Trust-service authority key | `TC/service_runtime/reputation.rs:14-54`; verify `CR/portable_reputation.rs:551` | |
| `chio.process.container-launch.v1` | Receipt | Process host kernel key; signed, never verified | `crates/products/chio-cli/src/cli/process_host/runner/container.rs:627-628`; key `runner/mod.rs:172` | |
| `chio.process.swarm-profile.v1` | OperatorConfig (D6) | Input the kernel obeys: `install` verifies it and sets the kernel's runtime admission hook and swarm admission from it (section 7) | sign `crates/products/chio-cli/src/cli/process_host/swarm.rs:263-265`; verify `:301-315`; install `:317-323, 351-359`; route check `:363-385` [R2] | signing path to change: provision signs with the kernel key `swarm.rs:263-265`, install verifies against `kernel_keypair()` `:322-323` |
| `chio.proof-room.bundle.v1` | DELETE (not a wrapper id) | Manifest tag; its DSSE PAE signature is `ExemptDsse` | `PF/collect.rs:1263-1287`; `crates/products/chio-proof-room/src/bundle_a.rs:871-876` | registry row only |
| `chio.proof-room.fixture-catalog.v1` | DELETE (unsigned) | | `chio-proof-room/src/fixture_b.rs:981-990` | registry row only |
| `chio.proof-room.fixture-root-catalog.v1` | DELETE (unsigned) | | `PF/doctor.rs:826` | registry row only |
| `chio.proof-room.receipt-evidence.v1` | DELETE (D2) | Only the fixture signs; `chio proof collect` only reads the schema [R2]. Part 2 had Receipt | sign `PF/fixture_receipt_evidence.rs:78`; verify `chio-proof-room/src/receipt_coverage.rs:168-176`, `EG:743-753`; read only `PF/collect.rs:18, 1194` [R2] | verifiers `receipt_coverage.rs:168-176` and `EG:743-753`; `RECEIPT_ROLE_SCHEMAS` `EG:1159` |
| `chio.proof-room.verifier-report.v1` | DELETE (unsigned) | | `PF/collect.rs:381` | registry row only |
| `chio.proof.docker-quickstart-evidence.v1` | DELETE (unsigned) | | `PF/doctor.rs:1568, 1597` | registry row only |
| `chio.proof.first-run.capability-proof.v1` | DELETE (folded into `chio.capability.proof.v1`, which is D2 DELETE) | Alias; no production signer | `EG:1149-1152`; `PF/assemble.rs:326` | alias entry in `CAPABILITY_ROLE_SCHEMAS` |
| `chio.proof.first-run.command-log.v1` | DELETE (unsigned) | | `PF/doctor.rs:1066` | registry row only |
| `chio.proof.first-run.guard-report.v1` | DELETE (D2) | Alias of `chio.guard.decision.v1`; no production signer | `EG:1155-1158` | alias entry in `GUARD_DECISION_ROLE_SCHEMAS` |
| `chio.proof.first-run.trust-roots.v1` | ProofBundleIssuer | Operator proof-bundle seed (`CHIO_PROOF_COLLECT_BUNDLE_SIGNER_SEED_HEX`) | sign `PF/collect.rs:1331, 1339-1353` (via `:395`); key `:1289-1310`; verify `EG:722-729` | |
| `chio.proof.release-truth.v1` | DELETE (unsigned) | | `scripts/check-chio-proof-room-release-truth.sh:52, 296` | registry row only |
| `chio.provenance-stamp.v1` | DELETE (D1) | No caller outside own tests | `crates/protocol/chio-tool-call-fabric/src/provenance.rs:93, 119-124` | both |
| `chio.public-discovery-transparency.v1` | Capability (D4, discovery) | Trust-service authority key | `TC/config_and_public.rs:1149, 1177` | |
| `chio.public-issuer-discovery.v1` | Capability (D4, discovery) | Trust-service authority key | `TC/config_and_public.rs:1051, 1065` | |
| `chio.public-settlement-verifier-report.v1` | DELETE (unsigned) | | `crates/economy/chio-web3/src/settlement_proof.rs:132-133` | registry row only |
| `chio.public-verifier-discovery.v1` | Capability (D4, discovery) | Trust-service authority key | `TC/config_and_public.rs:1107, 1111` | |
| `chio.registry.governance-case.v1` | GovernanceAuthority (D4) | Can freeze or sanction a listing (CR-1 reasoning) | `TC/service_runtime/issuance.rs:108, 229`; verify `chio-open-market/src/authority.rs:44-47` | key split: the case stops being signed with the capability key (`issuance.rs:108`) |
| `chio.registry.governance-charter.v1` | GovernanceAuthority (D4) | As above | `TC/service_runtime/issuance.rs:204`; verify `authority.rs:31-36` | as above |
| `chio.registry.listing.v1` | Subject (D5) | Finding venue listing key, which must equal the seller's own key (listing provider) | venue sign `TC/finding_verified_fix.rs:335-345, 1195-1204`; key `TC/finding_operator_profile.rs:275-280, 292` [R2]; verify `crates/economy/chio-listing/src/util.rs:27-42` [R2] | stop: trust-control capability-key listing routes `TC/config_and_public/generic_listing.rs:185, 237, 284, 332` (key `:346`) |
| `chio.registry.market-fee-schedule.v1` | OperatorConfig (D5) | Venue fee-schedule operator key; main forbids any key the penalty lane signs with ("would authorize its own inputs") | venue sign `TC/finding_verified_fix.rs:1040-1051` [R2]; roster `TC/finding_challenge_coordinator.rs:1018-1030` [R2], `TC/finding_handlers.rs:1702` | stop: capability-key route `TC/service_runtime/issuance.rs:318` |
| `chio.registry.market-penalty.v1` | GovernanceAuthority (D5) | Venue market-penalty authority, pinned as `config.market_penalty`; a sanction | sign `TC/finding_challenge_coordinator/enforcement_settlement.rs:527`; pin `TC/finding_challenge_coordinator.rs:1006, 1015-1017` [R2] | stop: capability-key route `TC/service_runtime/issuance.rs:408` |
| `chio.registry.namespace.v1` | Capability (D4) | Trust-service authority key; signed and served, no verifier on main | `TC/config_and_public/generic_listing.rs:78, 98`; `TC/service_runtime/public_registry.rs:41` | |
| `chio.registry.trust-activation.v1` | Capability (D4) | Trust-service authority key | `TC/service_runtime/issuance.rs:149, 167-173`; verify `chio-open-market/src/authority.rs:18-23` | |
| `chio.regulatory.receipt-export.v1` | DELETE (D1) | No caller outside the file's test module | `crates/platform/chio-http-core/src/regulatory_api.rs:203-252, 274` | signer and verifier |
| `chio.release-qualification-manifest.v1` | Subject | Per-run qualification seed, the same seed that signs `chio.certify.check.v1` (Subject) | `crates/tooling/chio-release-evidence/src/main.rs:138-141, 170, 284-287`; `scripts/qualify-release.sh:31, 290, 330` | |
| `chio.reputation-credential.v1` | Capability (D4, reputation) | Capability authority key, loaded by `load_or_create_authority_keypair` | `CR/challenge.rs:172`; caller `crates/products/chio-cli/src/passport.rs:709, 724` | |
| `chio.request_lineage_record.v1` | DELETE (unsigned) | Stored as plain JSON | `crates/kernel/chio-kernel/src/kernel/session_ops.rs:665-690` | registry row only |
| `chio.request.digest.v1` | DELETE (unsigned) | Digest node bound by the lease | `ART:85-92, 783-799` | registry row only |
| `chio.response.digest.v1` | DELETE (unsigned) | As above | `crates/core/chio-core-types/src/signed_artifact.rs:187` | registry row only |
| `chio.revocation-request.v1` | DELETE (schema only) | No Rust type | `.../schema_specs/ecosystem_artifacts.rs:681-684` | registry row only |
| `chio.runtime-attestation-evidence.v1` | AttestationAuthority | Outside runtime-attestation verifier service, pinned; refused if equal to the appraisal key | verify `crates/platform/chio-control-plane/src/attestation/model.rs:283-305`, `crates/economy/chio-appraisal/src/attestation_verification.rs:36-53`; alias refusal `crates/trust/chio-finding-verifier/src/verify.rs:638-645` | |
| `chio.runtime-attestation.appraisal-report.v1` | Capability (D4) | Trust-service authority key | `TC/reports.rs:129-130`; verify `chio-finding-verifier/src/verify.rs:1578` | |
| `chio.runtime-attestation.appraisal-result.v1` | Capability (D4) | Trust-service authority key | `TC/reports.rs:141-142`; verify `chio-appraisal/src/appraisal.rs:586-592` | |
| `chio.runtime-attestation.reference-values.v1` | DELETE (D1) | Uncalled outside tests | `chio-appraisal/src/descriptor.rs:90-111` | signer and verifier |
| `chio.runtime-attestation.trust-bundle.v1` | DELETE (D1) | Uncalled outside tests | `descriptor.rs:148-172` | signer and verifier |
| `chio.runtime-attestation.verifier-descriptor.v1` | DELETE (D1) | Uncalled outside tests | `descriptor.rs:28-66` | signer and verifier |
| `chio.runtime.admission-report.v1` | DELETE (D1) | No caller in products, platform or sdks | `crates/kernel/chio-runtime-core/src/serde_io.rs:114-148` | signer and verifier |
| `chio.runtime.attack-simulation-report-signature.v1` | DELETE (D2) | Only the fixture re-signer signs | sign `ART:1717, 1728` (caller `PF/fixture_resign.rs:273`); verify `ART:1375-1377` | verifier `ART:1375-1377` |
| `chio.runtime.attack-simulation-report.v1` | DELETE (body tag) | | `ART:871` | registry row only |
| `chio.runtime.chaos-run-report-signature.v1` | DELETE (D2) | As above | verify `ART:1400-1402` | verifier `ART:1400-1402` |
| `chio.runtime.chaos-run-report.v1` | DELETE (body tag) | | `ART:943` | registry row only |
| `chio.runtime.execution-lease-signature.v1` | DELETE (D2) | As above | verify `ART:1198-1200` | verifier `ART:1198-1200` |
| `chio.runtime.execution-lease.v1` | DELETE (body tag) | | `crates/platform/chio-transaction-passport/src/runtime_security.rs:538` | registry row only |
| `chio.runtime.revocation-freshness-proof-signature.v1` | DELETE (D2) | As above | verify `ART:1672-1674` | verifier `ART:1672-1674` |
| `chio.runtime.revocation-freshness-proof.v1` | DELETE (body tag) | | `runtime_security.rs:270` | registry row only |
| `chio.runtime.sandbox-attestation-signature.v1` | DELETE (D2) | As above | verify `ATT:14-16` | verifier `ATT:14-16` |
| `chio.runtime.sandbox-attestation.v1` | DELETE (body tag) | | `ART:1853` | registry row only |
| `chio.runtime.terminal-receipt-signature.v1` | DELETE (D2) | Only the fixture re-signer signs. Part 2 had Receipt | verify `ART:2100-2102`; `chio-proof-room/src/receipt_coverage.rs:169-176` | verifiers `ART:2100-2102` and the terminal-receipt branch of `receipt_coverage.rs:169-176` |
| `chio.runtime.terminal-receipt.v1` | DELETE (body tag) | | `runtime_security.rs:511, 540` | registry row only |
| `chio.runtime.tool-server-ack-signature.v1` | DELETE (D2) | As above | verify `ATT:222-224` | verifier `ATT:222-224` |
| `chio.runtime.tool-server-ack.v1` | DELETE (body tag) | | `ART:1985` | registry row only |
| `chio.runtime.trusted-time-proof-signature.v1` | DELETE (D2) | As above | verify `ATT:247-249` | verifier `ATT:247-249` |
| `chio.runtime.trusted-time-proof.v1` | DELETE (body tag) | | `ATT:169` | registry row only |
| `chio.settlement-closure.v1` | DELETE (schema only) | Registry row, generated type, test example | `.../schema_specs/ecosystem_artifacts.rs:686` | registry row only |
| `chio.signed-security-event.v1` | DELETE (D2; no SecurityEventProducer role) | The tripwire publisher and `ActiveDefenseRuntime` are built only in test modules [R2] | sign `crates/security/chio-security-kernel/src/tripwire.rs:737`; only builders `crates/platform/chio-control-plane/src/security.rs:373-390` (inside `#[cfg(test)]` from `:264`) and `chio-security-kernel/tests/adapters.rs` [R2]; verify `crates/platform/chio-control-plane/src/security/event_consumer/verification.rs:222-246` [R2] | verifier `verification.rs:222-246` and `trusted_event_producers` (`orchestration.rs:957`); signer `tripwire.rs:737` |
| `chio.signed-watermark-envelope.v1` | DELETE (D1) | `WatermarkIssuer` and `DecoyTripwireDetectorPort` built only in tests | `crates/security/chio-decoy/src/watermark.rs:339, 609`; `chio-security-kernel/src/tripwire.rs:103-139` | signer and verifier |
| `chio.swarm.delegation-witness-hop-signature.v1` | Swarm | Swarm witness issuer key, the same key as the nine Swarm ids | sign `crates/kernel/chio-swarm-authority/src/verifier.rs:256` via `chio-cli/src/cli/process_host/swarm/graph.rs:151`; verify `verifier/witness.rs:205` | |
| `chio.swarm.route-plan-receipt-signature.v1` | DELETE (D2) | Only the fixture signs; production signs route plans under `chio.swarm.route-plan-receipt.v1` (`verifier.rs:566`). Part 2 had Swarm | sign `ART:1786-1797` (callers `PF/fixture_resign.rs:273, 473`); verify `ART:1325` | verifier `ART:1325` (`verify_route_plan_receipt_signature`) |
| `chio.tee-bless-audit.v1` | DELETE (D1) | No caller outside the crate | `crates/trust/chio-replay-corpus/src/audit.rs:153, 171, 190` | signer and verifier |
| `chio.trace-observation.v1` | DELETE (D3 TraceObserver ruling, D2) | Only the conformance tool signs, with a checked-in key | sign `crates/tooling/chio-trace-validate/src/observation.rs:208` via `capture.rs:361`, built at `crates/tooling/chio-conformance/src/native_suite.rs:889`; verify `observation.rs:218-232` [R2] via `chio-cli/src/cli/trust/trace_verify.rs:18` | verifier `observation.rs:218-232` and `chio trust trace-verify` (`trace_verify.rs:18`) |
| `chio.transaction-passport.v1` | ProofBundleIssuer | Operator proof-bundle seed (collect or export env var) | sign `crates/platform/chio-transaction-passport/src/minimal.rs:165` via `PF/assemble.rs:120-137`, `PF/export.rs:602`; verify `minimal.rs:174-188` | |
| `chio.transparency.inclusion-proof.v1` | DELETE (unsigned) | Merkle path only | `SD/lib.rs:739-800`; `minimal.rs:1057-1062` | registry row only |
| `chio.transparency.receipt-inclusion-proof.v1` | DELETE (unsigned) | Inner statement is `Checkpoint` | `minimal.rs:1124-1145` | registry row only |
| `chio.trust.key-state.v1` | DELETE (unsigned) | | `SD/crypto_context/types.rs:56-57` | registry row only |
| `chio.trust.reputation-import-report.v1` | DELETE (D2) | Only the fixture signs. Part 2 had Subject | sign `PF/fixture.rs:5208-5219`; verify `crates/platform/chio-trust-market-context/src/evidence.rs:308` via `lib.rs:131-136` | verifier branch `chio-trust-market-context/src/lib.rs:131-136` |
| `chio.trust.root.v1` | DELETE (D2) | Only the fixture re-signer and a test module sign | sign `ART:1740-1751` (caller `PF/fixture_resign.rs:273`); verify `ART:1135-1179`, and as a trust-root node `EG:1153-1154` | verifier `ART:1135-1179`; the `chio.trust.root.v1` entry in `TRUST_ROOT_ROLE_SCHEMAS` `EG:1153-1154` |
| `chio.trust.scorecard-snapshot.v1` | DELETE (D2) | Only the fixture signs. Part 2 had Subject | sign `PF/fixture.rs:5208-5219`; verify `chio-trust-market-context/src/lib.rs:125-130` | verifier branch `lib.rs:125-130` |
| `chio.underwriting.decision.v1` | Capability (D4, underwriting) | Trust-service authority key | `TC/underwriting_and_support.rs:1137, 1173`; verify `CR/financial/validation.rs:416, 442` | |
| `chio.underwriting.policy-input.v1` | Capability (D4, underwriting) | Trust-service authority key; no verifier on main | `TC/underwriting_and_support.rs:992, 1003`; `TC/risk_finance_handlers/underwriting.rs:22-41` | |
| `chio.web3-settlement-dispatch.v1` | DELETE (ruled, w1b 11) | Built unsigned | `crates/economy/chio-web3/src/settlement.rs:96, 155` | registry row only |
| `chio.web3-settlement-execution-receipt.v1` | DELETE (ruled, w1b 11) | Built unsigned | `chio-settle/src/evm/finalize.rs:60, 97` | registry row only |
| `chio.web3-settlement-proof-bundle.v1` | DELETE (D2) | Only the fixture signs; no named outside signer | sign `PF/fixture.rs:2734-2745`; verify `chio-web3/src/settlement_proof.rs:197-222` via `proof.rs:1267`, `chio-proof-room/src/source_verifier.rs:567` [R2] | verifier `settlement_proof.rs:197-222` and `trusted_bundle_signer_keys` |
| `chio.work-dispatch-permit.v1` | DELETE (D1) | `seal_dispatch` has no caller outside tests | `crates/platform/chio-workflow/src/delegation/types.rs:235, 246, 301-310`; `chio-store-sqlite/src/delegation_store.rs:268, 303` | signer and verifier |
| `chio.work-offer.v1` | DELETE (D1) | No caller | `types.rs:235, 246, 323` | both |
| `chio.work-selection.v1` | DELETE (D1) | No caller | `types.rs:235, 246, 322` | both |
| `chio.work-subdivision.v1` | DELETE (D1) | No caller | `types.rs:235, 246`; `transition.rs:99` | both |
| `chio.workflow.preflight-plan.v1` | DELETE (unsigned) | | `crates/platform/chio-workflow-preflight/src/validation.rs:11` | registry row only |
| `chio.workflow.preflight-report.v1` | DELETE (unsigned) | | `chio-workflow-preflight/src/lib.rs:47` | registry row only |
| `chio.sd.presentation.v1` | Subject (new id) | Holder's own key over the presented receipts, verifier nonce and audience; same holder pattern as the passport presentation responses | Not on main and not in the dump: no string match in the repository [R2]. Ruled by the BBS ruling (`plan/ASSUMPTIONS.md:59`); shape in `plan/ws4-transport-identity.md:348` | registered at the body freeze with its role row |

## 2. Counts

Counts over the 206 ids, computed by the script in section 10. `chio.sd.presentation.v1` is counted separately.

| Class | Ids |
|---|---|
| DELETE | 140 |
| Capability | 29 |
| SecretBroker | 7 |
| OPEN (in `role-table-questions.md`) | 6 |
| Receipt | 5 |
| Subject | 3 |
| TransportAuth | 3 |
| GovernanceAuthority | 3 |
| Dispatch | 2 |
| OperatorConfig | 2 |
| ProofBundleIssuer | 2 |
| AttestationAuthority | 1 |
| AuditRunner | 1 |
| FederationIdentity | 1 |
| Swarm | 1 |
| **Total** | **206** (plus `chio.sd.presentation.v1`: Subject) |

Ids kept with a role: 60. DELETE by rule (140):
- D1 (library only, or flow deleted whole): 41.
- D2 (verified, never signed in production): 33. This includes `chio.trace-observation.v1`, which D3 sends to D2.
- Unsigned, body tag, schema only, or no signer: 48.
- Ruled earlier: 8. These are the four federation exports, the portable passport, the enterprise evidence-export bundle and the two web3 settlement ids.
- WS3 FROST removal: 6.
- Not a wrapper id: 3. These are the two BBS ids and the proof-room bundle (DSSE).
- Alias folded into a deleted id: 1.

Changed from the part tables by these rulings: 13 ids moved from a role to DELETE (active-response response, declassification grant, enterprise approval case, finding status operator authorization, governed upstream call-chain proof, iroh revocation-signer endorsement, capability proof, first-run capability proof, proof-room receipt evidence, terminal receipt signature, swarm route-plan receipt signature, trust scorecard snapshot, trust reputation-import report). Each row names the old class.

## 3. Historical 34-role proposal

PriceOracle and SecurityEventProducer were settled by the evidence read as D2 DELETE (section 4). No 35th or 36th role is created.

The 30 roles of w1b section 3.4, unchanged: Receipt, Dispatch, Capability, Checkpoint, ActiveResponse, FindingPool, Revocation, KeyLogOperator, KeyLogAuditor, KeyLogWitness, KeyLogTimeAnchor, Recovery, Manifest, GuardModule, CaptureFrame, Swarm, StopRoot, ClusterPeer, Subject, QuorumMember, EpochAnchor, SlotAnchor, TransportAuth, FederationIdentity, DirectoryIssuer, ReleaseBuilder, GovernanceAuthority, OperatorConfig, ExemptJws, ExemptDsse.

The four new roles (D3, approved):

| Role | Ids | Holder |
|---|---|---|
| `SecretBroker` | 7: `chio.broker-admin-control-receipt.v1`, `chio.broker-admin-mutation-receipt.v1`, `chio.broker-audit-comparison.v1`, `chio.broker-authority-request.v1`, `chio.broker-execution-failure-receipt.v1`, `chio.broker-execution-receipt.v1`, `chio.broker-privileged-audit-challenge.v1` | The `chio-secret-brokerd` sealed identity key, loaded from an inherited fd and required to equal `broker_identity` (`SB/daemon_runtime.rs:585-593`). |
| `AttestationAuthority` | 1: `chio.runtime-attestation-evidence.v1` | An outside runtime-attestation verifier service whose key Chio pins (`trusted_signer_keys`, `trusted_authority`). Main refuses it if it equals the appraisal key (`chio-finding-verifier/src/verify.rs:638-645`). |
| `ProofBundleIssuer` | 2: `chio.transaction-passport.v1`, `chio.proof.first-run.trust-roots.v1` | The operator's proof-bundle seed (`CHIO_PROOF_COLLECT_BUNDLE_SIGNER_SEED_HEX` or `CHIO_PROOF_EXPORT_BUNDLE_SIGNER_SEED_HEX`, `PF/collect.rs:1289-1310`, `PF/export.rs:7, 344`), pinned by verifiers as `trusted_root_signer_keys`. The candidates `chio.trust.root.v1` and `chio.web3-settlement-proof-bundle.v1` are D2 DELETE, so the role holds two ids. |
| `AuditRunner` | 1: `chio.broker-audit-runner-authorization.v1` | The external audit runner, pinned as `trusted_audit_runner`; main requires it to differ from the broker identity, the capability issuer, the broker authority, the admin subject and every approver (`SB/daemon_runtime.rs:293-300`). |

## 4. Conditional roles settled by the evidence read (D3)

- **PriceOracle: not created; `chio.oracle-conversion-evidence.v1` is D2 DELETE.** The production oracle bridge `chio-link` builds the evidence with `oracle_public_key: None, signature: None` (`crates/economy/chio-link/src/lib.rs:190-191`) and its module doc says "signing happens downstream" (`:7`). No downstream signer exists: the only callers of `sign_oracle_conversion_evidence` (`chio-web3/src/anchors.rs:217`) are `chio-web3/src/tests.rs:281` and the fixture `PF/fixture.rs:2994`. The verifier is reached in production (`settlement_proof.rs:110-111`, called from `proof.rs:1267` and `chio-proof-room/src/source_verifier.rs:567`). Production reaches the verifier but not the signer.
- **SecurityEventProducer: not created; `chio.signed-security-event.v1` is D2 DELETE.** `TripwireEventPublisher::new` is called at `chio-control-plane/src/security.rs:379`, inside the `#[cfg(test)]` block that starts at `:264`, and in `chio-security-kernel/tests/adapters.rs` and `chio-conformance/tests/active_defense/`. `ActiveDefenseRuntime::new` (`security.rs:157`) has no other caller. The verifier is built at `security/orchestration.rs:957`. Production code does not reach the signer.
- **TraceObserver: DELETE as ruled** (row above).

## 5. w1b rows that change

**D4: `Subject` ids that move to `Capability` (9).** The trust-service authority key (`load_behavioral_feed_signing_keypair`, `TC/underwriting_and_support/policy_support.rs:655-683`) is the only signer of each, outside tests [R2]:

| id | signed at |
|---|---|
| `chio.credit.exposure-ledger.v1` | `TC/credit_and_loss.rs:44`, `TC/reports.rs:304`, `TC/risk_finance_handlers/exposure.rs:32` |
| `chio.credit.scorecard.v1` | `TC/credit_and_loss.rs:58`, `TC/reports.rs:505`, `TC/risk_finance_handlers/credit.rs:43` |
| `chio.credit.bond.v1` | `TC/credit_and_loss.rs:608` |
| `chio.credit.facility.v1` | `TC/credit_and_loss.rs:1135` |
| `chio.credit.loss-lifecycle.v1` | `TC/credit_and_loss/loss_lifecycle.rs:610` |
| `chio.credit.provider-risk-package.v1` | `TC/capital_and_liability.rs:1297`, `TC/risk_finance_handlers/credit.rs:439` |
| `chio.credit.capital-book.v1` | `TC/reports.rs:517`, `TC/risk_finance_handlers/capital.rs:29` |
| `chio.credit.capital-instruction.v1` | `TC/reports.rs:550` |
| `chio.credit.capital-allocation.v1` | `TC/reports.rs:597` |

The schema ids come from the `SignedExportPayload` impls in `crates/economy/chio-credit/src/lib.rs:944-956`, `risk_reports.rs:677, 681` and `credit/capital_and_execution/*.rs` [R2].

**`chio.risk.*` does not move.** The four registered `chio.risk.*` ids are not signed by the trust-service key on main. `chio.risk.comptroller-report.v1` is verified against `trusted_authority_keys` in `crates/platform/chio-risk-comptroller/src/lib.rs:350-362` [R2]. The other three appear only in the registry (`core_artifacts.rs:715-723`) [R2]. The `Subject` row stays [assumed] for them, and the body freeze must read them. The other four `chio.credit.*` ids in the dump (`capital-authority-step-proof`, `facility-bind`, `iou-envelope`, `receivable-iou-envelope`) are not signed by this key either (`chio-credit/src/local_account.rs:190`, `receivable_iou.rs:455`) [R2], so they stay under `Subject`.

**D4, other changes:** `GovernanceAuthority` gains `chio.registry.governance-charter.v1` and `chio.registry.governance-case.v1`. That is a key split on main, because both are signed today with the capability key (`TC/service_runtime/issuance.rs:108`).

**D1 flow-whole knock-on: remove `chio.financial-agent-passport-presentation-response.v1` from the `Subject` row.** `respond_to_financial_passport_presentation_challenge` (`CR/financial/agent_passport.rs:507`) and `inspect_financial_passport_presentation_response` (`:551`) have no caller outside the crate's re-export (`CR/financial.rs:603`) [R2]. The response has no production producer, so it goes with its challenge. This reverses an earlier w1b ruling, so it is listed under contradictions in section 8.

**Rows added to existing roles by this table:**
- `Capability`: +29 from this table, and +9 `chio.credit.*` moved from `Subject` (above).
- `Subject`: +3 and `chio.sd.presentation.v1` (+4).
- `OperatorConfig`: +2 (`chio.process.swarm-profile.v1`, `chio.registry.market-fee-schedule.v1`).
- `GovernanceAuthority`: +3 (governance charter, governance case, market penalty).
- `Receipt`: +5.
- `TransportAuth`: +3.
- `Dispatch`: +2.
- `Swarm`: +1.
- `FederationIdentity`: +1 (already ruled, CR-9).

The w1b tests that pin role sizes (`operator_config_signs_exactly_its_schemas`, `governance_authority_signs_exactly_its_schemas`, `role_table_matches_the_card`) gain these ids.

## 6. Part 1 Q2 settled: the host's `authority_seed_file` is not the capability seed

The two broker authority ids go to **Dispatch**.
- The native broker's `authority_seed_file` is its own field (`NB/config.rs:11-12`). It is read only by `authority_signer()` (`NB/config.rs:228-229`), which checks it against the operator's pin `authority_public_key` ("broker authority seed differs from the operator's signing-key pin", `:262`). It is used only as the broker authority signer (`native_broker.rs:220, 264`; `NB/authority.rs:92-98`).
- The capability seed is a different field, `keyring.authority_seed_file` (`crates/products/chio-cli/src/cli/process_host/keyring.rs:23`). It is loaded as the governed capability authority (`keyring.rs:98-102`) and installed as the kernel's capability trust root (`process_host/state.rs:506-510`).
- The broker capability issuer is a third, per-route seed (`NB/preparation.rs:82-83`).
- The broker daemon pins `trusted_authority` and `trusted_capability_issuer` as separate keys (`SB/daemon_runtime.rs:293-295`).

Nothing on main makes the two seed files the same file.

## 7. D5 and D6 results

- **D5 (one line):** The finding-market venue is a production process. Its routes are merged into the trust-control service router (`TC/service_runtime/router.rs:158, 774-850`). The penalty is signed there by the coordinator's pinned penalty authority (`TC/finding_challenge_coordinator/enforcement_settlement.rs:527`, pin `finding_challenge_coordinator.rs:1015-1017`). The listing and fee schedule are signed with venue profile keys by `chio finding package verified-fix` (`crates/products/chio-cli/src/cli/dispatch/finding/verified_fix.rs:200`, `TC/finding_verified_fix.rs:1051, 1204`, `TC/finding_operator_profile.rs:288-302`). So the venue keys sign, and the trust-control capability-key routes stop signing these ids (`generic_listing.rs:185, 237, 284, 332`; `issuance.rs:318, 408`).
  - Each venue key maps to an existing role: listing to Subject (the listing key must equal the seller's own key, `finding_operator_profile.rs:275-280`); fee schedule to OperatorConfig (an input the penalty lane must not sign, `finding_challenge_coordinator.rs:1018-1030`); penalty to GovernanceAuthority (a sanction).
  - No new role is flagged. The alternative is one new `MarketVenue` role for all three ids. That would make the enum 35.
- **D6 (one line):** `chio.process.swarm-profile.v1` is an INPUT the kernel obeys, so it goes to **OperatorConfig**. `install` verifies the profile (`crates/products/chio-cli/src/cli/process_host/swarm.rs:322-323`) and then configures the kernel from its body:
  - `set_federation_local_kernel_id(&signed.body.admission.local_kernel_id)`;
  - `set_runtime_admission_hook(ChioRuntimeAdmissionHook::new(signed.body.admission, ..))`;
  - `require_swarm_admission()` (`swarm.rs:351-359`).
  - `host_routes` refuses tool routes that differ from the signed profile (`swarm.rs:374-385`).

  Consequence: provision (`swarm.rs:263-265`) must sign with an operator key, and `install` and `host_routes` must verify against the pinned OperatorConfig key, not `authority.kernel_keypair()`.

## 8. Contradictions with rulings, and knock-ons outside the 206

- **The capability-proof fold is moot.** The lead asked to fold `chio.proof.first-run.capability-proof.v1` into `chio.capability.proof.v1`. But `chio.capability.proof.v1` itself has no production producer: `chio proof assemble` only reads artifact files, and only fixtures write the schema. So D2 deletes it. With it go `chio.guard.decision.v1`, `chio.proof-room.receipt-evidence.v1`, `chio.trust.root.v1` and their first-run aliases. That removes the minimal governed action's signed-node checks (`EG:711-753`) except the trust-roots node. `chio proof verify` then checks only the passport and the trust-roots signature for that graph. If the lead wants the minimal governed action graph kept signed, these ids need a production producer. D2 alone does not give one.
- **D2 removes the runtime-security claims check.** All eight runtime-security signature ids, `chio.trust.root.v1` and the terminal receipt signature are D2 DELETE. So `verify_runtime_security_claims_with_trust` (`proof.rs:2819`, `chio-proof-room/src/source_verifier.rs:395`) loses every signature it checks. The worker should delete the function, not leave it empty.
- **The financial passport response has a w1b `Subject` row by ruling.** Section 5 removes it under D1 flow-whole, because no production code produces or checks it.
- **`chio.iroh.transport-endorsement.v1` (FederationIdentity, ruled) has the same evidence as the deleted revocation-signer endorsement.** `sign_transport_endorsement` is called only in `crates/trust/chio-federation-transport-iroh/examples/*` [R2]. Under D2 it would also be deleted. That row is outside the 206 and is not changed here.
- **`chio.active-response-artifact-authority-attestation.v1` (ActiveResponse, outside the 206)** is signed by the same daemon `authority_signer` (`AR/protocol.rs:401-404`) inside the protocol whose request and response are deleted here. Its production path should be re-read.
- **One id, two roles: `chio.receipt.v1`.** The trust service signs a SCIM deprovision receipt as `ChioReceipt` with the trust-service authority key (`TC/config_and_public.rs:1530-1554`) [R2]. That key is `Capability` under D4. `chio.receipt.v1` is `Receipt`. This was found in passing and needs a ruling or a separate id.
- **The trust-market authority key set** (`chio-trust-market-context/src/lib.rs:114-170`) also verifies eight `chio.commerce.*` and `chio.risk.*` ids that w1b holds under `Subject` [assumed]. With the scorecard snapshot and reputation-import report deleted, those eight need the same D2 read at the body freeze.
- **D5 deletes the trust-control public-registry listing routes.** The routes at `generic_listing.rs:185-332` stop signing listings. `chio.registry.namespace.v1` (Capability) then names a namespace whose listings only the venue signs.

## 9. Seal-schema registrations (not roles): B1 and B2

Both are made by the SLH-DSA cold root. Its artifacts are seals (`SealPublicKey`, `verify_sealed`), not `RoleSigner` signatures, so no `AuthorityRole` exists for them and none may be added (w1b 3.4, "Not roles, by ruling"). They need seal-schema ids registered at the body freeze. The ids below are proposals; the lead or the freeze owner names them.

| Item | What it is | Proposed seal schema id | Blocks |
|---|---|---|---|
| B1 | Seal-key delegation statement: the cold root delegates a scoped seal key whose scope lists the schema ids it may seal (for example `chio.key-log.checkpoint.v1`) | `chio.seal.key-delegation.v1` (proposed) | w2a seal half: `import_seal` and `attach_seal` refuse with `SealDelegationUnavailable`; the sealed-path tests are ignored (`w2a-keyring-revocation-suspend-delegation.md:111, 228, 287, 357`) |
| B2 | Operator-key enrolment under the cold root (master plan 5.1, key structure item 3) | `chio.seal.operator-enrolment.v1` (proposed) | `KeyLogPolicy` pins `operator_key` directly until it lands (`w2a...md:288, 366`) |

## 10. Verification

The id set was checked with a script against `role-table-ids-part1.txt` and `role-table-ids-part2.txt` (206 ids) and against the `none` rows of `role-table-registry-dump.txt`. The script extracts the first column of section 1 and checks four things: every one of the 206 ids appears exactly once, no other id appears except `chio.sd.presentation.v1`, the two id files equal the dump's 206 `none` ids, and the class counts match section 2. Section 2 shows the script's output.

## Lead rulings on the questions and consequences (2026-12-12)

- **Q-A, the five pheromone ids:** DELETE under D2, together with `chio pheromone receive` and the relay setup. This is a visible product cut, recorded in OWNER-QUESTIONS item 19.
- **Q-B, `chio.econsim.qualification-matrix.v1`:** DELETE.
- **Q-C, the SCIM deprovision receipt:** it gets its own id under Capability if something verifies it; otherwise DELETE. `chio.receipt.v1` stays Receipt-only, tested by `capability_key_is_refused_for_chio_receipt_v1`.
- **Q-D, `chio.iroh.transport-endorsement.v1`:** DELETE. Card N3 (`w4i`) defines PeerAuthV1.
- **Q-E, `chio.active-response-artifact-authority-attestation.v1`:** DELETE.
- **B1 and B2:** `chio.seal.key-delegation.v1` and `chio.seal.operator-enrolment.v1` are approved for registration at the freeze, as seal schemas with no role.
- **Consequences accepted:**
  - the governed action graph keeps only its trust-roots node;
  - `verify_runtime_security_claims_with_trust` is deleted whole;
  - the financial passport response leaves Subject;
  - the 13 reversals stand.
- The enum is closed at 34.

### How the table is applied

1. **w1b (registry and roles), now:**
   - add the 4 new roles, with a holder doc line each and the test `<role>_key_is_refused_for_every_other_role`;
   - give the 60 ids with a role their rows, and move the D4 credit ids from Subject to Capability;
   - move every DELETE id from `IDS_WITHOUT_ROLE` to `IDS_DELETED_PENDING_REMOVAL`, which every role refuses. Each entry names the wave card that removes its code;
   - `IDS_WITHOUT_ROLE` then holds only the Q-C SCIM receipt until its verifier read settles it, and is otherwise empty;
   - the test `every_registered_signed_id_has_exactly_one_home` counts the pending-removal list as a home with no signer.
2. **The owning wave removes the code**, and with it the entry in `IDS_DELETED_PENDING_REMOVAL`. The cutover cannot merge to main until that list is empty (a w9 gate).
3. **Each deletion PR body lists the CLI commands and routes it removes.**
4. **chio-docs updates CHIO-PQ-1 §8 and §9, and the security-properties page, in the same pass.** No property may point at deleted code; each one is removed or restated.
- **The three `chio.pheromone.relay-*` ids (lead, 2026-12-12):** DELETE with the relay setup under Q-A. They move from TransportAuth to `IDS_DELETED_PENDING_REMOVAL`, owner `wave2:chio-pheromone`.
- **Deleted-id prose:** chio-docs deletes it now on `project/pq-spec`, except in PROTOCOL and the IETF draft, which cards own line by line. Generated schemas go with each deletion wave. The w9 gate stays as the backstop: no deleted id appears outside CHIO-PQ-1 §9.34.
- **TransportAuth is removed (lead, 2026-12-12).** Its only ids were the iroh peer-auth id and the three relay ids, all deleted. The enum is **33, closed**. New test in w1b: `every_role_has_at_least_one_signed_id`, so the enum can never carry an empty role again.
- **Owner rule, directory defaults (steward, 2026-12-12; this resolves the 38 Unplaced).** A crate named in the wave list keeps its wave. Every other crate takes its directory's default:
  - `crates/economy/*` goes to wave 2, except `chio-settle`, which is in wave 3 as named.
  - `chio-pheromone-*` (relay, runtime) goes to wave 2 with chio-pheromone, deleted with transit under Q-A.
  - `crates/trust/*` goes to wave 3, except the crates named in wave 2 (chio-keyring, chio-did, chio-federation) and chio-signing-remote, which goes to w3r.
  - `crates/kernel/*` goes to wave 3, except chio-kernel-core, which is in wave 2 as named.
  - `crates/observability/*` goes to wave 5.
  - `chio-replay-corpus` and `scripts/` go to wave 7.
  - A crate explicitly named in a wave wins over its directory: chio-mcp-remote is in wave 6.
  - "DELETE (unsigned)" rows keep the evidence crate, because that is where the code that names the id is deleted. The registry row leaves with it.
- **DirectoryIssuer is removed (steward, 2026-12-12, following the lead's rule that no role may be empty).** Both of its ids are deleted: the iroh peer-directory bundle with iroh, and the pheromone peer-directory bundle under Q-A. The enum is **32, closed**. If `every_role_has_at_least_one_signed_id` finds any other empty role, it goes to chio-lead; it is not removed silently.
- **Flow rulings for docs (steward, 2026-12-12; the docs follow the code ruling):**
  1. **Local pheromone is DELETED whole.** Only `chio pheromone receive` writes the local store (`chio-cli/.../dispatch/pheromone/runtime.rs:8-36`), and Q-A deletes transit. `query` (`:60-91`) reads a store nothing fills. `chio.runtime.pheromone-policy.v1` and `chio.pheromone.query-report.v1` go to the deleted list, owner `wave2:chio-pheromone` (the deletion is done by w1x). The `chio-pheromone` crate survives only if a surviving crate needs its types, and w2-trust decides; otherwise it goes too.
  2. **The market purchase flow is DELETED whole.** Bid, ask and search have no production caller (D1, rows above). It does not survive unsigned.
  3. **Web3 settlement execution SURVIVES unsigned.** The execution record is built unsigned on main (`chio-settle/src/evm/finalize.rs:60, 97`). Reconciliation rests on the chain transaction (hash, confirmations), and the unsigned record carries it. Only the registry row goes. The CCIP, SETTLE and WEB3 profiles keep the flow and drop "signed".
  4. **Trace observations and the chaos and attack-simulation reports SURVIVE unsigned** as tool output: their signatures are deleted (D2: only a checked-in key or the fixture re-signer signs), and the captures and reports remain.
  5. **Formal plans:** FV-C1 items that assume a signed trace observation are deleted, and items about trace semantics stay. In FV-C2 and FV-D3, the items about the settlement-execution receipt verifier are deleted, and the `chio-anchor` verifier items stay (the anchor survives, wave 4).
  6. **Comptroller surface report RENAME:** owner cards `w5-control-plane` for deleting the test-only signer (`TC/reports.rs:292-293`) and `w3a` for the rename, because the string is in chio-kernel. The rename names the unsigned response schema `chio.comptroller.surface-report-response.v1`. That is an unsigned response schema, so it is not in the signed registry.
- **`chio.proof-room.bundle.v1` is not a deleted id (steward, 2026-12-12).** It leaves the signed-artifact registry and `IDS_DELETED_PENDING_REMOVAL` both. w1b lists it in a new constant, `EXEMPT_PAYLOAD_TYPES` (ExemptDsse payload types; for now exactly this one). The registry test pins that no exempt payload type is a wrapper schema id. The w9 gate does not fire on it, because it is in neither list. The two BBS ids stay as true deletions, because BBS is deleted. The partition count becomes 449 minus 1 for the registry. If a test pins 449, it moves to 448 plus 1 exempt payload type.
- **Market purchase ids are LIVE (lead change request approved, 2026-12-12).** The finding market's purchase route (`router.rs:812`) signs and verifies them in production, which the re-diff missed:
  - `chio.marketplace.bid-request.v1`: Subject (buyer credential key, `finding_operator_purchase.rs:814`).
  - `chio.marketplace.ask-response.v1`: Capability (the seller key, which also mints the capability, `:364-377`).
  - `chio.marketplace.accepted-bid.v1`: Subject (buyer, `:1344-1351`).
  - `chio.marketplace.reservation-receipt.v1`: FindingPool (the venue purchase key, `finding_purchase_coordinator.rs:1179`). Test: `venue_purchase_key_is_refused_for_capability`.
  - `chio.marketplace.listing-pricing-hint.v1`: Subject (the venue listing key, the same holder as `chio.registry.listing.v1`, `finding_verified_fix.rs:1239-1258`). Only `chio-listing` `discovery::search` and its pricing-hint verifier branch are deleted.
  - `chio.finding.operator-purchase-job.v1` (new row): Subject (the buyer's signature over the ask body, `finding_purchase_coordinator.rs:73-98`).
  - Custodial buyer and seller keys come from `RoleSeedDirectory` and are never generated (F9).
  - Test: `tampering_with_price_or_good_identity_anywhere_in_the_purchase_chain_is_refused`.
- **Reachability and ownership (steward, 2026-12-12):**
  - `../deleted-id-reachability.md` lists every site outside the defining crates for each deleted id. Deletion Step 1 (cards/README) reads it.
  - Where the role-table owner rule and `crate-migration-order.md` disagree on a crate's wave, the map wins. For example, `chio-replay-corpus` deletions are owned by `w5-sweep`.
  - Every `chio.pheromone*` id signed in the `chio-three-vendor` example is DELETE (pheromone is deleted whole), and the example's signer goes with it (wave 7 examples).
  - `chio.signed-security-event.v1` is deleted by `w4-sweep`, which owns `chio-security-kernel`, after Step 1.
  - `chio-active-response-authority` is deleted whole, because the active-response flow is cut (OWNER-QUESTIONS 19). Its owner card in the map does that.
- **Lead rulings on freeze tranche 2 (2026-12-12):**
  - `chio.enterprise-migration-transition.v1` moves to OperatorConfig, signed by a key from RoleSeedDirectory and never generated. Test: `migration_transition_key_is_refused_for_key_log_events`.
  - Finding `hosted-replication-check` and `worker-attested-result` move to AttestationAuthority.
  - `status-intent-submission` moves to Revocation.
  - `chio.workflow-receipt.v1` is D2 DELETE, subject to Step 1.
  - **New role `TrustServiceAttestation` (CR approved; the enum is 33, closed).** It signs the trust service's signed facts: reports, credit records and liability-market records that the service attests. It is separate from Capability, because a key that mints capabilities must not sign facts about the world. Which ids move is listed in `f2-trust-service-capability.md` (F-10, S-TS5); the w1b worker moves them.
- **TrustServiceAttestation scope and the holders of the moved ids (steward, applying the lead ruling, 2026-12-12):**
  - **Seven more ids join TrustServiceAttestation.** These are signed today by the trust-service public authority key (f2-control-plane-registry sections 3.2 to 3.8):
    - `public-issuer-discovery`, `public-verifier-discovery`, `public-discovery-transparency`;
    - `portable-negative-event`, `portable-reputation-summary`;
    - `registry.namespace`, `registry.trust-activation`.

    They are facts the service publishes, and they mint nothing. Under the lead's principle (a key that mints capabilities must not sign facts) they move with the 29. The total is 36, matching spec §9.3.
  - **Holder of AttestationAuthority for `hosted-replication-check`:** the `chio-finding-market-server` replication checker's attestation key.
  - **Holder of AttestationAuthority for `worker-attested-result`:** the `chio-finding-worker` attestation key. It is one key per worker, enrolled in the AttestationAuthority key log. A worker key cannot sign any other role's id.
  - **Holder of Revocation for `status-intent-submission`:** the control-plane revocation service key (signing call in `chio-control-plane`), which is the same holder as the other Revocation ids.
- **Authority test on the two registry ids (steward read for chio-lead, 2026-12-12):**
  - **`chio.registry.trust-activation.v1` is AUTHORITY-BEARING.** It is a decision: listings need an explicit activation (`chio-listing` `listing.rs:69-90`, `search.rs:55-90`); open-market penalties need an activation from the governing operator, whose `admission_class` must fall in the fee schedule scope (`chio-open-market` `evaluation.rs:185-335`, `penalty.rs:216-221`); and it is verified against `trusted_local_operator_signer` (`trust_activation.rs:343`). It binds the listing by `listing_sha256` over the listing body (`:127-129`, `:301`). It moves to **GovernanceAuthority**, pending chio-lead.
  - **`chio.registry.namespace.v1` is AUTHORITY-BEARING by design.** It names the key that may sign a namespace's listings. On main nothing verifies the signed namespace record: listings declare their own `namespace_ownership.signer_public_key` (`chio-listing` `util.rs:27-44`). Main is not exposed, because admission needs a trust activation that pins the listing body digest, owner key included. At the cutover the listing check resolves the owner from the signed namespace record, and a listing whose signer is not the recorded owner is refused. Test: `listing_signed_by_a_key_other_than_the_recorded_namespace_owner_is_refused`. Owner: the chio-listing map card (w2e-1). It moves to **GovernanceAuthority**, pending chio-lead.
  - **If approved,** TrustServiceAttestation holds 34 ids.
  - **Finding worker key (F9).** The per-worker AttestationAuthority key is loaded from the worker's seed (RoleSeedDirectory), enrolled in the AttestationAuthority key log before first use, and never generated at worker start. A worker with no enrolled seed refuses to start. Test: `finding_worker_without_an_enrolled_attestation_seed_refuses_to_start`. Owner: the `chio-finding-worker` map card.
  - **chio-lead APPROVED (2026-12-12):** `registry.trust-activation` and `registry.namespace` move to GovernanceAuthority, so TrustServiceAttestation holds 34. The namespace-owner test is in w2e-1.
- **chio-lead rulings (2026-12-12):**
  - **Passkeys DELETED:** `chio.passkey-capability.v1`, `webauthn-rs`, `webauthn-rs-proto` and the custody-hw dependency on revocation-oracle go (w2-trust-1, Step 1 clean). Register row 6 is dropped.
  - **Six disclosure ids** (w2-trust B7) are reclassified from deleted to registry kind `unsigned-body`. This replaces the earlier "rename" rule, provided the registry ENFORCES the kind: every signing entry point refuses an id of kind `unsigned-body` (test `signing_an_unsigned_body_id_is_refused`, owned by w1b). The comptroller surface-report may use the same kind instead of a rename (w3a decides; one or the other, not both).
- **w1b baseline (274aff99bd), reclassification (4a714068aa) and money-moving and authority-shaped ids (steward, applying the lead's facts-vs-decisions principle, 2026-12-12):**
  - **Kept on Capability because they move money (5):** `market.claim-payout-instruction`, `market.claim-settlement-instruction`, `credit.capital-instruction`, `credit.capital-allocation`, `credit.loss-lifecycle`. The loss lifecycle's `reserve_release`, `reserve_slash` and `write_off` events execute under an authority chain with a window and rail, so it is a decision, not a recorded fact. Test: `money_moving_instructions_stay_on_capability`.
  - **Also moved back to Capability (4):** `market.pricing-authority`, `market.auto-bind`, `market.claim-adjudication` and `underwriting.decision`. They are DECISIONS (they set prices, bind cover, award amounts and grant underwriting), even though they move no funds directly. The role split is "a key that mints or decides must not sign facts", so TrustServiceAttestation holds only the attesting facts.
  - **Counts after this:** Capability 21, TrustServiceAttestation 25. Whether decisions and payouts get a separate settlement or underwriting role is still owner question 9.
- **Role-table addendum (chio-lead, 2026-12-15):**
  - **`chio.federation.governance-ladder-manifest.v1` joins GovernanceAuthority.** It is a live federation artifact: `chio-federation` `treaty.rs` and the bilateral cosign verifier require a fresh signed ladder manifest per peer. It declares which governance action classes need which quorum, so it is authority-bearing policy. Registered on pq/t8b `361659a948`; GovernanceAuthority holds 7.
  - **`chio.weights.model-card.v1` and `chio.bedrock.iam-principals.v1` join OperatorConfig.** Both are operator files that check publisher or principal keys (card a8s Part A for bedrock).
