# Crate migration order and ownership

Generated 2026-12-12 by the steward from the workspace manifests on `origin/main` (`2949907fc5`): 189 members, levels by longest path over normal and build dependencies (dev-dependencies excluded). "Hits" counts lines in the crate matching the classical key API on main (`Keypair`, `PublicKey`, `Signature`, Ed25519, `verify_integrity_embedded_key`, `SigningBackend`, `SigningAlgorithm`, `sign_canonical`, `to_hex()`, `from_hex(`); it sizes mechanical work and over-counts, it is not a work list. Regenerate with `plan/tools/crate-map/graph.py` and `mk.py`; **Confirmed 2026-12-12** against `cargo metadata --no-deps` on ws2 at the same commit: the same 189 members and identical normal and build edges. The only differences are in dev edges, for 9 crates that list the same dependency as both a normal and a dev dependency, so the order is unaffected.

## Rules (chio-lead, 2026-12-12)

1. Every workspace crate on the cutover is owned by **exactly one** card, which delivers it compiling and tested on the stack: mechanical migration plus semantic changes. Feature cards that touch an owned crate (for example w3a on chio-kernel, w8k on chio-cli) layer on after the owner card merges.
2. A card migrates its crates only after every workspace dependency of those crates is migrated. A card's wave is at least the wave of its deepest dependency; it may be later, never earlier.
3. A crate the cutover deletes is deleted before anything migrates it, by its deletion card, at the start of the cutover (wave 1x).
4. **Dev-dependency back edges.** Where a crate's tests need a crate of a later wave (20 later-wave edges plus the same-wave settlement to kernel constraint listed below), the earlier card's acceptance runs its lib, bins and every test target whose dev-dependencies are migrated; the owner card of the later crate re-runs the earlier crate's remaining test targets in its own acceptance. No `cfg` gate or feature is added to hide a test. **Amended (steward, 2026-12-12, from w3a-0 F-d):** cargo applies dev-dependencies to the whole package, so while any later-wave dev-dependency is unmigrated, no test target of the earlier crate compiles in the committed tree. The earlier card therefore commits `--lib`, bins and clippy green, and runs a **lane probe**: on the lane only, a scratch copy of the manifest drops the later-wave dev-dependencies, and every test target and bench that does not use them is run. The probe is never committed, and the PR body records its command and results. The later owner re-runs all of the earlier crate's targets in the committed tree.
5. Each wave has one **sweep** card that owns every crate whose family has under 60 hits in that wave, including crates with no hits (they must still build and pass tests on the stack).
6. Mechanical rewrites use committed codemods (`plan/tools/codemods/`), named in the owning card.

## Cards

| Card | Wave | Crates | Hits | Size | Status |
|---|---|---|---|---|---|
| `w1-sweep` | 1 | 33 | 25 | S | card written |
| `w1a` | 1 | 1 | 1228 | XL | card written |
| `w1x-pheromone-transit-deletion` | 1 | 2 | 1 | M | card written |
| `w2-sweep` | 2 | 26 | 223 | M | card written |
| `w2-trust` | 2 | 9 | 245 | M | card written |
| `w2a` | 2 | 1 | 246 | M | card written |
| `w2b` | 2 | 1 | 24 | S | card written |
| `w2c` | 2 | 1 | 61 | M | card written |
| `w2d` | 2 | 1 | 118 | M | card written |
| `w2e` | 2 | 12 | 282 | L | card written |
| `w3-platform` | 3 | 1 | 19 | S | card written |
| `w3-sweep` | 3 | 8 | 140 | M | card written |
| `w3a-0` | 3 | 1 | 1094 | XL | card written |
| `w3c` | 3 | 3 | 160 | L (subject proofs added; steward 2026-12-12) | card written |
| `w3d` | 3 | 2 | 147 | M | card written |
| `w3e` | 3 | 3 | 50 | S | card written |
| `w3r` | 3 | 1 | 65 | M | card written |
| `w3x` | 3 | 2 | 74 | M | card written |
| `w4-guards` | 4 | 5 | 123 | M | card written |
| `w4-kernel` | 4 | 2 | 111 | M | card written |
| `w4-platform` | 4 | 10 | 235 | M | card written |
| `w4-protocol` | 4 | 20 | 370 | L | card written |
| `w4-sweep` | 4 | 16 | 172 | M | card written |
| `w4-trust` | 4 | 5 | 62 | M | card written |
| `w4i` | 4 | 1 | 62 | M | card written |
| `w5-control-plane` | 5 | 1 | 695 | L | card written |
| `w5-security` | 5 | 1 | 249 | M | card written |
| `w5-store-sqlite` | 5 | 1 | 419 | L | card written |
| `w5-sweep` | 5 | 7 | 61 | M | card written |
| `w5-tooling` | 5 | 1 | 126 | M | card written |
| `w6-cli` | 6 | 1 | 544 | L | card written |
| `w6-products` | 6 | 6 | 94 | M | card written |
| `w6-protocol` | 6 | 2 | 109 | M | card written |
| `w6-sweep` | 6 | 2 | 11 | XS | card written |

## Crates in topological order

| Level | Crate | Path | Wave | Owner card | Hits | Workspace deps |
|---|---|---|---|---|---|---|
| 0 | `chio-adversarial-suite` | `crates/core/chio-adversarial-suite` | 1 | `w1-sweep` | 21 | (none) |
| 0 | `chio-bedrock-control-plane` | `integrations/aws-bedrock/control-plane` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-bounded` | `crates/core/chio-bounded` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-data-guards-redactors-default` | `crates/guards/chio-data-guards/redactors/default` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-envoy-ext-authz` | `crates/protocol/chio-envoy-ext-authz` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-errors` | `crates/core/chio-errors` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-file-custody` | `crates/core/chio-file-custody` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-finding-market-migrations` | `crates/platform/chio-finding-market-migrations` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-fixed` | `crates/core/chio-fixed` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-guard-sdk` | `crates/sdk/chio-guard-sdk` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-guard-sdk-macros` | `crates/sdk/chio-guard-sdk-macros` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-http-serve` | `crates/protocol/chio-http-serve` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-metrics-spec` | `crates/observability/chio-metrics-spec` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-profile-probe` | `crates/tooling/chio-profile-probe` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-secure-ipc` | `crates/security/chio-secure-ipc` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-security-types` | `crates/security/chio-security-types` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-spec-codegen` | `crates/tooling/chio-spec-codegen` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-spec-validate` | `crates/tooling/chio-spec-validate` | 1 | `w1-sweep` | 4 | (none) |
| 0 | `chio-sqlite-file-identity` | `crates/platform/chio-sqlite-file-identity` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-supervisor` | `crates/core/chio-supervisor` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-verdict-matrix-driver-lambda` | `crates/tooling/chio-conformance/verdict_matrix/drivers/lambda` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-wall-core` | `crates/products/chio-wall-core` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `chio-web3-bindings` | `crates/economy/chio-web3-bindings` | 2 | `w2e` | 1 | (none) |
| 0 | `chio-workflow-preflight` | `crates/platform/chio-workflow-preflight` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `healthcare-pilot-capacity` | `bench/healthcare-pilot-capacity` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `ttfrh-bench` | `bench/ttfrh` | 1 | `w1-sweep` | 0 | (none) |
| 0 | `zed-chio` | `integrations/editors/zed-chio` | 1 | `w1-sweep` | 0 | (none) |
| 1 | `chio-core-types` | `crates/core/chio-core-types` | 1 | `w1a` | 1228 | chio-security-types |
| 1 | `chio-decision-model` | `crates/core/chio-decision-model` | 1 | `w1-sweep` | 0 | chio-fixed |
| 1 | `chio-example-enriched-inspector` | `examples/guards/enriched-inspector` | 1 | `w1-sweep` | 0 | chio-guard-sdk, chio-guard-sdk-macros |
| 1 | `chio-example-tool-gate` | `examples/guards/tool-gate` | 1 | `w1-sweep` | 0 | chio-guard-sdk, chio-guard-sdk-macros |
| 1 | `chio-log-redact` | `crates/observability/chio-log-redact` | 1 | `w1-sweep` | 0 | chio-data-guards-redactors-default |
| 1 | `chio-lsp` | `crates/tooling/chio-lsp` | 1 | `w1-sweep` | 0 | chio-errors |
| 1 | `chio-predicate-dag` | `crates/guards/chio-predicate-dag` | 1 | `w1-sweep` | 0 | chio-fixed |
| 1 | `chio-test-support` | `crates/tooling/chio-test-support` | 1 | `w1-sweep` | 0 | chio-security-types |
| 2 | `chio-attest-verify` | `crates/trust/chio-attest-verify` | 2 | `w2-trust` | 47 | chio-core-types |
| 2 | `chio-cage-plan` | `crates/security/chio-cage-plan` | 2 | `w2-sweep` | 0 | chio-core-types |
| 2 | `chio-decoy` | `crates/security/chio-decoy` | 2 | `w2-sweep` | 19 | chio-core-types, chio-file-custody, chio-security-types |
| 2 | `chio-did` | `crates/trust/chio-did` | 2 | `w2b` | 24 | chio-core-types |
| 2 | `chio-disclosure-lineage` | `crates/trust/chio-disclosure-lineage` | 2 | `w2-trust` | 12 | chio-core-types |
| 2 | `chio-egress-contract` | `crates/protocol/chio-egress-contract` | 2 | `w2-sweep` | 0 | chio-core-types |
| 2 | `chio-eval-receipt` | `crates/sdk/chio-eval-receipt` | 2 | `w2-sweep` | 2 | chio-core-types |
| 2 | `chio-fincred` | `crates/economy/chio-fincred` | 2 | `w2e` | 0 | chio-core-types |
| 2 | `chio-finding-market-port` | `crates/platform/chio-finding-market-port` | 2 | `w2-sweep` | 0 | chio-core-types |
| 2 | `chio-fixture-rng` | `crates/tooling/chio-fixture-rng` | 2 | `w2-sweep` | 0 | chio-core-types |
| 2 | `chio-flow` | `crates/security/chio-flow` | 2 | `w2-sweep` | 8 | chio-core-types, chio-security-types |
| 2 | `chio-kernel-core` | `crates/kernel/chio-kernel-core` | 2 | `w2c` | 61 | chio-core-types, chio-security-types |
| 2 | `chio-keyring` | `crates/security/chio-keyring` | 2 | `w2a` | 246 | chio-core-types, chio-file-custody, chio-secure-ipc, chio-security-types |
| 2 | `chio-lineage` | `crates/observability/chio-lineage` | 2 | `w2-sweep` | 28 | chio-core-types |
| 2 | `chio-listing` | `crates/economy/chio-listing` | 2 | `w2e` | 0 | chio-core-types |
| 2 | `chio-pheromone` | `crates/trust/chio-pheromone` | 2 | `w2-trust` | 8 | chio-core-types |
| 2 | `chio-reference-tools` | `crates/tooling/chio-reference-tools` | 2 | `w2-sweep` | 0 | chio-core-types |
| 2 | `chio-release-evidence` | `crates/tooling/chio-release-evidence` | 2 | `w2-sweep` | 7 | chio-core-types |
| 2 | `chio-replay-gate` | `tests/replay` | 2 | `w2-sweep` | 18 | chio-core-types |
| 2 | `chio-reputation` | `crates/trust/chio-reputation` | 2 | `w2-trust` | 18 | chio-core-types |
| 2 | `chio-response-model` | `crates/core/chio-response-model` | 2 | `w2-sweep` | 0 | chio-core-types, chio-security-types |
| 2 | `chio-revocation-oracle` | `crates/trust/chio-revocation-oracle` | 2 | `w2-trust` | 58 | chio-core-types |
| 2 | `chio-rollback-anchor` | `crates/platform/chio-rollback-anchor` | 2 | `w2-sweep` | 0 | chio-core-types, chio-sqlite-file-identity |
| 2 | `chio-runtime-proof-parity` | `crates/kernel/chio-runtime-proof-parity` | 2 | `w2-sweep` | 0 | chio-core-types |
| 2 | `chio-semantic-contracts` | `crates/security/chio-semantic-contracts` | 2 | `w2-sweep` | 7 | chio-core-types, chio-security-types |
| 2 | `chio-swarm-authority` | `crates/kernel/chio-swarm-authority` | 2 | `w2-sweep` | 30 | chio-core-types |
| 2 | `chio-tee-frame` | `crates/trust/chio-tee-frame` | 2 | `w2-trust` | 21 | chio-core-types |
| 3 | `chio-bundle-verify` | `crates/tooling/chio-bundle-verify` | 2 | `w2-sweep` | 8 | chio-core-types, chio-errors, chio-kernel-core, chio-security-types |
| 3 | `chio-cage-init` | `crates/security/chio-cage-init` | 2 | `w2-sweep` | 0 | chio-cage-plan |
| 3 | `chio-cpp-kernel-ffi` | `crates/sdk/chio-cpp-kernel-ffi` | 3 | `w3c` | 36 | chio-core-types, chio-kernel-core |
| 3 | `chio-custody-hw` | `crates/trust/chio-custody-hw` | 2 | `w2-trust` | 73 | chio-core-types, chio-file-custody, chio-revocation-oracle, chio-sqlite-file-identity |
| 3 | `chio-finding` | `crates/economy/chio-finding` | 2 | `w2e` | 78 | chio-core-types, chio-revocation-oracle |
| 3 | `chio-fiscal` | `crates/economy/chio-fiscal` | 2 | `w2e` | 11 | chio-core-types, chio-listing |
| 3 | `chio-governance` | `crates/trust/chio-governance` | 2 | `w2-trust` | 0 | chio-core-types, chio-listing |
| 3 | `chio-guard-registry` | `crates/guards/chio-guard-registry` | 2 | `w2-sweep` | 37 | chio-attest-verify, chio-core-types, chio-egress-contract, chio-reputation |
| 3 | `chio-kernel-browser` | `crates/kernel/chio-kernel-browser` | 3 | `w3c` | 51 | chio-core-types, chio-kernel-core |
| 3 | `chio-quarantine` | `crates/security/chio-quarantine` | 2 | `w2-sweep` | 0 | chio-core-types, chio-response-model, chio-security-types |
| 3 | `chio-recovery` | `crates/security/chio-recovery` | 2 | `w2-sweep` | 5 | chio-core-types, chio-security-types, chio-semantic-contracts |
| 3 | `chio-weights` | `crates/trust/chio-weights` | 2 | `w2-trust` | 8 | chio-attest-verify, chio-core-types, chio-lineage |
| 3 | `reference-swarm` | `examples/reference-swarm` | 2 | `w2-sweep` | 2 | chio-core-types, chio-swarm-authority |
| 4 | `chio-appraisal` | `crates/economy/chio-appraisal` | 2 | `w2e` | 4 | chio-core-types, chio-fiscal |
| 4 | `chio-kernel-mobile` | `crates/kernel/chio-kernel-mobile` | 3 | `w3c` | 73 | chio-core-types, chio-custody-hw, chio-kernel-core |
| 4 | `chio-open-market` | `crates/economy/chio-open-market` | 2 | `w2e` | 17 | chio-core-types, chio-finding, chio-fiscal, chio-governance, chio-listing, chio-pheromone |
| 5 | `chio-federation` | `crates/trust/chio-federation` | 2 | `w2d` | 118 | chio-core-types, chio-listing, chio-metrics-spec, chio-open-market, chio-pheromone, chio-revocation-oracle |
| 5 | `chio-finding-market-store-postgres` | `crates/platform/chio-finding-market-store-postgres` | 2 | `w2-sweep` | 33 | chio-core-types, chio-finding, chio-finding-market-migrations, chio-finding-market-port, chio-open-market |
| 5 | `chio-underwriting` | `crates/economy/chio-underwriting` | 2 | `w2e` | 0 | chio-appraisal, chio-core-types, chio-fiscal |
| 6 | `bilateral-invocation` | `examples/bilateral-invocation` | 2 | `w2-sweep` | 2 | chio-core-types, chio-federation |
| 6 | `chio-credit` | `crates/economy/chio-credit` | 2 | `w2e` | 92 | chio-appraisal, chio-core-types, chio-did, chio-federation, chio-fincred, chio-security-types, chio-underwriting |
| 6 | `chio-finding-market-migrator` | `crates/products/chio-finding-market-migrator` | 2 | `w2-sweep` | 0 | chio-finding-market-store-postgres |
| 6 | `chio-finding-worker` | `crates/platform/chio-finding-worker` | 2 | `w2-sweep` | 17 | chio-core-types, chio-finding-market-store-postgres, chio-security-types |
| 7 | `chio-market` | `crates/economy/chio-market` | 2 | `w2e` | 13 | chio-appraisal, chio-core-types, chio-credit, chio-fiscal, chio-underwriting |
| 7 | `chio-web3` | `crates/economy/chio-web3` | 2 | `w2e` | 66 | chio-core-types, chio-credit |
| 8 | `chio-autonomy` | `crates/economy/chio-autonomy` | 2 | `w2e` | 0 | chio-core-types, chio-market, chio-web3 |
| 9 | `chio-core` | `crates/core/chio-core` | 3 | `w3d` | 25 | chio-appraisal, chio-autonomy, chio-core-types, chio-credit, chio-federation, chio-governance, chio-listing, chio-market, chio-open-market, chio-underwriting, chio-web3 |
| 10 | `chio-ag-ui-proxy` | `crates/protocol/chio-ag-ui-proxy` | 3 | `w3-sweep` | 7 | chio-core, chio-kernel-core |
| 10 | `chio-credentials` | `crates/trust/chio-credentials` | 3 | `w3d` | 122 | chio-core, chio-credit, chio-did, chio-fincred, chio-reputation, chio-revocation-oracle, chio-security-types |
| 10 | `chio-link` | `crates/economy/chio-link` | 3 | `w3e` | 0 | chio-core, chio-egress-contract |
| 10 | `chio-manifest` | `crates/platform/chio-manifest` | 3 | `w3-sweep` | 52 | chio-cage-plan, chio-core, chio-security-types |
| 10 | `chio-metering` | `crates/economy/chio-metering` | 3 | `w3e` | 0 | chio-core |
| 10 | `chio-settle` | `crates/economy/chio-settle` | 3 | `w3e` | 50 | chio-core, chio-credit, chio-egress-contract, chio-federation, chio-finding, chio-open-market, chio-security-types, chio-web3, chio-web3-bindings |
| 10 | `chio-signing-remote` | `crates/trust/chio-signing-remote` | 3 | `w3r` | 65 | chio-core |
| 10 | `chio-workflow` | `crates/platform/chio-workflow` | 3 | `w3-platform` | 19 | chio-core, chio-workflow-preflight |
| 11 | `chio-binding-helpers` | `crates/sdk/chio-binding-helpers` | 3 | `w3x` | 54 | chio-core, chio-manifest |
| 11 | `chio-cage` | `crates/security/chio-cage` | 3 | `w3-sweep` | 19 | chio-cage-init, chio-cage-plan, chio-core, chio-manifest |
| 11 | `chio-selective-disclosure` | `crates/trust/chio-selective-disclosure` | 3 | `w3-sweep` | 37 | chio-core-types, chio-disclosure-lineage, chio-workflow |
| 11 | `chio-tool-call-fabric` | `crates/protocol/chio-tool-call-fabric` | 3 | `w3-sweep` | 10 | chio-core-types, chio-manifest, chio-security-types |
| 11 | `xtask` | `xtask` | 3 | `w3x` | 20 | chio-core-types, chio-eval-receipt, chio-manifest, chio-predicate-dag, chio-spec-codegen, chio-spec-validate |
| 12 | `chio-attest-buyer-core` | `crates/trust/chio-attest-buyer-core` | 3 | `w3-sweep` | 1 | chio-core-types, chio-federation, chio-governance, chio-selective-disclosure, chio-workflow |
| 12 | `chio-bindings-ffi` | `crates/sdk/chio-bindings-ffi` | 3 | `w3-sweep` | 14 | chio-binding-helpers |
| 12 | `chio-kernel` | `crates/kernel/chio-kernel` | 3 | `w3a-0` | 1094 | chio-appraisal, chio-bounded, chio-core, chio-core-types, chio-credit, chio-custody-hw, chio-egress-contract, chio-federation, chio-kernel-core, chio-link, chio-log-redact, chio-manifest, chio-metrics-spec, chio-response-model, chio-security-types, chio-settle, chio-supervisor, chio-swarm-authority, chio-tool-call-fabric, chio-underwriting, chio-weights |
| 12 | `chio-provider-adapter-core` | `crates/protocol/chio-provider-adapter-core` | 3 | `w3-sweep` | 0 | chio-core-types, chio-tool-call-fabric |
| 13 | `chio-a2a-adapter` | `crates/protocol/chio-a2a-adapter` | 4 | `w4-protocol` | 87 | chio-core-types, chio-egress-contract, chio-kernel, chio-manifest, chio-security-types |
| 13 | `chio-anchor` | `crates/economy/chio-anchor` | 4 | `w4-sweep` | 36 | chio-core, chio-egress-contract, chio-kernel, chio-kernel-core, chio-metrics-spec, chio-security-types, chio-web3-bindings |
| 13 | `chio-anthropic-tools-adapter` | `crates/protocol/chio-anthropic-tools-adapter` | 4 | `w4-protocol` | 4 | chio-core-types, chio-manifest, chio-provider-adapter-core, chio-tool-call-fabric |
| 13 | `chio-bedrock-converse-adapter` | `crates/protocol/chio-bedrock-converse-adapter` | 4 | `w4-protocol` | 7 | chio-attest-verify, chio-core-types, chio-manifest, chio-provider-adapter-core, chio-tool-call-fabric |
| 13 | `chio-cohere-tools-adapter` | `crates/protocol/chio-cohere-tools-adapter` | 4 | `w4-protocol` | 5 | chio-core-types, chio-manifest, chio-provider-adapter-core, chio-tool-call-fabric |
| 13 | `chio-config` | `crates/platform/chio-config` | 4 | `w4-platform` | 2 | chio-core, chio-kernel |
| 13 | `chio-cross-protocol` | `crates/protocol/chio-cross-protocol` | 4 | `w4-protocol` | 17 | chio-core-types, chio-kernel, chio-manifest |
| 13 | `chio-edge-metrics` | `crates/protocol/chio-edge-metrics` | 4 | `w4-protocol` | 0 | chio-kernel, chio-metrics-spec |
| 13 | `chio-federation-authority` | `crates/trust/chio-federation-authority` | 4 | `w4-trust` | 44 | chio-attest-buyer-core, chio-core-types, chio-federation, chio-governance |
| 13 | `chio-finding-hosted-edge` | `crates/platform/chio-finding-hosted-edge` | 4 | `w4-platform` | 19 | chio-core-types, chio-finding, chio-finding-market-port, chio-kernel, chio-metrics-spec, chio-security-types |
| 13 | `chio-finding-verifier` | `crates/trust/chio-finding-verifier` | 4 | `w4-trust` | 10 | chio-appraisal, chio-core-types, chio-finding, chio-fiscal, chio-kernel, chio-kernel-core |
| 13 | `chio-gemini-tools-adapter` | `crates/protocol/chio-gemini-tools-adapter` | 4 | `w4-protocol` | 5 | chio-core-types, chio-manifest, chio-provider-adapter-core, chio-tool-call-fabric |
| 13 | `chio-groq-tools-adapter` | `crates/protocol/chio-groq-tools-adapter` | 4 | `w4-protocol` | 3 | chio-core-types, chio-manifest, chio-provider-adapter-core, chio-tool-call-fabric |
| 13 | `chio-http-session` | `crates/platform/chio-http-session` | 4 | `w4-platform` | 0 | chio-bounded, chio-kernel |
| 13 | `chio-mercury-core` | `crates/products/chio-mercury-core` | 4 | `w4-sweep` | 15 | chio-core-types, chio-kernel, chio-kernel-core |
| 13 | `chio-mistral-tools-adapter` | `crates/protocol/chio-mistral-tools-adapter` | 4 | `w4-protocol` | 4 | chio-core-types, chio-manifest, chio-provider-adapter-core, chio-tool-call-fabric |
| 13 | `chio-ollama-tools-adapter` | `crates/protocol/chio-ollama-tools-adapter` | 4 | `w4-protocol` | 5 | chio-core-types, chio-manifest, chio-provider-adapter-core, chio-tool-call-fabric |
| 13 | `chio-otel-receipt-exporter` | `crates/observability/chio-otel-receipt-exporter` | 4 | `w4-sweep` | 3 | chio-core, chio-kernel, chio-metrics-spec |
| 13 | `chio-pheromone-runtime` | `crates/trust/chio-pheromone-runtime` | 1 | `w1x-pheromone-transit-deletion` | 1 | chio-attest-buyer-core, chio-core-types, chio-federation, chio-pheromone |
| 13 | `chio-process` | `crates/kernel/chio-process` | 4 | `w4-kernel` | 47 | chio-cage-plan, chio-core-types, chio-kernel, chio-manifest, chio-security-types |
| 13 | `chio-runtime-core` | `crates/kernel/chio-runtime-core` | 4 | `w4-kernel` | 64 | chio-attest-buyer-core, chio-core-types, chio-federation, chio-kernel, chio-runtime-proof-parity, chio-security-types, chio-sqlite-file-identity, chio-swarm-authority, chio-weights, chio-workflow |
| 13 | `chio-security-kernel` | `crates/security/chio-security-kernel` | 4 | `w4-sweep` | 26 | chio-core, chio-core-types, chio-decoy, chio-flow, chio-kernel, chio-security-types |
| 13 | `chio-siem` | `crates/observability/chio-siem` | 4 | `w4-sweep` | 29 | chio-core-types, chio-egress-contract, chio-kernel, chio-log-redact |
| 13 | `chio-trace-validate` | `crates/tooling/chio-trace-validate` | 4 | `w4-sweep` | 7 | chio-core-types, chio-kernel |
| 14 | `chio-acp-proxy` | `crates/protocol/chio-acp-proxy` | 4 | `w4-protocol` | 37 | chio-core-types, chio-cross-protocol, chio-kernel, chio-kernel-core, chio-manifest, chio-security-types |
| 14 | `chio-attest-buyer` | `crates/trust/chio-attest-buyer` | 4 | `w4-trust` | 0 | chio-attest-buyer-core, chio-core-types, chio-runtime-core |
| 14 | `chio-attest-loopback` | `crates/trust/chio-attest-loopback` | 4 | `w4-trust` | 4 | chio-attest-buyer-core, chio-core-types, chio-federation, chio-federation-authority, chio-governance, chio-selective-disclosure, chio-workflow |
| 14 | `chio-finding-challenge` | `crates/trust/chio-finding-challenge` | 4 | `w4-trust` | 4 | chio-core-types, chio-finding, chio-finding-verifier, chio-kernel, chio-kernel-core, chio-open-market |
| 14 | `chio-formal-diff-tests` | `formal/diff-tests` | 4 | `w4-sweep` | 5 | chio-anchor, chio-core-types, chio-kernel, chio-kernel-core, chio-runtime-core |
| 14 | `chio-guards` | `crates/guards/chio-guards` | 4 | `w4-guards` | 74 | chio-core, chio-decision-model, chio-fixed, chio-http-session, chio-kernel, chio-predicate-dag, chio-security-types, chio-weights |
| 14 | `chio-http-core` | `crates/platform/chio-http-core` | 4 | `w4-platform` | 57 | chio-core-types, chio-cross-protocol, chio-egress-contract, chio-errors, chio-kernel, chio-metrics-spec, chio-security-types |
| 14 | `chio-mcp-edge` | `crates/protocol/chio-mcp-edge` | 4 | `w4-protocol` | 56 | chio-core-types, chio-cross-protocol, chio-edge-metrics, chio-kernel, chio-manifest, chio-security-types |
| 14 | `chio-openai-adapter` | `crates/protocol/chio-openai-adapter` | 4 | `w4-protocol` | 6 | chio-core-types, chio-cross-protocol, chio-kernel, chio-manifest, chio-provider-adapter-core, chio-security-types, chio-tool-call-fabric |
| 14 | `chio-pheromone-relay` | `crates/trust/chio-pheromone-relay` | 1 | `w1x-pheromone-transit-deletion` | 0 | chio-core-types, chio-egress-contract, chio-federation, chio-http-serve, chio-pheromone-runtime |
| 14 | `chio-transaction-passport` | `crates/platform/chio-transaction-passport` | 4 | `w4-platform` | 89 | chio-core-types, chio-finding, chio-finding-verifier, chio-open-market |
| 14 | `otel-genai` | `examples/otel-genai` | 4 | `w4-sweep` | 1 | chio-core-types, chio-kernel, chio-otel-receipt-exporter |
| 15 | `chio-a2a-edge` | `crates/protocol/chio-a2a-edge` | 4 | `w4-protocol` | 36 | chio-core-types, chio-cross-protocol, chio-edge-metrics, chio-kernel, chio-manifest, chio-mcp-edge, chio-security-types |
| 15 | `chio-acp-edge` | `crates/protocol/chio-acp-edge` | 4 | `w4-protocol` | 59 | chio-core-types, chio-cross-protocol, chio-edge-metrics, chio-kernel, chio-manifest, chio-mcp-edge, chio-security-types |
| 15 | `chio-data-guards` | `crates/guards/chio-data-guards` | 4 | `w4-guards` | 3 | chio-core, chio-guards, chio-kernel, chio-metering, chio-security-types |
| 15 | `chio-external-guards` | `crates/guards/chio-external-guards` | 4 | `w4-guards` | 2 | chio-core-types, chio-egress-contract, chio-guards, chio-kernel |
| 15 | `chio-federation-transport-iroh` | `crates/trust/chio-federation-transport-iroh` | 4 | `w4i` | 62 | chio-core-types, chio-federation, chio-metrics-spec, chio-pheromone-relay, chio-revocation-oracle |
| 15 | `chio-mcp-adapter` | `crates/protocol/chio-mcp-adapter` | 4 | `w4-protocol` | 10 | chio-cage, chio-core-types, chio-kernel, chio-manifest, chio-mcp-edge, chio-security-types |
| 15 | `chio-mcp-adapter-integration` | `integrations/mcp-adapter` | 4 | `w4-sweep` | 1 | chio-mcp-edge |
| 15 | `chio-openapi` | `crates/protocol/chio-openapi` | 4 | `w4-protocol` | 0 | chio-core-types, chio-http-core, chio-log-redact |
| 15 | `chio-policy` | `crates/guards/chio-policy` | 4 | `w4-guards` | 11 | chio-appraisal, chio-core, chio-guards, chio-kernel, chio-security-types |
| 15 | `chio-provider-conformance` | `crates/protocol/chio-provider-conformance` | 4 | `w4-protocol` | 13 | chio-anthropic-tools-adapter, chio-bedrock-converse-adapter, chio-cohere-tools-adapter, chio-core-types, chio-gemini-tools-adapter, chio-groq-tools-adapter, chio-manifest, chio-mistral-tools-adapter, chio-ollama-tools-adapter, chio-openai-adapter, chio-provider-adapter-core, chio-tool-call-fabric |
| 15 | `chio-risk-comptroller` | `crates/platform/chio-risk-comptroller` | 4 | `w4-platform` | 11 | chio-core-types, chio-transaction-passport |
| 15 | `chio-three-vendor-example` | `examples/chio-3vendor` | 4 | `w4-sweep` | 2 | chio-attest-loopback, chio-core-types, chio-federation, chio-pheromone, chio-pheromone-relay, chio-pheromone-runtime |
| 15 | `chio-tower` | `crates/protocol/chio-tower` | 4 | `w4-protocol` | 10 | chio-core-types, chio-http-core, chio-kernel, chio-metrics-spec, chio-security-types |
| 15 | `chio-wasm-guards` | `crates/guards/chio-wasm-guards` | 4 | `w4-guards` | 33 | chio-config, chio-core, chio-guards, chio-kernel, chio-metrics-spec |
| 15 | `hello-mcp` | `examples/hello-mcp` | 4 | `w4-sweep` | 7 | chio-core, chio-kernel, chio-manifest, chio-mcp-edge |
| 16 | `chio-commerce-order` | `crates/platform/chio-commerce-order` | 4 | `w4-platform` | 20 | chio-core-types, chio-credit, chio-risk-comptroller |
| 16 | `chio-e2e` | `tests/e2e` | 4 | `w4-sweep` | 24 | chio-core-types, chio-guards, chio-kernel, chio-wasm-guards |
| 16 | `chio-enterprise-export` | `crates/platform/chio-enterprise-export` | 4 | `w4-platform` | 12 | chio-core-types, chio-risk-comptroller, chio-transaction-passport |
| 16 | `chio-openapi-mcp-bridge` | `crates/protocol/chio-openapi-mcp-bridge` | 4 | `w4-protocol` | 6 | chio-core-types, chio-egress-contract, chio-kernel, chio-manifest, chio-mcp-edge, chio-openapi |
| 16 | `chio-trust-market-context` | `crates/platform/chio-trust-market-context` | 4 | `w4-platform` | 8 | chio-core-types, chio-risk-comptroller, chio-transaction-passport |
| 16 | `cross-provider-policy` | `examples/cross-provider-policy` | 4 | `w4-sweep` | 0 | chio-provider-conformance |
| 16 | `hello-a2a` | `examples/hello-a2a` | 4 | `w4-sweep` | 7 | chio-a2a-edge, chio-core, chio-kernel, chio-manifest |
| 16 | `hello-acp` | `examples/hello-acp` | 4 | `w4-sweep` | 7 | chio-acp-edge, chio-core, chio-kernel, chio-manifest |
| 16 | `hello-tool` | `examples/hello-tool` | 4 | `w4-sweep` | 2 | chio-core-types, chio-kernel, chio-manifest, chio-mcp-adapter |
| 17 | `chio-agent-web-interop` | `crates/platform/chio-agent-web-interop` | 4 | `w4-platform` | 17 | chio-commerce-order, chio-core-types, chio-transaction-passport |
| 18 | `chio-proof-room` | `crates/products/chio-proof-room` | 5 | `w5-sweep` | 32 | chio-agent-web-interop, chio-commerce-order, chio-core-types, chio-disclosure-lineage, chio-egress-contract, chio-enterprise-export, chio-http-serve, chio-risk-comptroller, chio-runtime-proof-parity, chio-selective-disclosure, chio-swarm-authority, chio-transaction-passport, chio-trust-market-context, chio-web3, chio-workflow-preflight |
| 18 | `chio-store-sqlite` | `crates/platform/chio-store-sqlite` | 5 | `w5-store-sqlite` | 419 | chio-agent-web-interop, chio-core-types, chio-credit, chio-federation, chio-federation-authority, chio-finding, chio-fiscal, chio-kernel, chio-kernel-core, chio-rollback-anchor, chio-security-types, chio-semantic-contracts, chio-settle, chio-sqlite-file-identity, chio-supervisor, chio-swarm-authority, chio-transaction-passport, chio-workflow |
| 19 | `chio-conformance` | `crates/tooling/chio-conformance` | 5 | `w5-tooling` | 126 | chio-core-types, chio-kernel, chio-selective-disclosure, chio-store-sqlite, chio-trace-validate, chio-workflow |
| 19 | `chio-loadgen` | `bench/chio-loadgen` | 5 | `w5-sweep` | 1 | chio-core, chio-kernel, chio-store-sqlite |
| 19 | `chio-runtime` | `crates/kernel/chio-runtime` | 5 | `w5-sweep` | 2 | chio-core-types, chio-kernel, chio-runtime-core, chio-store-sqlite, chio-swarm-authority, chio-weights |
| 19 | `chio-runtime-harness` | `crates/kernel/chio-runtime-harness` | 5 | `w5-sweep` | 6 | chio-attest-buyer-core, chio-attest-loopback, chio-core, chio-core-types, chio-federation, chio-kernel, chio-runtime-core, chio-security-types, chio-store-sqlite |
| 19 | `chio-secret-broker` | `crates/security/chio-secret-broker` | 5 | `w5-security` | 249 | chio-core-types, chio-file-custody, chio-kernel, chio-manifest, chio-mcp-adapter, chio-secure-ipc, chio-security-types, chio-store-sqlite |
| 19 | `chio-tee` | `crates/trust/chio-tee` | 5 | `w5-sweep` | 7 | chio-core-types, chio-data-guards-redactors-default, chio-store-sqlite, chio-tee-frame |
| 20 | `chio-chaos` | `bench/chio-chaos` | 5 | `w5-sweep` | 0 | chio-core-types, chio-kernel, chio-loadgen, chio-store-sqlite |
| 20 | `chio-control-plane` | `crates/platform/chio-control-plane` | 5 | `w5-control-plane` | 695 | chio-agent-web-interop, chio-appraisal, chio-bundle-verify, chio-commerce-order, chio-conformance, chio-core, chio-core-types, chio-credentials, chio-data-guards, chio-decoy, chio-did, chio-egress-contract, chio-enterprise-export, chio-errors, chio-external-guards, chio-federation, chio-finding, chio-finding-challenge, chio-finding-hosted-edge, chio-finding-market-store-postgres, chio-finding-verifier, chio-finding-worker, chio-fiscal, chio-flow, chio-guards, chio-http-core, chio-http-serve, chio-kernel, chio-kernel-core, chio-keyring, chio-log-redact, chio-manifest, chio-mcp-adapter, chio-metrics-spec, chio-open-market, chio-policy, chio-quarantine, chio-reputation, chio-response-model, chio-revocation-oracle, chio-risk-comptroller, chio-secure-ipc, chio-security-kernel, chio-security-types, chio-settle, chio-siem, chio-signing-remote, chio-spec-validate, chio-store-sqlite, chio-transaction-passport, chio-trust-market-context, chio-underwriting |
| 20 | `chio-replay-corpus` | `crates/trust/chio-replay-corpus` | 5 | `w5-sweep` | 13 | chio-core-types, chio-tee, chio-tee-frame |
| 21 | `chio-active-response-authority` | `crates/security/chio-active-response-authority` | 6 | `w6-sweep` | 5 | chio-control-plane, chio-core, chio-secure-ipc, chio-security-types, chio-sqlite-file-identity |
| 21 | `chio-api-protect` | `crates/products/chio-api-protect` | 6 | `w6-products` | 72 | chio-control-plane, chio-core-types, chio-guards, chio-http-core, chio-http-serve, chio-kernel, chio-metrics-spec, chio-openapi, chio-security-types, chio-store-sqlite |
| 21 | `chio-arena` | `crates/core/chio-arena` | 6 | `w6-sweep` | 6 | chio-core-types, chio-kernel, chio-replay-corpus, chio-tee-frame |
| 21 | `chio-finding-market-canary` | `crates/products/chio-finding-market-canary` | 6 | `w6-products` | 2 | chio-control-plane, chio-core-types, chio-egress-contract, chio-finding, chio-finding-market-store-postgres, chio-finding-worker |
| 21 | `chio-finding-market-server` | `crates/products/chio-finding-market-server` | 6 | `w6-products` | 4 | chio-control-plane, chio-core-types, chio-finding-hosted-edge, chio-finding-market-store-postgres |
| 21 | `chio-finding-worker-daemon` | `crates/products/chio-finding-worker` | 6 | `w6-products` | 0 | chio-control-plane, chio-core-types, chio-finding-hosted-edge, chio-finding-market-store-postgres, chio-finding-worker |
| 21 | `chio-mcp-remote` | `crates/protocol/chio-mcp-remote` | 6 | `w6-protocol` | 109 | chio-control-plane, chio-core-types, chio-egress-contract, chio-errors, chio-file-custody, chio-http-serve, chio-kernel, chio-log-redact, chio-manifest, chio-mcp-adapter, chio-metrics-spec, chio-secure-ipc, chio-security-types, chio-store-sqlite |
| 21 | `chio-mercury` | `crates/products/chio-mercury` | 6 | `w6-products` | 5 | chio-bundle-verify, chio-control-plane, chio-core-types, chio-kernel, chio-kernel-core, chio-mercury-core, chio-store-sqlite |
| 21 | `chio-wall` | `crates/products/chio-wall` | 6 | `w6-products` | 11 | chio-control-plane, chio-core, chio-guards, chio-kernel, chio-metrics-spec, chio-siem, chio-store-sqlite, chio-wall-core |
| 22 | `chio-hosted-mcp` | `crates/protocol/chio-hosted-mcp` | 6 | `w6-protocol` | 0 | chio-control-plane, chio-mcp-remote |
| 23 | `chio-cli` | `crates/products/chio-cli` | 6 | `w6-cli` | 544 | chio-acp-proxy, chio-active-response-authority, chio-api-protect, chio-appraisal, chio-arena, chio-attest-buyer, chio-attest-buyer-core, chio-attest-loopback, chio-attest-verify, chio-bundle-verify, chio-cage, chio-commerce-order, chio-conformance, chio-control-plane, chio-core, chio-core-types, chio-credentials, chio-data-guards, chio-did, chio-egress-contract, chio-errors, chio-external-guards, chio-federation, chio-federation-authority, chio-federation-transport-iroh, chio-file-custody, chio-finding, chio-finding-verifier, chio-flow, chio-guard-registry, chio-guards, chio-hosted-mcp, chio-http-serve, chio-kernel, chio-kernel-core, chio-keyring, chio-lineage, chio-listing, chio-log-redact, chio-manifest, chio-mcp-adapter, chio-mcp-remote, chio-metrics-spec, chio-open-market, chio-pheromone, chio-pheromone-relay, chio-pheromone-runtime, chio-policy, chio-process, chio-proof-room, chio-replay-corpus, chio-reputation, chio-revocation-oracle, chio-runtime, chio-runtime-core, chio-runtime-harness, chio-secret-broker, chio-secure-ipc, chio-security-kernel, chio-security-types, chio-selective-disclosure, chio-settle, chio-spec-validate, chio-store-sqlite, chio-swarm-authority, chio-tee-frame, chio-tool-call-fabric, chio-trace-validate, chio-transaction-passport, chio-underwriting, chio-wasm-guards, chio-web3, chio-weights, chio-workflow |

## Dev-dependency back edges (rule 4)

| Crate (owner) | Needs in tests (owner) |
|---|---|
| `chio-acp-edge` (`w4-protocol`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-conformance` (`w5-tooling`) | `chio-api-protect` (`w6-products`) |
| `chio-conformance` (`w5-tooling`) | `chio-mcp-remote` (`w6-protocol`) |
| `chio-core-types` (`w1a`) | `chio-semantic-contracts` (`w2-sweep`) |
| `chio-finding-market-store-postgres` (`w2-sweep`) | `chio-secret-broker` (`w5-security`) |
| `chio-guards` (`w4-guards`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-http-core` (`w4-platform`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-kernel` (`w3a-0`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-mcp-edge` (`w4-protocol`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-pheromone-relay` (`w1x-pheromone-transit-deletion`) | `chio-pheromone` (`w2-trust`) |
| `chio-process` (`w4-kernel`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-quarantine` (`w2-sweep`) | `chio-kernel` (`w3a-0`) |
| `chio-runtime-core` (`w4-kernel`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-security-kernel` (`w4-sweep`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-settle` (`w3e`) | `chio-anchor` (`w4-sweep`), `chio-kernel` (until w3e-3 removes the dev edge) |
| `chio-tower` (`w4-protocol`) | `chio-store-sqlite` (`w5-store-sqlite`) |
| `chio-web3-bindings` (`w2e`) | `chio-core` (`w3d`) |
| `chio-web3-bindings` (`w2e`) | `chio-link` (`w3e`) |
| `chio-weights` (`w2-trust`) | `chio-provider-conformance` (`w4-protocol`) |
| `xtask` (`w3x`) | `chio-formal-diff-tests` (`w4-sweep`) |

## Deferred test targets ledger (chio-lead, 2026-12-12)

Under amended rule 4, cargo applies dev-dependencies to the whole package, so every test target and bench of a crate with a back edge is deferred until its last later-wave dev-dependency is migrated. The earlier card's lane probe runs the targets that do not use the blocking crate, but the committed tree runs them only when the re-run owner lands.

**Rules:**
- The card that lands an entry adds the exact target names it could not run in the committed tree, and its lane probe results.
- The re-run owner runs every listed target in the committed tree and marks the row `cleared` with the commit.
- The w9 checklist requires every row to be `cleared`, or `deleted` where the crate is deleted.

| Crate | Deferred targets | Blocked by (dev-dep) | Re-run owner | Status |
|---|---|---|---|---|
| `chio-core-types` | all test targets and benches | `chio-semantic-contracts` | `w2-sweep` | open |
| `chio-pheromone-relay` | all | `chio-pheromone` | none: w1x deletes the crate | open until w1x deletion is verified |
| `chio-web3-bindings` | all, including `tests/parity.rs` | `chio-core`, `chio-link` | `w3e` (the later of w3d and w3e) | open |
| `chio-weights` | all | `chio-provider-conformance` | `w4-protocol` | open |
| `chio-quarantine` | lib unit tests; tests correlation, response_dispatch, response_dry_run, response_executor, response_scheduler, response_simulation_projection, rules, state_machine (the probe runs correlation, response_dry_run, response_executor, response_scheduler, rules, state_machine) | `chio-kernel` | `w3a-0` (PR-B) | open |
| `chio-finding-market-store-postgres` | lib unit tests; tests postgres_store (feature postgres-integration), worker_lease_api; example agent_jobs (the probe runs lib, worker_lease_api, postgres_store) | `chio-secret-broker` | `w5-security` | open |
| `chio-kernel` | all 29 test targets and 13 benches | `chio-store-sqlite` | `w5-store-sqlite` | open |
| `chio-settle` | all | `chio-anchor`, `chio-kernel` | `w3e-3` proves kernel edge gone, `w4-sweep` re-runs all | open |
| `xtask` | all | `chio-formal-diff-tests` | `w4-sweep` | open |
| `chio-acp-edge`, `chio-mcp-edge`, `chio-tower` | all | `chio-store-sqlite` | `w5-store-sqlite` | open |
| `chio-guards` | all | `chio-store-sqlite` | `w5-store-sqlite` | open |
| `chio-http-core` | all | `chio-store-sqlite` | `w5-store-sqlite` | open |
| `chio-process`, `chio-runtime-core` | all | `chio-store-sqlite` | `w5-store-sqlite` | open |
| `chio-security-kernel` | all | `chio-store-sqlite` | `w5-store-sqlite` | open |
| `chio-revocation-oracle` | the two test targets that need w2d and w2c crates (w2-trust B6) | w2d and w2c crates | `w2d` | open |
| `chio-conformance` | all | `chio-api-protect`, `chio-mcp-remote` | the later of `w6-products` and `w6-protocol` | open |

"all" is replaced by the exact target names when the landing card records them.

## New crates created by the cutover (not on main)

| Crate | Owner card | Wave |
|---|---|---|
| `chio-keylog-verify` | `w2a` (split from chio-keyring; N4 B-N4-1) | 2 |
| `chio-sealer-ipc`, `chio-sealer` | `w3s` | 3 |
| `chio-lms` | `c1` (project/pq-contracts) | C |
