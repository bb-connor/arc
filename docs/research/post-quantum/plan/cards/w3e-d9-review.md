# w3e B1 independent review of D9

**HOLD deletion. Proceed with w3e-4 including c5 first.** The lead's conditional approval at 23:19 ET requires absence of both a production signer and a production-configurable authority. Both exist in the library. Preserve the channel family pending B3 migration or a new explicit product decision covering the public surface. Do not clear D9 on an empty search for callers of one signing method.

Source review of ARC `2949907fc5c777906839d5e9eb70dc89437fa073`, 2026-12-12 UTC. Registry cross-check at `4a714068aa`. High confidence in the source paths and the hold. No runtime execution or downstream usage claim. The default shipped binary's ability to enter the full path remains unverified.

## Findings

Paths below use K = `crates/kernel/chio-kernel/src`, S = `crates/economy/chio-settle/src`, P = `crates/platform/chio-store-sqlite/src`.

1. **Two signing APIs.** All 78 literal `ChannelSignatureV1::sign` calls in `crates/` are in tests. That method is public in S/channel/signed.rs:63-79. The separate public `ChannelTerminalOutcomeCommitmentBodyV1::sign` calls `sign_wrapped` in S/channel/terminal_outcome.rs:73-80. The test guard at lines 94-95 covers the later helper. S/lib.rs:9-14 and S/channel/mod.rs:19-35 expose the module and APIs under the default web3 feature (chio-settle/Cargo.toml:15). The kernel admission module is available in normal non-loom builds (K/lib.rs:52-53).
2. **Configurable authority.** K/lib.rs:53,686 exports admission types and `ChioKernel`. K/kernel/construction.rs:817,868-877 exposes durable admission setup and `ChioKernel::set_channel_terminal_authority`. The latter needs a durable store. The preceding test-only attribute applies to a different method. The setter accepts an external implementation of the public `QualifiedChannelTerminalAuthority: Send + Sync` (K/admission_operation.rs:76, admission_operation/projection.rs:29-30, admission_operation/projection/channel_terminal_authority.rs:130-146). S/channel/reservation.rs:327 and terminal.rs:243 expose verification constructors for the reservation and advance. The only implementation found in crates is the injected test authority (K/admission_operation/projection/channel_terminal_tests/authority.rs:23). That leaves the production library extension point intact.
3. **Concrete non-test signer.** K/admission_operation/identity.rs:222-283 permits channel participation for tool dispatch with broker attempt, budget capture and obligation, without payment, supplemental authorization or credit exposure. K/kernel/admission_coordinator/terminal.rs:1650-1665 passes the configured authority and kernel keypair into K/admission_operation/projection/channel_terminal_authority.rs:172-197. Missing authority refuses. After loading the admitted reservation, this calls K/tool_outcome/release/terminal.rs:209-269, which checks bindings, builds the body, **signs at line 255** and verifies at 261. This is separate from the test entry point at 191.
4. **Role evidence.** At `4a714068aa`, `crates/core/chio-core-types/src/signed_artifact/roles.rs:19,165-173` maps terminal outcome commitment to Receipt and nine other channel schemas to Subject. Preserve the Receipt assignment. Resolve B3 for party, funding, reservation and publisher authorization before changing the nine. A single schema label alone cannot enforce two different reservation slots. Test substitution in both directions.

## Consumer and artifact map

This is a review checklist for migration or a later approved removal. Re-run it against the integration head before changing scope. Preserve unrelated transport channels and the non-channel branches of shared admission, receipt and settlement types.

| Owner | Surface and required check |
|---|---|
| w3e-3, w3e-4 | S/channel/** including fixtures under tests, S/lib.rs exports, crate README and ARCHITECTURE, tests/channel_schemas.rs. Isolate c5 changes in S/evm/{mod,prepare,types,tests}. The authorized Merkle release removal does not retire terminal outcome signing. |
| w1a, w1b, freeze | chio-core-types/src/receipt/{body,economics}.rs including `chio.channel.receipt-metadata.v1`, signed_artifact.rs, signed_artifact/schema_specs/core_artifacts.rs, role table, tests/{receipt_metadata_registry,signed_artifact_schema}.rs and _generated/chio_wire_v1.rs. Reconcile exact id sets in both directions. |
| w3a-0 and kernel owner | K/admission_operation/{identity,state,projection,remote_projection}.rs, projection/{capabilities,participant_evidence,channel_terminal,channel_terminal_authority}.rs and test modules. K/kernel/{construction,admission_coordinator,settlement_observer}.rs, admission_coordinator/{terminal,return_context/participants}.rs, K/tool_outcome/release.rs and release/{terminal,tests}.rs. Preserve refusal of malformed or unsupported channel metadata and missing authority. Never silently settle channel receipts as ordinary ones (settlement_observer.rs:208-230). |
| w5 | P/channel_lifecycle_store* and channel_release_publisher_store* including SQL, qualification, persistence, recovery and test fixtures. P/admission_operation_store.{rs,sql} and obligation, participant, projection and schema submodules, economic_state_cache*, lib.rs, serving_owner* including global commit references, text bounds and admission tests. Check removed c5 input types separately. |
| w2d and conformance | chio-federation/src/frost/{action,mod,registry,types}.rs, federation tests, chio-conformance/tests/frost_quorum.rs and the channel-close quorum replacement. Keep distinct domain refusal tests. |
| Freeze and specification | spec/PROTOCOL.md:432,535, spec/schemas/registry.json, signed-artifact-schemas.json, MANIFEST.sha256, chio-wire/v1/README.md, kernel/signed-admission-terminal-projection.schema.json under that wire tree, spec/wire-schemas.lock and wire-schemas-unpinned.md. Check spec/fixtures/shared-security-identifiers.json:226. |
| w7 and w8 | Go chio-go-http/types.go and chio-go/invariants/signed_artifact_schemas_gen.go. Python chio-py generated invariants and chio-sdk-python generated economy bodies, kernel projection and package exports. TypeScript chio-ts generated invariants and packages/conformance/src/_generated/index.ts. Regenerate tests/bindings/vectors/signing/wrapper/v1.json and examples below. Check scripts/check-self-key-verify.py:227-228,236 and affected inventory/baseline entries. |

**Published schema families on the pinned tree.** Under spec/schemas, chio-economy/channel-*.v1.json has 11 files. Ten have companion chio-wire/v1/economy/channel-*-body.schema.json and signed examples. Their suffixes are close, dispute, funding-acknowledgement, funding-evidence, open, open-intent, release-authorization, reservation, state and terminal-outcome-commitment. The eleventh is transition-replay. Check all 11 captured examples under signed-artifact-examples/chio.channel.* (two for state) and mixed examples in chio.economy.anchor-view.v1 (1, 7), chio.economy.state-batch.v1 (2, 4), and chio.signed-admission-terminal-projection.v1 (5). Regenerate shared fixtures from their owners. A matched field alone does not justify deleting the containing schema or example.

## Reproduction

From ARC with the pinned objects available, these source checks require no build.

```sh
base=2949907fc5c777906839d5e9eb70dc89437fa073
git grep -nE 'ChannelSignatureV1::sign|sign_channel_terminal_outcome_commitment|body.sign\(kernel_keypair\)|QualifiedChannelTerminalAuthority|set_channel_terminal_authority' "$base" -- crates
git grep -nE 'pub fn sign|sign_wrapped' "$base" -- crates/economy/chio-settle/src/channel
git grep -nF 'chio.channel.' 4a714068aa -- crates/core/chio-core-types/src/signed_artifact/roles.rs
git ls-tree -r --name-only "$base" spec/schemas | grep -E '/channel-|/chio\.channel\.'
git grep -IlE 'chio\.channel\.|chio_settle::channel|Channel(Terminal|Reservation|Release|Lifecycle|Receipt|Close)|channel_(terminal|reservation|release|lifecycle|predecessor)' "$base" -- crates spec sdks scripts tests
```

Before reopening D9, require a fresh lead ruling acknowledging both public APIs, an owner for every affected surface, an OQ19 public cut entry if removed, and a consumer check against the new head. The absence condition already failed on this pin.
