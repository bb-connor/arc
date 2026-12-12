# Role table: open questions for the lead (one batch)

- **Date:** 2026-12-12. **Author:** fresh card author for the plan steward.
- **Ref read:** arc `origin/main` `2949907fc5`.
- **Scope:** the 6 ids of the 206 that the rulings D1 to D6 do not settle. Every other id has a final class in `role-table-ruled.md`. Each row has a concrete recommendation.
- **Paths:** `PH` = `crates/trust/chio-pheromone/src`, `PR` = `crates/trust/chio-pheromone-relay/src`, `CLI` = `crates/products/chio-cli/src/cli/chio/dispatch`.

## Why the pheromone ids are open

Five ids are verified in production, and nothing in `crates`, `sdks`, `tools` or `scripts` signs them. The only signers are `examples/` and the fixtures in `examples/chio-3vendor/fixtures/pheromone/`. Read literally, D2 deletes all five.

The deleted verifier branches would then be whole production commands, not single checks:
- `chio pheromone receive` (`CLI/pheromone/runtime.rs:8-31`) cannot run without a signed transit policy.
- The production relay profile refuses to run without a signed peer-directory bundle (`CLI/pheromone/directory.rs:180-196`).

The lead has also ruled that the relay alert and archive manifests go to TransportAuth, which treats the relay as live. Deleting the whole pheromone receive path is a scope decision beyond "the verifier branch", so these five stay open.

**Recommendation for all five.** Keep the subsystem. Name the missing producers, and add the operator signing commands next to their siblings in `CLI/runtime/signing.rs:7-80`. If the lead prefers deletion, the five ids, `chio pheromone receive`, the relay's production directory path and the three TransportAuth relay ids all go together, as one flow (D1).

## Questions

| id | evidence (origin/main) | recommendation |
|---|---|---|
| `chio.pheromone-deposit.v1` | Signed only by `sign_deposit` (`PH/lib.rs:490-497`), whose only caller is `crates/trust/chio-federation-transport-iroh/examples/fanout_gossip.rs:230`. No `PheromoneDepositBody` is built outside tests and examples, and no SDK signs one. Verified in production at `PH/validation.rs:119-166` via `crates/trust/chio-pheromone-runtime/src/store.rs:478` and `crates/economy/chio-open-market/src/finding_pheromone.rs:174`. The verifier refuses a kernel key (`PH/validation.rs:122-127`). | **Subject.** The signer is named by design: the depositing agent's own passport key, matched by `agent_passport_key_hash`. That is the D2 outside-party exception, as for AuditRunner. Add an SDK or CLI deposit signer before the freeze. |
| `chio.pheromone-transit-policy.v1` | Envelope schema of `RuntimeTransitPolicyDocument` (`crates/trust/chio-pheromone-runtime/src/lib.rs:36-45`). It is verified against `runtime_policy_issuer_public_keys` (`lib.rs:305-351`) and required by `chio pheromone receive` (`CLI/pheromone/runtime.rs:22-31`). `chio runtime sign-*` signs the trust bundle, pheromone policy, peer weights and query report, but not this id (`CLI/runtime/signing.rs:7-80`). | **OperatorConfig.** It is operator configuration that constrains the receiver, signed by the same runtime policy issuer that w1b already places under OperatorConfig. Add `chio runtime sign-transit-policy`. |
| `chio.pheromone-observation-cost-verifier-root.v1` | Verified in the deposit admission path against each `runtime_policy_issuer_public_keys` entry (`PH/validation.rs:657-672`). No signer outside tests. The root admits one cost verifier key and its allowed subject classes (`PH/validation.rs:640-655`). | **OperatorConfig.** It is signed by the runtime policy issuer and lists the keys a verifier accepts, the same shape as `chio.treaty-epoch.v1`. Add its signer with the transit-policy command. |
| `chio.pheromone-observation-cost-statement.v1` | Verified against the key bound by the root above (`PH/validation.rs:695-710`). The commitment schema is checked statically (`PH/validation.rs:517-535`). Signed nowhere in the tree. | **Subject.** The signer is the cost verifier, an outside metering party that the operator-signed root pins one key at a time. If the lead does not want an outside metering party, delete this id together with the root id (D2, the cost commitment branch `PH/validation.rs:517-712`). |
| `chio.pheromone.peer-directory-bundle.v1` | `sign_peer_directory_bundle` (`PR/directory.rs:263-281`) has no caller. Verified at `PR/directory.rs:292-345`, called from `CLI/pheromone/directory.rs:180-193`. The production relay profile requires it (`CLI/pheromone/directory.rs:195-199`). | **DirectoryIssuer.** It is the same holder class as the ruled `chio.federation.transport.iroh.peer-directory-bundle.v1`. Add a CLI signer. |
| `chio.econsim.qualification-matrix.v1` | Signed by the CI conformance binary with a seed file and labelled "self-signed internal qualification only" (`crates/tooling/chio-conformance/src/bin/chio_econsim_runner.rs:18, 149-178`). No verifier anywhere. It is reached by a binary, so D1 does not delete it by its wording. | **DELETE** the signature and the registry row, and keep the matrix as an unsigned report. It has no verifier and no holder outside CI. The near-twin `chio.release-qualification-manifest.v1` is kept under `Subject` only because its seed also signs `chio.certify.check.v1`. |
