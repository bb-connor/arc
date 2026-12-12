# Scope and review of draft-whelan-chio-protocol-00

This is an individual working draft of *The Chio Protocol: A Post-Quantum Foundation for Agentic Computing*. It proposes rules for independent implementations. Requirements do not attest to the behavior of a particular deployment.

## Source lineage

The editorial base is `2949907fc5`. The systems design follows `64196396c0` on `project/pq-spec`, especially `spec/ietf/draft-whelan-chio-protocol.md`, `spec/CHIO-PQ-1.md` and `docs/security/emergency-stop-scope.md`. The implementation plan at `a345c74914` under `docs/research/post-quantum/plan/` supplies subsequent design decisions. Use these pins to reconstruct intent. The draft narrows the binding surfaces and replaces the old examples. Its revision number follows the submission record.

| Area | Evidence and limits |
|---|---|
| Cryptographic projections | `2c25889c96` under `crates/core/chio-core-types/src/` includes `canonical.rs`, `crypto/` and `signed_artifact/roles.rs`. The wrapper profile uses binary digests and independently selected roles. The registry excerpt is intentionally partial. |
| Delegation and decisions | `13e6568388` capability and invocation proof structures, `32cd20d7a6` and `379db12dec` refusal behavior, and `cards/f1-kernel-artifacts.md` sections 3 and 5 inform the target projection. The key table cannot authorize a delegator. |
| Receipts | `63adff59b1` receipt kinds, decisions, signing and lineage code inform the semantics. The proposed KeyId projection and direct subject requirements differ from older producers. Subject presentation requires a separate verifier protocol. |
| History and stop | `cards/f1-seal.md` and the key-log design govern log-bound seals and separate bootstrap custody. The seal card bounds issued_at as an unsigned safe integer. Unix seconds is this edition's convention. Archive acceptance depends on independently verified history, witness and seal bindings. |
| Coordination | `cards/f1-quorum.md` and `cards/role-table-ruled.md` govern slot integrity, rotation and retired continuation proofs. A cross-kernel replay authority is a deployment requirement. |
| Budgets and approvals | See `2949907fc5` in the SQLite composite store's `transitions/terminal.rs`, the kernel's `governed_validation.rs` and `validation/cumulative.rs`, and core `receipt/authoritative_spend.rs`. The approval preimage decision below is material. |
| Exchange | `cards/w3e-economic-review.md`, `cards/w2e-economy-leaves.md` and the ruled role table separate economic anchors and channel signers. Production fiscal readiness and checkpoint custody and the report-bound financial member issuer are unverified. A local ledger entry cannot prove external finality. |
| Bindings | The native and hosted mappings cover single calls. The application must bind proof, challenge, identity, request and evidence to the same operation. No claim is made that existing hosted edges already supply that binding. |

## Approval digest compatibility

This edition follows the full signed token rule in the PQ working draft at line 2600 and the base kernel cumulative validation at lines 155–158. A changed signature invalidates the proposal. The W3b migration described in `cards/w3a-kernel-authorities.md` at line 148 instead targets an unsigned body. These inputs are incompatible. Do not try both on verification failure. Resolve the version boundary and test both directions before claiming cutover interoperability.

## What was checked

The synthetic public signing probes exercise two schema domains and key derivation. OpenSSL 3.6.3 verified both detached signatures, two former-input controls and 15 rejection cases. Node.js 26.7.0 with OpenSSL 3.5.7 separately reconstructed Appendix A from prepped XML, verified the original and rejected separate changes to schema and body. Both paths use OpenSSL. See [reproduction instructions](vectors/README.md).

Independent static reviews covered cryptographic inputs, role isolation, approval resumption, release accounting, receipt metadata, proof indexing, bootstrap, revocation, stop fencing and quorum rotation. The lost-payment trace and extension observations describe expected behavior. No runtime kernel, settlement, cross-platform CI, independent cryptographic implementation, hosted deployment or publication result follows from these checks.
