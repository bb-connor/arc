# Scope and review of draft-whelan-chio-protocol-00

This is an individual working draft of *The Chio Protocol: A Post-Quantum Foundation for Agentic Computing*. It proposes rules for independent implementations. Requirements do not attest to the behavior of a particular deployment.

## Source lineage

The editorial base is `2949907fc5`. The systems design follows `64196396c0` on `project/pq-spec`, especially `spec/ietf/draft-whelan-chio-protocol.md`, `spec/CHIO-PQ-1.md` and `docs/security/emergency-stop-scope.md`. The implementation plan at `a345c74914` under `docs/research/post-quantum/plan/` supplies subsequent design decisions. Use these pins to reconstruct intent. The draft narrows the binding surfaces and replaces the old examples. Its revision number follows the submission record.

| Area | Evidence and limits |
|---|---|
| Cryptographic projections | `2c25889c96` under `crates/core/chio-core-types/src/` includes `canonical.rs`, `crypto/` and `signed_artifact/roles.rs`. The wrapper profile uses binary digests and independently selected roles. The registry excerpt is intentionally partial. |
| Delegation and decisions | `13e6568388` capability and invocation proof structures, `32cd20d7a6` and `379db12dec` refusal behavior, and `cards/f1-kernel-artifacts.md` sections 3 and 5 inform the target projection. The key table cannot authorize a delegator. |
| Receipts | `63adff59b1` receipt kinds, decisions, signing and lineage code inform the semantics. The proposed KeyId projection and direct subject requirements differ from older producers. Subject presentation requires a separate verifier protocol. |
| History and stop | `cards/f1-seal.md` and the key-log design govern log-bound seals and separate bootstrap custody. The December 12 ruling at 19:07:29 UTC fixes both delegation and revocation `issued_at` to whole Unix seconds UTC in the inclusive range 0 through 9007199254740991. This signed metadata has no validity effect. See `cards/f1-seal.md` lines 55, 67–77 and 214–216 for the numeric range and witnessed log position checks. Archive acceptance depends on independently verified history, witness and seal bindings. |
| Coordination | `cards/f1-quorum.md` and `cards/role-table-ruled.md` govern slot integrity, rotation and retired continuation proofs. A cross-kernel replay authority is a deployment requirement. |
| Budgets and approvals | See `2949907fc5` in the SQLite composite store's `transitions/terminal.rs`, the kernel's `governed_validation.rs` and `validation/cumulative.rs`, and core `receipt/authoritative_spend.rs`. The approval preimage decision below is material. |
| Exchange | `cards/w3e-economic-review.md`, `cards/w2e-economy-leaves.md` and the ruled role table separate economic anchors and channel signers. Production fiscal readiness and checkpoint custody and the report-bound financial member issuer are unverified. A local ledger entry cannot prove external finality. |
| Bindings | The native and hosted mappings cover single calls. The application must bind proof, challenge, identity, request and evidence to the same operation. No claim is made that existing hosted edges already supply that binding. |

## Approval digest compatibility

The ARC #2054 ruling of December 12, 2026 at 19:07:29 UTC supersedes the unverified note in `cards/f1-approval.md` line 65. See `cards/w3a-kernel-authorities.md` line 148, `cards/freeze-README.md` line 37 and `cards/cutover-wave-items.md` lines 199–204 at `a345c74914`.

For the threshold field `authorizing_capability_digest` only, compute unprefixed lowercase hexadecimal SHA-256 over the RFC 8785 bytes of the verified typed unsigned identity projection. Preserve every constraint and non-signature commitment. Exclude the outer signature and transport key table. Substitute unsigned bodies only at typed embedded signing boundaries. An abbreviated Rust `CapabilityToken::body()` loses constraints. Do not use it alone or recursively filter by member name. Verify all required signatures independently.

The PQ precursor at `64196396c0` line 2600 and kernel `threshold_approval/verification.rs` lines 117–126 at `7795b60340` hash the full signed token. That projection is incompatible and forbidden as a fallback. The draft specifies the cutover target. Kernel and production vector parity remain unverified.

## What was checked

The synthetic public signing probes exercise two schema domains and key derivation. OpenSSL 3.6.3 verified both detached signatures, two former-input controls and 15 rejection cases. Node.js 26.7.0 with OpenSSL 3.5.7 separately reconstructed Appendix A from prepped XML, verified the original and rejected separate changes to schema and body. Both paths use OpenSSL. See [reproduction instructions](vectors/README.md).

A separate synthetic projection test used fresh ML-DSA-87 signatures for the outer capability, delegation link and root binding. Re-signing preserved the threshold digest. A different issuer, tighter limit or changed application value named `signature` changed it. Invalid nested signatures failed even with a fresh valid outer signature. These partial fixtures exercise the proposed projection only.

Independent static reviews covered cryptographic inputs, role isolation, approval resumption, release accounting, receipt metadata, proof indexing, bootstrap, revocation, stop fencing and quorum rotation. The lost-payment trace and extension observations describe expected behavior. No runtime kernel, settlement, cross-platform CI, independent cryptographic implementation, hosted deployment or publication result follows from these checks.
