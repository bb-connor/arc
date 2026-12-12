# Kernel signing authority

**Cutover design.** The kernel must select the signing authority from the
operation. A receipt records a decision. Its key cannot authorize dispatch,
issue a capability or recover an issuer. For Chio-defined signing inputs,
the target is ML-DSA-87 over signing wrapper v2. Section 4 of
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) covers exempt external formats.
The following role assignments are review targets. The
[candidate checks](#candidate-checks) below show which parts have test
sources and which still require integrated evidence.

| Path | Authority and checks |
| --- | --- |
| Cumulative threshold proposal | Capability role signer; current proposal policy |
| Ordinary inline decision receipt | Receipt role signer; exact content-preimage verification |
| Receipt signing queue | Same Receipt role signer, exact caller-supplied signer key id and content preimage |
| Queue-count or aggregate-byte fallback | Same Receipt role signer and signing primitive |
| Execution nonces and caller dispatch authorization | Dispatch role signer, never the Receipt role |
| Durable terminal projection and replay | Retained operation binding, original signed receipt and authority trusted for that receipt at its anchored position |
| Finding-pool mutation | Separate FindingPool signer, refused for ordinary receipts |
| Issuer lifecycle and snapshot | Capability signer, except for issuer recovery |
| Issuer recovery | Independently pinned AuthorityRecovery root |

## Startup and queue limits

The proposed boot interface constructs `KernelAuthorities` from supplied
signers (`new`) or an explicit seed source (`from_seeds`). Only the
single-node profile may use `derive_local`. The kernel takes the complete
snapshot through `KernelConfig.authorities`. A missing required role,
unreadable signer or repeated key across roles must prevent installation.
On reload the old snapshot stays active until the replacement passes all
checks. Keep one snapshot for the duration of a request. Reload alone
does not rotate a key in the log or revoke an outstanding handle.

The kernel candidate below still constructs its signing backend from
`config.keypair` in `src/kernel/construction.rs`. It has no completed
per-role boot path. `TODO(pq-code)` Verify the final constructor, boot and
reload behavior with missing, repeated and unavailable keys.

**What the queue counts.** The candidate bounds queued canonical content
preimages. The signature and serialized receipt sizes do not set the
preimage budget. See `src/kernel/construction.rs`,
`src/kernel/kernel_struct.rs` and `src/kernel/signing_task.rs`.

- The channel holds up to 256 requests. The kernel passes zero for the
  per-request cap, disabling that optional check.
- The aggregate byte budget follows `max_stream_total_bytes`. Its default
  is 256 MiB. A zero stream limit restores the default queue budget.
  The permit count cannot exceed `u32::MAX`.
- A preimage larger than the entire queue budget takes the inline path.
  The signer must still check the exact content and signer identity.

`TODO(pq-code)` Recheck these bounds and fallbacks with the integrated
role signers and record the benchmark results before sizing a deployment.

## Key structure

The kernel holds leaf keys only. Each is an ML-DSA-87 key enrolled for one role
by the operator key ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 7.2).

- **Operator key** (ML-DSA-87). Enrolls and rotates the kernel's leaf keys. It
  is enrolled by the cold root and may sit in a KMS or HSM.
- **Leaf keys** (ML-DSA-87). One per role: Receipt, Dispatch, Capability,
  Checkpoint and the others in section 8 of the suite. Enrolment and rotation
  of a leaf key carry no seal.
- **Cold root and seal keys** (SLH-DSA-SHA2-256s). Never held by the kernel.
  The checkpoint sealer runs as a separate process and checkpoint issuance does
  not wait for it ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 10.2).

A single-node deployment may derive one seed per role from one root seed
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 8.1). Each role still has its
own key id and its own revocation.

## Identity and role separation

The planned lookup is `key_id(role)` on the authority snapshot. Resolve
the ID only within the expected role. Missing IDs and IDs pinned only to
another role must both produce `UnresolvedSigner` before signature
verification. A bad signature under a resolved key is a different failure.
Do not search other roles to explain a lookup failure.

The candidate still exposes `receipt_signing_public_key()` in
`src/kernel/signing_authority.rs`. `TODO(pq-code)` Verify the public
lookup method at integration and test that unresolved signers never reach
the verifier. Installing a receipt signer must leave the issuer set,
approver roster and active-response authorities unchanged.

ML-DSA-87 signing is hedged. Fresh signatures over the same wrapper can
differ in their bytes while each remains valid. Inline and channel signing must
preserve the same canonical body. Durable replay returns the original complete
signed envelope byte-for-byte; it does not mint a fresh equivalent signature.
Every signer verifies its own signature before releasing it.

Queue callers must construct a body naming the current receipt signer key id.
Stale key ids and mismatched content preimages reject, including on the inline
fallback. The kernel never rewrites a supplied identity to make signing succeed.

The finding-pool mutation signer is a separately enrolled FindingPool role key.
The ordinary kernel signer never substitutes for it.

## Recovery and remaining qualification

Durable receipt qualification uses the same authority as receipt construction.
Replay must verify the signature under the Receipt role and check the exact
retained operation, output, decision, metadata and tenant bindings. Key status
is evaluated at the receipt's anchored log position, not at replay time
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 11). Changing the signer does
not re-sign old receipts. Restoring a compatible original authority can resume
retained state.

This integration does not complete enterprise key custody. The roadmap still
requires production composition with shared signing-epoch fencing, durable
artifact anchoring, independent services, key-log activation and qualified
old-key history. General KMS and HSM signer backends are a separate project
outside the post-quantum migration.

Capability issuance uses Capability. Child receipts and session anchors
use Receipt. Checkpoint statements use Checkpoint. Each path requires
its own qualification. Ordinary tool approvals now require the separate
roster and exact invocation binding described in
[approval collection](threshold-approval-collection.md). Complete
pending-operation cancellation/recovery remains open.

In-memory durable-operation fixtures and signing queue tests do not establish
physical process-crash recovery, real TEE evidence, native cage enforcement,
hosted exact-head qualification or operational-pilot completion. These
boundaries remain explicit launch gates.

## Recovery grant coverage

A recovery grant needs evidence from every required authority. Resolve
each attestation under the configured FlowRecovery authority for its
issuer. The AuthorityRecovery root used for issuer recovery cannot stand
in for a flow approver. See [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md)
section 9.12 and the [recovery protocol](../architecture/recoverable-agent-runtime/03-recovery-protocol.md).

1. Derive the required obligations from the reviewed action and policy.
   Verify each proof before counting it. Check the signature, principal,
   issuer assignment, scope, challenge, action, source basis, validity
   window and authority for each claimed obligation.
2. Rebuild the exact set of typed references to canonical unsigned
   attestation bodies, binding each signer's key ID. Reject a repeated
   principal or issuer, duplicate reference, missing reference or extra
   reference. Reject ambiguous ordering. Sort by principal, then issuer.
3. Compute the coverage digest over the ordered references in the
   `chio.recovery.authority-coverage.v2` domain. Refuse another domain or
   a mismatch with the grant. This domain identifies the digest input.
   It does not change the signed attestation schema.
4. Retain the signed evidence for verification. A fresh valid signature
   by the same signer over the same body must leave the digest unchanged.
   A changed signer or body must not preserve the binding. A digest match
   alone never grants authority.

**Earlier implementation.** At `4a714068aa0859de676565a196dd99f38ed5a63c`,
`crates/security/chio-flow/src/recovery_authority.rs` and
`xtask/src/recovery_authority_vectors.rs` both canonicalize signed
attestations. That makes the digest depend on signature bytes. The flow
verifier and vector generator must use the same body-reference helper.
The tests in `crates/security/chio-flow/tests/recovery_authority.rs`
include `recovery_multiple_owners_require_conjunctive_scoped_coverage`,
`swapped_attestation_signature_refuses_after_every_binding_matches` and
`matching_digest_or_signature_alone_cannot_substitute_for_verified_coverage`.
Those source checks cover proof handling in that revision. They do not
establish v2 identity.

**Candidate source review.** At `72f0325c43` both the flow verifier
and `xtask/src/recovery_authority_vectors/coverage.rs` call
`authority_coverage_digest`. The helper in
`crates/core/chio-core-types/src/recovery/authority.rs` requires a checked
reference for each exact proof. Re-signing a body requires verifying the
new envelope before computing the same digest. Reusing a reference to
the previous envelope must fail.

- In `crates/core/chio-core-types/tests/recovery_authority_contracts.rs`,
  `coverage_rejects_missing_extra_or_ambiguous_refs` checks the mapping.
- In `crates/security/chio-flow/tests/recovery_authority.rs`,
  `coverage_matches_xtask_vector` compares the generated digest with an
  independent calculation and the verifier result. Also check
  `coverage_digest_survives_resigning`, `coverage_rejects_wrong_domain`
  and `coverage_does_not_count_unverified_proofs`.

These are test definitions. Wire compatibility and execution remain open.

`TODO(pq-code)` After the reviewed freeze, cross-check the generator
against the verifier with independently re-signed inputs, reordered
proofs, substituted signers, changed bodies and each rejection above.

## Compliance and product-truth review (October 1, 2026)

The [compliance and product-truth review](../reviews/2026-10-01-compliance-product-truth-review.md) re-verified at `122414b48e` the product defects behind the repository's compliance, security and supply-chain claims: 69 findings, 3 High. The October 2 [issuer and approval execution record](../reviews/2026-10-02-issuer-lifecycle-approval-authority-execution.md)
locally accepts KG2/KG3 within its Linux and operator boundaries. The historical
dispositions follow. They do not certify the cutover.

- **KG1, High, source repair.** Both cluster import paths now require an
  authenticated chain rooted in an operator-pinned checkpoint. Off-loopback
  plaintext peers reject. The [execution record](../reviews/2026-10-02-identity-authority-release-closure-execution.md)
  owns local acceptance; deployed migration and hosted qualification remain separate.
- **KG2, Medium, locally accepted source repair.** SQLite lifecycle now has
  signed rotation, retirement, revocation and independent-root recovery; live
  keyring projection enforces `verify_until`. Receipt, capability and approval
  authority are separate. See [issuer lifecycle](issuer-lifecycle.md) for the
  protocol, CLI and explicit custody-handover limits.
- **KG3, Medium, locally accepted source repair.** Linux authority stores
  require private directories, database and sidecars before seed writes and
  recheck ownership and identity. Other OS implementations fail closed. Seeds
  remain plaintext. See [filesystem custody](authority-sqlite-custody.md).
- **KG14, Low.** Remote signing reaches only the finding-market hosted profile.
- **AP9, Medium.** API protect signs with a fresh `Keypair::generate()` on every start without a seed.

## Signed cluster authority replication (KG1)

The operator pins a checkpoint for a named stream. That pin establishes
the starting state. The current Capability issuer signs ordinary
transitions and the live snapshot. Each transition commits to the
predecessor, next generation, successor and issuer set. Recovery requires
the independently pinned AuthorityRecovery key. Reject a recovery change
under the ordinary lifecycle signing context, even if its signature is
valid. These controls are separate from key-log recovery and cold-root
enrollment. See [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) sections 9.3,
9.12 and 11.

**Integration gap.** In the kernel candidate, `sign_change` in
`src/authority/replication.rs` selects a separate recovery key but uses
the same transition schema for both paths. Its `commitment` hashes the
signed transition. The cutover requires separate signing contexts and
stable commitments over unsigned bodies so that signing again cannot
change the chain identity. `TODO(pq-code)` Check the integrated transition
and replay paths against the reviewed freeze, including a valid recovery
signature presented under the ordinary lifecycle context.

A live snapshot lasts at most five minutes. The candidate refuses future
issue times by default. A receiver may explicitly allow up to 60 seconds
of future skew. This allowance never extends expiry. Reject unsigned
input, changed history, generation conflicts, unpinned streams and
unhealthy or regressing time.

Both incremental pulls and full cluster recovery use the same SQLite import.
Signature checks and the durable predecessor comparison run under an immediate
write transaction. The issuer set, public head, retained chain, envelope and clock
floor commit together. A rejected import changes none of those rows. An exact
replay is idempotent. A follower may relay a still-fresh envelope already accepted
from its custodian; it cannot sign a fresh envelope without that head's key.

Local seeds stay local. Reopening a follower never adds its private-key identity
back to the verification set. A follower with a mismatched seed cannot issue or
rotate the replicated authority. Peer transport tokens do not grant issuer trust.
The cutover requires `Profile::Chio` for HTTPS between Rust peers, with
TLS 1.3, only `MLKEM1024` and ML-DSA-87 certificates from `chio-pki`
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 14). HTTP
peers must use literal loopback IP addresses; the local-address override does not
permit plaintext elsewhere, and peer snapshot clients do not follow redirects.

### Provisioning a replication stream

1. Stop writers and authenticate the source's current public state.
   Initialize a named checkpoint offline. Independently pin the recovery
   root if issuer recovery is required.
2. Transfer the public anchor to each follower. Authenticate the canonical
   digest through a separate operator channel before pinning the anchor.
   A different stored pin must block replacement. Never transfer a
   private seed to establish follower trust.
3. Confirm the follower accepts the pinned history, refuses a substituted
   anchor and retains its own custody after restart. Enable peer traffic
   only after those checks. See the [issuer lifecycle](issuer-lifecycle.md)
   for the proposed CLI and outstanding flag checks.

If the current head is missing from the persisted issuer history, stop the
service and preserve the database for investigation. Restore a known-good
authenticated backup. If none exists, provision a new authority and
distribute its checkpoint explicitly. A local seed cannot reconstruct
missing history.

A stream permits at most 1,024 signed transitions after its pinned checkpoint and
4,096 retained issuers, with bounded persisted records. Reaching a bound denies a
further rotation atomically and requires an explicit new-stream provisioning plan.
Automatic checkpoint replacement and custody handover remain operator acceptance
work. Signed retirement, revocation and recovery are described in
[issuer lifecycle](issuer-lifecycle.md). These commands do not activate a cluster
or qualify a release.

See the [protocol design](../superpowers/specs/2026-10-02-authority-replication-design.md)
and [execution plan](../superpowers/plans/2026-10-02-identity-authority-release-closure.md)
for the acceptance controls and remaining qualification.

## Candidate checks

These are source references to two separate local revisions. They do not
record test runs or establish that the candidates work together.

**Core roles** at `9897f9d648e72783ecd9c9e227a20cc382255b0a`, in
`crates/core/chio-core-types/tests/role_signer.rs`:

- `receipt_role_refuses_execution_nonce_schemas` and
  `dispatch_role_signs_them` cover the two execution nonces and caller
  dispatch authorization. They do not cover the broker paths.
- `finding_pool_refuses_the_receipt_schema_cr6` checks separation from
  ordinary receipts. The mutation receipt still needs a positive test in
  the integrated kernel.
- `recovery_and_capability_refuse_every_cross_role_signature` exercises
  20 ordered role mismatches across Capability and four recovery roles.
  `duplicate_role_keys_refuse_construction_and_reload` checks pin reuse.
  `capability_key_cannot_sign_authority_recovery` checks the two signing
  contexts. These tests do not validate the kernel's transition body.

**Kernel** at `9b2ccb2a36573abf5b3c2da3577e0f25a98867b5`, paths relative
to `crates/kernel/chio-kernel/`:

- `tests/signing_queue_bound.rs` includes
  `oversized_preimage_signs_inline_without_exceeding_queue_bound` and
  `oversized_inline_fallback_still_refuses_render_a_sign_b`. They use a
  four-byte queue budget to exercise the fallback and content check.
- `src/kernel/tests/session_reports.rs` includes
  `receipt_signing_public_key_fails_closed_on_unreadable_identity` for
  the existing accessor.
- `src/authority/replication/clock_policy_tests.rs` includes
  `final_f11_future_skew_and_exclusive_expiry_have_independent_boundaries`
  and `final_f11_future_skew_policy_rejects_unbounded_configuration`.
- At the same revision, the repository file
  `crates/platform/chio-store-sqlite/src/authority/replication/tests.rs`
  includes `network_state_never_bootstraps_or_repins_authority` and
  `failed_head_or_replay_write_rolls_back_import_and_rotation`.
