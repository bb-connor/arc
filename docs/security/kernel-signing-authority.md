# Kernel signing authority

Every kernel signature is ML-DSA-87 over signing wrapper v2
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) sections 2 and 3). There is one
suite, no algorithm member in any artifact and no boot-time choice of scheme.
`KernelAuthorities` gives each authority role its own `RoleSigner`
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 8). A role signer refuses any
wrapper whose schema digest is not assigned to its role.
`TODO(pq-code)`: confirm the `KernelAuthorities` constructor name and the boot
configuration entry point (wave 3).

| Path | Authority and checks |
| --- | --- |
| Cumulative threshold proposal | Capability role signer; current proposal policy |
| Ordinary inline decision receipt | Receipt role signer; exact content-preimage verification |
| Receipt signing queue | Same Receipt role signer, exact caller-supplied signer key id and content preimage |
| Queue-count or aggregate-byte fallback | Same Receipt role signer and signing primitive |
| Execution nonces and caller dispatch authorization | Dispatch role signer, never the Receipt role |
| Durable terminal projection and replay | Current receipt authority, retained operation binding and original signed receipt |

The queue still enforces its count, per-request and aggregate-byte limits. Each
ML-DSA-87 signature is 4,627 bytes and a receipt is about 6 KB, so the byte
limits are sized for those values. `TODO(pq-code)`: confirm the queue byte
limits after the wave-1 benchmarks. Boot reconfiguration preserves those limits
and terminal shutdown state. An unavailable required key leaves the installed
authorities and signing task unchanged. Configure signing before serving
requests. Reconfiguration is not a key-log rotation, and it does not revoke a
previously returned signing handle.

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

`receipt_signing_key_id()` exposes the receipt signer's `KeyId` without
exposing private key material. `TODO(pq-code)`: confirm the accessor names that
replace `receipt_signing_public_key()` and `public_key()`. Signed bodies name
the signer by `KeyId` in the `signer` member, never by a full public key
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 5.1). A key enrolled for one
role never verifies an artifact of another role, even when the signature is
valid. Installing a receipt signer does not add it to the capability issuer
set, approver roster or separately configured active-response authorities.

ML-DSA-87 signing is hedged. Fresh signatures over the same wrapper differ in
their bytes, and each is independently valid. Inline and channel signing must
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
Replay verifies its signature under the Receipt role as well as the exact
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

Capability issuance, child receipts, session anchors, checkpoints and other
separately owned artifacts each require their own role signer and
qualification. Ordinary tool approvals now require the separate
roster and exact invocation binding described in
[approval collection](threshold-approval-collection.md). Complete
pending-operation cancellation/recovery remains open.

In-memory durable-operation fixtures and signing queue tests do not establish
physical process-crash recovery, real TEE evidence, native cage enforcement,
hosted exact-head qualification or operational-pilot completion. These
boundaries remain explicit launch gates.

## Compliance and product-truth review (October 1, 2026)

The [compliance and product-truth review](../reviews/2026-10-01-compliance-product-truth-review.md) re-verified at `122414b48e` the product defects behind the repository's compliance, security and supply-chain claims: 69 findings, 3 High. The October 2 [issuer and approval execution record](../reviews/2026-10-02-issuer-lifecycle-approval-authority-execution.md)
locally accepts KG2/KG3 within its Linux and operator boundaries. Current
dispositions against key custody and issuer trust:

- **KG1, High, source repair.** Both cluster import paths now require an
  authenticated chain rooted in an operator-pinned checkpoint. Off-loopback
  plaintext peers reject. The [execution record](../reviews/2026-10-02-identity-authority-release-closure-execution.md)
  owns local acceptance; deployed migration and hosted qualification remain separate.
- **KG2, Medium, locally accepted source repair.** SQLite lifecycle now has
  signed rotation, retirement, revocation and independent-root recovery; live
  keyring projection enforces `verify_until`. Receipt, capability and approval
  authority are separate. See [issuer lifecycle](issuer-lifecycle.md) for the
  protocol, CLI, legacy migration and explicit custody-handover limits.
- **KG3, Medium, locally accepted source repair.** Linux authority stores
  require private directories, database and sidecars before seed writes and
  recheck ownership and identity. Other OS implementations fail closed. Seeds
  remain plaintext. See [filesystem custody](authority-sqlite-custody.md).
- **KG14, Low.** Remote signing reaches only the finding-market hosted profile.
- **AP9, Medium.** API protect signs with a fresh `Keypair::generate()` on every start without a seed.

## Signed cluster authority replication (KG1)

Authority replication uses a named, operator-pinned checkpoint and a rotation
chain signed with ML-DSA-87 under the operator key. Each rotation commits to the
exact predecessor, next generation, next key id and complete issuer set, and is
anchored in the key log. The cold root (SLH-DSA, offline) enrols a replacement
operator key. An unsealed retire or revoke in the chain is provisional until the
next sealed key-log head confirms it
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) sections 7.3 and 11).
`TODO(pq-code)`: confirm that the replication chain events map onto key-log
`Rotate`, `Retire` and `Revoke` events. The final
head signs a live snapshot envelope with a maximum five-minute lifetime. The
receiver rejects future-issued and expired envelopes, unsigned input, changed
history, generation conflicts, unpinned streams and unhealthy or regressing time.

Both incremental pulls and full cluster recovery use the same SQLite import.
Signature checks and the durable predecessor comparison run under an immediate
write transaction. The issuer set, public head, retained chain, envelope and clock
floor commit together. A rejected import changes none of those rows. An exact
replay is idempotent. A follower may relay a still-fresh envelope already accepted
from its custodian; it cannot sign a fresh envelope without that head's key.

Local seeds stay local. Reopening a follower never adds its private-key identity
back to the verification set. A follower with a mismatched seed cannot issue or
rotate the replicated authority. Peer transport tokens do not grant issuer trust.
Peer HTTPS is a Chio-to-Chio link and uses the `chio-tls` `Profile::Chio` configuration: TLS 1.3, `MLKEM1024` only, and ML-DSA-87 certificates from `chio-pki` ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 14). HTTP
peers must use literal loopback IP addresses; the local-address override does not
permit plaintext elsewhere, and peer snapshot clients do not follow redirects.

### Provisioning and unsigned-state migration

Provision offline, before starting peer replication. Initialize the source's
current public state as an explicit checkpoint:

```bash
chio federation authority replication-init \
  --database /private/source-authority.db \
  --stream-id production-cluster-1:capability-authority \
  --out authority-anchor.json
```

The command prints the canonical checkpoint digest. Transfer the public anchor
file and authenticate that digest through an independent operator channel. On a
follower, pin the checkpoint before enabling cluster traffic:

```bash
chio federation authority replication-pin \
  --database /private/follower-authority.db \
  --anchor authority-anchor.json \
  --expected-anchor-digest "$AUTHENTICATED_ANCHOR_DIGEST"
```

The command rejects a mismatched digest before opening the follower database.
Pinning replaces the follower's public verification set and preserves its private
seed. Repeating the same checkpoint is idempotent; changing a stored pin rejects.
Review every issuer in a legacy checkpoint before distributing it. This operation
asserts operator trust in the current state; it does not manufacture signatures
for old rotations. Unconfigured databases continue single-node use but refuse
authority network import and export, and clustered trust control (`--authority-db`
with `[[cluster.peers]]` in the access configuration) refuses to start on one. Schema revision 3 makes older store
binaries refuse the upgraded database rather than reopening unsigned or
lifecycle-unaware paths.

An existing database whose current head is absent from its persisted issuer
history refuses to open. This includes incomplete legacy initialization with a
missing or empty history table. Opening never repairs that state by adding the
local seed's key. Stop the service, retain the database for investigation, and
restore a known-good authenticated backup before checkpointing. If no trustworthy
history exists, provision a new authority database and distribute its checkpoint
explicitly; do not treat the old seed as evidence for missing history.

Upgrade and provision every receiving peer before relying on this boundary.
Unsigned older peers cannot participate in the authenticated stream. Local
checks do not establish that a deployed cluster has completed this migration.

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
