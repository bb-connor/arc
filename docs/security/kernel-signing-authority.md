# Kernel signing authority

The kernel signs through `KernelAuthorities`: one `RoleSigner` per authority
role. The Receipt, Dispatch and Capability slots are mandatory. The Checkpoint,
FindingPool and ExemptDsse slots are installed when the `AuthorityProfile`
requires them. Every slot signs with ML-DSA-87 (FIPS 204). There is no single
shared signing backend.

Installation checks that each supplied signer's role matches its slot, reads
each signer's public key once and freezes that identity. One key cannot fill
two roles. A signer whose backend later reports a different key fails with a
key mismatch instead of signing. Installation never generates a missing key.

| Path | Authority and checks |
| --- | --- |
| Ordinary inline decision receipt | Receipt slot of the request's authority snapshot; exact content-preimage verification |
| Receipt signing queue | Same Receipt slot, exact caller-supplied signing identity and content preimage |
| Queue-count or aggregate-byte fallback | Same Receipt slot and signing primitive |
| Durable terminal projection and replay | Current receipt authority, retained operation binding and original signed receipt |
| Capability issuance | Capability slot |
| Checkpoints | Checkpoint slot current for each batch |

The queue still enforces its count, per-request and aggregate-byte limits. A
request selects one `KernelAuthoritySnapshot` at admission and keeps it until
completion. `reload_authorities` publishes a complete, validated replacement
only against the snapshot the host read. A rejected candidate leaves the
current snapshot serving. Old keys verify after a reload only when the host
lists them as verify-only keys for their role. Reload is not a witnessed
key-rotation protocol.

## Identity and compatibility

Each slot exposes its frozen `KeyId` without exposing private key material.
Installing a receipt signer does not add it to the capability issuer set,
approver roster or separately configured active-response authorities. A
snapshot rejects any non-Capability slot key that appears in the capability
issuer trust set.

ML-DSA-87 signing is randomized, so fresh signatures over the same canonical
body need not be equal. Inline and channel signing must preserve the same
canonical body and produce independently valid signatures. Durable replay
returns the original complete signed envelope byte-for-byte; it does not mint a
fresh equivalent signature.

Queue callers must construct a body naming the current receipt signing key.
Stale keys and mismatched content preimages reject, including on the inline
fallback. The kernel never rewrites a supplied identity to make signing succeed.

The finding-pool mutation signer is the separate FindingPool slot. It is never
replaced by the Receipt or Capability signer.

## Recovery and remaining qualification

Durable receipt qualification uses the same authority as receipt construction.
Replay verifies its signature as well as the exact
retained operation, output, decision, metadata and tenant bindings. Changing the
signer does not implicitly preserve authority for old receipts or re-sign them.
Restoring a compatible original authority can resume retained state.

This integration does not complete enterprise key custody. The roadmap still
requires production composition through `KeyringSigningRouter`, with shared
signing-epoch fencing, durable artifact anchoring, independent services, witnessed
activation and qualified old-key history. The existing boxed boot return is a
compatibility API, not the final enterprise custody boundary.

Capability issuance, child receipts, session anchors, execution nonces,
checkpoints and other separately owned artifacts still require their own signing
integration and qualification. Ordinary tool approvals now require the separate
roster and exact invocation binding described in
[approval collection](threshold-approval-collection.md). Complete
pending-operation cancellation/recovery remains open.

Local quote-verifier fixtures, in-memory durable-operation fixtures and signing
queue tests do not establish physical process-crash recovery, real TEE evidence,
native cage enforcement, hosted exact-head qualification or operational-pilot
completion. These boundaries remain explicit launch gates.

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

Authority replication uses a named, operator-pinned checkpoint and a canonical
chain of ML-DSA-87 signatures. Each signer resolves only through the
operator-enrolled keys for its role. Each rotation is signed by the previous head and commits to the
exact predecessor, next generation, next key and complete issuer set. The final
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
HTTPS uses the HTTP client's normal certificate and hostname verification. HTTP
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
