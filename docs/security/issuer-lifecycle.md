# Capability issuer lifecycle

This page describes how capability issuer keys are enrolled, rotated, retired,
revoked, suspended and recovered. The normative rules are in
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) sections 7, 8 and 11. Where this page
and the suite differ, the suite wins.

A receipt signer attests decisions. It is a capability issuer only when its key
is enrolled for the Capability role. An approval signer also requires a separate
approver roster. Every key is enrolled for exactly one role, and a key enrolled
for one role never verifies an artifact of another role
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 8).

## Keys

| Key | Scheme | Custody | What it does in the issuer lifecycle |
| --- | --- | --- | --- |
| Cold root | SLH-DSA-SHA2-256s | Offline | Enrols operator keys and delegates seal keys. Recovery authority. Signs nothing else. |
| Checkpoint-seal key | SLH-DSA-SHA2-256s | Warm, separate sealer process | Seals key-log checkpoint heads. Delegated by the cold root with scope `chio.checkpoint_statement.v1`. |
| Operator key | ML-DSA-87 | Operator custody, may be in a KMS or HSM | Enrols and rotates leaf keys, including capability issuer keys. |
| Capability issuer key | ML-DSA-87 | Kernel or authority service | A leaf key. Signs capabilities. |

Live issuance runs on operator and leaf keys. Leaf enrolment and rotation carry
no seal ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 7.2). Commands and
configuration name keys by `KeyId` (64 lowercase hex), never by public-key hex.

## Trust modes

A verifier uses exactly one of two modes
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 7.1):

- **Mode A, pinned role keys.** The configuration lists the trusted issuer key
  ids. There is no key log and no seal. Tests and single-node development use
  this mode. Lifecycle events do not apply; changing trust is a configuration
  change. Mode A yields at most a `signature-verified` result.
- **Mode B, pinned cold root.** The verifier pins the cold root (`rpk1.`) and
  resolves every issuer key through the key log. The rest of this page describes
  mode B.

## The key log

The key log is the append-only log of `chio-keyring`. Its events are `Genesis`,
`Enrol`, `Rotate`, `AbortRotation`, `Retire`, `Revoke`, `Suspend` and
`Recover`. Its heads are witnessed checkpoints, and the checkpoint-seal key
seals them ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) sections 7.3 and 10.1).
`TODO(pq-code)`: event names and bodies as fixed at the wave-1 body freeze.

## Status at the anchored position

A key's status is evaluated at the artifact's anchored position in the log,
not at the time of verification. A verifier resolving an issuer key for a
capability replays the key log to the capability's anchored position and
accepts the key only if it is enrolled for the Capability role and its status
there permits verification ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md)
section 11).

- **Active.** The key may issue, and capabilities it signs verify.
- **Verification-only.** After a `Rotate`, the predecessor stops issuing.
  Capabilities it signed before the rotation keep verifying until the
  exclusive `verifyUntil` deadline. Rotation defaults to at most 3,600 seconds
  of overlap; a caller can choose a shorter deadline, including immediate
  expiry. `TODO(pq-code)`: confirm the default overlap survives the key-log
  rewrite.
- **Retired.** The key no longer grants live authority. Artifacts anchored
  before the retirement stay valid.
- **Revoked.** A revocation carries a log position. It denies artifacts anchored
  after that position. An artifact proven under a sealed head that precedes the
  revocation stays valid.
- **Suspended.** New signatures under the key are not honoured until a sealed
  `Recover`.

Store errors and unavailable or regressing time grant no issuer trust. A
durable observed-time floor prevents a restart with earlier time from reopening
an expired window. A static pin cannot override a managed issuer's status.
Remote-authority admission refreshes current state even when its diagnostic
cache is fresh; an unavailable refresh denies.

Key-log transitions use milliseconds while capability issuance uses seconds. An
old issuer's capability must predate the entire deactivation second, because
its timestamp cannot establish ordering within that second.

## Provisional revocation

An unsealed `Revoke` or `Retire` is provisional. The next sealed key-log head
confirms it or drops it ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 11).

- While it is provisional, a verifier reports it as provisional, and it denies
  new artifacts under the key.
- If the next sealed head confirms it, it is final at its log position.
- If the next sealed head omits it, it is dropped. This is how a forged
  revocation is undone. The key log never re-uses a key id, so a fresh key is
  never the remedy for a forged revocation.

## Suspend and AbortRotation

- **`Suspend`** is the emergency path for an active key that cannot otherwise be
  revoked. The recovery quorum signs it with ML-DSA-87 keys. It is unsealed and
  takes effect at its log position. It stops new signatures under the active
  key from being honoured until a sealed `Recover`. Use `Suspend` first when an
  active issuer key is suspected compromised, then revoke or recover.
- **`AbortRotation`** cancels a pending rotation. It is unsealed. It needs both
  the active and the pending key, or the recovery quorum.

`TODO(pq-code)`: the recovery quorum's membership, threshold and enrolment.

## Recovery

Recovery is a `Recover` event in the key log. The recovery quorum authorizes
it with its ML-DSA-87 keys, and it takes effect only once a sealed checkpoint
head covers it ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 11). It is
the only way to lift a `Suspend`. If the operator key itself is lost or
compromised, the replacement operator key is enrolled by the cold root, and
the new operator key then enrols fresh leaf keys. Recovery revokes every prior
issuer at the recovery's log position. Replication copies public state and
signatures, never a seed, so a follower cannot begin issuing merely by
receiving a recovery event. Private custody transfer is a separate operator
procedure. `TODO(pq-code)`: the `Recover` event body and quorum rule, from the
wave-1 body freeze.

## No reinstatement

Nothing unsealed reinstates a revoked key. A revoked key is never reactivated,
retired again or used as a successor. Reinstating an identity means a fresh
enrolment under a new key id.

## Commands

Run the local `chio federation authority` commands while the affected service
is stopped or under its established exclusive maintenance procedure:

```text
chio federation authority replication-init --database PRIVATE/authority.db --stream-id CLUSTER --out anchor.json --cold-root COLD_ROOT_RPK1
chio federation authority issuer-rotate  --database PRIVATE/authority.db --verify-until UNIX_SECONDS
chio federation authority issuer-retire  --database PRIVATE/authority.db --key-id OLD_ISSUER_KEY_ID
chio federation authority issuer-revoke  --database PRIVATE/authority.db --key-id ISSUER_KEY_ID
chio federation authority issuer-suspend --database PRIVATE/authority.db --key-id ACTIVE_ISSUER_KEY_ID
chio federation authority issuer-recover --database PRIVATE/authority.db --recover-statement PRIVATE/recover.json
```

`TODO(pq-code)`: confirm the flag names (`--cold-root`, `--key-id`,
`--recover-statement`) and whether `issuer-suspend` exists as a subcommand or
`Suspend` is submitted by the recovery quorum through another path. The plan
requires only flag renames for this command family.

`replication-init` publishes only public material. Retire, revoke, suspend and
recover require a pinned stream. Distribute the public anchor and its digest
through independent authenticated operator channels before pinning followers.
No trust-control caller credential can replace a pin or authorize a transition.

## Bounded history

The chain limit remains 1,024 transitions and 4,096 retained keys. Before reaching
the transition limit, plan an explicit offline recheckpoint: record the accepted
state and commitment, provision a new stream from independently authenticated
state, and redistribute its pin to every consumer under the deployment's recovery
procedure. Existing anchors cannot be changed in place. Do not delete replication
rows, copy a follower seed over the issuer, or silently repin a running consumer to
make an error disappear. Recheckpointing and safe custody handover are operator
acceptance work, not automatically performed by this implementation.

Follow [private SQLite custody](authority-sqlite-custody.md) for seed files.
Linux custody is locally qualified; other platforms refuse before creating
seed-bearing files.
