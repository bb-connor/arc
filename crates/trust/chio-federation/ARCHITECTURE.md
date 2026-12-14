# chio-federation architecture

## Boundary

The crate defines federation evidence, peer handshakes, treaty admission,
bilateral verification and quorum certificates. `lib.rs` re-exports the core
capability and receipt modules plus listing and open-market contracts.
Embedding services own network delivery, operator review, durable storage,
capability issuance and the effect of an authorization.

## Quorum certificates

`quorum_cert::quorum_registration` fixes each action's ladder contract, scope,
preimage schema and quorum size. On the wire `quorumN` is the threshold and
`quorumM` is the seat count. Settlement, clearing, channel close and both
credential revocation actions require two of three members. Sanction
enforcement and roster rotation require three of five.

### Trust and roster history

1. Configure `QuorumTrustStore` with an independent genesis digest per scope
   and distinct pins for `EpochAnchor` and `SlotAnchor`. Roster members use
   the `QuorumMember` role. Member and anchor keys must be disjoint.
2. `accept_roster` checks the member's independently expected roster digest
   and seat before signing consent. `verify_roster_chain` follows predecessor
   links to the pinned first epoch and verifies consents and sealed inclusions.
   It checks successive epochs, the retired key set and rotation authority.
   A scope that expires without rotating needs a new genesis pin.
3. Each rotation must use the latest roster in the rotation authority's scope
   strictly before the new link's log position. The rotation scope can differ
   from the scope being updated. `VerifiedRosterCache` reuses verified prefixes
   only within the same trust and log snapshots.
4. `verify_quorum_epoch_advance` checks the previous checkpoint, successor
   roster, completed rotation and session burn summary. The host's
   `QuorumEpochAnchorWriter` must atomically compare the predecessor and
   verify the exact burn set and absence of live old-epoch collections
   before advancing.

### Shared key log and production hold

`SealedLogRoots` binds three reads to one frozen authenticated view. The
reader must establish the log identity, role, pins, witnessed checkpoint
and delegated seal. It must supply the typed leaf at the proof index and
a root at the proof's tree size that is prefix-consistent with that view.
Finding the preceding roster requires authenticated coverage of every
intervening leaf, including other kinds and scopes.

Roster links, epoch checkpoints and completed slots share the key-event
sequence. Their order is `leaf_index + 1`. A proof's tree size only selects
the root used to verify inclusion. A completion must follow its roster link
and use the latest roster for that scope strictly before completion.

**The sealed reader.** `SealedQuorumLog` is the only production reader. It is
built from a `chio_keyring::SealedKeyLog`, which only
`SealedKeyLog::verify` constructs: the complete history from genesis
replays, its head is witnessed, and an SLH-DSA seal over that head verifies
under a seal key that the pinned cold root delegated for this log at or
before the head's position and has not revoked by then. The reader serves
only that sealed prefix, and decodes every roster-link body in it, so a
roster query covers every intervening leaf. A key-log pin, an unsealed
witnessed checkpoint or an archived key-status result cannot substitute for
these reads. The synthetic reader is confined to unit tests.

### Signing and execution

- `authorize_and_sign` checks the current roster, trusted host time and
  bound slot. `SignOnceLedger` records the authorization ID for the member
  and slot before signing. Hosts must keep this record across retries.
- `assemble_certificate` orders candidates by member ID and selects the
  first threshold of valid signatures. A `QuorumAuthorizationV1` carries
  exactly that many independent signatures over one body. Every included
  signature must verify. The anchors establish ordering and continuity.
- `verify_for_execution` matches the caller's expected domain, action class,
  ladder contract digest, scope, resource ID, version, fence and action digest.
  It checks the current anchored epoch, time bounds, clock high-water mark
  and completed slot. The stored and presented proofs must both verify and
  agree on the body and signer set. Signature bytes may differ.
- `verify_chio_bilateral_invocation_with_quorum` consumes a live
  `VerifiedQuorumAuthorization`. Hosts own durable effect fencing.
  `verify_historical_completed_authorization` checks evidence at completion
  time and returns a separate historical result. Neither that result nor a
  `QuorumAuthorizationRef` grants live authority.

## Other federation boundaries

- `trust_establishment` checks the addressed peer, freshness and trust anchor
  or previous pin before admission. `resolve` denies expired pins. The default
  rotation window is twelve hours and allowed skew is five minutes. Callers
  prevent nonce replay and may replace `InMemoryPeerStore` through
  `FederationPeerStore`.
- `artifacts` and `open_admission` describe local delegation, import and
  stake controls. Integrations verify referenced evidence, check actual
  delegation chains and enforce review before activation.
- `quorum` checks publisher identities, references, diversity and hop bounds.
  Operators authenticate observations and judge freshness and agreement.
  `reputation` validates individual inputs and local weighting constraints.
  `qualification` checks individual cases. Operators must substantiate
  signed conformance tiers with the required cross-surface evidence.
- `treaty` computes governance ladder intersections and checks admission
  against bindings, freshness, actions and evidence declarations. Callers
  authenticate evidence before declaring it verified.
- `bilateral` defines the co-sign exchange. `bilateral_dsse` builds canonical
  in-toto statements and verifies the profile and both signatures over DSSE
  pre-authentication encoding. `bilateral_verifier` adds peer pins, revocation,
  local receipts, leases, policy and governance.
- `revocation_gossip` uses local queues and caller-provided catch-up history.
  Envelope checks are structural. Verify signed roots against the pinned
  oracle before installation. `metrics` exposes federation telemetry.

## Verification

From the workspace root, `cargo test -p chio-federation` exercises the crate.
Use `cargo test -p chio-federation --features typestate` for generated producer
coverage. `tests/generated_sources.rs` checks generated-source consistency.
`tests/distributed_revocation_refinement.rs` covers partitions and adversarial
delivery. `tests/oracle_gossip_e2e.rs` measures an in-process path.
`cargo bench -p chio-federation --bench bilateral_verify` measures strict
DSSE verification on a fixed receipt fixture, excluding network latency.
