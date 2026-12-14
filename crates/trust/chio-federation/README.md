# chio-federation

`chio-federation` provides pinned peer handshakes, local admission controls,
treaty evaluation, bilateral receipt verification and quorum certificates.
Embedding services handle network delivery, storage and local activation.

## Quorum certificates

`quorum_cert` defines authorizations for seven actions. Look up the threshold
and number of seats by action before preparing a request.

```rust
use chio_federation::quorum_cert::{quorum_registration, QuorumAuthorizationDomain};

let action = quorum_registration(QuorumAuthorizationDomain::SettleCommitment);
assert_eq!(action.size.threshold(), 2);
assert_eq!(action.size.members(), 3);
```

Each certificate contains independent member signatures over one body.
Verification follows the roster chain to a pinned genesis and checks each
rotation against the roster authorized at that position in the shared key log.
The log orders roster links, epoch checkpoints and completed slots by leaf
position. A completed slot must use the latest roster for its scope strictly
before that slot's position.

**Sealed log.** Member authorization signing, live verification and
historical verification read inclusions from `SealedQuorumLog`, built from a
key log whose head `chio_keyring::SealedKeyLog::verify` accepted under a
cold-root seal delegation. A witnessed root alone cannot establish that
history. `QuorumHistory` owns the resolver, sealed log and trust store for
hosts that keep them.

`verify_for_execution` requires an independently expected action, a current
anchored epoch and a completed authorization slot. The bilateral verifier
can consume its result for a quorum requirement. Historical results and
stored references confer no execution authority.

## Peer trust and admission

- `KernelTrustExchange::accept_envelope` checks the signed challenge, recipient,
  expected kernel ID, clock skew and configured or previously pinned peer key.
  `accept_envelope_with_policy` also enforces a conformance tier floor. The
  default store is process-local. Callers supply Unix time in seconds and
  prevent nonce replay within the freshness window.
- Open admission requires explicit local review. Verify the signed policy
  against a pinned `FederationIdentity`, validate its controls and authenticate
  the referenced artifacts before applying it.
- `quorum` checks publisher visibility and anti-eclipse constraints. These
  observations, reputation inputs and qualification cases grant no authority.
- `verify_chio_bilateral_invocation` adds peer pins, epoch revocation, local
  receipt and lease resolution, policy agreement and governance checks to
  DSSE signature verification.

## Features

No features are enabled by default.

| Feature | Effect |
| --- | --- |
| `demo` | Exposes fixture helpers, including an allow-all revocation oracle. |
| `typestate` | Exposes the generated bilateral DSSE producer state machine. |

## Related

- [Architecture](ARCHITECTURE.md)
- [Portable trust and federation](../../../spec/PROTOCOL.md#10-portable-trust-and-federation)
- [Certification contract](../../../spec/PROTOCOL.md#12-certification-contract)
- [Iroh transport](../chio-federation-transport-iroh/README.md)
- [Authority issuance](../chio-federation-authority/README.md)

[License](../../../LICENSE)
