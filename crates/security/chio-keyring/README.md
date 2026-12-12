# chio-keyring

`chio-keyring` implements authority-key transparency: signed lifecycle events,
operator checkpoints, witness activation, pinned history, and generation-bound
artifact signing. Its SQLite stores retain the history used by Chio authorities.
Every key is ML-DSA-87 and every signer is bound to an `AuthorityRole`.

## Usage

Create and verify a signed genesis envelope offline. Deterministic seeds are
fixture data. This example validates one event without opening a durable log.

```rust
use chio_core_types::Keypair;
use chio_keyring::{
    AuthorityId, BootstrapAuthorization, EventId, KeyLogAuthorizations, KeyLogEventBody,
    KeyLogOperation, LogId, SignedKeyLogEvent, KEY_LOG_EVENT_SCHEMA,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bootstrap = Keypair::from_seed(&[1; 32]);
    let authority = Keypair::from_seed(&[2; 32]);
    let body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.into(),
        log_id: LogId::new("log-a")?,
        sequence: 0,
        event_id: EventId::new("genesis-a")?,
        previous_event_hash: None,
        authority_id: AuthorityId::new("authority-a")?,
        key_id: authority.public_key().id(),
        public_key: authority.public_key(),
        operation: KeyLogOperation::Genesis,
        effective_at: 1_000,
        verify_until: None,
        reason: None,
        issued_at: 1_000,
    };
    let authorizations = KeyLogAuthorizations::bootstrap(
        BootstrapAuthorization::sign(&body, &bootstrap)?,
    );
    let event = SignedKeyLogEvent { body, authorizations };
    let bytes = event.canonical_envelope_bytes()?;
    let decoded = SignedKeyLogEvent::from_canonical_envelope_bytes(&bytes)?;
    decoded.validate_common(0, None, &event.body.log_id, &event.body.authority_id, None)?;
    decoded.verify_genesis(&bootstrap.public_key())?;
    assert_eq!(decoded.event_hash()?, event.event_hash()?);
    Ok(())
}
```

## Guarantees

- `KeyLogState::replay` validates sequence, predecessor, identities, time
  ordering, and authorizations. Rotation requires witnessed activation.
  The verified history binds the complete trust configuration, including
  the operator key and witness roster. A change to that configuration
  requires fresh checkpoint verification before replay.
- An event's identity is the digest of its unsigned body, so two signings of
  one event have one identity. Its Merkle leaf is the body under the
  `chio.key-log.leaf.key-event.v1` domain.
- Key authorizations (bootstrap, old key, new key, active key) are
  `chio.key-log.key-authorization.v1` statements about the signer's own key,
  bound to the event body and to one slot.
- A key's status is judged at the key-log position the artifact's time anchor
  names: a key verifies an artifact at position `p` iff
  `activated_position <= p < deactivated_position`. A revoked, retired or
  suspended key still verifies artifacts anchored before its deactivation.
- `Retire` and `Revoke` take effect at once and are provisional until a sealed
  head covers them ("revoked, pending seal").
- The recovery quorum alone can `Suspend` the current key. Nothing signs while
  it is suspended, and the log then accepts only `Recover`.
- `Recover` takes effect only under a sealed head. Seal delegations have no
  registered schema id yet, so every seal is refused and no `Recover` takes
  effect.
- Every artifact verification returns `KeyStatusVerification`:
  `SignatureVerified`, or `KeyStatusArchiveVerified` when a sealed head covers
  the anchor position. The second proves the key's status only, not the
  artifact's own inclusion in a sealed log.
- Each key log serves one `AuthorityRole`, bound into its configuration
  binding. The router signs artifacts only under schema ids of that role, and
  the verifier refuses any other.
- `SignedKeyLogEvent` uses canonical, domain-separated signed bytes. Canonical
  envelope decoding is bounded to 1 MiB; signature verification is explicit.
- `SqliteKeyLogStore` binds durable state to configured policy roots, checks
  file custody, and fences its single selector writer. `MultiWorker` is rejected.
- `KeyringSigningRouter` checks the selected identity, signing epoch and
  suspension, and persists artifact evidence before returning a signature.
- `WitnessedRotationRuntime` obtains witnessed checkpoints and independent
  auditor confirmation around activation.

## Status

Implemented replay, transactional SQLite persistence, witness/verifier services,
and authority signing integration. Pure artifact APIs run offline. Service
binaries use Unix sockets; the enterprise composition checks three witnesses,
two auditors, independent keys, storage identities, and fresh signed readiness.
Operators provide protected seed files, durable filesystems, and service custody.
No Cargo features are declared.

## Related

- [Architecture](ARCHITECTURE.md)
- [Serialization and identity](../../../spec/PROTOCOL.md#4-serialization-and-identity)
- [Secure IPC](../chio-secure-ipc/README.md)

[License](../../../LICENSE)
