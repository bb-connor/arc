# chio-kernel-core

Portable capability evaluation and receipt signing for Chio kernel adapters.
The library is `no_std + alloc`; default features enable hosted dependencies
and the revocation snapshot surface. It supplies computation used by browser,
mobile, and native kernels.

## Usage

Verify a capability token before acting on it. The issuer key is resolved
under the `Capability` role through a `RoleKeyResolver` you supply, and the
signature is verified under that resolved key. This example shows that an
issuer the resolver does not know is refused.

```rust
use chio_core_types::capability::scope::ChioScope;
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{AuthorityRole, KeyId, Keypair, PublicKey, RoleKeyResolver};
use chio_kernel_core::{verify_capability, CapabilityError, FixedClock};

struct NoTrustedKeys;
impl RoleKeyResolver for NoTrustedKeys {
    fn resolve(&self, _role: AuthorityRole, _id: &KeyId) -> Option<PublicKey> {
        None
    }
}

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let issuer = Keypair::generate();
let token = CapabilityToken::sign(
    CapabilityTokenBody {
        id: "cap-1".to_string(),
        issuer: issuer.public_key(),
        subject: Keypair::generate().public_key(),
        scope: ChioScope::default(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_600,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    },
    &issuer,
)?;
let clock = FixedClock::new(1_700_000_100);
let result = verify_capability(&token, &NoTrustedKeys, &clock);
assert!(matches!(result, Err(CapabilityError::UntrustedIssuer)));
# Ok(())
# }
```

For tool calls, supply `EvaluateInput` to `evaluate` and inspect its returned
`EvaluationVerdict`. Configure a trust-root resolver and budget registry through
the corresponding `evaluate_full*` APIs when needed.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | Enables `std` and `revocation-view`. |
| `std` | Yes, via `default` | Enables hosted support in shared types and Serde. |
| `revocation-view` | Yes, via `default` | Adds the `arc-swap` snapshot cache; implies `std`. |
| `kani` | No | Enables the shared types' Kani hash backend. |
| `fuzz` | No | Exposes receipt replay fuzz helpers; implies `std`. |
| `dudect` | No | Enables the scope-subset timing harness; implies `std`. |

## Guarantees

- `evaluate` checks the issuer against the role-resolved issuer key, the
  signature under that key, the time window, subject binding by key id, scope,
  and ordered synchronous guards. Guard errors and denial produce a deny
  verdict.
- Subject binding compares `agent_id` with the capability subject's key id.
  The caller must already have proven that the requester holds the subject
  key; this crate cannot prove possession.
- Receipts are signed only through a `ReceiptSigner`, which only a
  `Receipt`-role signer can become. `sign_receipt` checks the supplied content
  bytes against `content_hash` and checks the signer key id.
  `sign_receipt_with_handle` consumes a signing handle.
- `sign_receipt_relaying_trusted_body` trusts the upstream content hash; callers
  own the integrity of that upstream body.
- Checkpoints are signed only through a `Checkpoint`-role `CheckpointSigner`
  and verified under the role-resolved signer key. Verification returns a
  signature-verified result; an integrity check under an untrusted key table
  returns a separate type, and no result is archive evidence until seals can
  be verified.

## Status

Implemented pure kernels and bounded formal helper surfaces. Tool transport,
receipt persistence, authoritative revocation lookup, invocation accounting,
and DPoP replay state belong to the host. Portable evaluation denies security
bindings requiring authenticated host context. Full portable evaluation also
denies aggregate invocation and cumulative approval enforcement requirements.
The portability script covers host and `wasm32-unknown-unknown` builds with
`--no-default-features`; other target acceptance needs separate evidence.

## Related

- [Architecture](ARCHITECTURE.md)
- [Capability contract](../../../spec/PROTOCOL.md#5-capability-contract)
- [Native kernel](../chio-kernel/README.md)
- [License](../../../LICENSE)
