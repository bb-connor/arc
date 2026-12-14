# chio-fiscal

`chio-fiscal` defines governed fiscal charters, parameter schedules, and their
admission, approval, activation, and continuity contracts. Consumers resolve
verified schedules for tier limits, discounts, decision and insurance premiums,
and open-market fees and bonds.

## Usage

Verify a charter with role keys and approved statement references supplied
by local policy. Obtain both independently of the incoming charter.

```rust
use chio_core_types::crypto::RoleKeyResolver;
use chio_core_types::receipt::lineage::SignedBodyRef;
use chio_fiscal::{FiscalEnrollment, FiscalError, VerifiedFiscalCharter};
use std::sync::Arc;

fn load(
    bytes: &[u8],
    keys: Arc<dyn RoleKeyResolver + Send + Sync>,
    approved: &[SignedBodyRef],
) -> Result<VerifiedFiscalCharter, FiscalError> {
    let enrollment = FiscalEnrollment::new(keys, approved.iter().copied());
    VerifiedFiscalCharter::from_canonical_bytes(bytes, &enrollment)
}
```

The charter names its issuer by key ID. Schedule verification checks this
ID and the issuer label, then verifies under the enrolled role key. A
rotation candidate also needs a pinned reference. Only the governance and
continuity checks can make that candidate current.

## Guarantees

- `FiscalCharterBuilder::build_body` sorts and deduplicates domains, sorts
  signer IDs, rejects duplicate signers, derives the ID, and validates the body.
- `VerifiedFiscalCharter::from_canonical_bytes` and the schedule equivalent
  enforce canonical input and a 1 MiB envelope bound before verification.
- `VerifiedFiscalActivation::verify` checks admitted proposal bindings,
  current-charter signer approvals, threshold, timelock, expiry, and target.
- `commit_fiscal_continuity_advance` reverifies the advance, invokes the
  anchor's compare-and-swap, and checks the exact acknowledged checkpoint.
- `FiscalResolver::resolve` denies unavailable or divergent continuity and
  clock rollback. Fallback requires anchored state for a never-activated domain.

## Status

The crate implements verified fiscal artifacts and resolution logic. Durable
state, external anchor storage, startup recovery, and consumer wiring live in
SQLite and control-plane integrations. Signing a charter or verifying an
activation does not commit an authoritative state transition.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol trust-control contract](../../../spec/PROTOCOL.md#9-trust-control-contract)
- [Credit](../chio-credit/README.md)
- [Control plane](../../platform/chio-control-plane/README.md)

License: [Apache-2.0](../../../LICENSE).
