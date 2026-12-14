# chio-pheromone

Plain pheromone policy and observation types. The crate holds no signed
artifact: it defines no signing or verification code, carries no key or
signature, and keeps no deposit store. What remains are the receiver-owned
scarcity policy with its deterministic window id and policy digest, and the
plain types that later dependents still name until the crate is removed.

## Usage

```rust
use chio_pheromone::{reject_overlapping_scarcity_windows, PheromoneScarcityPolicy};

fn check(policies: &[PheromoneScarcityPolicy]) -> Result<(), chio_pheromone::PheromoneError> {
    reject_overlapping_scarcity_windows(policies)
}
```

## Guarantees

- `scarcity_window_id` and `scarcity_policy_sha256` are SHA-256 digests of
  canonical JSON. Neither covers a key or a signature.
- `reject_overlapping_scarcity_windows` refuses two policies whose windows
  overlap for the same epoch, subject class, and treaty.

## Status

Not migrated to the post-quantum suite. Pheromone deposits and their
observation-cost evidence are no longer signed or verified anywhere in this
crate. The crate declares no Cargo features and is unpublished
(`publish = false`).

## Related

- [Architecture](ARCHITECTURE.md)
- [Reputation evidence](../chio-reputation/README.md)

[License](../../../LICENSE)
