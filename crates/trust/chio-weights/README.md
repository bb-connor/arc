# chio-weights

A model card records the publisher's SHA-256 commitment to model weights,
allowed capabilities, banned tools, training-data class and validity window.
The crate verifies the publisher's signature against independently pinned
keys. The consumer must then check the exact bytes it will use and enforce
the card's restrictions.

**Migration status.** Verification is blocked until the body freeze registers
`chio.weights.model-card.v1` for `OperatorConfig`. The staged verifier returns
`WeightsError::SchemaUnavailable` when registration is absent. Policy, CLI
and kernel integration remain pending. This path is unreleased.

## Verify a card and its weights

Collect full publisher keys from trusted operator configuration before opening
the card. The input is a single canonical JSON `SignedExportEnvelope<ModelCard>`
with `body`, `signer` and `signature`. The signed `issuer` text conveys no
authority. A separate cosign bundle cannot make an unsigned card acceptable.

The following example shows the call order once the schema is registered.
It reads at most one byte beyond the 1 MiB envelope limit so that the decoder
can reject an oversized file. Use the returned weights for the model.

```rust
use chio_core_types::PublicKey;
use chio_weights::{verify_signed_model_card, TrustedModelCardKeys, VerifiedModelCard};
use std::{fs::File, io::Read, path::Path};

fn verify_model_files(
    publisher_keys: impl IntoIterator<Item = PublicKey>,
    card_path: &Path,
    load_weights: impl FnOnce() -> std::io::Result<Vec<u8>>,
) -> Result<(VerifiedModelCard, Vec<u8>), Box<dyn std::error::Error>> {
    let trusted = TrustedModelCardKeys::new(publisher_keys)?;
    let mut envelope = Vec::new();
    File::open(card_path)?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut envelope)?;
    let verified = verify_signed_model_card(&envelope, &trusted)?;
    let weights = load_weights()?;
    verified.verify_weights(&weights)?;
    Ok((verified, weights))
}
```

`verify_signed_model_card` reads the fallible `SystemClock`. Hosts with a
trusted `DateTime<Utc>` reading can call
`verify_signed_model_card_at(&envelope, &trusted, now)` instead. A card is
live when `issued_at <= now < expires_at`. Before reusing a verified card,
check the current pins with `trusted.require_signer(verified.signer())?`
and the trusted time with `verified.require_live(now)?`.

`verified.card()` exposes the authenticated `ModelCard` for scope and tool
checks. `verified.signer()` identifies the pinned publisher key.
`verified.body_digest()` identifies the canonical card body. The separate
`weights_hash` field commits to the model bytes.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | No optional features enabled. |
| `smoke` | No | Enables captured cross-provider equivalence cases. |
| `kani` | No | Selects software SHA-256 and core Kani support. Harnesses require `cfg(kani)`. |
| `kani-research` | No | Includes `kani` and opt-in unproved crypto research harnesses. |

## Related

- [Architecture, refusal cases and legacy lineage](ARCHITECTURE.md)
- [Canonical JSON](../../../spec/PROTOCOL.md#41-canonical-json)
- [License](../../../LICENSE)
