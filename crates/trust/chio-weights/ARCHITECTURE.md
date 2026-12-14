# Model-card verification

## Boundary and rollout

`chio-weights` authenticates a publisher statement and can compare it with
loaded model bytes. The host owns publisher key selection, trusted time and
the decision to allow a requested capability or tool.

**Blocked at the body freeze.** `ModelCard` implements `SignedExportPayload`
for `chio.weights.model-card.v1`. The shared registry still needs the
`OperatorConfig` row. Until then the shared signer refuses the schema and
the staged verifier returns `WeightsError::SchemaUnavailable` for a valid
clock reading. A mapping to another role also fails verification.

## The two inputs

1. The operator supplies full ML-DSA-87 publisher keys independently of the
   card. Call `TrustedModelCardKeys::new` before reading any card or weights.
   It derives each `KeyId` from its key and rejects empty sets and duplicate keys.
   There is no default publisher.
2. The publisher signs the canonical body using an `OperatorConfig`
   `RoleSigner`. The single JSON `SignedExportEnvelope<ModelCard>` contains
   `body`, `signer` and `signature`. The `signer` ID can only select an
   already pinned key. The signed `issuer` text, certificates,
   attestations and cosign sidecars carry no authority here.

## Body and wire rules

The `card` module requires a JSON object with the eight fields below.
It rejects duplicate and unknown fields. `ModelCard::new` constructs a
validated body and serialization revalidates any edits.
`ModelCard::from_canonical_json` requires canonical bytes within 1 MiB.
A decoded body alone has no authenticated publisher.

| Field | Constraint |
| --- | --- |
| `card_version` | String `"1"` |
| `weights_hash` | SHA-256 of the weights, 64 lowercase hexadecimal digits |
| `allowed_capability_set`, `banned_tools` | Sorted unique strings, up to 256 per set, each 1–256 characters |
| `training_data_class` | 1–256 characters |
| `issuer` | 1–2048 characters of publisher-supplied text |
| `issued_at`, `expires_at` | UTC whole seconds in `YYYY-MM-DDTHH:MM:SSZ` form |

Lengths count Unicode scalar values. Required text and set entries must be
nonblank and free of surrounding whitespace. `StringSet::new` sorts and
deduplicates local inputs. Wire arrays must already be strictly increasing.
Empty sets are allowed. `ModelCard::new` checks `expires_at >= issued_at`
before truncating to whole seconds. Wire timestamps reject fractions.

## Verification and binding

The `bundle` module reads time through the fallible `SystemClock` in
`verify_signed_model_card`. A host with its own authority clock supplies a
`DateTime<Utc>` to `verify_signed_model_card_at`. Clock errors propagate.

After the schema check, the verifier decodes a canonical envelope of at most
1 MiB, resolves the signer in the configured set, verifies the signature,
validates the body and checks `issued_at <= now < expires_at`. Only that
path constructs `VerifiedModelCard`. Its fields are private.

| Accessor | Meaning |
| --- | --- |
| `card() -> &ModelCard` | Authenticated statement at the verification instant |
| `signer() -> &KeyId` | Identity of the verifying publisher key |
| `body_digest() -> &str` | Lowercase hexadecimal digest for card references |

Compute the card digest as
`SHA-256(b"chio.weights.model-card.body-digest.v1\0" || canonical_body)`.
The domain ends with one zero byte. Signing the same body again leaves
this digest unchanged. Record the signer separately for publisher attribution.

`VerifiedModelCard::verify_weights(&[u8])` hashes the loaded bytes and checks
`card().weights_hash`. A mismatch returns `WeightsError::CardMismatch`.
For a later bind, check the signer against the applicable publisher pins
with `TrustedModelCardKeys::require_signer` and the validity window against
trusted time with `VerifiedModelCard::require_live`. Each check returns
`Result<(), WeightsError>`. The consumer must use the same weights bytes,
require the allowed set to cover the requested capabilities and refuse banned
tools.

## Refusals and legacy records

The first error token distinguishes an empty configuration
(`model_card_trusted_signers_unconfigured`), invalid or duplicate pins
(`model_card_trusted_signers_invalid`) and an unpinned signer
(`model_card_signer_untrusted`). A changed signed body fails verification.

The `lineage` module retains `chio.weights.lineage-anchor/v1` for reading
untrusted historical records. `is_signed` always returns false.
`anchor_model_card` refuses issuance even for a verified card.
`verify_model_card_anchor` rejects malformed records and returns
`LegacyAnchorUnsupported` even when the historical projection matches.
An import confers no authority. Its historical digest cannot identify a
new signed card.

## Outstanding integration and verification

- Policy must require a nonempty `trusted_model_card_keys` set for required
  cards and retire the issuer identity matcher.
- The CLI still needs publisher signing and repeatable
  `--trusted-model-card-key` input when no policy supplies the keys.
- Kernel binding still needs to enforce the verified card against the
  actual model, requested capabilities and tools.
- Release remains blocked. After registration, exercise trusted signing,
  unpinned signers, wrong roles, changed bodies, validity boundaries,
  weight mismatches and unsigned cards alongside obsolete bundles. Also
  check empty pins before I/O and rejection of required policies without
  keys. The `smoke` cases use captured fixtures and provide no live-provider
  evidence.

[README](README.md) | [Canonical JSON](../../../spec/PROTOCOL.md#41-canonical-json)
