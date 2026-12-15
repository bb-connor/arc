# Model cards: binding refusal contract

Status: shipped
Trust-boundary verdict satisfied: [docs/trust-boundary-browser-signing.md](../trust-boundary-browser-signing.md)
Last updated: 2026-04-30

This page is a one-page narrative of the policy-bound model-card
surface. It explains the binding refusal contract a provider walks
through before the kernel allows a tool call to leave the trust boundary,
names the source-of-truth crates, and points at the tests that lock the
contract.

## 1. The contract in one breath

A model card is a signed declaration binding:

```
   weights_hash               -> the loaded weights this card describes
   allowed_capability_set     -> the maximum scope the kernel may grant
   banned_tools               -> tools the kernel must not route to
   training_data_class        -> coarse-grained data classification
   issuer / issued_at / expires_at -> liveness and provenance fields
```

Schema is locked at `spec/schemas/model-card.v1.json`; canonical-JSON
encoding (RFC 8785) is the byte form the publisher's ML-DSA-87
signature covers. The card crate lives at `crates/trust/chio-weights/`.

When `policy.weights_card_required = required` (or
`required_with_pin`), the kernel refuses to bind a provider unless
all three predicates hold:

1. the provider's loaded `weights_hash` matches a signed card,
2. the requested capability set is a (proper or equal) subset of
   the card's `allowed_capability_set`,
3. no requested tool intersects the card's `banned_tools`.

Failures map to stable URN codes:

- `urn:chio:error:weights:card-mismatch`
- `urn:chio:error:weights:scope-not-subset`
- `urn:chio:error:weights:tool-banned`

Banned-tool intersection rejects at provider bind, not at first
call, so the operator catches the mistake before the bad routing
ships.

## 2. Verification path

A card travels as one canonical JSON `SignedExportEnvelope<ModelCard>`
under `chio.weights.model-card.v1`, signed with ML-DSA-87 by a publisher
`RoleSigner` holding the role the schema table registers for that id
(`OperatorConfig`). The verifier
(`crates/trust/chio-weights/src/bundle.rs`) resolves the signer only
against operator-pinned publisher keys, `TrustedModelCardKeys`, read from a
pin file in the strict form `{"signerPublicKeys": ["pk1...."]}` through
the core pin parser. An unpinned signer, a changed body or an
unregistered schema refuses. The signed `issuer` text, certificates and
any external attestation carry no authority.

## 3. Operational equivalence

Two model cards A and B are operationally equivalent when, given the
canonical scenario corpus from the verdict-equality oracle, providers bound
under each card produce verdict-equivalent outputs at every scenario.

The cross-provider equivalence test
(`crates/trust/chio-weights/tests/equivalence.rs`) consumes the verdict-equality
oracle, not a forked copy. PR CI runs the smoke subset gated by
`--features smoke` (one fixture per provider in the canonical 8-provider
cross-provider matrix at
`crates/protocol/chio-provider-conformance/fixtures/cross_provider/manifest.toml`).
The full 8-provider * 12-fixture nightly sweep (96 fixtures) runs through
the existing nightly conformance lane.

The equivalence claim has two halves:

1. Under a single card, the kernel verdict bytes are
   byte-identical across all eight providers in the matrix. The
   oracle is `assert_canonical_bytes_eq` over the normalized
   verdict and receipt bodies.
2. Under two cards with distinct `weights_hash` but identical
   `allowed_capability_set`, the verdict bytes (with the card_id
   projection stripped) are byte-identical. The cards bind the
   kernel binding context, not the verdict body, so verdict-
   level equivalence is the property the oracle checks.

A divergence here means the cards are not operationally
equivalent and the oracle catches it before publication.

## 4. CLI surface

Operators bind a card to a provider through:

```
chio bind <provider> --card <path-to-card.json> \
  --weights-binding-mode required \
  --bundle <cosign-bundle.json> \
  --issuer-san-regex <issuer-san> \
  --issuer-oidc <issuer>
```

The `chio bind` subcommand at
`crates/products/chio-cli/src/commands/bind.rs` loads the card, verifies the
cosign bundle when supplied, and prints the resolved
`(weights_hash, allowed_capability_set)` so the operator can
sanity-check before promoting to production policy. When
`--weights-binding-mode required` or `required_with_pin` is selected,
the command fails closed unless `--bundle` and issuer pins are present,
so required-policy binding cannot silently skip signed-card verification.

Runtime provider bindings persist `modelCardId`, `modelCardDigest`,
`loadedWeightsHash`, and `weightsBindingMode`. The persisted
`loadedWeightsHash` is expected identity, not observed proof. Runtime
provider health uses those fields, supplied signed `ModelCard` material,
and separately supplied runtime-observed loaded-weight evidence to reject
missing cards, stale cards, card digest mismatches, loaded-weight hash
mismatches, unavailable hosted-provider weights, out-of-card scopes, and
banned tools. The compatibility health paths that receive no model-card
material or no observed loaded-weight evidence treat required modes as not
healthy rather than accepting caller-supplied hashes as proof. The
`unavailable` binding mode is an explicit hosted-provider failure state
for health evaluation, not a standalone schema-shape error.

## 5. Threat-model coverage

| Threat ID | coverage_state | Closed by |
| --- | --- | --- |
| `weights_hash_spoof` | partial | see coverage.yaml |

The partial state is documented inline in `spec/security/coverage.yaml`
under `partial_reason`: the kernel binding refusal verifies the
publisher-signed `weights_hash`, `allowed_capability_set`, and `banned_tools`
tuple, but loaded-weight recomputation depends on `chio-providers` exposing a
recomputable digest. Runtime health now fails closed for required modes when
the signed card material or separately supplied runtime-observed loaded hash is
absent, but the runtime still depends on provider integrations to expose
independently recomputable loaded-weight evidence. The gap surfaces under the
Partial heading of `docs/security/threat-coverage.md` once the threat-model doc
generator runs.

`covered` and `partial` both PASS the threat-model-coverage CI gate.

## 6. Pointers

- Card crate: `crates/trust/chio-weights/`
- Schema: `spec/schemas/model-card.v1.json`
- Signed card verifier: `crates/trust/chio-weights/src/bundle.rs`
- Kernel binding refusal: `crates/kernel/chio-kernel/src/weights_binding.rs`
- Runtime provider health: `crates/kernel/chio-runtime-core/src/ops.rs`
- Policy: `crates/guards/chio-policy/src/weights.rs`
- CLI: `crates/products/chio-cli/src/commands/bind.rs`
- Equivalence oracle: `crates/trust/chio-weights/tests/equivalence.rs`
- Coverage map: `spec/security/coverage.yaml`
