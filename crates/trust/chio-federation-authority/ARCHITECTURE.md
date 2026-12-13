# chio-federation-authority architecture

## Responsibility and boundary

This crate owns authority input documents, local signing-key custody, issuance
of leases and governance receipts, revocation checkpoint construction, and
verifier trust-bundle assembly.

Callers authorize issuance, transport the resulting artifacts, and maintain
persistent key custody and checkpoint history. The kernel makes the runtime
admission decision using its own trust configuration.

## Structure

| Source | Responsibility |
| --- | --- |
| `lib.rs` | Document types, requests, seed custody, validators, issuance, and assembly. |
| `profile.rs` | Authority identity, key ID, validity, status, and role validation. |
| `input.rs` | Bounded JSON readers, public serializers, explicit private-key export. |

## Data and control flow

1. Public JSON readers pass supplied bytes through `UntrustedJsonText` with a
   sixteen-MiB limit and duplicate-aware signed decoding, then validate the
   resulting documents. Callers must bound file or network reads before
   constructing that text.
2. `issue_authority_bundle` validates all inputs and locates named lease and
   governance authorities. It derives local keypairs from secret seeds and
   checks their public keys against the profile pins.
3. Each step becomes a `LeaseScopeBindingArtifact`. Its digest binds workflow,
   grant, step, tool, peer, subject, arguments, action class, and lease interval.
   A signed lease commits to that digest. Destructive steps additionally emit a
   signed governance receipt bound to the lease, workflow, and step hash.
4. `publish_revocation_checkpoint` signs the requested epoch and revoked-key
   fingerprints within the revocation authority's validity interval.
5. `assemble_verifier_trust_bundle` combines profile roots, peer/vendor/action
   pins, a canonical workflow-intersection digest, disclosure policy, and the
   supplied checkpoint, then runs `ChioVerifierTrustBundle::from_document`.

## Trust and invariants

`AuthorityProfileDocument::validate` requires nonempty issuer and authority
collections, unique authority identities, key IDs matching public keys,
validity intervals, statuses, and allowed operations. Runtime policy issuer
keys must be unique and distinct from lease, governance, and revocation keys.
Profile validation checks BBS key strings for hexadecimal shape. The caller
remains responsible for proof verification and profile authentication.

Issuance additionally requires selected authorities to be active and local
seed-derived keys to match their pins. It validates action authorization and
contains artifact intervals within authority intervals. Destructive governance
intervals must also fit within their associated leases. Caller-supplied issue
times determine the validity checks. Callers maintain replay state.

`RevocationPublicationRequest::validate` compares the requested epoch to
`previous_epoch_height` when present. No stored high-water mark is maintained.
An empty revoked-fingerprint list is permitted. The optional previous height
is an input check and is not included in the signed checkpoint body.

Assembly hashes the supplied workflow intersection and validates the resulting
bundle through the buyer verifier. It does not independently re-run workflow
intersection construction. The caller must authenticate the checkpoint against
the intended revocation authority and maintain its freshness and history.

Local signing documents deserialize into `SecretString` fields and expose
neither general serialization nor cloning. `signing_keys_json` is an explicit
canonical custody export returning `Zeroizing<String>`.

## Dependencies

`chio-attest-buyer-core` supplies workflow claims, authority roots, disclosure,
and trust-bundle validation. `chio-governance` supplies lease and governance
receipt artifacts. `chio-core-types` provides canonical JSON and signing.
The peer pins refer to ladder manifests from `chio-federation`.
`secrecy` and `zeroize` protect owned secret buffers.

## Verification

Run `cargo test -p chio-federation-authority` from the workspace root.
Unit tests in `src/tests.rs` exercise issuance, profile roots, authority key
IDs, checkpoint epochs, duplicate inputs, signing-key custody, and trust-bundle
assembly. Compile-fail doctests check that private signing-key documents cannot
be serialized through serde or cloned.
