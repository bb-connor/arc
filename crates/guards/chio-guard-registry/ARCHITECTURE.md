# chio-guard-registry architecture

## Responsibility and boundary

This crate owns guard OCI references, transport, artifact packaging, local cache
layout, and verification admission orchestration. `GuardRegistryClient` publishes
and pulls artifacts; `GuardCache` stores them by digest. Module admission calls
`chio_wasm_guards::verify_signed_module`, the one guard module verifier, with a
`GuardModuleExpectation` chosen by the host. `load_guard_with_policy` evaluates
cache integrity and admits the cached module for online or offline loads. Guest
execution and host-function capability enforcement belong to `chio-wasm-guards`.

Registry repository names are distribution addresses. The expected signer, name,
version and trusted keys are explicit host inputs, never read from pulled data.
Neither a repository namespace nor marketplace metadata authorizes guest host
functions or agent tool calls. The runtime and kernel enforce those boundaries.

## Structure

- `oci` defines references, digest types, credentials, client configuration,
  artifact media types and descriptor validation.
- `download` implements bounded OCI downloads with HTTP egress contracts.
- `publish` constructs OCI config and the ordered three-layer artifact, then
  sends it through the distribution client.
- `pull` obtains artifacts, verifies the module and writes validated cache data.
- `cache` defines the closed digest-addressed layout and verifies stored bytes.
- `verify` builds `GuardModuleAdmission` from the verifier and load events.
- `offline` checks completeness, integrity, and module admission.
- `input` bounds file/JSON inputs and invokes duplicate-aware signed decoding.
- Feature-gated `marketplace` parses optional pricing and reputation metadata.

## Data and control flow

`GuardOciRef` parses an explicit `oci://` registry reference pinned by SHA-256.
`GuardPublishRef` accepts an explicit tag for publication. Publication constructs
layers in WIT, wasm module, guard manifest order, with role annotations and a
closed `chio.guard.config.v2` config descriptor carrying the publisher `signer`,
the signed module statement (`module_signature`) and runtime metadata for
`chio:guard/guard@0.2.0`. Building refuses a statement over other module bytes
or a config signer other than the statement signer. It does not verify the
signature; the publisher signs and every loader verifies.

Pulling retrieves the pinned manifest, validates descriptor media types, digests,
sizes and ordered layers, decodes the closed config, then admits the module
through the verifier before the cache write. A refused module writes nothing.

The cache contains exactly `manifest.json`, `config.json`, `wit.bin`,
`module.wasm` and `guard-manifest.json`; any other entry fails validation. The
offline policy gate requires those files, reads them once, validates pinned
artifact integrity and the closed config, then passes the same bytes to the
verifier. Successful results carry the `GuardModuleAdmission` and a structured
`chio.guard.verify` allow event; failures retain explicit denial events and
typed errors.

## Trust and invariants

Digest parsing requires 64 lowercase hexadecimal characters after `sha256:`.
Pull references require an explicit registry and reject tag-plus-digest inputs.
Artifact shape and cache checks bind retrieved bytes to pinned OCI descriptors.
The input layer bounds JSON to 16 MiB and artifact reads to 64 MiB; downloads
track an aggregate artifact budget and apply egress response limits.

Admission requires, in order: the guard manifest layer decodes strictly and pins
the expected signer, name and version; the verifier accepts the statement (the
statement signer equals the pin, the pin resolves in the host
`trusted_guard_module_keys`, name, version, SHA-256 of the bytes and the
ML-DSA-87 signature under `chio.wasm-module.v1`); the verified digest equals the
module layer descriptor digest and the manifest `wasm_sha256`. An empty trust set
cannot be constructed (`guard_module_trusted_signers_unconfigured`), and an
unpinned signer fails as `guard_module_signer_untrusted`. `GuardModuleAdmission`
has private fields and is built only from the verifier's `VerifiedModule`, so a
cache hit or matching digest alone never admits. The policy gate denies
incomplete or tampered cache entries before verification.

## Dependencies

`oci-spec` supplies reference parsing. `wire` holds the serde shapes of the
OCI image manifest and descriptor. Every registry request, pull and publish,
goes through `chio-egress-contract`, whose TLS configuration comes from
`chio-tls`. Publish uploads each blob in one request (POST, then PUT with the
digest), puts the manifest under the tag, and answers a Bearer challenge with a
`pull,push` token. A status other than the one the distribution spec names for
a step fails the publish, and an upload `Location` on another origin is
refused.
`chio-core-types` provides strict JSON input decoding and key ids, SHA-256 binds
descriptors, and `chio-wasm-guards` owns guard module signature verification.
The optional `chio-reputation` dependency supplies marketplace reputation tiers.
Marketplace parsing exposes metadata without payment or policy activation.

## Verification

Run `cargo test -p chio-guard-registry` for reference parsing, layer ordering,
cache integrity, the closed config and layout, download limits, registry pull
admission and offline load admission. `offline_admission` checks tampered
files, changed bytes, swapped signatures, untrusted and mismatched signers,
offline misses and digest disagreement, all against real signed fixtures.

The ignored `zot_integration` test requires Docker and pulls the
Zot image; invoke it explicitly when those external prerequisites are available.
Local fixture tests establish their exercised boundaries. Operators remain responsible for trusted identities and activation.
