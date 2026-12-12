# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

> **Superseded releases.** The `v0.1.0` GitHub release and the `0.1.0` npm and
> PyPI packages were published on 2026-04-22 from a source tree far behind
> `main`, and the `chio-*` 0.1.x crates on crates.io were built from the public
> mirror. They are deprecated and are not an upgrade or interoperability source.

The next release is a signed `0.2.0-alpha.N` preview built from `main`. No
preview has been tagged yet. Previews carry no format compatibility with each
other or with `v0.1.0`; see [Format Stability](docs/release/FORMAT_STABILITY.md).
Until the first preview is published, build from source
([install guide](docs/install/README.md)). The entries below summarize what is
on `main` for that preview.

### Added

- The agent process and security foundation (#1160): the durable process host,
  confined worker launch, and the security, store and kernel controls tracked
  in `docs/security/landing-ledger.md`. Its landing records qualification as
  incomplete and does not authorize a release.
- The MCP edge and `chio mcp serve-http` serve MCP revision `2026-07-28`
  stateless requests beside `2025-11-25`, and `initialize` answers with the
  served revision (#1278, #1319).
- Container launch records are signed and attribute the worker profile, and a
  receipt renders tool confinement only from a verified `FullyEnforced` launch
  record (#1265, #1292).
- Hosted MCP sessions persist subscriptions with re-authorization on restore,
  keep standard subscription authority live after activation, and journal a
  signed tombstone with its terminal fence (#1255, #1266, #1274).
- Swarm authority verifies bounded additive extensions (#1299).
- The cognition market: agents trade verified findings as signed,
  content-addressed artifacts, revealed through kernel-governed tool calls.
  Purchases settle under the kernel delivery contract (reversible hold,
  digest-checked reveal, capture only on matched delivery), backed by a
  challenge and slash lane with deterministic-replay evidence, signed status
  feeds with retraction propagation, quota-fenced redelivery, and pool
  purchasing. Ships as a qualified bounded single-operator profile on SQLite
  and a tenant-isolated hosted PostgreSQL profile behind an authenticated
  edge; cross-organization escrow remains conditional and unbuilt.

### Changed

- Chio has one cryptographic suite, `chio-pq-1`
  ([spec/CHIO-PQ-1.md](spec/CHIO-PQ-1.md)). Every Chio signature is ML-DSA-87
  (FIPS 204), pure, hedged, with an empty context. There is no algorithm
  negotiation, no algorithm member in any artifact, no feature flag that
  selects a scheme, and no reader for data written before the change. The
  security claim is "ML-DSA-87 signatures over a 128-bit-collision hash
  layer". `TODO(pq-code)`: add the cutover PR numbers.
- Every Chio signature signs the 152-byte signing wrapper v2:
  `"chio.signing-wrapper.v2" || 0x00 || SHA-512(schema id) || SHA-512(canonical body)`.
  The schema id is the only signature domain separation.
- Signed bodies name keys by `KeyId` (SHA-256 over a domain string, a key
  kind and the key bytes; 64 lowercase hex). Full public keys travel once, in
  the key directory or in an unsigned `keys` side table. Keys and signatures
  use the `pk1.`, `sig1.`, `rpk1.` and `rsig1.` text encodings, and private
  keys are 32-byte seeds.
- `did:chio:<KeyId>` is the only DID method.
- An SLH-DSA-SHA2-256s (FIPS 205) seal protects exactly three subject classes:
  checkpoint heads of the receipt log and the key log, release manifests, and
  cold-root statements. Verifiers report one of two results,
  `signature-verified` or `archive-verified`, and the offline evidence-bundle
  verifier requires `archive-verified`.
- Key status is evaluated at an artifact's anchored log position. An unsealed
  `Revoke` or `Retire` is provisional until the next sealed head, and the new
  `Suspend` event stops new signatures under an active key until a sealed
  `Recover`.
- Federation threshold authorisation uses quorum certificates: exactly `t`
  independent ML-DSA-87 signatures from distinct members.
- Selective disclosure uses a salted SHA-256 Merkle commitment
  (`disclosure { projection_version, message_count, root }`).
- Capability tokens no longer travel in a header. A client presents the token
  once in the body of `POST /v1/capabilities/present` and then sends the
  returned random 32-byte handle in `X-Chio-Capability`. The handle is bound
  to the presenting session or mTLS identity. The `chio_capability` query
  parameter is removed.
- DPoP proofs travel in the request body and name the agent key by
  `agent_key_id`. Chio-issued OAuth access tokens are opaque 32-byte handles
  bound to the grant's `cnf`.
- Chio-to-Chio TLS uses TLS 1.3 with the pure `MLKEM1024` group and ML-DSA-87
  certificates from `chio-pki`. External listeners require `X25519MLKEM768` or
  `SECP384R1MLKEM1024`. `chio-tls` is the only place a TLS configuration is
  built.
- Releases are signed by a release manifest that carries the builder's
  ML-DSA-87 signature and an SLH-DSA seal, checked by `verify-release.sh` with
  OpenSSL 3.5 ([Verify](docs/install/VERIFY.md)).
- Escrow and bond release on chain is authorised by an LM-OTS signature
  (RFC 8554), one key per escrow or bond.
- The classical dependencies that third parties control are listed in the
  boundary register ([spec/CHIO-PQ-1.md](spec/CHIO-PQ-1.md) section 15).
- Chio-owned versioned formats collapse to a single v1 per family, and older
  versions, legacy paths and compatibility aliases are deleted (#1295, #1302,
  #1309, #1310, #1311, #1314, #1315, #1329). The rule is in
  [Format Stability](docs/release/FORMAT_STABILITY.md).
- The SDKs drop their dual paths, compatibility shims and fail-open knobs
  (#1268, #1271, #1272, #1313).
- Capability tokens require the schema member, and capability signatures are
  verified over one preimage (#1290, #1320).
- Release Qualification runs on dispatch from `main`, and internal path
  dependencies pin exact versions for packaging (#1258, #1291).
- `chio-kernel` provides both a synchronous `evaluate_tool_call_blocking`
  entrypoint and an asynchronous `evaluate_tool_call` entrypoint.
- Consolidated the workspace clippy lint policy (`unwrap_used`/`expect_used`
  denied) into a single canonical `[workspace.lints]` block that member crates
  inherit, rather than duplicating it per crate.

### Removed

- Ed25519 keys and signatures, the Ed25519 + ML-DSA-65 hybrid and every
  `hybrid:` encoding, ML-DSA-44 and ML-DSA-65, and ECDSA P-256 and P-384
  signatures by Chio keys.
- The crypto-floor policies (`pq_required`, `allow_hybrid`, `allow_classical`)
  and the `crypto_floor` member, the `algorithm` member, and the `pq`,
  `pq-kat` and `fips` Cargo features.
- Signing wrapper v1.
- FROST threshold signatures and BBS signatures.
- X25519 sealing, HPKE and ML-KEM key types outside TLS.
- Sigstore, cosign and Rekor as Chio signing or transparency mechanisms. The
  `require_public_witness` anchor policy is removed, and the OpenTimestamps
  and Solana memo witness lanes are advisory.
- `did:web`, `did:key` and `did:jwk` inputs.
- The Solana settlement path, `ecrecover` and EIP-712 release signing.
- The mobile hardware-key helpers.

### Security

- The emergency admin token is compared in constant time, and x402 settlement
  fails closed (#1234).
- Receipt identity is signed at the producing boundary, and retained child
  receipt lookup is authenticated (#1242, #1256).
- The process cage resets ignored signals before exec and limits `ioctl` to
  reviewed requests (#1208).
- Narrowed the hosted market runtime database role to read-only on the
  derived spend accumulator, which only a security-definer trigger maintains.
  The role could otherwise forge a low total for its own tenant and pass the
  monthly ceiling that trigger enforces.
- Pinned every GitHub Actions workflow reference to an immutable commit SHA,
  closing the remaining floating `@v*`/`@stable` tags so CI cannot silently
  drift onto a new action release or compiler.
- Hardened the root container image: digest-pinned base images, a non-root
  runtime user, and OCI image labels, matching the sidecar and TEE images.

### Documentation

- ADR-0016 is accepted as the binding spend contract. The signing floors it
  names are removed with the suite change. Execution nonces are signed by the
  Dispatch role and receipts by the Receipt role
  ([spec/CHIO-PQ-1.md](spec/CHIO-PQ-1.md) section 8), both with ML-DSA-87.
  `TODO(pq-code)`: restate the same-key clause of the predicate against the
  two role keys.
- `spec/PROTOCOL.md` is labeled 1.0 preview, not stable, and
  `spec/schemas/VERSION` stays at 1.0.0 (decision D20).
- Reconciled the `cargo-deny` configuration comments with the real waiver
  counts and rationale, removing stale or misleading caps.

[Unreleased]: https://github.com/backbay-labs/chio/commits/main
