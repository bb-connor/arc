# Chio family: post-quantum cryptography status and migration order

Prepared by chio-research, 2026-12-11. Research only: nothing was changed, built, committed or pulled.

**Refs read** (all `origin/main`, fetched 2026-12-11 ~21:45 UTC): chio `b4fc879dd` (2026-10-20), arc `2949907fc5` (2026-10-31), chio-world `30244ee4`, chio-bridge `54d73c4`, chio-developer-base `eb61f23`, plus the eight smaller satellites.

**Evidence labels.** [V] = I read the code or page myself. [A] = a sub-agent read it at the cited path and marked it verified; I did not re-read it. [I] = inferred, not verified. Paths are relative to the chio repo unless they start with `arc:`.

---

## 1. One-screen summary

**Where we stand.** Chio is Ed25519-only in every build that ships. A hybrid Ed25519 + ML-DSA-65 signature path exists, is tested, and is specified, but it sits behind a cargo feature (`pq`) that no binary, SDK or binding enables, and the kernel API that installs it has no production caller. There is no post-quantum key exchange anywhere. arc is the upstream of chio, so migration work lands in arc.

**Why now.** Two things moved in the last two weeks. First, on 2026-12-05 Anthropic and OpenAI said each had found weaknesses in the mathematics of some deployed public-key cryptography, not affecting the NIST PQ standards. No primary source names the algorithm; press reporting and the ecosystem's reaction point at 256-bit elliptic curves. Second, the ecosystem reacted within days: NIST promised a more aggressive deprecation timeline, Chrome intends to drop ECDSA P-256 CA keys on 2027-03-15, and rustls now prefers hybrid key exchange and ranks P-384 above X25519. Planning dates have moved from 2035 to 2027–2031.

### Top risks

1. **Archived receipts become forgeable evidence.** Every receipt, capability and checkpoint issued so far is Ed25519-only. Once Ed25519 can be forged, a forged receipt is indistinguishable from a real one unless something hash-based proves the real one existed earlier.
2. **FROST key shares are exposed to record-now-decrypt-later.** DKG round-2 shares are sealed with static-recipient X25519. Anyone who recorded a ceremony can recover the shares later, and enough shares rebuild the federation group key.
3. **All transport is classical.** The rustls pin predates the release that prefers hybrid key exchange; secret-broker and iroh use the `ring` provider, which has no PQ and which rustls has now deprecated for that reason. The secret-broker channel carries brokered secrets.
4. **The hybrid path cannot be turned on.** Even an operator who wants `pq_required` today has no CLI flag, config field or build that provides it, and every SDK would report hybrid receipts as invalid.
5. **The existing hybrid pairs ML-DSA-65 with Ed25519.** If 256-bit curves are the weak family [I], the classical half adds little. The P-384 pairing is already in the wire format.

### Ranked gaps

| # | Gap | Exposure | Size of fix |
|---|---|---|---|
| 1 | No hash-based proof of prior existence for the receipt archive; checkpoint signer is Ed25519-only | Long-lived forgery | Small to medium: anchoring code exists |
| 2 | FROST DKG share sealing uses X25519 | Record-now-decrypt-later, highest-value payload | Medium |
| 3 | rustls below 0.23.48; `ring` provider in secret-broker, ureq clients and iroh | Record-now-decrypt-later | Small (dependency and provider changes) |
| 4 | `pq` feature off in every shipped binary; floor not wired from policy to kernel | Blocks everything else | Medium |
| 5 | No SDK can verify hybrid; no hybrid conformance vectors | Blocks emitting hybrid | Medium to large (three native ports) |
| 6 | Hybrid covers ordinary receipts only: not capabilities, child receipts, session anchors, checkpoints, revocation roots, federation envelopes, guard signatures | Long-lived forgery | Large: about 446 source files use the Ed25519-only `Keypair` type |
| 7 | Verifiers in receipt store and evidence export hard-code `allow_hybrid`, which accepts classical | Downgrade | Small |
| 8 | Identity formats are Ed25519 by definition: `did:chio`, VC proofs, SD-JWT, iroh endpoint id, on-chain `edKeyHash` | Forgery; needs format changes | Large |
| 9 | FROST threshold signatures have no PQ companion, and no standard one exists | Long-lived forgery of federation actions | Design work first |
| 10 | Remote signer rejects non-Ed25519 keys | Blocks hybrid under remote custody | Small to medium |
| 11 | Third-party roots are classical: TEE quotes, Sigstore, WebAuthn, App Attest, secp256k1 on EVM | Forgery; not ours to fix | Track, mitigate |

### Proposed migration order

1. **Decide the target pairing and the repo first** (days). Land in arc. Choose between Ed25519+ML-DSA-65 and P-384+ML-DSA-65 as the default hybrid before more code is written against the first. Reason: every later step encodes this choice into keys and vectors.
2. **Transport** (small). Bump rustls to 0.23.49 or later, move secret-broker, the ureq clients and iroh to the aws-lc-rs provider. Reason: cheapest step, standardised (RFC 10024), and it stops new traffic from being recordable.
3. **FROST share sealing** (medium). Add ML-KEM-768 alongside X25519 in the sealing envelope, then decide whether groups whose ceremonies crossed recordable networks need a fresh DKG. Reason: the payload is long-term key material.
4. **Protect what is already signed** (small to medium). Anchor existing checkpoint roots through the SHA-256 OpenTimestamps path that already exists in `chio-anchor`, and make the checkpoint signer hybrid. Reason: hash-based anchoring is the only protection that works retroactively for the existing archive, and it does not depend on any signature scheme surviving.
5. **Make hybrid shippable, verify side first** (medium). Enable `pq` in the CLI, sidecar, wasm, mobile and binding builds; wire `policy.crypto_floor` to the kernel; let verifiers take the floor from policy. Reason: every verifier must accept hybrid before any signer emits it.
6. **SDK verification and vectors** (medium to large). ML-DSA-65 verify and the hybrid parser in the TS, Python and Go SDKs, plus hybrid conformance vectors. Reason: same rule as step 5 for third-party verifiers.
7. **Turn on hybrid signing for receipts, then extend to the other authorities** (large). Capabilities, child receipts, session anchors, revocation roots, federation envelopes, manifests, guard signatures, remote signer.
8. **Identity formats** (large). `did:chio`, credential proofs, iroh identity binding, on-chain key hash.
9. **Threshold signing** (design). No standard exists. Interim option to evaluate: keep the FROST group signature and require a quorum of individual ML-DSA signatures beside it [I].
10. **Third-party roots** (track). TEE, Sigstore, WebAuthn and EVM move on their owners' schedules.

Steps 2, 3 and 4 are independent and can run in parallel. Steps 5 to 7 are a strict sequence.

---

## 2. Repo relationship: arc is upstream

- `arc:scripts/mirror-to-chio.sh:5` says "arc is upstream; chio is a derived, public downstream". Each sync writes one squashed commit on chio whose tree is arc main minus the paths in `scripts/mirror-exclude.txt`. [V]
- arc's `origin` is `bb-connor/arc`; it has a `chio` remote at `backbay-labs/chio`. Every crate in arc is named `chio-*`. [V]
- chio main was last mirrored 2026-10-20; arc main is at 2026-10-31. Nothing has landed on arc main since. [V]
- **Signing-format divergence.** arc has `crates/core/chio-core-types/src/crypto/wrapper.rs` and `wrapper_capture.rs`; chio main does not. [V] The arc sub-agent reports that arc signs an 88-byte wrapper (domain tag, SHA-256 of schema id, SHA-256 of canonical JSON) instead of the canonical JSON bytes. [A] The TS, Python and Go SDKs sign and verify canonical JSON directly and do not reference the wrapper. [A] If arc signs the wrapper, the next mirror changes the signed bytes for every artifact and the native SDKs stop verifying. This needs a decision before any PQ vectors are generated. Whether the wrapper is already the default signing path in arc is [A], not checked by me.
- Both repos lock `rustls 0.23.46`, `fips204 0.4.6`, `iroh 1.0.1`. [V]
- arc's `origin/swarm` is an agent-coordination branch with no code. [A]
- chio-cam's origin is a third-party camera firmware repo (`dorukkumkumoglu/optocamzero`), unrelated to the protocol. [A]

---

## 3. Prior work: what the hybrid ML-DSA-65 path actually covers

### What exists

- **Primitive.** `fips204` 0.4.6, ML-DSA-65 only, optional dependency behind `pq = ["dep:fips204"]` (`crates/core/chio-core-types/Cargo.toml:44,79`). Default features are `["std"]`. [V]
- **Composition.** `HybridBackend` signs the same message bytes with a classical backend and with ML-DSA-65; verification requires both halves, a matching `alg_set`, and a matching classical algorithm (`pq.rs:158-170`, `crypto.rs:454-469`). Nested hybrids are rejected. [V]
- **Wire format.** `hybrid:<classical>:<mldsa65-hex>:<alg_set>` for keys and signatures, with `ed25519+mldsa65`, `p256+mldsa65`, `p384+mldsa65` (`spec/PROTOCOL.md:201-206`). [V]
- **Policy floor.** `allow_classical` (default), `allow_hybrid`, `pq_required`, with fail-closed load when a PQ key is missing (`crates/guards/chio-policy/src/crypto_floor.rs`). Mirrored as `CapabilityCryptoFloor` and `ReceiptCryptoFloor` in core types. [V]
- **Kernel.** `ChioKernel::with_hybrid_signing_backend` installs an Ed25519 + ML-DSA-65 backend from a 32-byte seed after a TEE self-quote check (`crates/kernel/chio-kernel/src/kernel/signing_authority.rs:107`, `boot.rs:183`). [V]
- **Key binding.** The receipt body carries `kernel_key`, which is the full hybrid public key, and the body is what is signed, so both halves commit to both public keys (`receipt/body.rs:99,307-316`). [V]
- **Tests.** ML-DSA-65 KATs (`crates/core/chio-core/tests/pq_kats.rs`), bit-flip, canonical round-trip, hybrid capability, hybrid receipt signing, compliance certificate, key load after self-quote, threshold floor tests. All need `--features pq`. One workflow runs them: `.github/workflows/chio-tee-fips.yml`. [V]
- **Key log.** `chio-keyring` checkpoints and witness cosignatures go through `dyn SigningBackend` and store `hybrid` as an algorithm, so they can become hybrid by backend choice. [A]

### What does not exist

- **No build enables it.** No `Cargo.toml` in the workspace turns on `pq` as a dependency feature; the only uses are `required-features` on tests. `chio-cli` has no `pq` feature. Dockerfiles and release workflows build without it. [V for manifests, A for Dockerfiles]
- **No production caller.** `with_hybrid_signing_backend` is referenced only by its definition and doc comments. Nothing under `crates/products` or `chio-config` reads a crypto floor. The runtime floor is therefore always `allow_classical`. [V]
- **Default builds reject hybrid.** Without `pq`, `verify_mldsa65_signature` returns `false` (`crypto.rs:1242`). Without `fips`, P-256 and P-384 verification also returns `false` (`crypto.rs:1219-1235`). A default build verifies Ed25519 only. [V]
- **Scope is ordinary receipts.** The doc comment on the install function says it "configures proposal and ordinary receipt signing, not the separate capability, child-receipt, session-anchor or checkpoint authorities" and "does not establish witnessed key rotation or qualify an all-artifact PQ runtime" (`signing_authority.rs:94-97`). `docs/security/kernel-signing-authority.md` says the same and lists the remaining work. [V]
- **Classical half is always Ed25519 in the kernel.** `kernel_signing_backend` builds `Ed25519Backend` and wraps it (`receipt_support/signing.rs:437-450`). The P-256 and P-384 pairings exist in core types only, and need `fips` as well. [V]
- **Verifier floors are hard-coded.** Receipt store and evidence export call `verify_signature_with_floor(ReceiptCryptoFloor::AllowHybrid)`, which accepts classical (`chio-store-sqlite/src/receipt_store/support/receipt_verify.rs:103,137`; `chio-control-plane/src/evidence_export/verification.rs:123,202,436`). Portable kernels (core, browser, mobile, C++ FFI) hard-code `AllowClassical`. [V]
- **No SDK support.** See section 5.
- **Conformance is partial.** `docs/security/threat-coverage.md:163` rates `pq_signature_downgrade` as Partial with no corpus cases; the test covers only "classical token under a `pq_required` verifier" and says so. [V]

### Design points to settle before extending it

- ML-DSA signs with an empty context string, and both halves sign the raw message with no domain tag in chio main (`pq.rs:84,117`). [V] arc's wrapper may add the domain separation; arc's `pq.rs` still passes an empty ML-DSA context. [V]
- The `algorithm` envelope hint is unsigned; consistency is checked by floor-aware verifiers only (`spec/ietf/CLAIMS.md` rows 38, 24). [V]
- Size: an ML-DSA-65 public key is 1,952 bytes and a signature 3,309 bytes. Hex-encoded, that adds about 10.5 KB to each receipt that carries both. [I: arithmetic from the FIPS 204 sizes]
- `fips204` 0.5.0 was released 2026-10-23; the pin is 0.4.6. Its audit status is unknown. aws-lc-rs 1.18 stabilised an ML-DSA API on a FIPS-validated module line and the workspace vendors 1.18.1, but aws-lc-rs is std-only, so wasm and `no_std` targets still need a pure-Rust implementation. [A for versions, I for the trade-off]

### What the earlier PQ documents concluded and left open

| Document | On origin/main? | Conclusion | Left open |
|---|---|---|---|
| `spec/SECURITY.md` §2.13 | Yes | Floors exist on capability, receipt and compliance-certificate verification | Verifiers with no policy input use `allow_hybrid`; direct `verify_signature()` callers enforce no floor |
| `docs/security/kernel-signing-authority.md` | Yes | Hybrid backend shared across proposal, inline receipt, signing queue, replay | Capability issuance, child receipts, session anchors, execution nonces, checkpoints; enterprise key custody through `KeyringSigningRouter`; witnessed rotation |
| `docs/adr/ADR-0018` | Yes | C2SP witness cosignatures (ML-DSA-44) are the only evaluated candidate with a PQ cosignature | "The current checkpoint signer is Ed25519-only"; ML-DSA-44 does not meet the ML-DSA-65 hybrid floor; needs a witness-algorithm policy and a checkpoint-signing migration |
| `docs/adr/ADR-0014` | Yes | iroh endpoint id is a 32-byte Ed25519 key, so non-Ed25519 operators must use a separate bound transport key | Cross-algorithm passport endorsement over iroh is "asserted, not validated" |
| `docs/security/expected-identity-migration.md:178` | Yes | Reserves `pq_identity_regexps` on tenant policy | Not implemented; waits for ML-DSA certificate identities |
| `docs/security/threat-coverage.md` | Yes | Downgrade threat state: Partial | No corpus cases |
| `spec/ietf/CLAIMS.md` | Yes | Classical and hybrid suites "representable/verifiable under configured floor and enabled build support" | Explicitly not a claim that any signer emits them |
| `docs/start-here/OVERVIEW.md:160,189,645` | Yes | Says hybrid ML-DSA-65 "is supported" | Reads stronger than the shipped state |
| `docs/CHIO-FABLE51-WAVE*-SYNTHESIS.md`, `docs/architecture/transparency/README.md` | **No.** Untracked files in the local chio working tree, never committed | Design treatises: AND-composition with a domain tag, a digest of both public keys in the signed bytes, the receipt domain as ML-DSA context, refusal to issue single-algorithm receipts | None of that domain separation is in the code; the code is opt-in, not a refuse-to-issue floor |
| Bilateral-receipt-admission paper, limitations section | Not located | Not read | I did not find this file; tell me the path if it matters |

chio-world's docs page `docs/security/post-quantum-signatures` matches the code ("off by default"). Two other pages overstate binding support for hybrid and ECDSA: `docs/reference/bindings-api/page.tsx:212-216` and `docs/guides/verify-receipts-offline/page.tsx:352`. [A] That is a chio-docs item.

---

## 4. Inventory: chio and arc Rust crates

Status column: C = classical, H = hybrid-capable, S = symmetric or hash. Exposure: **Shor** = broken by a quantum (or equivalent) attack on the public-key scheme; **Grover** = weakened only, 256-bit security remains adequate; **HNDL** = harvest now, decrypt later; **LLF** = long-lived forgery of archival artifacts. Rows are [A] unless marked.

### 4.1 Signatures on Chio artifacts

| Purpose | Algorithm | Location | Default | Status | Exposure |
|---|---|---|---|---|---|
| Receipts | Ed25519; hybrid via backend | `core/chio-core-types/src/receipt/body.rs:289-316`; `kernel/chio-kernel/src/receipt_support/signing.rs:431` [V] | Ed25519 | C, H opt-in | Shor, LLF |
| Capability tokens, delegation links | Ed25519; any backend via `sign_with_backend` | `core/chio-core-types/src/capability/token.rs` | Ed25519 | C; kernel capability authority is classical | Shor, forged authority |
| Compliance certificates | Backend signature, floor-checked | `kernel/chio-kernel/src/compliance_certificate.rs` | Ed25519 | C, H opt-in | Shor, LLF |
| Receipt-log checkpoints | Ed25519; issuance takes `&Keypair` | `kernel/chio-kernel/src/checkpoint/builders.rs:6-9,213`; `checkpoint.rs:138` | Yes | C, no hybrid path | Shor, LLF of the transparency anchor |
| Key-log checkpoints, witness cosignatures | `dyn SigningBackend` | `security/chio-keyring/src/checkpoint.rs:202-256` | Ed25519 | H by backend | Follows backend |
| Revocation-oracle epoch roots | Ed25519, hard-coded tag, non-strict verify | `trust/chio-revocation-oracle/src/signer.rs:52,164-235` | Yes | C | Shor, LLF of revocation state |
| Tool manifests | Ed25519 | `platform/chio-manifest/src/lib.rs` | Yes | C | Shor, LLF |
| WASM guard module signatures | Raw `ed25519_dalek` over SHA-256 | `guards/chio-wasm-guards/src/manifest.rs:282-337` | Yes | C, hard-coded | Shor, supply chain |
| DPoP proofs | Ed25519 | `kernel/chio-kernel/src/dpop.rs` | Yes | C | Shor, short-lived |
| Authority leases, governance receipts, cluster replication chain | Ed25519 `Keypair` | `trust/chio-federation-authority/src/lib.rs:588-859`; `docs/security/kernel-signing-authority.md` [V for doc] | Yes | C | Shor, LLF |
| Bilateral DSSE co-signing | `Ed25519Backend::new` directly | `trust/chio-federation/src/bilateral_dsse/sign.rs:66,133` | Yes | C, hard-coded | Shor, LLF |
| Shadow-runner capture frames | Raw Ed25519 | `trust/chio-tee/src/capture.rs:172-186` | Yes | C, hard-coded | Shor |
| Settlement bundle | Pinned `ed25519-rfc8785-v1` | `economy/chio-web3/src/settlement_proof.rs:39` | Yes | C, hard-coded | Shor, LLF |
| Remote signer | Rejects non-Ed25519 keys | `trust/chio-signing-remote/src/lib.rs:73` | Opt-in | C, hard-coded | Shor on everything it signs |
| Lineage and weights anchors | Labels `ml-dsa-65`, `hybrid:ed25519+ml-dsa-65` | `observability/chio-lineage/src/anchor.rs:41-54` | n/a | Placeholder, not wired | n/a |
| FIPS ECDSA backends | P-256, P-384 via aws-lc-rs | `core/chio-core-types/src/crypto.rs:1067+` [V] | Opt-in `fips` | C | Shor |

Scale: about 446 non-test source files reference the Ed25519-only `Keypair` type; about 103 reference `SigningBackend`. The pattern is that verification is algorithm-agile through `PublicKey` while issuance takes `&Keypair`. [V for counts; they are grep counts, so treat them as an order of magnitude]

### 4.2 Threshold (FROST)

| Purpose | Algorithm | Location | Status | Exposure |
|---|---|---|---|---|
| Suite | `FROST-ED25519-SHA512-v1`, others rejected | `trust/chio-federation/src/frost/roster.rs:16,194` | C | Shor |
| DKG | `frost-ed25519` 3.0 parts 1–3 | `trust/chio-federation-authority/src/frost_ceremony.rs:308-459` | C | Shor |
| Round-2 share sealing | X25519 to a static recipient key, HKDF-SHA256, ChaCha20-Poly1305 | `frost_ceremony/sealing.rs:13,256-345` | C | **Shor, HNDL: recorded ceremonies yield key shares** |
| Group signature verification | Raw `frost_ed25519::VerifyingKey::verify`, outside the core abstraction | `trust/chio-federation/src/frost/verify.rs:959-971` | C, hard-coded | Shor, LLF |
| Roster and checkpoint roots | Trust store rejects non-Ed25519 | `frost/trust.rs:59-62` | C, pinned | Shor, LLF |

The group key authorises seven actions: settle-commitment, clearing-round-finalize, channel-close, credential revoke, sanction enforcement, passport revoke, roster rotate (`frost/action.rs:13-23`). Historical verifiers re-check old authorisations with no time bound (`verify.rs:644-707`). The `pq` feature declared in `chio-federation/Cargo.toml` has no use in its source. [A]

### 4.3 Key exchange and transport

| Channel | Configuration | Location | Status | Exposure |
|---|---|---|---|---|
| Workspace rustls | 0.23.45 (lock 0.23.46), `aws_lc_rs`; `prefer-post-quantum` not requested; no `kx_groups` set anywhere | `Cargo.toml` [V] | C by configuration [I] | Shor, HNDL |
| HTTPS server | aws-lc-rs default provider, default groups | `protocol/chio-http-serve/src/transport.rs:79-93` | C [I] | Shor, HNDL |
| Hosted edge, optional mTLS | TLS 1.3 only, aws-lc-rs | `platform/chio-finding-hosted-edge/src/tls.rs:167-196` | C [I] | Shor, HNDL |
| Secret broker | rustls with **ring**, TLS 1.2 enabled | `security/chio-secret-broker/Cargo.toml:50` | C | Shor, HNDL, carries secrets |
| ureq clients (A2A, control plane, remote signer) | ureq 2.x default | `trust/chio-signing-remote/src/lib.rs:429-446` and others | C [I: ring] | Shor, HNDL; remote-signer bearer token |
| reqwest clients, incl. FROST coordinator | reqwest 0.13 rustls | `platform/chio-control-plane/src/trust_control/frost.rs:113` | Unknown preference | Shor, HNDL |
| Postgres | sqlx rustls, `VerifyFull` | `platform/chio-finding-market-store-postgres/src/lib.rs:240` | C | Shor, HNDL |
| iroh / QUIC | iroh 1.0.1 `tls-ring`; Ed25519 endpoint id | `trust/chio-federation-transport-iroh/Cargo.toml:21` | C; opt-in in the CLI | Shor, HNDL, peer impersonation |

Whether aws-lc-rs at rustls 0.23.46 negotiates X25519MLKEM768 without the preference feature was not determined: it depends on library internals and on feature unification, and I could not run `cargo tree` with the disk red. Treat all of it as classical until a handshake capture says otherwise. [I]

No Noise, HPKE or sealed-box use was found other than the FROST sealing envelope.

### 4.4 Encryption at rest, KDFs, MACs, hashes

All symmetric, all Grover-only, none wrapped by an asymmetric key. [A]

| Purpose | Algorithm | Location |
|---|---|---|
| Tenant encrypted blobs | ChaCha20-Poly1305, 256-bit tenant key | `platform/chio-store-sqlite/src/encrypted_blob.rs:336-357` |
| FROST custody (DKG secrets, nonces) | ChaCha20-Poly1305 with AAD | `platform/chio-store-sqlite/src/frost_store/mod.rs:56-98` |
| Secret-broker credential store | ChaCha20-Poly1305, HMAC-SHA256 index | `security/chio-secret-broker/src/encrypted_blob_backend.rs` |
| Decoy registry | ChaCha20-Poly1305, HMAC-SHA256 | `security/chio-decoy/src/registry.rs` |
| Tenant index pseudonyms | HKDF-SHA256 then HMAC-SHA256 | `arc:core/chio-core-types/src/tenant_index/mod.rs:307` |
| Webhooks, API keys, session resume, budget snapshots | HMAC-SHA256 | several |
| Canonical JSON, content, policy hashing; Merkle | SHA-256 (RFC 6962 style) | `core/chio-core-types/src/merkle.rs:21-56` |
| Gossip topics, blob addressing | BLAKE3 | `trust/chio-federation-transport-iroh/src/lanes/fanout.rs:169` |

Not PQ, noted in passing: authority seeds are stored in plaintext (`docs/security/kernel-signing-authority.md`, KG3) [V]; `chio-tee` falls back to an all-zero at-rest key for its in-memory store (`trust/chio-tee/src/main.rs:197`) [A]; where `FrostCustodyKey` is provisioned in production was not found [A].

### 4.5 JWT, JOSE, credentials, DIDs

| Purpose | Algorithm | Location | Exposure |
|---|---|---|---|
| Remote MCP bearer JWT (JWKS) | EdDSA, RS*, PS*, ES256, ES384; no RSA size floor | `protocol/chio-mcp-remote/src/remote_mcp/oauth/jwt_support.rs:79-187` | Shor, live forgery |
| Local OAuth server tokens | `alg: EdDSA` hard-coded | `oauth/helpers.rs:6-38` | Shor, live forgery |
| `did:chio` | Ed25519 key only, `Ed25519VerificationKey2020` | `trust/chio-did/src/lib.rs:24-25,55` [V] | Format cannot express a PQ key |
| VC and passport proofs | `Ed25519Signature2020` | `trust/chio-credentials/src/lib.rs:47` | Shor until expiry |
| SD-JWT VC, OID4VP, OID4VCI | `alg: EdDSA`, OKP/Ed25519 JWKs | `trust/chio-credentials/src/portable_sd_jwt.rs` | Shor |
| BBS selective disclosure | BLS12-381 pairing | `trust/chio-selective-disclosure/src/lib.rs:71` | Shor |

### 4.6 Attestation and hardware custody (third-party roots)

| Purpose | Algorithm | Location | Note |
|---|---|---|---|
| SEV-SNP, TDX, Nitro quotes | ECDSA P-256/P-384, COSE ES384 | `trust/chio-attest-verify/src/sev_snp.rs`, `tdx.rs`, `nitro.rs` | Opt-in `tee-quotes`. The hybrid boot gate rests on a classical quote |
| Azure MAA, Google CVM JWT | RS256, PS256, no key-size floor | `platform/chio-control-plane/src/attestation/verification.rs` | |
| Sigstore bundle | WebPKI algorithms, P-256 and Ed25519 roots | `trust/chio-attest-verify/src/sigstore/` | Rekor inclusion is not verified (`bundle_verify.rs:64-66`) |
| WebAuthn passkeys, App Attest, Play Integrity | ES256, X.509 P-256 | `trust/chio-custody-hw/src/` | Authenticator-fixed |

`fips204` in `chio-attest-verify` is not an ML-DSA attestation path. No source file in the crate references it; its `pq` tests sign and verify core receipts. [A]

Not PQ, but reported by the sub-agent and worth a separate look: TEE quote chains are checked by byte-equality to a caller-supplied root with no X.509 signature check (`sev_snp.rs:419-440`, `nitro.rs:515-535`, `tdx.rs:302-322`), and the Play Integrity anchor is a synthetic fixture. [A]

### 4.7 Web3

| Purpose | Algorithm | Location | Exposure |
|---|---|---|---|
| Escrow release | EIP-712, secp256k1 `ecrecover`, low-s | `economy/chio-settle/src/evm/sign.rs:154-205`; `contracts/src/ChioEscrow.sol:199-228` | Shor, live theft of escrowed funds |
| Identity registry admin proof | `ecrecover`, or ERC-1271 for contract admins | `contracts/src/ChioIdentityRegistry.sol:219-256` | ERC-1271 path is scheme-agnostic |
| Operator key on chain | `keccak256(raw Ed25519 key)` as `edKeyHash`; other algorithms rejected off chain | `economy/chio-anchor/src/evm/hashing.rs:7-23` | A hybrid key cannot be anchored today |
| Root publication | Merkle root only; RFC 6962 SHA-256 proofs on chain | `contracts/src/lib/ChioMerkle.sol` | Grover only |
| OpenTimestamps / Bitcoin | SHA-256 commitments | `economy/chio-anchor/src/bitcoin.rs:194-202` | Grover only |
| Rekor witness | ECDSA P-256, pinned key | `economy/chio-anchor/src/witness/rekor.rs:414-452` | Shor, LLF |
| Solana lane | Native Ed25519 program | `economy/chio-settle/src/solana.rs:57-134` | Shor |

The on-chain Merkle and OpenTimestamps paths are hash-based. They are the existing asset for protecting the receipt archive (migration step 4).

### 4.8 Release signing

cosign keyless (Sigstore) on binaries, npm and PyPI artifacts, with SLSA provenance; SHA-256 pins for Homebrew and Docker bases. Classical throughout. [A]

---

## 5. Inventory: SDKs and satellites

No SDK can verify or produce a hybrid signature, and there are no hybrid or ML-DSA vectors in any SDK or binding test path. The vector generator says "ML-DSA-65 and hybrid vectors are out of scope" (`scripts/gen-signing-wrapper-vectors.py:30-31`). [A]

| SDK | Crypto source | Hybrid capability |
|---|---|---|
| TS `chio-ts` | Native `node:crypto`; Ed25519, P-256, P-384 | Recognises `hybrid:` and rejects it (`src/invariants/crypto.ts:224-246`). Capability verify is Ed25519-only |
| TS browser, edge, deno, workers | wasm over `chio-kernel-browser`, no `pq` | Parses; ML-DSA half returns false |
| TS mobile, Swift, Android | uniffi over `chio-kernel-mobile`, no `pq` | Parses through core; wrappers unaware. Device keys are P-256 in Secure Enclave / AndroidKeyStore, with no PQ option |
| Python `chio-py` | Native `pure25519` | Rejects `hybrid:`, `p256:`, `p384:` (`invariants/signing.py:101-139`) |
| Python `chio-sdk-python` | Sidecar HTTP; generated models | Shape-validates hybrid strings, no crypto |
| Python `chio-bedrock` | `cryptography` Ed25519 | None. Local trace receipts use HMAC with a default key string |
| Go `chio-go`, k8s webhook | stdlib Ed25519, fixed sizes | None; no prefix dispatch |
| C++ `chio-cpp` | FFI over `chio-bindings-ffi`, no `pq` | Parses through core; API names are `*_ed25519` |
| .NET, JVM, C++ drogon, TS http packages | Sidecar HTTP | Signature is an opaque string; depends on the sidecar build, which has no `pq` |
| Lambda extension | Links `chio-kernel-core`, no `pq` | Parses through core |

Migration cost by group: Rust-backed SDKs need a build-feature change and new API surface for hybrid signing; TS, Python and Go each need a native ML-DSA-65 verify and the hybrid parser; Python and Go also lack ECDSA, so a P-384 pairing costs them an extra step.

Satellites: chio-bridge verifies through the vendored TS SDK and inherits its rejection; chio-conformance, the two demos and chio-showcase assert or generate Ed25519; chio-developer-base has a dev-only Ed25519 signer; chio-world site code signs demo receipts with Ed25519; chio-ci-actions wraps Sigstore keyless. None mentions ML-DSA or the floors outside chio-world's docs. [A]

Possible bug, unverified: the TS SDK's `createEcdsaPublicKey` hex-tests the key without stripping the `p256:` prefix (`crypto.ts:160-163`), and no SDK test mentions p256, p384 or hybrid. [A, flagged as inferred by the sub-agent]

---

## 6. News: what makes this urgent

Dates are publication dates. "Spot-checked" means I had the page opened and quoted a second time, independently of the research sub-agent. Everything else is [A]: the sub-agent opened the page.

### 6.1 The last two weeks

| Date | Event | Source | Check |
|---|---|---|---|
| 2026-11-30 | Anthropic publishes four lattice papers with Lean proofs; the main result is a quasi-polynomial quantum algorithm for some module-lattice problems, stated as not practical against ML-KEM or ML-DSA parameters | [repository](https://github.com/anthropics/formal-math/tree/main/lattices) | A |
| 2026-12-02 | ONCD/NSA/CISA joint statement: AI models have solved maths problems that affect cryptography; no "immediate and widespread threat"; no algorithm named | [CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) | A |
| 2026-12-02 | NSA advisory "Immediate Actions to Push Toward Post-Quantum": inventory anything outside CNSA, including "elliptic curves other than P-384 or P-521" | PDF returned 403; content via [VentureBeat](https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers) | Secondary only |
| 2026-12-03 | NIST: "remains confident in the security of our post-quantum cryptography standards"; "will soon release a revised and more aggressive deprecation timeline" | [NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) | Spot-checked |
| 2026-12-03, updated 12-11 | Chrome "intends to stop trusting" CA keys using ECDSA P-256 from 2027-03-15, for chains to the Chrome Root Store only | [Google](https://blog.google/security/keeping-https-connections-safe-in-chrome/) | Spot-checked |
| 2026-12-03 | rustls 0.23.48: aws-lc-rs provider prefers X25519MLKEM768 regardless of features; `ring` default provider deprecated "because ring does not support post-quantum algorithms"; P-384 preferred over X25519 and P-256 | [releases](https://github.com/rustls/rustls/releases) | Spot-checked |
| 2026-12-03 | Cloudflare: fully post-quantum by end of 2027 (was 2029); 73% of browser connections already use PQ key exchange | [Cloudflare](https://blog.cloudflare.com/project-quantum-leap/) | A |
| 2026-12-03 | Let's Encrypt aims for ML-DSA Merkle Tree Certificates in early February 2027; recommends P-384 or RSA-3072 defaults meanwhile | [Let's Encrypt](https://letsencrypt.org/2026/12/03/crypto-algorithms.html) | A |
| 2026-12-03 | Nine Bitcoin protocol developers: PQ signatures are "our top priority"; drafts by end of January 2027 | [Delving Bitcoin](https://delvingbitcoin.org/t/joint-statement-on-post-quantum-signature-prioritization/3166) | A |
| 2026-12-05 | Anthropic and OpenAI joint statement: "The weaknesses are in the underlying mathematics and have always existed"; "These findings do not affect NIST's post-quantum standards"; both moving their own migration "to the first half of 2027" | [statement](https://www.anthropic.com/news/joint-statement-cryptography) | Spot-checked |
| 2026-12-08 | Ethereum Foundation: PQ and AI security is the top priority; favours the Hegotá fork on mainnet in Q1 2027 (a target, not an agreed date) | [EF blog](https://blog.ethereum.org/2026/12/08/pqai-2) | A |
| 2026-12-11 | rustls 0.23.49: clients send X25519MLKEM768 plus a P-384 share instead of X25519 | [releases](https://github.com/rustls/rustls/releases) | Spot-checked |

**What is not known.** No primary source names the affected classical algorithm. A New York Times report (not opened) says elliptic-curve cryptography; a cryptographer's public inference is that 256-bit curves are broken or weaker than believed. The Chrome, rustls and NSA actions are consistent with that reading. Ed25519 and X25519 are 256-bit curves, so I treat direct exposure as plausible and unconfirmed. [I]

### 6.2 June to November 2026

| Date | Event | Source |
|---|---|---|
| 2026-06-22 | US Executive Order 14412: federal high-value systems need PQ key establishment by end of 2030 and PQ signatures by end of 2031 | via [Cloudflare summary](https://blog.cloudflare.com/post-quantum-eo-2026); whitehouse.gov not opened |
| 2026-06-30 | Microsoft moves its own PQ target to 2029 | [Microsoft](https://microsoft.com/en-us/security/blog/2026/06/30/microsoft-advances-quantum-safe-security-as-the-risk-timeline-shifts) |
| 2026-08 | RFC 10024: hybrid ML-KEM key exchange in TLS 1.3, X25519MLKEM768 recommended | [datatracker](https://datatracker.ietf.org/doc/rfc10024/) |
| 2026-08-07 | aws-lc-rs 1.18.0 stabilises its ML-DSA API | [releases](https://github.com/aws/aws-lc-rs/releases) |
| 2026-09-04 | Estimate: secp256k1 discrete log in about 26 days on 19,397 trapped-ion physical qubits | [arXiv 2609.05625](https://arxiv.org/abs/2609.05625) |
| 2026-09-07 | rustls 0.23.44 enables ML-DSA certificates by default with aws-lc-rs, for private PKI | [releases](https://github.com/rustls/rustls/releases), spot-checked |
| 2026-09-07 | Ethereum Foundation plans for Q-day "as early as 2030"; quantum-resistant L1 by December 2029 | [EF blog](https://blog.ethereum.org/2026/09/07/protocol-priorities) |
| 2026-10-27 | NIST IR 8547 final. ECDSA, EdDSA, RSA and ECDH deprecated after 2030, disallowed after 2035; verifying existing signatures remains allowed as "legacy use" | [NIST](https://csrc.nist.gov/pubs/ir/8547/final). Publication date spot-checked; the 2030/2035 dates are from the sub-agent's read of the PDF |
| 2026-10-27 | Estimate: secp256k1 in at most an hour with at most 30,000 cat qubits, under optimistic assumptions | [arXiv 2610.37839](https://arxiv.org/abs/2610.37839) |
| 2026-11 | RFC 10073: composite ML-DSA for X.509, including ML-DSA-65+Ed25519 and ML-DSA-65+ECDSA-P256 | [datatracker](https://datatracker.ietf.org/doc/rfc10073/) |
| 2026-11-23 | Composite signatures for JOSE/COSE: still a working-group draft (-07) | [datatracker](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) |

Older baseline: FIPS 203, 204 and 205 final since August 2024. RFC 9964 (May 2026) registers ML-DSA for JWS and COSE. Published estimates since March 2026 put 256-bit elliptic curves as cheaper to break than RSA-2048 on every architecture studied. No machine near the estimated scale exists; the best logical-qubit result found is a single distance-7 logical qubit.

### 6.3 What it implies

**Timelines.** Planning dates have moved from 2035 to 2027–2031, and NIST has said it will tighten further. For anything Chio exposes over public TLS, 2027-03-15 is a concrete date if its certificates chain through a P-256 CA key.

**Key exchange versus signatures.** Key exchange is exposed today: recorded traffic can be decrypted later. The fix is standardised and deployed, and for Chio it is mostly a dependency bump. Live signatures only need to be PQ before an attacker exists, which is why signature deadlines trail by about a year.

**Chio's receipts are the exception to that.** A receipt is archival evidence. It must stay credible after its signature scheme falls, and it cannot be re-signed by a party that no longer exists or no longer holds the key. Two protections exist: sign with a PQ or hybrid scheme from now on, and prove with a hash-based anchor that existing receipts predate the break. Anchoring to a secp256k1 chain inherits that chain's own migration risk; the anchor's value is the hash commitment in an old block, not the chain's signatures.

**Building blocks.**

| Block | State on 2026-12-11 |
|---|---|
| Hybrid KEM in TLS 1.3 | Standard (RFC 10024), default in rustls 0.23.48+ with aws-lc-rs. Ready |
| ML-DSA, ML-KEM | Final FIPS. ML-DSA stable in aws-lc-rs 1.18+. Pure-Rust crates unaudited; `fips204` audit status unknown |
| ML-DSA in JWS/COSE | Standard (RFC 9964) |
| Composite ML-DSA + classical | X.509: standard (RFC 10073). JOSE/COSE: draft |
| ML-DSA certificates on the public web | Not yet; first expected Q1 2027 |
| Threshold PQ signatures | Research only, up to six parties. No standard, no audited library |
| PQ signatures on EVM or Bitcoin | Not on mainnet |
| PQ WebAuthn, PQ TEE attestation | Identifiers exist; no confirmed devices or vendor roots |
| iroh | Opt-in hybrid handshake via `tls-aws-lc-rs`; endpoint identity stays Ed25519 with no timeline |

No break of ML-DSA or ML-KEM and no 2026 CVE in a mainstream implementation was found. RustCrypto's `ml-kem` shipped timing fixes for embedded targets in October and December.

---

## 7. Migration order with rationale

**Step 1. Decide pairing and repo.** Land in arc. Pick the default hybrid pairing. The case for P-384+ML-DSA-65: if the undisclosed weakness is in 256-bit curves, an Ed25519 half contributes nothing, and NSA, rustls, Firefox and Let's Encrypt have all moved to P-384 as the classical tier. The case against: it needs the `fips` feature (aws-lc-rs, std-only), so wasm and `no_std` kernels cannot use it today, and Python and Go SDKs have no ECDSA. A third option is to accept Ed25519+ML-DSA-65 as "ML-DSA with a legacy co-signature" and rely on ML-DSA alone for security. This is the decision the rest depends on. Settle the arc signing wrapper at the same time, since it changes the signed bytes.

**Step 2. Transport.** rustls 0.23.49 or later across the workspace; secret-broker, ureq clients and iroh onto aws-lc-rs. Verify with a handshake capture, not by reading features. Risk: the bump from 0.23.46 may interact with the vendored aws-lc-rs 1.18.1; untested, because builds are blocked by the red disk. [I]

**Step 3. FROST share sealing.** Add ML-KEM-768 to the envelope (the X-Wing construction is the common pattern [I]). Then assess, per federation group, whether past ceremonies crossed networks an adversary could have recorded; those groups need a new DKG, because the old shares are already exposed.

**Step 4. Protect the existing archive.** Run existing checkpoint roots through the OpenTimestamps path and record the proofs next to the checkpoints. Then make the kernel checkpoint signer take a `SigningBackend` instead of `&Keypair`, as `chio-keyring` already does. ADR-0018 already calls for the checkpoint-signing migration.

**Step 5. Make hybrid shippable, verifiers first.** Enable `pq` in `chio-cli`, the sidecar, `chio-kernel-browser`, `chio-kernel-mobile`, `chio-binding-helpers` and the lambda extension. Add a config field and CLI surface for `crypto_floor` and the PQ seed, and call `with_hybrid_signing_backend` from the product boot path. Replace the hard-coded `AllowHybrid` in receipt store and evidence export with the policy floor. Note the self-quote gate: hybrid boot currently requires a TEE quote verifier, which non-TEE deployments do not have.

**Step 6. SDK verification and vectors.** Hybrid cases in `tests/bindings/vectors`, then native ML-DSA-65 verify in TS, Python and Go. Fix the chio-world pages that overstate support.

**Step 7. Hybrid signing, receipts first, then the rest.** In rough value order: checkpoints (done in step 4), capabilities, revocation-oracle roots, federation envelopes and DSSE, manifests and guard signatures, remote signer, settlement bundles, capture frames.

**Step 8. Identity formats.** A `did:chio` form that can carry a hybrid key; credential proofs using RFC 9964 `ML-DSA-65` or the composite JOSE draft once it settles; the iroh separate-bound-key model from ADR-0014; a neutral on-chain key hash in place of `edKeyHash`.

**Step 9. Threshold.** Track the NIST threshold call. Evaluate the interim of a FROST group signature plus a quorum of individual ML-DSA signatures.

**Step 10. Third-party roots.** Nothing to build. Record which Chio guarantees rest on classical vendor roots so that claims stay accurate.

---

## 8. Not verified, not covered

- **Library behaviour.** Whether rustls 0.23.46 with aws-lc-rs already negotiates X25519MLKEM768; what reqwest 0.13, ureq, sqlx and iroh do internally. No builds or `cargo tree` were possible.
- **arc's signing wrapper.** Its presence is verified; that it is the default signing path is the sub-agent's reading.
- **The affected classical algorithm.** Unnamed by any primary source.
- **NSA advisory text, EO 14412 and OMB M-26-15** at their primary pages; CNSA 2.0 dates; the EU, BSI, ANSSI and ENISA items.
- **`fips204` audit status**, and whether an AWS-LC FIPS certificate covers ML-DSA.
- **Code not read:** Solidity beyond the files cited; `chio-governance`; FROST rotation, slot and registry modules; most of `chio-credentials/financial`; `chio-pheromone*`, `chio-reputation`, `chio-finding-*`, `chio-workflow`, protocol adapters; the control-plane Nitro verify body; kernel DPoP algorithm; the prebuilt Swift frameworks; most of chio-world outside docs pages matching PQ terms.
- **The bilateral-receipt-admission paper** named in the assignment was not located.
- **Deployment facts.** Whether any FROST ceremony has run outside tests, whether any receipts are in third-party hands, and which TLS certificates production uses. These decide how urgent steps 3 and 4 are, and none is answerable from the repos.
- Sub-agent rows marked [A] were not re-read by me. Line numbers are from chio `b4fc879dd` and will differ slightly in arc.
