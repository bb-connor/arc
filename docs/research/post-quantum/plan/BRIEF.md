# Shared brief: Chio full post-quantum migration plan

You are one of seven planning agents. Each owns one workstream and writes one plan file. An orchestrator merges them. Today is 2026-12-11.

## The decision (made by the project owner, not open for debate)

- Chio moves **all-in to post-quantum cryptography**. No hybrid transition period.
- **No backwards compatibility.** Chio has no external users: no deployed receipts, no public keys in third-party hands, no FROST ceremony outside tests. Nothing old needs to keep verifying.
- **No shims, no compatibility floors, no dual-format readers, no feature flags that keep a classical path alive, no deprecation windows.** Old code is deleted and replaced. The result must read as if it had been designed post-quantum from the start: clean, minimal, expert-level.
- Classical public-key cryptography (Ed25519, ECDSA, RSA, X25519/ECDH, FROST-Ed25519, BLS/BBS) is removed from everything Chio controls. Where a third party fixes the algorithm (EVM secp256k1, WebAuthn authenticators, TEE vendor quote chains, Sigstore, external IdP JWTs, iroh's endpoint key, public WebPKI certificates), say so explicitly, design the boundary so that no Chio security claim rests on the classical scheme alone, and state the residual risk plainly. Do not pretend it can be removed if it cannot.
- Symmetric primitives and hashes (SHA-256/512, SHA-3/SHAKE, BLAKE3, HMAC, HKDF, ChaCha20-Poly1305, AES-256) stay; only confirm that parameters give 256-bit classical strength where it matters.

## Repos

- **arc** (`/Users/connor/backbay/chio/arc`, origin `bb-connor/arc`) is the internal working repo and the upstream. All work lands here. Plan against ref `origin/main` (tip `2949907fc5`).
- **chio** (`/Users/connor/backbay/chio/chio`, origin `backbay-labs/chio`) is the public mirror, produced from arc by `scripts/mirror-to-chio.sh`. Its `origin/main` is `b4fc879dd`, slightly behind arc.
- Every crate in arc is named `chio-*`.

## Hard rules

- **Read-only on the repos.** Do NOT run git fetch, pull, checkout, switch, stash, commit, or anything that changes a working tree or refs. Local working trees are stale; read code ONLY through the ref: `git -C /Users/connor/backbay/chio/arc grep -nE '<pattern>' origin/main -- <path>`, `git -C ... show origin/main:<path>`, `git -C ... ls-tree origin/main <path>`. (`\b` does not work in this git's `-E`; use character classes.)
- **No builds, no cargo, no npm, no tests.** The disk is nearly full.
- **Filesystem search discipline:** no tree-wide scans. Never run recursive find, grep -r, rg, ls -R or du over /, ~, ~/backbay, a family folder or a repo root working tree. Search one repo through `git grep ... origin/main -- <specific path>`. If you spawn sub-agents, copy these rules into their brief.
- **Write exactly one file:** your plan, at the path given in your assignment, under `/private/tmp/claude-501/s/291893090670/scratchpad/pq-plan/`. Write nothing else anywhere.
- **Web use** is allowed for standards, library status and security facts. Use primary sources (NIST, IETF datatracker, official repos and release notes, crates.io / npm / PyPI pages, IACR/arXiv, vendor engineering blogs). Open the page; do not rely on search snippets. Keep queries generic: no person names or private details. Your training data may predate late 2026, so check current versions rather than assuming.
- Do not commit to a claim about code you did not read. Mark each factual statement about the code as VERIFIED (read at path:line on arc origin/main) or INFERRED.

## Background you must read first

`/private/tmp/claude-501/s/291893090670/scratchpad/chio-pq-migration-report.md` is the inventory of where cryptography is used today (written before the all-in decision, so its migration order and its hybrid framing are superseded; its inventory tables and news section are still the map). Read it before you start. Line numbers there are from chio `b4fc879dd` and differ slightly in arc.

Key facts from it:
- Core signing lives in `crates/core/chio-core-types/src/crypto.rs` (Ed25519 `Keypair`, `PublicKey`, `Signature`, `SigningAlgorithm {Ed25519,P256,P384,Hybrid}`, trait `SigningBackend`), `pq.rs` (ML-DSA-65 via `fips204` 0.4.6 behind feature `pq`), and in arc `crypto/wrapper.rs` (an 88-byte domain-separated signing wrapper).
- About 446 non-test source files use the Ed25519-only `Keypair` type directly.
- Policy floors `allow_classical` / `allow_hybrid` / `pq_required` exist in three mirrored enums. Under the new decision they have no reason to exist.
- TLS is rustls 0.23.46 with aws-lc-rs (vendored `third_party/aws-lc-rs-chio`, 1.18.1); secret-broker, ureq clients and iroh use `ring`.
- FROST-Ed25519 threshold signing guards seven federation actions; DKG shares are sealed with X25519.
- SDKs: TS, Python and Go do their own Ed25519; C++, wasm, mobile and lambda bind the Rust core.
- Late-2026 context: FIPS 203/204/205 final; RFC 9964 (ML-DSA in JOSE/COSE); RFC 10024 (ML-KEM hybrid in TLS 1.3); RFC 10073 (composite ML-DSA X.509); aws-lc-rs 1.18+ has a stable ML-DSA API; rustls 0.23.48+ prefers X25519MLKEM768; no standard threshold PQ signature exists; undisclosed classical weaknesses reported 2026-12-05, probably in 256-bit curves. Verify anything you rely on.

## Provisional suite (Workstream 1 owns the final choice; others plan against these names)

- Signatures: **ML-DSA** (FIPS 204). Parameter set chosen by WS1 (ML-DSA-65 vs ML-DSA-87); write "ML-DSA" and note anything that depends on size.
- Hash-based hedge for the longest-lived roots, if WS1 recommends one: **SLH-DSA** (FIPS 205).
- Key encapsulation: **ML-KEM** (FIPS 203), parameter set chosen by WS1.
- Symmetric: ChaCha20-Poly1305 / AES-256-GCM, HKDF-SHA-256 or -512, SHA-256 for Merkle and canonical hashing unless WS1 says otherwise.
- Receipt archive integrity additionally rests on hash-based Merkle checkpoints.

If your workstream needs a different primitive, say so and why; do not silently diverge.

## What a plan file must contain

Write for an expert implementer who has not read this conversation. Plain, direct prose; no filler.

1. **Target design.** What the end state is: types, wire formats, protocols, configuration, with enough precision to implement (signatures of key functions or traits, byte layouts, domain-separation strings, state machines). Justify each non-obvious choice in one or two sentences, and name the alternative you rejected.
2. **What gets deleted.** Concrete crates, modules, types, features, dependencies, config fields, spec sections.
3. **Change list.** Ordered work items against arc `origin/main`, each with: the crates and files touched (path-level; cite path:line for the anchor points you read), what changes, size estimate (S/M/L), and what it depends on (including items owned by other workstreams).
4. **Verification.** How each item is proven correct: known-answer tests and where the vectors come from (e.g. NIST ACVP), property tests, negative tests, fuzz targets, formal artifacts already in the repo (`formal/`, `.kani`, `.loom`), conformance vectors, and grep or `deny.toml` gates that keep the removed primitives from coming back.
5. **Risks and open questions.** Each with a recommended answer. Keep genuine unknowns separate from decisions you made.
6. **Interfaces to other workstreams.** What you need from them and what you provide.

Aim for depth over breadth of prose: a reader should be able to start implementing your first three items from the file alone. 1,500 to 4,000 words is the expected range.

## Your final message

Return a summary of at most 250 words: the five most important decisions in your plan, the three biggest risks, and anything that contradicts this brief or another workstream's assumed scope. The plan itself goes in the file, not in the message.

## Workstreams

1. Core cryptographic suite and `chio-core-types` redesign
2. Kernel signing authorities, receipts, capabilities, checkpoints, keyring and custody
3. Federation: threshold authorization, DKG/key distribution, federation envelopes, iroh transport
4. Transport (TLS/QUIC), encryption at rest, JWT/OAuth, DIDs and credentials
5. SDKs, bindings, wire schemas, spec and conformance vectors
6. Web3 and contracts, attestation, hardware custody, release signing: the third-party boundary
7. Verification, CI gates, sequencing and rollout from arc to chio
