# Assumption register

The 37 unverified assumptions from `review-consistency.md` section (c), with the result of each experiment. States: pending, confirmed, refuted. A refuted row names the plan section that was patched.

| # | Assumption | Blocks | State | Evidence | Plan change |
|---|---|---|---|---|---|
| 1 | Vendored aws-lc-rs 1.18.1 ML-DSA-87 signing is hedged; seed import retains the seed; a deterministic or `rnd`-taking call is reachable | Wave 1; KAT design (U5) | pending | | |
| 2 | RustCrypto `ml-dsa` 0.1.3 exposes an `rnd`-taking entry point, builds `no_std` for wasm32, and can be compiled out under `cfg(kani)` | Wave 0 | pending | | |
| 3 | `slh-dsa` 0.2.0 implements SHA2-256s with hedged signing; verify cost about 1 ms | Wave 1 (root seals) | pending | | |
| 4 | `hpke` crate supports KEM `0x0042`; feature names for classical KEMs | Nothing if R1 is accepted | pending | | |
| 5 | Vendored aws-lc-rs 1.18.1 satisfies rustls 0.23.49 for `MLKEM1024` and ML-DSA-87 certificates | TLS track item 1 | pending | | |
| 6 | rustls loads seed-only PKCS#8 ML-DSA keys; `rcgen` 0.14.12 issues ML-DSA-87 certificates | TLS track item 2 | pending | | |
| 7 | A TLS 1.3 handshake with `kx = [MLKEM1024]` and ML-DSA-87 CertificateVerify completes in rustls; OpenSSL 3.5 names for the group and sigalg | TLS track item 2 | pending | | |
| 8 | reqwest 0.13.x preconfigured-TLS hook takes a rustls `ClientConfig`; ureq 3.6 `unversioned_rustls_crypto_provider` | TLS track items 6, 7 | pending | | |
| 9 | sqlx ignores the process-default provider | TLS track item 8 | pending | | |
| 10 | AWS SDK accepts a custom rustls config through the smithy connector | TLS track item 8 | pending | | |
| 11 | Go `crypto/tls`, Node and Python TLS can complete a `Chio`-profile handshake | WS4 item 4, if any SDK link uses TLS | pending | | |
| 12 | Kani cannot finish concrete ML-DSA-87 verification | Wave 3 formal work | pending | | |
| 13 | iroh 1.7 with `tls-aws-lc-rs` does not link `ring`; `noq` negotiates pure `MLKEM1024`; Ed25519 raw-key auth works with a restricted provider; exporter is available | Wave 4 iroh; decision 9 | pending | | |
| 14 | securesystemslib `ml-dsa-87/1` verifies a pure, empty-context signature over PAE | Nothing (interop claim only) | pending | | |
| 15 | Node 24.15 `node:crypto`: ML-DSA-87 raw seed and raw public import, hedged by default, SLH-DSA-SHA2-256s verify | WS5 item 7 | pending | | |
| 16 | `cryptography` ≥ 48 wheels have `MLDSA87PrivateKey.from_seed_bytes` and no deterministic mode | WS5 item 3 | pending | | |
| 17 | Go 1.27 `SignDeterministic` output equals the Rust `kat` output byte for byte | Vector freeze | pending | | |
| 18 | `openssl pkeyutl -verify` checks pure ML-DSA-87 with empty context over a raw 152-byte message, and SLH-DSA-SHA2-256s; raw key bytes are extractable from PEM in shell | WS6 item 9 (U1) | pending | | |
| 19 | AWS KMS `ML_DSA_SHAKE_256` with `MessageType = RAW` is pure, empty-context ML-DSA-87; reachable from GitHub OIDC | Release signing (S7) | pending | | |
| 20 | Vault Transit / OpenBao `ml-dsa-87` is pure; a maintained Rust PKCS#11 3.2 binding and soft token exist | WS2 C4 | pending | | |
| 21 | Android Keystore ML-DSA-87 signs hedged, empty context, 4,627 B on vendor TEEs; Secure Enclave hardware requirements | WS5 item 13 (out of scope under R4) | pending | | |
| 22 | Signing and verification costs (0.2 to 0.4 ms sign, 0.1 ms verify, 1 to 2 ms wasm) | Budgets (WS7 3); queue sizing (WS2 C1) | pending | | |
| 23 | Workspace test wall time stays usable with ML-DSA in the dev profile and 3,864 `generate()` calls | Start of wave 2 | pending | | |
| 24 | Browser wasm stays inside the 300 to 400 KB budget with `ml-dsa` and `slh-dsa` verify; peak stack is acceptable | WS5 item 11 | pending | | |
| 25 | `dcap-qvl` 0.7.x and `sev` provide the chain validation WS6 needs and build in the workspace | WS6 item 1 (out of scope under R4) | pending | | |
| 26 | `webauthn-rs` 0.6.x removes OpenSSL and keeps the API used | WS6 item 13; the `openssl` ban | pending | | |
| 27 | LMS verification costs 150k to 350k gas; `ChioLms.sol` is about 80 lines | Contracts branch | pending | | |
| 28 | ACVP and Wycheproof file names; coverage of ML-DSA-87 and SLH-DSA-SHA2-256s | Wave 0 | pending | | |
| 29 | The Merkle leaf is the full signed receipt envelope | WS2 C2 | pending | | |
| 30 | No store-layer code binds the rotation authorization to the rotated scope | WS3 item 3 | pending | | |
| 31 | Lean and TLA+ models are abstract over the scheme | Wave 7 formal | pending | | |
| 32 | `check-security-ci-contract.py` pins `chio-tee-fips.yml` content in a way A1 must update | A1 (S2) | pending | | |
| 33 | Nothing off chain reads `getEntityAddress`; the `chio-link` oracle row is accurate | WS6 item 4 | pending | | |
| 34 | DPoP proofs do not travel in an HTTP header today | O4 | pending | | |
| 35 | The Rust schema registry and `registry.json` list the same ids (275 vs 706) | O7; WS7 4.5 | pending | | |
| 36 | cargo-deny `wrappers` and `[[bans.features]]` behave as WS7 4.1 assumes with `all-features = true` | Phase A gates | pending | | |
| 37 | workstation2 holds three or four build directories | Phase B staffing | pending | | |

## Findings outside the 37

| Date | Finding | Source | Plan change |
|---|---|---|---|
| 2026-12-11 | The deleted `pq-kat` feature signed with the FIPS 204 internal function (`Sign_internal`), not the external pure interface. The new KAT signer must call pure deterministic ML-DSA (external `ML-DSA.Sign` with empty context and `rnd` fixed to 32 zero bytes), so its output matches Go `SignDeterministic` and every production verifier. Vectors made by the old signer are not reusable. | A0, reported by chio-lead; not re-checked by the steward | Master plan section 3, signature row |
