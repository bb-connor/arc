Agent-written source inventory. Not an audit.

# slh-dsa 0.2.0

Recorded December 11, 2026 by the executing agent for the post-quantum
migration (A6). This is a source inventory of the exact registry archive, not
an independent audit. Neither `slh-dsa` nor `ml-dsa` has an independent
third-party audit; the suite accepts that (owner decision 5) and relies on the
cross-checks in `crates/tooling/chio-pq-crosscheck`.

## Provenance

| Item | Value |
|---|---|
| Registry archive | `slh-dsa-0.2.0.crate` from crates.io |
| Archive SHA-256 | `0dd7976c8380341ee0de5d3f492465e8dd7d4f8a8d77819676346de9143313a8` |
| Upstream | `RustCrypto/signatures`, commit `69d25bc5ba2f1512104e0341e1155801af28d053` (from `.cargo_vcs_info.json`) |
| License | Apache-2.0 OR MIT |
| MSRV | 1.87 (workspace toolchain 1.95.0) |
| Pin | `=0.2.0`, in `crates/tooling/chio-pq-crosscheck/Cargo.toml` only |

## Surface

- 13 source files, about 3,650 lines. `no_std`, `#![deny(missing_docs)]`.
- `unsafe`: none in `src`.
- Build script: none.
- File, network, process and environment access: none.
- Direct dependencies: `const-oid` 0.10, `digest` 0.11, `hmac` 0.13,
  `hybrid-array` 0.4, `pkcs8` 0.11, `rand_core` 0.10, `sha2` 0.11, `shake` 0.1,
  `signature` 3, `typenum` 1.20, `zerocopy` 0.8, optional `zeroize`.

## Features used

`default-features = false`. That turns off `alloc` and `pkcs8/alloc`. No
feature removes the signing code: `signing_key.rs`, `hmac` (used only by the
SHA-2 `PRF_msg`) and `rand_core` always compile. A verify-only binary does not
link the signing code (`a0-results.md` row 3: 33.5 KB against 42.4 KB in
wasm32), but a verify-only dependency graph is not possible, so a review of the
verifier covers the signer too.

## Hazards found

1. **Deterministic signer trait.** The `signature::Signer` and
   `MultipartSigner` impls on `SigningKey` sign with `opt_rand = PK.seed`, the
   FIPS 205 deterministic variant. Hedged signing is
   `try_sign_with_context(msg, ctx, Some(rnd))` or `RandomizedSigner`. In the
   suite, OpenSSL signs the seals and this crate verifies, so the trait is not
   on a production path; the A5 signer-trait gate keeps it out of non-KAT code.
2. **Hidden internal entry points.** `slh_keygen_internal`,
   `slh_sign_internal` and `slh_verify_internal` are public but
   `#[doc(hidden)]`, for KAT validation. Chio does not call them.
3. **Panics.** The `expect` and `unwrap` sites in `util.rs`, `fors.rs` and
   `hypertree.rs` sit on fixed-size conversions whose sizes come from the
   parameter set; malformed input is refused earlier by the length-checked
   `TryFrom<&[u8]>` impls of `VerifyingKey` and `Signature`.

## Evidence

`crates/tooling/chio-pq-crosscheck` runs the NIST ACVP SLH-DSA-SHA2-256s sigVer
vectors against this crate and `fips205` 0.5.0, verifies the ACVP sigGen
signatures with it, and checks that it accepts `fips205` hedged signatures and
refuses mutated ones. `a0-results.md` row 18 records that it verifies OpenSSL
3.5 hedged and deterministic SLH-DSA-SHA2-256s signatures.

## Criterion

No cargo-vet audit covers this crate. It is covered by a cargo-vet exemption
(criterion as `cargo vet` requires it), pending the external post-quantum audit
in MASTER-PLAN 2b. This note is supporting evidence for that audit, not an audit.
