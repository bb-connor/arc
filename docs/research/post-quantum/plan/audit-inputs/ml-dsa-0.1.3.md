Agent-written source inventory. Not an audit.

# ml-dsa 0.1.3

Recorded December 11, 2026 by the executing agent for the post-quantum
migration (A6). This is a source inventory of the exact registry archive, not
an independent audit. Neither `ml-dsa` nor `slh-dsa` has an independent
third-party audit; the suite accepts that (owner decision 5) and relies on the
cross-checks in `crates/tooling/chio-pq-crosscheck`.

## Provenance

| Item | Value |
|---|---|
| Registry archive | `ml-dsa-0.1.3.crate` from crates.io |
| Archive SHA-256 | `38e28827319205698f363692c269e81a627ed8a4817b0e2e94e26a062c39614f` |
| Upstream | `RustCrypto/signatures`, commit `358f4a76d033b9e440d1e2caf3f916af009b4ea1` (from `.cargo_vcs_info.json`) |
| License | Apache-2.0 OR MIT |
| MSRV | 1.87 (workspace toolchain 1.95.0) |
| Pin | `=0.1.3`, in `crates/tooling/chio-pq-crosscheck/Cargo.toml` only |

## Surface

- 12 source files, about 3,760 lines. `no_std`.
- `unsafe`: none in `src`.
- Build script: none.
- File, network, process and environment access: none.
- Direct dependencies: `crypto-common` 0.2 (as `common`), `ctutils` 0.4.7,
  `hybrid-array` 0.4, `module-lattice` 0.2.6, `shake` 0.1, `signature` 3, and
  optional `const-oid`, `pkcs8`, `zeroize`.

## Features used

`default-features = false, features = ["rand_core"]`. That turns off `alloc`,
`getrandom` and `pkcs8`. Without `alloc`, keys live inline (`MaybeBox` is not
boxed), so the portable code needs a larger thread stack. The cross-check tests
run on a 4 MiB thread (lead decision D3).

## Hazards found

1. **Deterministic signer traits.** The `signature::Signer`,
   `MultipartSigner` and `DigestSigner` impls on both `SigningKey` and
   `ExpandedSigningKey` sign with `rnd` = 0, the FIPS 204 deterministic
   variant. Chio code must call `ExpandedSigningKey::sign_randomized` (hedged,
   fallible on an entropy failure). The A5 signer-trait gate keeps the trait out
   of non-KAT code. `RandomizedSigner` exists on `ExpandedSigningKey` only.
2. **Internal signing entry point.** `ExpandedSigningKey::sign_internal` is
   public and takes a caller-formatted message representative and `rnd`. The
   source marks it `TODO(RLB) Only expose based on a feature`, so a later
   release may gate it. The exact pin protects the cross-check tests that use it
   to build supplied-`rnd` and internal-interface cases. The KAT signer does not
   use it.
3. **Panics.** `sign_internal` and `sign_mu_deterministic` panic if the
   rejection loop finds no signature (`signing.rs:328`); `sign_randomized` and
   `sign_deterministic` return an error instead. The deprecated
   `ExpandedSigningKey::from_expanded` does not validate the expanded key and
   can panic on a malformed one; the crate documents this. Chio stores seeds,
   so only the ACVP tests, which carry expanded keys, call it.
4. **Verifying key decode.** `VerifyingKey::decode` accepts any correctly sized
   byte array; there is no invalid encoding of `t1`. Length is checked by the
   `Array` conversion.

## Evidence

`crates/tooling/chio-pq-crosscheck` runs the NIST ACVP ML-DSA-87 keyGen,
sigGen and sigVer vectors and the Wycheproof ML-DSA-87 sign-from-seed and
verify vectors against this crate, `fips204` 0.5.0 and the vendored
`aws-lc-rs`, and cross-verifies hedged signatures between all three.
`a0-results.md` row 17 records byte equality with Go `crypto/mldsa` and
OpenSSL 3.5 for the deterministic variant.

## Criterion

No cargo-vet audit covers this crate. It is covered by a cargo-vet exemption
(criterion as `cargo vet` requires it), pending the external post-quantum audit
in MASTER-PLAN 2b. This note is supporting evidence for that audit, not an audit.
