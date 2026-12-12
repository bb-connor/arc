# chio-pq-crosscheck

`chio-pq-crosscheck` is a test-only crate. It pins the post-quantum signature
libraries the Chio suite uses, runs the NIST ACVP and C2SP Wycheproof vectors
for ML-DSA-87 and SLH-DSA-SHA2-256s against every one of them, cross-verifies
their signatures, and holds the deterministic ML-DSA-87 KAT signer that later
vector generation uses. It is `publish = false`, and no product crate depends
on it.

## Pinned versions

All pins are exact and live in this crate's `Cargo.toml`, not in
`[workspace.dependencies]`.

| Crate | Version | Role here |
|---|---|---|
| `ml-dsa` | `=0.1.3` | Portable ML-DSA-87 the suite ships. Feature `rand_core` only. |
| `slh-dsa` | `=0.2.0` | Portable SLH-DSA-SHA2-256s verifier the suite ships. No default features. |
| `fips204` | `=0.5.0` | Independent ML-DSA-87 oracle and the KAT signer. Feature `ml-dsa-87` only. Dev-only. |
| `fips205` | `=0.5.0` | Independent SLH-DSA-SHA2-256s oracle and signer. Feature `slh-dsa-sha2-256s` only. Dev-only. |
| `aws-lc-rs` | `=1.18.1` | The vendored fork at `third_party/aws-lc-rs-chio`, through the root `[patch.crates-io]`. Native targets only. |

**Any version bump is a reviewed change.** It changes the pin here, adds the
`supply-chain/audits.toml` entry for the new version, and must pass the full
vector run (`cargo test -p chio-pq-crosscheck`) on the build lane before it
merges. `fips204` and `fips205` never move into a product crate.

## Vectors

`vectors/` holds the vendored files. `vectors/SOURCES.md` gives each file's
upstream repository, commit, path, upstream SHA-256, trimming rule and case
counts. `vectors/MANIFEST.sha256` pins every file:

```sh
sha256sum -c crates/tooling/chio-pq-crosscheck/vectors/MANIFEST.sha256
```

- `vectors/acvp/`: `usnistgov/ACVP-Server` `internalProjection.json` files,
  trimmed by `scripts/trim-pq-acvp-vectors.py` to ML-DSA-87 or
  SLH-DSA-SHA2-256s, external interface, pure signing.
- `vectors/wycheproof/`: the ML-DSA-87 sign-from-seed and verify files from
  `C2SP/wycheproof` `testvectors_v1/`, unmodified. Upstream has no SLH-DSA
  files.

Tests read the files with `include_str!`, so the same sources compile for
`wasm32-unknown-unknown`.

## The KAT signer

`tests/support/kat.rs` is test-only and deterministic. It is FIPS 204
`ML-DSA.Sign` in the optional deterministic variant: external pure interface,
empty context, `rnd` equal to 32 zero bytes, so the signed representative is
built from `0x00 || 0x00 || M`. It has no other signing path and draws no
randomness. Its output equals Go `crypto/mldsa` `SignDeterministic`, OpenSSL
3.5 `deterministic:1` and RustCrypto `ml-dsa` `sign_deterministic`
(`tests/kat_signer.rs` pins the reference digests).

Every other signing path in this crate is hedged: the backends draw a fresh
`rnd` from the operating system and call the libraries' hedged entry points by
name, never the RustCrypto signer traits, which sign deterministically.

## Running

```sh
cargo test --locked -p chio-pq-crosscheck
cargo check --locked -p chio-pq-crosscheck --tests --target wasm32-unknown-unknown
```

The test profile builds the post-quantum crates at `opt-level = 3` (root
`Cargo.toml`), and every test that runs the portable code does so on a 4 MiB
thread.
