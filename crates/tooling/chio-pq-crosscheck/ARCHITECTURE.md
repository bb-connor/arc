# chio-pq-crosscheck architecture

## Scope and boundary

This crate owns the test evidence that the pinned post-quantum libraries agree
with the NIST and Wycheproof vectors and with each other. It is a workspace
member with `publish = false`, and nothing outside it depends on it.

The public surface of the library is data only: `acvp` and `wycheproof` hold
serde models and `parse` functions for the vendored vector files, and
`hexfield` holds the one hex decoder they share. The library does no
cryptography and depends on `serde`, `serde_json` and `hex` alone.

All cryptographic libraries are dev-dependencies, pinned exactly in this
manifest. The crate does not own the production signature suite, key storage
or any wire format; those belong to `chio-core-types` and the wave-1 cards.

## Layout

- `src/acvp.rs`: models for the trimmed ACVP keyGen, sigGen and sigVer files of
  both algorithms.
- `src/wycheproof.rs`: models for the Wycheproof ML-DSA sign-from-seed and
  verify schemas, and the `valid`/`invalid`/`acceptable` verdict.
- `tests/support/backends.rs`: one adapter per library with the same functions
  (`public_key_from_seed`, `sign_hedged`, `verify`).
- `tests/support/kat.rs`: the deterministic ML-DSA-87 KAT signer.
- `tests/support/mod.rs`: the `Backend` enum over the ML-DSA-87 adapters and
  `on_big_stack`, which runs a test body on a 4 MiB thread.
- `tests/*.rs`: the vector runs and cross-checks.
- `vectors/`: vendored vector files, `SOURCES.md` and `MANIFEST.sha256`.

## Trust and security invariants

- Fail closed on input. Every model uses `deny_unknown_fields`; a hex field
  with an odd length or a non-hex character is refused; a Wycheproof case
  marked `acceptable` fails the run unless it is listed by `tcId` with a
  reviewed verdict.
- No case is silently skipped. Each ACVP test file decides which backends run a
  case through one function per file kind, and the `*_no_case_is_skipped`
  tests fail if any case has no backend.
- Hedged by default. The backends draw a fresh `rnd` for every signature and
  call the hedged entry points by name. The RustCrypto `signature::Signer`
  traits sign deterministically and are not used for signing here.
- One deterministic signer. Only `kat.rs` signs deterministically, through the
  external pure interface with the empty context and a zero `rnd`. It never
  formats the message representative itself, so its output verifies under
  every pure verifier; `tests/kat_signer.rs` proves that an internal-interface
  signature over the bare message is refused by all of them.
- Pins are exact, and the dev-only oracles `fips204` and `fips205` appear in
  no other manifest.

## Verification

`cargo test -p chio-pq-crosscheck` runs:

- `kat_signer.rs`: reference digests shared with Go and OpenSSL, determinism,
  acceptance by every pure verifier, equality with `ml-dsa` deterministic
  signing, and refusal of internal-interface output.
- `mldsa_crosscheck.rs`: equal keys from equal seeds, hedged signatures that
  differ and cross-verify, structured mutations in every signature region,
  context separation and wrong lengths.
- `mldsa_acvp.rs`, `slhdsa_acvp.rs`: every vendored ACVP case, with the
  coverage test printing `<n> cases, 0 skipped`.
- `mldsa_wycheproof.rs`: every Wycheproof ML-DSA-87 case.
- `slhdsa_crosscheck.rs`: `fips205` seals verified by `slh-dsa`, mutated seals
  refused by both, fixed sizes.

The same test sources compile for `wasm32-unknown-unknown`; aws-lc-rs drops
out there. `scripts/tests/trim-pq-acvp-vectors.test.py` covers the trimming
script, and `sha256sum -c vectors/MANIFEST.sha256` covers the vendored bytes.
