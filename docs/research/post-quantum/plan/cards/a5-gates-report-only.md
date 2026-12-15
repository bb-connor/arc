# A5: regression gates in report-only mode, with the boundary register

Master plan: section 2a (D1, D2, D3), section 6 item A5, section 7 (boundary register, 19 rows), section 8 ("Gates, WS7 only"), section 10 (definition of done); `a0-results.md` row 36. Size M. Owner WS7.

All paths were checked on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` unless the card says otherwise.

## 1. Goal

Land the end-state gates of master plan section 8, plus the `signature::Signer` gate of D3, on main as standalone scripts that report and do not block, each with a self-test and an allowlist filled from main, plus the boundary register file whose row tags are the only allowlist vocabulary. After this card every later card and every cutover wave can see, per pull request, how far the tree is from the end state. No product code changes.

## 2. Branch

`pq/a5`, started from `main`.

## 3. Files and crates

No crate is touched. Every file below is new except `.github/CODEOWNERS`.

### 3.1 Boundary register

`spec/security/chio-classical-boundary-register.v1.json` (new). `spec/security/` holds `chio-threat-model.v1.json`, `chio-threat-model.schema.json` and `coverage.yaml` today. Shape:

```json
{
  "schema": "chio.classical_boundary_register.v1",
  "rows": [
    {
      "row": 1,
      "tag": "chain-account-secp256k1",
      "dependency": "secp256k1 account signatures, including the account that submits release and anchor transactions",
      "controlled_by": ["Ethereum", "Base"],
      "classes": ["secp256k1"]
    }
  ],
  "residuals": [
    {
      "id": "hash-256-collision",
      "statement": "256-bit hashes bind at 128-bit collision strength (master plan decision 3). Not a classical dependency."
    }
  ]
}
```

Exactly nineteen rows, `row` 1 to 19 in order, `dependency` and `controlled_by` copied from master plan section 7. This JSON file is the only source of the tag strings. They are wire-visible (evidence bodies record a register tag), so WS5 and WS6 copy them from this file and nothing else defines them. Tags and classes:

| row | tag | classes |
|---|---|---|
| 1 | `chain-account-secp256k1` | `secp256k1` |
| 2 | `chain-consensus` | `secp256k1`, `bls-pairing`, `ed25519` (Solana, for the `chio-anchor` memo lane) |
| 3 | `erc20-token` | `secp256k1` |
| 4 | `oracle-price-feed` | `secp256k1` |
| 5 | `tee-quote-chain` | `ecdsa-nist`, `rsa` |
| 6 | `webauthn-es256` | `ecdsa-nist` |
| 7 | `mobile-app-attest` | `ecdsa-nist`, `rsa` |
| 8 | `github-oidc` | `rsa`, `ecdsa-nist` |
| 9 | `registry-provenance` | `ecdsa-nist`, `ed25519`, `rsa` |
| 10 | `bitcoin-pow-ots` | (empty list) |
| 11 | `iroh-endpoint-ed25519` | `ed25519` (a classical key held as an addressing label, no security reliance, D2) |
| 12 | `webpki-public` | `ecdsa-nist`, `rsa` |
| 13 | `tls-external-hybrid` | `hybrid-kex`, `classical-dh` |
| 14 | `idp-jwt` | `rsa`, `ecdsa-nist`, `ed25519` |
| 15 | `kms-vault-transport` | `ecdsa-nist`, `rsa` |
| 16 | `release-bootstrap` | `ecdsa-nist`, `rsa` |
| 17 | `database-link` | `hybrid-kex`, `classical-dh`, `ecdsa-nist`, `rsa` (D1) |
| 18 | `quic-initial-aes128` | (empty list; a symmetric protocol requirement of RFC 9001, D2) |
| 19 | `oid4vp-wallet-key-binding` | `ecdsa-nist`, `ed25519`, `rsa`, `secp256k1` (lead ruling 2026-12-11; the row is defined in CHIO-PQ-1 section 15) |

The register carries no paths. Paths live in the gate allowlists, each row of which names one tag.

### 3.2 Shared helper

`scripts/pq_gate_common.py` (new; the repo already has importable helpers with underscores, for example `scripts/http_egress_client_scan.py`). Python 3.11 standard library only (`tomllib`, `json`, `re`, `subprocess`, `argparse`). API:

```python
REPO_ROOT: Path
REGISTER_PATH = "spec/security/chio-classical-boundary-register.v1.json"
CUTOVER_TAG = "cutover"
MODES = ("report", "ratchet", "enforce")

class GateError(Exception): ...          # malformed input; exit 2 in every mode

def load_register(root: Path) -> dict[str, frozenset[str]]:
    """tag -> classes. Raises GateError unless there are exactly 19 rows,
    row numbers 1..19 in order, unique tags, and only known classes."""

def tracked_files(root: Path, *pathspecs: str) -> list[str]:
    """`git ls-files -z -- <pathspecs>` run in root; sorted repo-relative paths."""

def read_tsv(path: Path, columns: int) -> list[tuple[str, ...]]:
    """Skips blank lines and lines starting with '#'. GateError on a wrong
    column count, a duplicate key or unsorted rows."""

def render_tsv(header: list[str], rows: list[tuple[str, ...]]) -> str

def parser(description: str) -> argparse.ArgumentParser:
    """--mode {report,ratchet,enforce} (required, no default), --print, --root."""

def finish(gate: str, mode: str, new: list[str], stale: list[str], cutover: int) -> int:
    """Prints one line per new and stale finding and a last line
    `<gate>: mode=<mode> new=<n> stale=<n> cutover=<n>`.
    report: returns 0. ratchet: returns 1 if new. enforce: returns 1 if new or
    cutover > 0."""
```

Mode rules shared by all five Python gates:

- A finding is covered when the allowlist has a row with the same key and a count at least as large as the observed count. An uncovered finding, or the excess over the allowlisted count, is `new`.
- An allowlist row whose observed count is lower, or whose path no longer exists, is `stale`. Stale rows never fail a mode; they are printed so the wave-8 worker can regenerate.
- A row tagged `cutover` is work the cutover must remove. `enforce` fails while one remains.
- A malformed register or allowlist, an unknown tag, or a row whose class is not in its tag's `classes` is exit 2 in every mode, including `report`. That is the fail-closed part of report-only.
- `--print` writes a fresh allowlist to stdout, keeping the tag of every key already present in the committed file and giving new keys the seed tag (3.3) or `cutover`.

### 3.3 Classical-crypto gate

`scripts/check-classical-crypto.py` (new) and `scripts/classical-crypto-allowlist.tsv` (new; `path<TAB>class<TAB>count<TAB>tag`).

Scan set: `tracked_files(root, "crates", "sdks", "xtask", "tests", "formal", "fuzz", "bench", "examples", "tools", "integrations", "contracts", "labs", "arena", "scripts", ".github")`, minus paths under `third_party/`, minus the files this card adds, minus files whose suffix is one of `.json .jsonl .ndjson .md .mdx .lock .snap .txt .svg .png .hex .bin .pem .der .wasm .sum`. Files that are not valid UTF-8 are skipped. Specifications, schemas, vectors and prose are out of scope here; WS5 owns them.

A line counts once per class it matches. Matching is case-insensitive. `B(x)` below means `(?<![A-Za-z0-9])x(?![A-Za-z0-9])`.

| class | pattern |
|---|---|
| `hybrid-kex` | `x25519mlkem768\|secp256r1mlkem768\|secp384r1mlkem1024` (matched first and removed from the line before the other classes run) |
| `ed25519` | `ed25519\|eddsa\|curve25519\|ed448` |
| `classical-dh` | `x25519\|x448\|ecdh\|diffie\|ffdhe\|B(hpke)` |
| `ecdsa-nist` | `ecdsa\|B(p-?(256\|384\|521))\|secp(256\|384\|521)r1\|prime256v1\|B(es(256\|384\|512))` |
| `secp256k1` | `secp256k1\|B(k256)\|B(es256k)\|ecrecover` |
| `rsa` | `B(rsa)\|B(rs(256\|384\|512))\|B(ps(256\|384\|512))` |
| `frost` | `frost` |
| `bls-pairing` | `bls12\|B(blst)\|B(bbs)\|B(kzg)` |

Seed tags used by `--print` for keys not yet in the allowlist, first match wins, everything else `cutover`:

| path prefix | class | tag |
|---|---|---|
| `contracts/`, `crates/economy/chio-settle/`, `crates/economy/chio-anchor/`, `crates/economy/chio-web3/`, `crates/economy/chio-web3-bindings/` | `secp256k1` | `chain-account-secp256k1` |
| `crates/economy/chio-link/` | `secp256k1` | `oracle-price-feed` |
| `crates/trust/chio-attest-verify/`, `crates/trust/chio-tee/`, `crates/trust/chio-tee-frame/` | `ecdsa-nist`, `rsa` | `tee-quote-chain` |
| `crates/trust/chio-custody-hw/` | `ecdsa-nist` | `webauthn-es256` (this covers the `p256` dev-dependency and the hand-built passkey authenticator in the `src/verifier.rs` tests that card a8e adds) |
| `crates/trust/chio-federation-transport-iroh/` | `ed25519` | `iroh-endpoint-ed25519` |

The seed is narrow on purpose. The owner, as second reviewer, moves rows from `cutover` to a register tag by editing the tag column; the script never does.

Expected size on main, from a `git grep -l` approximation (not the script): about 730 files for `ed25519`, 200 for `ecdsa-nist`, 140 for `frost`, 45 for `rsa`, 30 for `secp256k1`. Section 9 says what was not measured.

### 3.4 Feature gate

`scripts/check-crypto-features.py` (new) and `scripts/crypto-features-allowlist.tsv` (new; `path<TAB>kind<TAB>name<TAB>count`). Reads every tracked `Cargo.toml` outside `third_party/` with `tomllib`. It does not call cargo. Kinds:

- `banned-feature-decl`: a `[features]` key named `pq`, `pq-kat`, `fips` or `tls-ring`. On main: `pq` in ten manifests (`chio-core-types`, `chio-core`, `chio-kernel`, `chio-store-sqlite`, `chio-control-plane`, `chio-guard-registry`, `chio-bundle-verify`, `chio-attest-verify`, `chio-custody-hw`, `chio-federation`), `pq-kat` in two (`chio-core-types`, `chio-core`), `fips` in two (`chio-core-types`, `chio-tee`), `tls-ring` in three (`chio-cli`, `chio-conformance`, `chio-federation-transport-iroh`).
- `banned-feature-ref`: any string in a feature's value list, or in the `features` list of a dependency in any dependency table (including `[workspace.dependencies]` and `[target.*]` tables), that equals one of those names or ends with `/pq`, `/pq-kat`, `/fips`, `/tls-ring` (with or without the `?`).
- `kat-outside-dev`: feature `kat` (the WS1 name for the deterministic signer) enabled from any table other than `[dev-dependencies]`, or forwarded by a feature named `default`. No hit on main; the rule exists so the first use is checked.

There is no tag column. Every row is `cutover` by definition and `enforce` requires an empty file.

### 3.5 Dependency bans

`ci-gates/pq-bans.toml` (new). `ci-gates/` holds four TOML files that their consumers open by exact name (`xtask/src/fixtures.rs:25,28`, `xtask/src/web3_free_closure.rs`, `scripts/check-pheromone-ci.py:40`), so a fifth file is not picked up by anything. It is a second cargo-deny configuration, run as `cargo deny --manifest-path Cargo.toml check --config ci-gates/pq-bans.toml bans` (the form `a0-results.md` row 36 ran on cargo-deny 0.19.4). It starts with:

```toml
[graph]
all-features = true
no-default-features = false

[bans]
multiple-versions = "allow"
wildcards = "allow"
```

`deny.toml` is not edited. The entries move into `deny.toml`, and the wrappers shrink to register rows, in wave 9. Row 36 fixes the rules, and the entries are written so they can move unchanged:

- Never `version = "*"`. It does not match prereleases and lets `ed25519-dalek 3.0.0-rc.0` through.
- cargo-deny rejects a crate that is in both `[[bans.skip]]` and an unversioned `[[bans.deny]]`. This file has no skips, but `deny.toml` skips `ed25519-dalek` (`deny.toml:309`, and a duplicate at `:597`) and `p256` (`:509`), so those two crates get versioned bans here.
- Wrappers are direct parents only, and the gate sees activated edges, not `Cargo.lock`. The lists below come from `Cargo.lock` and are an upper bound. The worker removes every wrapper that cargo-deny reports as `unused-wrapper` or `unmatched-wrapper` on the build machine (commands in section 8), and adds none without a matching `banned` error. The one deliberate exception is the `chio-custody-hw` wrapper described below.

One wrapper per line, each followed by a comment that is either `# cutover` or `# <register tag>`, with ` dev-only` appended when the edge is a dev-dependency. `scripts/check-pq-bans.py` reads those comments.

```toml
# Post-quantum migration bans (master plan section 8). Wrappers are the
# direct dependents on main and shrink to boundary-register rows in the
# cutover. scripts/check-pq-bans.py reads the tag after each wrapper.
[[bans.deny]]
name = "ed25519-dalek"
version = "<3"
reason = "Chio signatures are ML-DSA-87."
wrappers = [
    "chio-cli",          # cutover
    "chio-core",         # cutover
    "chio-core-types",   # cutover
    "chio-replay-gate",  # cutover
    "chio-wasm-guards",  # cutover
    "openidconnect",     # cutover
]

[[bans.deny]]
name = "ed25519-dalek"
version = ">=3.0.0-rc.0"
reason = "Chio signatures are ML-DSA-87. iroh holds an Ed25519 endpoint key as an addressing label."
wrappers = [
    "iroh",       # iroh-endpoint-ed25519
    "iroh-base",  # iroh-endpoint-ed25519
]
```

The remaining entries, same layout:

| crate | version | wrappers on main (tag) |
|---|---|---|
| `p256` | `<0.13` | `aws-sigv4` (`cutover`) |
| `p256` | `>=0.13` | `chio-anchor`, `chio-attest-verify`, `chio-cli`, `chio-conformance`, `chio-mcp-remote`, `openidconnect`, `sigstore` (all `cutover`) |
| `p384` | none | `chio-attest-verify`, `chio-cli`, `chio-control-plane`, `chio-mcp-remote`, `openidconnect`, `sev` (all `cutover`) |
| `frost-ed25519` | none | `chio-conformance`, `chio-credit`, `chio-federation`, `chio-federation-authority`, `chio-store-sqlite` (all `cutover`) |
| `frost-core` | none | `chio-federation-authority`, `frost-ed25519`, `frost-rerandomized` (all `cutover`) |
| `frost-rerandomized` | none | `frost-ed25519` (`cutover`) |
| `ring` | none | `aws-sigv4`, `hickory-proto`, `jsonwebtoken`, `noq-proto`, `quinn-proto`, `rcgen`, `rustls`, `rustls-webpki`, `tokio-websockets`, `x509-parser` (all `cutover`) |
| `openssl` | none | `webauthn-attestation-ca`, `webauthn-rs-core` (`webauthn-es256`) |
| `bls12_381_plus` | none | `affinidi-bbs` (`cutover`) |
| `x25519-dalek`, `bls12_381`, `hpke`, `ml-kem` | none | no wrappers (absent from `Cargo.lock`) |

"none" in the version column means no `version` key. Those crates are not in `[[bans.skip]]`, so the unversioned form is valid, and a range would let a future major escape. The worker confirms on the build machine that an unversioned ban matches a prerelease version (step in section 8). If it does not, switch those entries to `>=0`-style ranges and report the result against `a0-results.md` row 36.

`p256 >=0.13` also takes the wrapper `"chio-custody-hw",  # webauthn-es256 dev-only` (a dev-dependency for the hand-built passkey authenticator in the `src/verifier.rs` tests, register row 6). Card a8e adds that dependency. The wrapper is written by this card whether or not a8e has merged; until it has, the script reports it as an unused wrapper, which fails nothing in report mode.

`scripts/check-pq-bans.py` (new). Interface: `--mode {report,ratchet,enforce}`, `--config PATH` (default `ci-gates/pq-bans.toml`), and `--all-json FILE --runtime-json FILE` to read saved cargo-deny output; without the two JSON options it runs both passes itself:

```
cargo deny --format json --manifest-path Cargo.toml check --config ci-gates/pq-bans.toml bans
cargo deny --format json --manifest-path Cargo.toml --exclude-dev check --config ci-gates/pq-bans.toml bans
```

It reads the JSON diagnostics (one object per line on stderr, with `fields.code` and `fields.severity`) and the wrapper comments in `ci-gates/pq-bans.toml`, and applies:

- Pass 1 (all edges): each `unused-wrapper` or `unmatched-wrapper` diagnostic is a `stale` finding and each `banned` error is a `new` finding. cargo-deny treats the wrapper diagnostics as warnings, so this script is what surfaces them. `report` prints both and exits 0; `ratchet` and `enforce` exit 1 on either kind.
- Pass 2 (`--exclude-dev`): the set of wrappers reported unused in this pass but not in pass 1 must equal the set tagged `dev-only`. Each difference is a `stale` finding, with the same exit rule. This replaces the custom `cargo metadata` script of `ws7-verification-rollout.md` section 4.1.
- Every wrapper line has a tag comment naming `cutover` or a register tag; the set of banned names equals the thirteen in the table; no entry has `version = "*"`; `ed25519-dalek` and `p256` entries each have a `version`. Otherwise exit 2.
- `cutover` is the number of wrappers tagged `cutover`. `enforce` fails while it is above zero.

### 3.6 SDK dependency check

`scripts/check-sdk-crypto-deps.py` (new) and `scripts/sdk-crypto-deps-allowlist.tsv` (new; `path<TAB>ecosystem<TAB>package<TAB>class<TAB>tag`).

Manifests: `tracked_files(root, "sdks")` filtered to `package.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `build.gradle.kts`, `*.csproj`, `Package.swift`, `conanfile.py`, `vcpkg.json`, `CMakeLists.txt`. Main has 86 such files: 27 `pyproject.toml`, 25 `package.json`, 8 `CMakeLists.txt`, 8 `conanfile.py`, 5 `go.mod`, 5 `build.gradle.kts`, 4 `vcpkg.json`, 2 `*.csproj`, 1 `Package.swift`, 1 `Cargo.toml`.

Extraction, direct dependencies only:

- `package.json`: keys of `dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies`, `overrides`, `resolutions`.
- `pyproject.toml`: `project.dependencies`, every list in `project.optional-dependencies` and `dependency-groups`; the name is the leading `[A-Za-z0-9._-]+`, lowercased.
- `go.mod`: module paths in `require`.
- `Cargo.toml`: keys of every dependency table.
- `build.gradle.kts`: every quoted `group:artifact:version` string.
- `*.csproj`: `PackageReference Include`.
- `Package.swift`: the last path segment of every `.package(url:` value.
- `conanfile.py`: every quoted `name/version` string. `vcpkg.json`: `dependencies` names. `CMakeLists.txt`: first argument of `find_package(`.

Classes:

- `denied` (classical only): npm `tweetnacl`, `@noble/ed25519`, `@noble/secp256k1`, `@noble/curves`, `@stablelib/ed25519`, `elliptic`, `ed25519`, `secp256k1`, `libsodium-wrappers`, `node-forge`, `jsrsasign`; Python `pure25519`, `pynacl`, `ed25519`, `ecdsa`, `rsa`, `pycryptodome`, `pycryptodomex`; Go `filippo.io/edwards25519`, `github.com/decred/dcrd/dcrec/secp256k1/v4`; JVM `net.i2p.crypto:eddsa`; .NET `NSec.Cryptography`, `Chaos.NaCl.Standard`; Swift `swift-sodium`; C and C++ `libsodium`, `mbedtls`, `wolfssl`.
- `review` (general libraries that carry both classical and suite algorithms): `cryptography`, `pyjwt`, `python-jose`, `authlib`, `jwcrypto`, `jose`, `jsonwebtoken`, `golang.org/x/crypto`, any `github.com/golang-jwt/jwt` or `github.com/go-jose/go-jose` major, `org.bouncycastle:*`, `com.google.crypto.tink:*`, `BouncyCastle.Cryptography`, `swift-crypto`, `openssl`, `OpenSSL`, `botan`.

Tag column: a register tag, `suite` (a `review` library used for ML-DSA-87 or SLH-DSA), or `cutover`. `enforce` fails on any `denied` row and on any `cutover` row.

Found on main by `git grep` over those manifests: `sdks/python/chio-py/pyproject.toml:24` `pure25519`, `sdks/python/chio-temporal/pyproject.toml:38` and `sdks/python/packages/chio-bedrock/pyproject.toml:26` `cryptography`, `sdks/typescript/package.json:61,68` `node-forge` (an override). All four are written as `cutover`.

### 3.7 Vector completeness

`scripts/check-signed-artifact-vectors.py` (new) and `scripts/signed-artifact-vectors-allowlist.tsv` (new; `level<TAB>schema_id`).

Inputs: `spec/schemas/registry.json` (`artifacts[].schema`, 706 ids on main) and `tests/bindings/vectors/signing/wrapper/v1.json`. Two levels per registry id:

- `wrapper`: the id is the `schema_id` of an entry in `wrapper_cases` (705 entries on main).
- `signature`: the id is the `signed_schema_id` of an entry in `signature_cases` with `expected_verify` true and `verify_schema_id` equal to it (41 cases on main, so most ids are uncovered at this level).

A registry id missing at a level and absent from the allowlist is `new`. An allowlist row that is now covered, or names an id no longer in the registry, is `stale`. A vector id that is not in the registry is `new` under level `unregistered`. Every row is `cutover`; `enforce` requires an empty file. When WS5 changes the vector file format in the cutover (its item 5), that card updates the two field names here.

### 3.8 TLS-constructor gate

`scripts/check-tls-constructors.py` (new) and `scripts/tls-constructors-allowlist.tsv` (new; `path<TAB>kind<TAB>count<TAB>profile`).

Scan set: tracked `*.rs` under `crates`, `xtask`, `tests`, `bench`, `examples`, `sdks`, `fuzz`. A path with a segment named `chio-tls` is exempt (the crate arrives in A7). Kinds, one count per matching line:

| kind | pattern (case-sensitive) |
|---|---|
| `rustls-config` | `(Client\|Server)Config::(builder\|builder_with_provider\|builder_with_protocol_versions\|new)\b` |
| `rustls-provider` | `CryptoProvider::\|default_provider\(\|install_default\(` |
| `reqwest-client` | `reqwest::(blocking::)?Client(Builder)?::(new\|builder)\(\|\bClient::builder\(\)\|\bClientBuilder::new\(\)` |
| `ureq-agent` | `ureq::(Agent\|AgentBuilder\|agent\|builder)\b\|\bAgentBuilder::new\|Agent::config_builder\|Agent::new_with` |
| `tokio-rustls` | `Tls(Connector\|Acceptor)::from` |
| `quic-endpoint` | `Endpoint::builder\|Quic(Client\|Server)Config` |
| `sqlx-tls` | `PgConnectOptions\|PgSslMode\|MySqlSslMode\|\bssl_mode\(` |
| `sqlx-provider` | not a source pattern; see below |
| `native-tls` | `native_tls::\|openssl::ssl::` |
| `tls-opt-out` | `danger_accept_invalid\|\.dangerous\(\)\|use_preconfigured_tls\|use_rustls_tls\|use_native_tls` |

Profile column: `chio`, `external`, `test` or `cutover`. `--print` writes `test` for a path that contains `/tests/` or `/benches/` or ends in `_tests.rs` or `/tests.rs`, and `cutover` for the rest. `enforce` fails on any `cutover` row. File counts on main for orientation: 4 files with `ClientConfig::builder`, 8 with `ServerConfig::builder`, 9 with `builder_with_provider`, 10 with `default_provider(`, 1 with `install_default(`, 45 with a reqwest client constructor, 4 with a ureq agent, 2 with a tokio-rustls connector or acceptor, 14 with `Endpoint::builder`, 2 with sqlx TLS options.

sqlx is allowlisted by name (D1, register row 17). sqlx builds its own rustls config and cannot take one from `chio-tls`, so `--print` writes `sqlx-tls` rows with profile `external`, and those rows pass `enforce`. In exchange the gate reads the `sqlx` entry in the root `Cargo.toml` `[workspace.dependencies]` and every `sqlx` dependency entry in a tracked manifest, and emits one `sqlx-provider` finding per manifest whose `features` list lacks `tls-rustls-aws-lc-rs` or contains any other `tls-*` feature or `runtime-tokio-rustls` (which selects ring). On main the root manifest has `features = ["runtime-tokio-rustls", "postgres"]` (`Cargo.toml:446`), so there is one `sqlx-provider` row with profile `cutover`; the TLS track removes it. No other third-party crate is allowlisted by name. iroh is not: D2 requires every endpoint to inject the restricted provider, so `quic-endpoint` findings stay `cutover` until they move behind `chio-tls`.

This gate is separate from `scripts/http_egress_client_scan.py` and `scripts/check-http-egress-contract.sh`, which stay as they are.

### 3.9 Signer-trait gate (D3)

`scripts/check-pq-signer-trait.py` (new). RustCrypto `signature::Signer` on `ml-dsa` and `slh-dsa` keys signs deterministically (`a0-results.md` rows 2 and 3). Production code must call the hedged entry points, so the trait is kept out of non-KAT code.

Scan set: tracked `*.rs` under `crates`, `xtask`, `tests`, `bench`, `examples`, `sdks`, `fuzz`. A file is in scope when it matches `\b(ml_dsa|slh_dsa)\b`. Exempt paths: any path with a segment named `kat`, a file named `kat.rs` or ending in `_kat.rs`, and any path with a segment named `chio-pq-crosscheck`. Findings in an in-scope, non-exempt file, one per matching line:

| kind | pattern |
|---|---|
| `signer-trait-import` | `\bsignature::(\{[^}]*)?\b(Signer\|DigestSigner\|MultipartSigner)\b` (this also matches `ml_dsa::signature::Signer` and `slh_dsa::signature::Signer`) |
| `signer-trait-bound` | `\b(impl\|dyn)\s+Signer\s*<\|:\s*Signer\s*<` |
| `signer-method-call` | `\.(try_)?sign\(` |

`RandomizedSigner`, `try_sign_with_context` and `sign_randomized` are the hedged entry points and do not match. There is no allowlist: no file on main is in scope (`ml-dsa` and `slh-dsa` are not dependencies yet), so the workflow runs this gate with `--mode enforce` from the first day. `report` prints the findings and exits 0; `ratchet` and `enforce` exit 1 on any finding. This gate does not replace `scripts/check-signing-exemptions.py`, which WS1 updates for the `kat` feature.

### 3.10 Self-tests

Seven new files under `scripts/tests/`, written as `unittest` modules in the style of `scripts/tests/check-external-wildcard-deps.test.py` (temp directory, copy the script and `pq_gate_common.py`, `git init` the temp tree so `git ls-files` works, run with `python3 -I`). Names are in section 7.

### 3.11 Workflow

`.github/workflows/pq-gates.yml` (new). Not a required check context. `scripts/check-security-ci-contract.py:2205-2262` walks every workflow file and rejects an `environment`, an `actions: write` grant, or a reference to the whole secrets context; this file has none of them.

```yaml
# pq-gates.yml - post-quantum migration gates, report-only.
#
# Each gate prints its distance from the end state and exits 0 unless its
# register or allowlist is malformed. The self-tests are real tests.

name: pq-gates

on:
  push:
    branches:
      - main
      - 'project/**'
  pull_request:
    branches:
      - main
      - 'project/**'

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  report:
    name: pq-gates (report-only)
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"
      - name: Gate self-tests
        run: |
          set -euo pipefail
          for t in classical-crypto crypto-features pq-bans pq-signer-trait sdk-crypto-deps signed-artifact-vectors tls-constructors; do
            python3 -I "scripts/tests/check-${t}.test.py"
          done
      - name: Gates (report mode)
        run: |
          set -euo pipefail
          for g in classical-crypto crypto-features sdk-crypto-deps signed-artifact-vectors tls-constructors; do
            python3 -I "scripts/check-${g}.py" --mode report
          done
      - name: Signer-trait gate (enforced)
        run: python3 -I scripts/check-pq-signer-trait.py --mode enforce

  bans:
    name: pq-gates (ban wrappers)
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
      - uses: ./.github/actions/setup-rust
        with:
          protoc: "false"
      - name: Install cargo-deny
        run: cargo install cargo-deny --locked --version 0.19.4
      - name: Ban wrappers, all edges and without dev-dependencies
        run: python3 scripts/check-pq-bans.py --mode report
```

The `bans` job installs the same cargo-deny version as the `cargo-deny` job in `ci.yml`. It runs in report mode, so banned edges and stale wrappers are printed and do not fail the job. Other Phase A cards (A1, a8e, the TLS track) remove classical dependencies in parallel and do not have to edit `ci-gates/pq-bans.toml`; the wave-8 worker trims it.

`ci.yml`, `scripts/structural-gates.sh` and `deny.toml` are not edited. Promotion of the report-mode gates to `run_gate` lines in `ci.yml` and to `--mode enforce` is cutover work (wave 9).

### 3.12 CODEOWNERS

`.github/CODEOWNERS` (edit): add lines owned by `@backbay-labs/chio-maintainers`, matching the existing column style: `spec/security/chio-classical-boundary-register.v1.json`, `scripts/*-allowlist.tsv`, `ci-gates/pq-bans.toml`, `scripts/check-*crypto*.py`, `scripts/check-pq-*.py`. This carries the review rule in master plan section 8. The second reviewer of the allowlists is chio-lead under the owner's delegation.

## 4. Plan corrections that apply

- Master plan section 12, row `ws7-verification-rollout.md`: no `chio-seal` or HPKE lines; `openidconnect` leaves with Sigstore and gets no permanent wrapper. It is a wrapper here only because it is a direct dependent on main.
- Master plan section 8 lists `bls12_381`. The crate in `Cargo.lock` is `bls12_381_plus` (from `affinidi-bbs`). Both names are banned.
- Master plan section 8 lists `frost-*`. cargo-deny has no name globs, so the three crates in the lockfile are named one by one.
- `ws7-verification-rollout.md` section 4.1 is corrected by `a0-results.md` row 36 in four ways, all applied in 3.5: versioned bans where `deny.toml` has a skip and never `version = "*"`; wrappers from activated edges, not `Cargo.lock`; a second cargo-deny pass with `--exclude-dev` in place of the custom metadata script; the check fails on `unused-wrapper` and `unmatched-wrapper`.
- `ws7-verification-rollout.md` section 4 put the bans in `deny.toml` and the gates in `ci.yml` during preparation. By lead ruling this card uses a separate bans file and a separate advisory workflow, and leaves `deny.toml` and `ci.yml` untouched; both moves happen in wave 9. Gates run in report mode through Phase A and in enforce mode from wave 9.
- `deny.toml` lists the `curve25519-dalek`, `ed25519`, `ed25519-dalek` skip block twice (lines 303 to 309 and 591 to 597). Removing the second copy is wave-9 work, done when the bans move into `deny.toml`.
- Master plan section 2a: the register has 19 rows (D1 adds row 17, D2 adds row 18 and rewords row 11, a lead ruling adds row 19); D3 adds the signer-trait gate; D1 makes sqlx the one named exception in the TLS-constructor gate.
- The rule "only the wave-8 worker regenerates baselines" has one exception: this card writes the first allowlists.

## 5. Dependencies and overlaps

- Experiment 36 is done (`a0-results.md` row 36); nothing in this card waits on an experiment.
- **Files A1 also touches: none.** A1 edits `deny.toml` (skip entries for crates it removes), `.github/workflows/chio-tee-fips.yml`, `.github/workflows/ci.yml` (the `nonce-fips-contract` job and line 314), `scripts/check-security-ci-contract.py`, `scripts/tests/check-fips-ci-contract.test.py`, `spec/security/chio-threat-model.v1.json` and eleven `Cargo.toml` files. This card touches none of them. A1 does empty some wrappers in `ci-gates/pq-bans.toml` (the workspace's own `p256` and `p384` uses). That shows up as `stale` lines in the advisory job and fails nothing, so A1 does not edit the file and merge order does not matter.
- Card a8e adds `p256` as a dev-dependency of `chio-custody-hw`. The wrapper for it is already in this card; a8e does not edit `ci-gates/pq-bans.toml`.
- A1, A6 and A7 change what the gates observe (features, `p256` and `p384` dependents, `ring`, `ureq`). In report mode that produces `stale` and `new` lines and no failure. Whichever of A1 and A5 merges second reruns the six `--print` commands in section 8 before merge. Nobody else regenerates until wave 8.
- A7 creates `chio-tls`; the TLS gate already exempts that directory name.
- WS1 supplies allowlist content (its item 12). It arrives as review comments on the allowlist files, not as edits to the scripts.
- Evidence bodies record a register tag (master plan section 5, attestation). WS6 must use the tag spellings in 3.1.

## 6. Must not change

- `deny.toml`, `.github/workflows/ci.yml`, `scripts/structural-gates.sh`, `scripts/check-security-ci-contract.py`, `.github/actionlint.yaml`.
- Any `Cargo.toml`, `Cargo.lock`, any file under `crates/`, `sdks/`, `tests/`, `spec/schemas/`.
- `scripts/http_egress_client_scan.py`, `scripts/check-http-egress-contract.sh`, `scripts/http-egress-marker-allowlist.tsv`, `scripts/check-signing-exemptions.py`.
- The four existing files in `ci-gates/`.
- No report-mode gate may exit non-zero for a finding (stated exception: the signer-trait gate, which runs enforced). No gate may exit 0 in any mode on a malformed register or allowlist.

## 7. Tests

Add (each a `unittest.TestCase` method):

`scripts/tests/check-classical-crypto.test.py`
- `test_report_mode_exits_zero_with_new_findings`
- `test_ratchet_fails_on_new_file_and_on_count_increase`
- `test_ratchet_passes_on_lower_count_and_prints_stale`
- `test_enforce_fails_while_a_cutover_row_remains`
- `test_enforce_passes_with_only_register_tagged_rows`
- `test_unknown_tag_is_exit_2_in_report_mode`
- `test_class_outside_tag_classes_is_exit_2`
- `test_register_must_have_nineteen_ordered_rows`
- `test_hybrid_group_name_is_not_counted_as_classical_dh`
- `test_short_terms_need_word_boundaries` (`String::`, `parsable`, `es256k` against `es256`)
- `test_print_keeps_existing_tags_and_seeds_new_rows`

`scripts/tests/check-crypto-features.test.py`
- `test_declared_pq_fips_and_tls_ring_features_are_found`
- `test_forwarded_feature_reference_is_found` (`chio-core-types/pq-kat`, `dep?/fips`)
- `test_dependency_features_list_reference_is_found`
- `test_kat_in_dev_dependencies_is_allowed`
- `test_kat_in_dependencies_or_default_is_a_finding`
- `test_enforce_requires_an_empty_allowlist`

`scripts/tests/check-pq-bans.test.py` (feeds saved JSON through `--all-json` and `--runtime-json`; needs no cargo)
- `test_unused_and_unmatched_wrappers_are_stale_findings`
- `test_report_mode_exits_zero_with_stale_and_banned_findings`
- `test_ratchet_fails_on_a_stale_wrapper`
- `test_banned_error_is_reported_and_fails_only_in_ratchet_and_enforce`
- `test_dev_only_tags_must_equal_wrappers_unused_without_dev`
- `test_wrapper_without_tag_comment_is_exit_2`
- `test_unknown_tag_is_exit_2`
- `test_ban_list_must_equal_the_fixed_names`
- `test_ed25519_dalek_and_p256_need_a_version_and_star_is_rejected`
- `test_enforce_fails_while_a_cutover_wrapper_remains`

`scripts/tests/check-pq-signer-trait.test.py`
- `test_file_without_ml_dsa_or_slh_dsa_is_out_of_scope`
- `test_signer_import_is_found_in_brace_and_path_forms`
- `test_signer_bound_is_found`
- `test_sign_and_try_sign_calls_are_found`
- `test_hedged_entry_points_do_not_match`
- `test_kat_paths_and_crosscheck_crate_are_exempt`
- `test_report_exits_zero_and_enforce_exits_one`

`scripts/tests/check-sdk-crypto-deps.test.py`
- one `test_extracts_<ecosystem>` per manifest kind (ten methods: `package_json`, `pyproject`, `go_mod`, `cargo_toml`, `gradle_kts`, `csproj`, `package_swift`, `conanfile`, `vcpkg`, `cmake`)
- `test_npm_overrides_are_read`
- `test_denied_row_fails_enforce_even_with_register_tag`
- `test_review_row_needs_suite_or_register_tag_in_enforce`

`scripts/tests/check-signed-artifact-vectors.test.py`
- `test_missing_wrapper_case_is_new`
- `test_negative_signature_case_does_not_cover`
- `test_unregistered_vector_id_is_new`
- `test_covered_allowlist_row_is_stale`
- `test_enforce_requires_an_empty_allowlist`

`scripts/tests/check-tls-constructors.test.py`
- one `test_finds_<kind>` per kind (nine methods)
- `test_chio_tls_directory_is_exempt`
- `test_print_marks_test_paths_as_test`
- `test_enforce_fails_on_cutover_rows_only`
- `test_sqlx_tls_rows_print_as_external_and_pass_enforce`
- `test_sqlx_without_aws_lc_provider_feature_is_a_finding`
- `test_sqlx_with_a_second_tls_feature_is_a_finding`

Delete: none.

## 8. Acceptance evidence

Run on the build machine from the repo root. Only the two `check-pq-bans.py` commands and `cargo deny` need cargo (cargo-deny 0.19.4 installed); they resolve the graph and compile nothing.

```
for t in classical-crypto crypto-features pq-bans pq-signer-trait sdk-crypto-deps signed-artifact-vectors tls-constructors; do python3 -I scripts/tests/check-$t.test.py || exit 1; done
```
Expected: seven `OK` lines, exit 0.

```
for g in classical-crypto crypto-features sdk-crypto-deps signed-artifact-vectors tls-constructors; do python3 -I scripts/check-$g.py --mode ratchet || exit 1; done
```
Expected: exit 0 and `new=0 stale=0` on each summary line. This proves the allowlists equal main at the branch tip. CI runs `--mode report`.

```
python3 -I scripts/check-classical-crypto.py --mode report --print | diff - scripts/classical-crypto-allowlist.tsv
python3 -I scripts/check-crypto-features.py --mode report --print | diff - scripts/crypto-features-allowlist.tsv
python3 -I scripts/check-sdk-crypto-deps.py --mode report --print | diff - scripts/sdk-crypto-deps-allowlist.tsv
python3 -I scripts/check-signed-artifact-vectors.py --mode report --print | diff - scripts/signed-artifact-vectors-allowlist.tsv
python3 -I scripts/check-tls-constructors.py --mode report --print | diff - scripts/tls-constructors-allowlist.tsv
```
Expected: each prints nothing.

```
python3 -I scripts/check-classical-crypto.py --mode enforce; echo $?
python3 -I scripts/check-pq-signer-trait.py --mode enforce; echo $?
```
Expected: `1` for the first (the tree is classical today; this shows the mode is live) and `0` for the second.

```
cargo deny --manifest-path Cargo.toml check --config ci-gates/pq-bans.toml bans
cargo deny --format json --manifest-path Cargo.toml check --config ci-gates/pq-bans.toml bans 2>&1 | grep -E '"code":"(unused|unmatched)-wrapper"'
python3 scripts/check-pq-bans.py --mode ratchet
python3 scripts/check-pq-bans.py --mode enforce; echo $?
cargo deny check bans
```
Expected: the first exits 0 with no `banned` error; the `grep` prints only the `chio-custody-hw` wrapper of `p256` if a8e has not merged, and nothing otherwise; `ratchet` exits 0 (or 1 naming only that wrapper); `enforce` prints `1`; the last, which is the existing required check on the untouched `deny.toml`, exits 0. To trim the wrapper lists, run the second command, delete each wrapper it names except that one, and repeat.

Prerelease check for unversioned bans, in a scratch copy of the config: add a wrapper-less entry `[[bans.deny]]` `name = "curve25519-dalek"` with no `version` to a copy of `ci-gates/pq-bans.toml` outside the repo and run the first command with `--config <copy>`.
Expected: `banned` errors for both `curve25519-dalek 4.1.3` and `5.0.0-rc.0`. If the release candidate is not reported, switch every unversioned entry to a `>=0`-style range that the same test shows does match it, and report the result against `a0-results.md` row 36.

```
python3 scripts/tests/check-security-ci-contract.test.py
python3 scripts/check-security-ci-contract.py
python3 scripts/tests/check-actions-workflow-syntax.test.py
python3 scripts/check-review-slices.py
git diff --name-only origin/main...HEAD -- deny.toml .github/workflows/ci.yml scripts/structural-gates.sh crates sdks Cargo.toml Cargo.lock
git grep -n $'\xe2\x80\x94' -- scripts/pq_gate_common.py 'scripts/check-*crypto*.py' 'scripts/check-pq-*.py' scripts/check-signed-artifact-vectors.py scripts/check-tls-constructors.py spec/security/chio-classical-boundary-register.v1.json .github/workflows/pq-gates.yml ci-gates/pq-bans.toml
```
Expected: the four scripts exit 0 with the arguments `ci.yml` gives them (copy the invocations from the "Workspace structural gates" step); the last two commands print nothing.

## 9. Unverified

- Nothing was run. No script in this card has been executed, and the file counts in 3.3 and 3.8 come from `git grep -l` with simpler patterns than the ones specified. The `bls-pairing` count is unknown (a loose pattern matched 290 files, mostly false positives).
- The wrapper lists in 3.5 come from `Cargo.lock`, which is an upper bound; `a0-results.md` row 36 says some lock edges are not activated. The trim loop in section 8 settles them on the build machine.
- The cargo-deny JSON shape the bans script parses (`fields.code`, `fields.severity`, one object per line on stderr) and the exact spelling of the `--exclude-dev` flag position are from memory of cargo-deny 0.19, not from a run.
- That an unversioned `[[bans.deny]]` matches prereleases. Row 36 established that `version = "*"` does not; it does not state the behaviour of the unversioned form. Section 8 has the check and the fallback.
- Which other banned crates besides `ed25519-dalek` and `p256` are in `[[bans.skip]]`. Lines 94 to 691 of `deny.toml` were searched by name for the thirteen crates; `ring` appears only as a licence exception.
- The exempt path names in 3.9 (`kat`, `chio-pq-crosscheck`) and the hedged method names come from the workstream files and `a0-results.md`; the suite crates do not exist on main.
- The sqlx feature name `tls-rustls-aws-lc-rs` is taken from master plan D1 and was not checked against sqlx 0.8.6.
- Whether `scripts/check-actions-workflow-syntax.py` or another gate requires new workflows to be listed somewhere (for example in `.github/workflows/README.md` or an inventory in a test). `scripts/tests/check-security-ci-contract.test.py:113-125` has a fixed `WORKFLOWS` tuple of eleven names that looks like a fixture list, not an inventory of all 83 workflows; not confirmed.
- Whether any gate reads `.github/CODEOWNERS` in a way new lines would break. `scripts/tests/lane-gate.test.sh:1661` reads it; the check appears to require protection, not forbid additions.
- Whether `scripts/check-review-slices.py` classifies `spec/security/**`. `scripts/**`, `ci-gates/**` and `.github/**` are in its `ci-tooling-workspace` slice.
- Why `wrapper_cases` has 705 entries against 706 registry ids. The gate will name the missing id.
- The Rust registry and `registry.json` may disagree (assumption 35). This gate reads `registry.json` only.
- The feature name `kat` and where it is declared come from `ws1-core-suite.md`; no such feature exists on main.
- The seed-tag paths in 3.3 are crate directories that exist on main; that every hit of the listed class inside them belongs to that register row was not checked. The owner's review of the allowlist settles it.
- The SDK deny and review lists are from general knowledge of each ecosystem, not from a survey of what the 86 manifests declare beyond the four hits listed.

## Added ban: the `sigstore` and `tough` crates (lead ruling 2026-12-12, security-properties row 44)

- `ci-gates/pq-bans.toml` and `deny.toml` ban the crates `sigstore` and `tough`. The ban covers the crates only: release workflows keep the cosign tool, as boundary rows 8 and 9.
- The ban is report-only until the last user is gone, meaning card a8s and the deletion of the Sigstore module. It switches to enforce in the same PR that removes the last user, and not before.
- The row 44 test passes once enforce is on.
