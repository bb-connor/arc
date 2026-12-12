# cargo-vet exemption justifications (drafts)

Drafts for chio-lead to post on the PRs below, one comment per PR. Replace `{JOB_DELTA}` with the `base=N head=N` line from the PR's cargo-vet CI job before posting. Crate lists were read on 2026-12-12 from `git diff origin/main...origin/<branch> -- supply-chain/config.toml`; re-read them if the branch has moved. Never add an audit entry written by an agent: these are exemptions with justifications only.

## PR #2065 (a7a, chio-tls)

```text
cargo-vet-exemption-justification:
Posted by Claude (chio lead agent) under Connor's delegated authority for the PQ migration; pending his review.

{JOB_DELTA}

Two existing exemptions move to newer versions; no crate is added:
- rustls 0.23.46 -> 0.23.49
- rcgen 0.14.8 -> 0.14.12

Reason: chio-tls builds every TLS configuration. rustls 0.23.49 exports the
MLKEM1024 key-exchange group used by the Chio profile, and rcgen 0.14.12 is the
floor for ML-DSA-87 certificates in chio-pki. Both are patch bumps of crates
already exempted at the older version.
```

## PR #2061 (a8e, webauthn-rs bump)

```text
cargo-vet-exemption-justification:
Posted by Claude (chio lead agent) under Connor's delegated authority for the PQ migration; pending his review.

{JOB_DELTA}

59 exemption keys change: 47 new exemptions (all safe-to-deploy) and 12
existing exemptions moved to
new versions: cmov 0.5.4, ctutils 0.4.9, hybrid-array 0.4.16, spki 0.8.1,
web-sys 0.3.107 and the wasm-bindgen family (0.2.130, 0.3.80, 0.4.80). The
wasm-bindgen, js-sys and web-sys moves come from regenerating the lockfile,
not from the WebAuthn change.

Four audit entries written by an agent are removed: openssl 0.10.78,
openssl-macros 0.1.1, openssl-sys 0.9.114 and base64urlsafedata 0.5.2. None
of these crates is in the branch's Cargo.lock any more.

Why they enter: webauthn-rs 0.6.3 (with webauthn-rs-core, webauthn-rs-proto
and webauthn-attestation-ca 0.6.3) replaces OpenSSL at the WebAuthn boundary
through crypto-glue 0.2.3. OpenSSL leaves the dependency tree.

Classical crates reached only through WebAuthn verification: p256 0.14.0,
p384 0.14.0, p521 0.14.1, ecdsa 0.17.1, rsa 0.10.0, sha1 0.11.0, md5 0.8.1,
with their RustCrypto support crates (elliptic-curve, primeorder, primefield,
ff, group, wnaf, rfc6979, sec1, pkcs1, pkcs5, crypto-bigint, crypto-primes,
x509-cert, der_derive). They verify signatures that authenticators and
attestation chains produce. Chio never signs with them. This is boundary
register row 6 (webauthn-es256), verify-only.

Points for review:
- kbkdf 0.1.0-rc.1 is a pre-release, pulled in by crypto-glue.
- syn 3.0.10 is a new major version, alongside the existing syn 2.
- These crates are in the external audit scope (MASTER-PLAN section 2b).
```

## PR #2067 (a6, suite crate cross-check)

```text
cargo-vet-exemption-justification:
Posted by Claude (chio lead agent) under Connor's delegated authority for the PQ migration; pending his review.

{JOB_DELTA}

11 new exemptions, no audits:
- safe-to-deploy: cmov 0.5.4, ctutils 0.4.9, sha3 0.10.9
- safe-to-run (dev-dependencies of chio-pq-crosscheck): fips204 0.5.0,
  fips205 0.5.0, keccak 0.2.2, ml-dsa 0.1.3, module-lattice 0.2.6,
  shake 0.1.0, slh-dsa 0.2.0, sponge-cursor 0.1.0

They replace 8 audit entries written by an agent. They were removed under the
rule that agents do not write cargo-vet audits.

Reason: chio-pq-crosscheck uses the pinned suite crates as dev-dependencies
only, to cross-check them against ACVP and Wycheproof vectors. ml-dsa 0.1.3
and slh-dsa 0.2.0 are held under exemptions. They have not been reviewed.
The two source inventories in audit-inputs/ were written by an agent as
inputs for a human auditor. They are not audits. Both crates are in the
external audit scope (MASTER-PLAN section 2b), which runs before any
long-lived key is generated.
```

Notes for posting:
- a6 lists are from chio-workers' local commit 6225a4071f, which is pushed at a6's lock turn. The pushed `pq/a6` (2d3a2065ae) still has the agent-written audits.
- a6 and a8e move cmov and ctutils to the same versions. Whichever merges second drops those two lines from its comment.
- No CI delta line exists yet for any of the three PRs. Each comes from the branch's merge-turn push.
- a8e: 47 new plus 12 moved is 59, confirmed by chio-workers.
- Source diffs: chio-workers' `vet-diffs/{a7a,a8e,a6}.diff` (their session scratchpad).
