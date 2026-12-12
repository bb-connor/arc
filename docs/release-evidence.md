# Release Evidence

This document is the external-reviewer entry point for Chio release evidence.
It is written for the crypto and protocol reviewer and the HITRUST i1 assessor.

## Checksum Index

For release `v<tag>`, fetch:

- GitHub Release assets from `https://github.com/backbay-labs/chio/releases/tag/v<tag>`
- Checksum index from `supply-chain/checksums/v<tag>.txt`
- The release manifest `chio-<tag>.release.json`, its builder signature, its
  release seal and the project key directory, from the same GitHub Release
  (`TODO(pq-code)`: file names, from the WS6 release runbook)
- SLSA provenance asset `chio-<source_sha>.intoto.jsonl` from the same GitHub Release

The checksum index contains one row per release archive:

```text
<sha256>  <filename>
```

Verify downloaded artifacts with stock checksum tools:

```bash
sha256sum --check v<tag>.txt
```

On macOS without GNU coreutils:

```bash
shasum -a 256 -c v<tag>.txt
```

## Signature Verification

The checksum index is a reviewer convenience. It carries no signature of its
own. Every release archive's digest is listed in the release manifest, and
the manifest is the only load-bearing record. It carries the release builder's
ML-DSA-87 signature and an SLH-DSA-SHA2-256s release seal, both over the
manifest's signing wrapper v2
([CHIO-PQ-1.md](../spec/CHIO-PQ-1.md) section 10.3). Verify it with
`scripts/verify-release.sh` and OpenSSL 3.5 or later, as described in
[install/VERIFY.md](install/VERIFY.md). A verified manifest whose artifact
digests match the checksum index authenticates the index as well.

Rollback protection is the manifest's sequence number, which the verifier
enforces. There is no transparency-log witness for releases.

## SLSA Provenance

The checksum index header carries the SLSA provenance asset name:

```text
# slsa_provenance chio-<source_sha>.intoto.jsonl
```

The provenance statement is registry-native provenance. It is not
load-bearing for Chio (boundary-register row 9,
[CHIO-PQ-1.md](../spec/CHIO-PQ-1.md) section 16), and no Chio verification
step depends on it. See
[install/PUBLISHING.md](install/PUBLISHING.md#slsa-l2-provenance).

## Reproducibility Scope

`scripts/check-reproducible-build.sh` builds the `chio` binary twice from
clean archives of one commit in two separate directories, each with its own
path remapped away, and compares the results byte for byte:

```bash
scripts/check-reproducible-build.sh --rev HEAD --jobs 4 /tmp/chio-repro
```

It prints one `chio.reproducible-build.v1` JSON line with both digests and
exits nonzero when they differ. The first runs of this check found the binary
embedding its build checkout's absolute path through compile-time
`CARGO_MANIFEST_DIR` fallbacks, which path remapping does not touch; every
such fallback was changed to runtime checkout discovery. Historical manual
two-tree builds on aarch64-unknown-linux-gnu reported the byte-identical sha256
`db2462d608774014732b77c930c06f2a5558c68ce8f2f3c2511b8cc02e09a7c1`.
No retained `chio.reproducible-build.v1` artifact establishes that this digest
came from the clean-archive procedure above. It is unqualified historical
evidence, not proof of reproducibility at the current source. A new recorded
run and the release pipeline's own rebuild must establish that claim for a
published artifact.

The release pipeline guarantees Linux x86_64 reproducibility for the `chio`
binary. macOS and Windows release archives are still listed in the signed and
sealed release manifest, but they are not claimed to be byte-reproducible because codesign and
PE timestamp behavior remains platform-dependent.
