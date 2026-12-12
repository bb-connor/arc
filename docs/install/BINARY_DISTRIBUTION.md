# Chio Binary Distribution

This page defines the distribution contract for the signed `0.2.0-alpha.N`
preview releases. No preview is published yet; build from source as described
in [README.md](README.md). Publication and hosted acceptance must be checked
for the exact intended tag; this page does not establish them. Authenticate
signed artifacts using the canonical `bb-connor/arc` policy in
[VERIFY.md](VERIFY.md) before execution.

The deprecated `v0.1.0` release and its images and packages do not satisfy this
contract. Do not install them, and do not use `latest` URLs or image tags:
GitHub marks `v0.1.0` as the latest release, previews are prereleases that
never become Latest, and the `latest` image tag tracks unreleased `main`.

## Supported Platforms

| OS      | Architecture         | Target triple                  | Archive           |
| ------- | -------------------- | ------------------------------ | ----------------- |
| Linux   | x86_64               | `x86_64-unknown-linux-gnu`     | `.tar.gz`         |
| Linux   | aarch64 (arm64)      | `aarch64-unknown-linux-gnu`    | `.tar.gz`         |
| macOS   | x86_64 (Intel)       | `x86_64-apple-darwin`          | `.tar.gz`         |
| macOS   | aarch64 (Apple)      | `aarch64-apple-darwin`         | `.tar.gz`         |
| Windows | x86_64               | `x86_64-pc-windows-msvc`       | `.zip`            |

The release workflow builds every target above. The preview exit criterion
(REL-1) covers installation on Linux x86_64, Linux arm64 and macOS arm64 only.

Container images are expected for `linux/amd64` and `linux/arm64` after the
release workflow publishes them.

## Install via Homebrew After A Tagged Preview

```bash
TAG=v0.2.0-alpha.1
curl -fsSL -o /tmp/chio.rb "https://github.com/bb-connor/arc/releases/download/${TAG}/chio.rb"
brew install --formula /tmp/chio.rb
chio --version
```

The release workflow renders the installable formula from
`packaging/homebrew/chio.rb.tmpl` and publishes it as the `chio.rb` release
asset when a release is cut. See [`docs/install/homebrew.md`](./homebrew.md) for
details.

## Install via Docker After A Tagged Preview

```bash
DIGEST='sha256:<digest from the verified release manifest>'
docker pull "ghcr.io/bb-connor/chio-sidecar@${DIGEST}"
docker run --rm "ghcr.io/bb-connor/chio-sidecar@${DIGEST}" --help
```

There is no separate image signature. Verify the release manifest with
`verify-release.sh` ([VERIFY.md](VERIFY.md)), read the image digest from it,
and deploy by that digest only, as described in
[PUBLISHING.md](PUBLISHING.md#sidecar-image-signing). Tags are mutable and are
not verification inputs.

The published image must satisfy this contract:

- is built from `deploy/docker/Dockerfile.sidecar` (Alpine base, non-root user `chio`, UID
  `10001`);
- defaults to `chio --help`; operators override the command with `run`,
  `mcp serve-http`, or another real subcommand at deploy time;
- uses `tini` as PID 1 for correct signal handling;
- stores sidecar state under `/var/lib/chio` (mount a volume to persist it).

## Install a verified native archive after an accepted tagged preview

```bash
set -euo pipefail
VERSION=0.2.0-alpha.1
TAG="v${VERSION}"
: "${CHIO_RELEASE_ROOT:?Set the release root pin (a KeyId), see VERIFY.md}"
TARGET=$(uname -m | sed 's/x86_64/x86_64/; s/arm64/aarch64/; s/aarch64/aarch64/')
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in
  linux)  TRIPLE="${TARGET}-unknown-linux-gnu" ;;
  darwin) TRIPLE="${TARGET}-apple-darwin" ;;
  *) echo "unsupported OS: $OS"; exit 1 ;;
esac

ARCHIVE="chio-${VERSION}-${TRIPLE}.tar.gz"
BASE="https://github.com/bb-connor/arc/releases/download/${TAG}"

curl -fsSL "${BASE}/${ARCHIVE}"        -o "${ARCHIVE}"
curl -fsSL "${BASE}/${ARCHIVE}.sha256" -o "${ARCHIVE}.sha256"
curl -fsSL "${BASE}/chio-${VERSION}.release.json" -o "chio-${VERSION}.release.json"
# Also download the builder signature, the release seal and the project key
# directory. TODO(pq-code): file names, from the WS6 release runbook.
# Run from a trusted reviewed source checkout with OpenSSL 3.5 or later.
# TODO(pq-code): confirm the verify-release.sh interface, from WS6.
sh scripts/verify-release.sh \
  --root "$CHIO_RELEASE_ROOT" \
  --manifest "chio-${VERSION}.release.json" \
  "${ARCHIVE}"
shasum -a 256 -c "${ARCHIVE}.sha256"
tar xf "${ARCHIVE}"
sudo install -m 0755 "chio-${VERSION}-${TRIPLE}/chio" /usr/local/bin/chio
chio --version
```

`CHIO_RELEASE_ROOT` is the release root pin, a `KeyId` you obtain as
described in [VERIFY.md](VERIFY.md#the-release-root-pin). The
illustrative tag above does not establish publication. Missing signatures
must stop installation. Homebrew formula and OCI verification have separate
contracts; see [homebrew.md](homebrew.md) and
[PUBLISHING.md](PUBLISHING.md#sidecar-image-signing).

## Signature and Checksum Verification

Every tagged preview must publish:

- The release manifest (`chio-<version>.release.json`) with its ML-DSA-87
  builder signature, its SLH-DSA-SHA2-256s release seal and the project key
  directory ([VERIFY.md](VERIFY.md#what-gets-downloaded)).
- Per-archive `.sha256` files (one line each: `<hash>  <archive>`).
- A combined `SHA256SUMS` file covering every archive in the release.

Authenticate the archive with [VERIFY.md](VERIFY.md) first. The following
checksum checks detect byte mismatches but provide no signer authentication:

```bash
TAG=v0.2.0-alpha.1

# Single archive
shasum -a 256 -c chio-0.2.0-alpha.1-aarch64-apple-darwin.tar.gz.sha256

# All archives at once
curl -fsSL "https://github.com/bb-connor/arc/releases/download/${TAG}/SHA256SUMS" -o SHA256SUMS
shasum -a 256 -c SHA256SUMS
```

A container image is authenticated by its digest in the verified release
manifest. Confirm that the digest you deploy is the one the manifest lists:

```bash
docker buildx imagetools inspect "ghcr.io/bb-connor/chio-sidecar@${DIGEST}"
```

## Troubleshooting

- **`brew install` fails with `SHA256 mismatch`**: the tap formula was
  published before the release workflow replaced the placeholder checksums.
  Re-run `brew update` and retry.
- **`docker run` exits immediately with code 64**: you overrode the image with
  `run`, `mcp serve-http`, or another subcommand that still needs policy and
  authority configuration. Mount config into `/etc/chio` and retry with the full
  command line.
- **Linux binary reports `GLIBC_2.XX not found`**: the published
  `linux-gnu` builds target a recent glibc. Use the Docker image instead,
  or build from source.

## Where Binaries Come From

| Asset                                          | Built by                                              |
| ---------------------------------------------- | ----------------------------------------------------- |
| GitHub Release archives + `SHA256SUMS`         | `.github/workflows/release-binaries.yml`              |
| `ghcr.io/bb-connor/chio-sidecar` container image | `.github/workflows/sidecar-image.yml`                 |
| Homebrew formula template                      | `packaging/homebrew/chio.rb.tmpl` rendered into release asset `chio.rb` |
