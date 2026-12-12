# Verifying Chio Release Artifacts

This draft describes the planned release verifier. Synthetic manifest
examples do not establish a signed release. The manifest lists every release
artifact with its digests. It carries two signatures of two different schemes,
and both must verify:

- the release builder's **ML-DSA-87** signature, and
- an **SLH-DSA-SHA2-256s** seal from the delegated release-seal key.

The planned `verify-release.sh` requires OpenSSL 3.5 or later and
`sha256sum`. No Chio binary is needed. [PUBLISHING.md](PUBLISHING.md)
describes how the manifest is produced, and
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 10.3 is the normative rule.

No signed release is published yet. The first will be a `0.2.0-alpha.N`
preview, a GitHub prerelease selected by its exact tag. The deprecated
`v0.1.0` release has no manifest and always fails verification. Never resolve
a tag through `releases/latest`, which points at `v0.1.0`.

## What you need

- OpenSSL 3.5 or later. Check with `openssl version`. Earlier versions cannot
  verify ML-DSA or SLH-DSA.
- `sha256sum` (GNU coreutils). On macOS, `shasum -a 256` gives the same
  digests.
- A POSIX shell.
- `scripts/verify-release.sh` from a trusted checkout of the reviewed source.
  The script is part of your trust boundary. Do not fetch it from the
  artifact's download location.
- The **release root pin** (next section).

## The release root pin

Every release key is enrolled by the cold project root, an SLH-DSA-SHA2-256s
key held offline. You pin that root by its `KeyId`, 64 lowercase hex
characters:

```text
CHIO_RELEASE_ROOT=TODO(pq-code): root KeyId, published after the project root ceremony
```

`TODO(pq-code)`: the root `KeyId` exists only after the project root ceremony,
which waits on owner decision 7 (who holds the cold project root).

The pin reaches you through these docs and through the installers, both
served over WebPKI from GitHub. That delivery is classical. It is row 16 of
the boundary register ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 16).
An attacker who controls that delivery can give you a different pin, so
compare the pin you use against more than one of the channels that publish
it. Once you hold the right pin, every later check rests on ML-DSA-87,
SLH-DSA-SHA2-256s and SHA-256 alone.

## What gets downloaded

The proposed binary release includes these files beside the artifacts:

| File | Content |
| --- | --- |
| `chio-<version>.release.json` | The manifest: RFC 8785 canonical JSON listing every artifact with `sha256`, `sha512` and size, and the manifest's sequence number |
| Builder signature | ML-DSA-87 signature over the manifest's signing wrapper |
| Release seal | SLH-DSA-SHA2-256s seal over the same wrapper |
| Project key directory | For each release key: its enrolment statement and the cold project root's SLH-DSA signature over that statement |

`TODO(pq-code)`: file names for the signature, the seal and the project key
directory, from the WS6 release runbook.

The shipped manifest bytes are the signed body. Nobody re-canonicalizes them
before hashing, and you must not either.

## Match the release line before checking sequence

Check the exact tag and version against your independently chosen release.
For example, `npm:agent-2` with version `1.2.3` requires
`ts/agent-2-v1.2.3`. A Python tag for the same package must fail.
Only the package lines `npm:<slug>` and `pypi:<slug>` allow one ASCII
colon. Reject extra separators, lookalikes and whitespace. Keep separate
sequence histories for each line, including `binaries` and `cpp`.
See the [shared identity cases](../../spec/vectors/pq/release-line.json).

## What `verify-release.sh` checks

The script fails closed. Any non-zero exit denies use of the artifact.

1. **Root.** It recomputes the cold project root's `KeyId` from its `rpk1.`
   key and checks that it equals your pin.
2. **Enrolment.** For the builder key and the release-seal key, it verifies
   the root's SLH-DSA signature over the enrolment statement in the project
   key directory, recomputes the key's `KeyId`, and checks that the statement
   names that `KeyId`. The builder key must be enrolled as the release
   builder. The release-seal key must be delegated with the release-manifest
   schema id as its only scope.
3. **Wrapper.** It builds the 152-byte signing wrapper from the shipped
   manifest bytes: the 24-byte prefix `chio.signing-wrapper.v2` and a zero
   byte, then SHA-512 of the manifest schema id, then SHA-512 of the manifest
   bytes ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 3).
4. **Builder signature.** It verifies the ML-DSA-87 signature over the wrapper
   with `openssl pkeyutl -verify` (pure ML-DSA, empty context).
5. **Seal.** It verifies the SLH-DSA-SHA2-256s seal over the **same** wrapper
   under the release-seal key. A manifest with a valid builder signature and
   no valid seal fails.
6. **Sequence.** It refuses a manifest whose sequence number is lower than the
   highest one you have already accepted (see
   [Rollback protection](#rollback-protection)).
7. **Artifact.** It checks the artifact's SHA-256 against the manifest entry
   with `sha256sum -c`.

The manifest's schema id is `chio.release-manifest.v1`. `TODO(pq-code)`: the
enrolment statement schemas for the
builder key and the release-seal key.

## Running the verifier

`TODO(pq-code)`: the exact interface of `verify-release.sh`, from WS6. The
commands below show the intended shape and must be checked against the script
once it exists.

```sh
CHIO_CHECKOUT="$PWD"
TAG=v0.2.0-alpha.1
ARTIFACT=chio-0.2.0-alpha.1-x86_64-unknown-linux-gnu.tar.gz

gh release download "$TAG" --repo bb-connor/arc --pattern "$ARTIFACT" \
  --pattern 'chio-0.2.0-alpha.1.release.json' # plus signature, seal and key directory
sh "${CHIO_CHECKOUT}/scripts/verify-release.sh" \
  --root "$CHIO_RELEASE_ROOT" \
  --manifest chio-0.2.0-alpha.1.release.json \
  "$ARTIFACT"
```

The tag and file names illustrate naming. They do not assert that the release
exists. Verify each platform archive separately.

### The same checks by hand

These are the OpenSSL steps the script runs. OpenSSL 3.5 verifies pure
ML-DSA-87 over the raw 152-byte message with its default empty context and no
prehash, and it verifies SLH-DSA-SHA2-256s the same way. `TODO(pq-code)`:
confirm every command against the final script, including the key and
signature file formats it ships.

```sh
SCHEMA_ID='chio.release-manifest.v1'   # TODO(pq-code): confirm
MANIFEST=chio-0.2.0-alpha.1.release.json

# Build the 152-byte wrapper.
{
  printf 'chio.signing-wrapper.v2\000'
  printf '%s' "$SCHEMA_ID" | openssl dgst -sha512 -binary
  openssl dgst -sha512 -binary < "$MANIFEST"
} > wrapper.bin
test "$(wc -c < wrapper.bin)" -eq 152

# Builder signature: ML-DSA-87, pure, empty context.
openssl pkeyutl -verify -pubin -inkey builder.pub.pem \
  -in wrapper.bin -sigfile builder.sig

# Release seal: SLH-DSA-SHA2-256s over the same wrapper.
openssl pkeyutl -verify -pubin -inkey release-seal.pub.pem \
  -in wrapper.bin -sigfile release.seal

# Artifact digest against the manifest entry.
sha256sum -c artifact.sha256
```

The enrolment checks of step 2 build a wrapper over each enrolment statement
in the same way and verify the root's SLH-DSA signature over it.

## Rollback protection

Each manifest carries a sequence number, and the verifier enforces it. A
verifier records the highest sequence number it has accepted and refuses any
manifest with a lower one. This stops an attacker from serving an older,
correctly signed release with a known flaw.

`TODO(pq-code)`: where `verify-release.sh` stores the accepted sequence
number, and how a first-time verifier with no stored state is told the
current minimum.

## Other distribution channels

The manifest is the only load-bearing record for every channel. Registry
signatures and registry-native provenance (npm provenance, PyPI attestations,
SLSA provenance) are classical public records. They are not load-bearing for
Chio, and these docs give no recipe that relies on them (boundary rows 8 and
9).

| Channel | How to verify | What stays classical |
| --- | --- | --- |
| GitHub release archives | `verify-release.sh` against the manifest | Transport |
| npm tarballs, PyPI wheels and sdists | The file's digest appears in the manifest; the `sha512` matches lockfile integrity | Registry signatures and provenance |
| Container images | Deploy by the image digest listed in the manifest | Registry transport |
| Homebrew | Formula digests are generated from the manifest | Tap delivery |
| Guard modules | Publisher ML-DSA-87 signature over the module manifest (signing wrapper v2) | None |

For an npm or PyPI package, download the exact version
(`npm pack @chio-protocol/express@0.2.0`, or
`pip download --no-deps 'chio-crewai==0.2.0'`), then check its digest against
the manifest of the release that lists it. A byte mismatch fails. Investigate
the cause rather than accepting a different file.

## What this verification does not cover

Verification proves that the bytes are the ones the release builder signed
and a maintainer sealed. It does not establish that a candidate was accepted
on any platform, that a host qualification passed, or that a release was
approved for publication. Those are separate release gates in
[PUBLISHING.md](PUBLISHING.md).
