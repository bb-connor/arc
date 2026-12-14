# chio-pki architecture

## Scope and boundary

The crate owns certificate issuance for Chio-to-Chio TLS and the on-disk PEM
and DER forms of what it issues. It generates one kind of root (ML-DSA-87,
path length 0), root-signed ML-DSA-87 leaves, self-signed ML-DSA-87 leaves
for pinned loopback links, and a P-384 key with a PKCS#10 request for a
browser-facing listener. It writes keys and certificates to new files only.

The crate does not own TLS configuration (that is `chio-tls`), key custody
policy beyond file modes, revocation, or public WebPKI certificates. It reads
no clock: every issuing function takes `now` in Unix seconds from its caller.
The one clock read is in `fixtures`, which exists only for tests. Keys made
here are TLS keys and are never used to sign a Chio artifact.

`src/root.rs` holds the root, the leaves and their bounds, `src/pem.rs` the
PEM encoder, `src/public_listener.rs` the P-384 request, `src/files.rs` the
writers, and `src/fixtures.rs` the test fixtures.

## Trust and invariants

- Two tiers only. A root is a CA with path length 0, so it can never sign
  another CA. There is no intermediate type and no function that takes an
  algorithm.
- ML-DSA-87 is the only algorithm for roots and leaves. `RootCa::from_pem`
  accepts only the 54-byte seed-only ML-DSA-87 PKCS#8 key this crate
  writes, and refuses an expanded key, a key of another algorithm, a key
  that is not the certificate's key, and a certificate without the
  key-certificate-sign usage.
- A root-signed leaf lives at most seven days; nothing lifts that cap. There
  is no revocation list, so a short life is the revocation. Only
  `self_signed_leaf` reaches the 90-day bound, because a pinned leaf is
  revoked by changing the pin.
- Every leaf names at least one DNS name or IP address. Serial numbers are
  rcgen's: the first 20 bytes of the SHA-256 of the fresh public key, top
  bit cleared, so each is positive, at most 20 octets and unique per key.
- Leaves carry DNS names and IP addresses only, are not CAs, and carry the
  digital-signature key usage and the extended key usages the caller asked
  for.
- Private keys are wiped on drop: `RootCa` and `IssuedLeaf` zeroize their key
  bytes, and PEM private keys are encoded straight into a zeroizing buffer
  by this crate's own encoder, which is constant time in the key bytes.
  `Debug` output never contains key material.
- File writers create files with `O_EXCL`, so an existing file or symbolic
  link is refused and never truncated. A failed write removes the file it
  created. Off unix, `write_private_new` always fails rather than write a
  key without its mode.
- P-384 appears only in the public listener request and in the test
  fixtures. It is a registered boundary (row 12).

## Verification

Unit tests in `src/tests.rs` parse the issued certificates with
`x509-parser` and check algorithms, CA flags, path length, key usages,
names, validity bounds and backdating. They run real in-memory handshakes
through `chio-tls`: a root-signed leaf under the `Chio` profile, a pinned
self-signed leaf accepted only under its own pin, and refusals of an expired
leaf, a leaf that is not yet valid, a leaf from another root, a leaf for
another name, a client leaf used by a server and a server leaf used by a
client. They test loading a root from PEM and every refusal there, the
seed-only key form, the file writers, the fixtures in both profiles, and that
`Debug` output holds no key material. `src/pem.rs` tests the encoder against
the PEM decoder and against rcgen's own output.
