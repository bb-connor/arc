# Operator notes for the chio-pq-1 cutover

These notes are for people who run Chio. They list what an operator must do,
or must expect, when moving to a release built on the single post-quantum
suite `chio-pq-1`. The normative text is [spec/CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md).

`TODO(pq-code)` marks an option name or behaviour that a card fixes. Each
marker names its card.

## 1. Nothing from an earlier release is read

The suite has no reader for data written under an earlier release, so a new
deployment starts clean:

- **Keys.** Generate new keys. Every signing key is an ML-DSA-87 key stored
  as its 32-byte seed. Ed25519, P-256, P-384 and hybrid key files are refused.
- **Stores.** Receipt, capability, authority and key-log stores from an
  earlier release do not open. Export anything you need to keep before you
  upgrade. The export is not re-importable; keep it as an external record.
- **Capabilities and passports.** Re-issue them. Tokens signed under an
  earlier release do not verify.
- **Configuration.** Remove crypto-floor settings (`pq_required`,
  `allow_hybrid`, `allow_classical`, `crypto_floor`) and any algorithm
  selection. A configuration that contains them is refused at load time.

## 2. TLS

- **Listeners default to the Chio profile.** A listener speaks TLS 1.3 with
  pure `MLKEM1024` and ML-DSA-87 certificates unless you opt in to the public
  profile. Opt in only for listeners that browsers or other third parties
  reach. Public listeners use a P-384 leaf key and WebPKI.
  `TODO(pq-code)`: option name, cards a7a and a7e.
- **Trust roots for outbound TLS.** Outbound connections to third parties
  trust the Mozilla root set plus the roots you pass explicitly. The
  operating system's trust store is not read. If you use a corporate or
  private root, add it by flag or configuration. A connection to a server
  under an unknown root fails, and the error says how to add the root.
  `TODO(pq-code)`: option names, cards a7a and a7e.
- **Database links.** The database driver negotiates its default groups.
  It prefers `X25519MLKEM768` but can fall back to a classical group if the
  server offers nothing else, and the negotiated group cannot be checked.
  Reach the database over a private network or a local socket, and run a
  database server built against OpenSSL 3.5 or later so the hybrid group is
  offered. This is boundary-register row 17.
- **AWS SDK links.** The AWS SDK cannot take Chio's TLS configuration. Those
  links use the SDK's own provider. This is boundary-register row 20.
  `TODO(pq-code)`: the negotiated provider and groups, card a7g.
- **iroh links.** Federation peers authenticate with ML-DSA-87 above the
  transport on every lane. n0 relays and DNS-over-HTTPS are off unless you
  self-host them.

## 3. Tokens and capabilities over HTTP

- **Capability presentation.** A client sends a capability token once, in a
  request body, to `POST /v1/capabilities/present`. It receives a random
  32-byte handle, written `caph1.` followed by 64 lowercase hex characters,
  and sends that handle in `X-Chio-Capability` afterwards. The handle works
  only for the verified source that presented it: the mTLS peer certificate,
  or a proof of possession under the capability's subject key, which is then
  required on every request. A bearer token, API key, cookie or plain session
  does not count. A deployment with neither mutual TLS nor proof of
  possession cannot present a capability, so every unsafe request is denied.
  A handle lasts until the token expires or for 900 seconds, whichever is
  sooner. Tokens never travel in headers, and the `chio_capability` query
  parameter is gone.
  Update reverse proxies and gateways that inspected or forwarded the old
  header contents.
- **DPoP proofs** travel in the request body, not in a header.
- **OAuth access tokens** from the local authorization server are opaque
  handles held in memory:
  - A restart invalidates every outstanding token. Clients must obtain a new
    one.
  - Replicated edges do not share tokens. A client must use the edge that
    issued its token, or obtain a new one.
  - A handle is bound to its grant's proof key. An unbound bearer handle
    needs an explicit opt-in flag and is accepted on loopback only.
    `TODO(pq-code)`: flag name, from the OAuth handle card.
- **Size.** A receipt is about 6 KB and a capability at delegation depth 3 is
  about 25 KB. Raise request-body limits on proxies in front of Chio if they
  are below 256 KiB.

## 4. Keys, seals and evidence

- **One key per role.** Each authority role has its own key. A single-node
  deployment may derive all role keys from one root seed. Production
  deployments use independent keys.
- **Cold root.** A deployment that wants archive-verified evidence pins one
  SLH-DSA cold root, kept offline. It enrols the operator key and delegates
  the checkpoint-seal key.
- **Checkpoint sealer.** Run the sealer as its own process. It seals a
  checkpoint head about hourly, at clean shutdown and on demand before an
  evidence export. Checkpoint issuance does not wait for it.
- **Verification results.** Verifiers report `signature-verified` or
  `archive-verified`. Offline evidence bundles require `archive-verified`,
  which needs a consistency proof to a sealed head.
- **Revocation.** An unsealed revocation is provisional until the next
  sealed head. For an emergency stop of an active key, use `Suspend`, signed
  by the recovery quorum.
- **Mobile.** No Chio key is held in a phone's secure hardware. The host
  application supplies a software seed.

## 5. Releases

Verify a release with `verify-release.sh` and OpenSSL 3.5 or later. It checks
the builder's ML-DSA-87 signature, the SLH-DSA release seal and the manifest
sequence number. Registry signatures and provenance are not load-bearing. See
[install/VERIFY.md](../install/VERIFY.md).
