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
- **Trust service listeners.** `chio trust serve --listen` (the control
  listener) and the internal listener use the Chio profile, so only Chio's
  own Rust processes reach them. Add `--web-listen`, with its own
  public-profile certificate, if browsers, wallets, third parties or SDK
  receipt-query clients must reach the service. Without it there is no such
  surface.
  - The web listener carries the dashboard, the routes that take no Chio
    credential, and the bearer-authenticated read routes. No operator write,
    admin, kernel-host or metrics route is served there.
  - SCIM provisioning (create and delete user) is an operator write, so it
    stays on the control listener. An external identity provider cannot
    reach it after the cutover.
  - Followers forward requests to the leader's control listener, so every
    forwardable route is served on the control listener as well as on the
    web listener.
  `TODO(pq-code)`: specified in card a7i, not built.
- **Kubernetes admission webhook.** TLS 1.3 only. It refuses to start
  without a certificate. `TODO(pq-code)`: specified in card a8v, not built.

## 3. Tokens and capabilities over HTTP

- **Capability presentation.** A client sends a capability token once, in a
  request body, to `POST /v1/capabilities/present`. The body is an envelope
  with two members, `{"capability": <token object>, "caller_proof": "<proof>"}`.
  The envelope is capped
  at 128 KiB and the token at 64 KiB. It receives a random
  32-byte handle, written `caph1.` followed by 64 lowercase hex characters,
  and sends that handle in `X-Chio-Capability` afterwards. The handle works
  only for the verified source that presented it: the mTLS peer certificate,
  or a proof of possession under the capability's subject key, which is then
  required on every request. A bearer token, API key, cookie or plain session
  does not count. A deployment with neither mutual TLS nor proof of
  possession cannot present a capability, so every unsafe request is denied.
  There is no loopback or development exemption.
  A handle lives at most 900 seconds. It lasts until the token expires or
  until the configured lifetime ends, whichever is sooner. The lifetime
  defaults to 900 seconds. You may lower it to as little as 30 seconds, but
  you may not raise it. In `chio api protect` set `capability_handle_ttl_secs`
  or `CHIO_CAPABILITY_HANDLE_TTL_SECS`. A value outside 30 to 900 stops the
  sidecar at startup. Tokens never travel in headers, and the `chio_capability` query
  parameter is gone.
  Update reverse proxies and gateways that inspected or forwarded the old
  header contents.
- **DPoP and subject proofs** never travel in a header. A client sends a
  per-request proof to `POST /v1/proofs/present`, in the body
  `{"caller_proof": "<base64url of the canonical proof>"}`. It gets `201`
  with `{"proof_handle", "expires_at"}`. The proof handle is `prfh1.`
  followed by 64 lowercase hex characters. It is single use, lives at most
  60 seconds, and is bound to the method, path, query and body digest. The
  next request carries it in the `x-chio-proof-handle` header. In sidecar
  mode the routes are `/chio/proofs/present` and `/chio/proofs/authority`,
  and the proof is in the envelope body.
  - A proof is accepted only for a capability that the same subject key has
    already presented to that process.
  - `GET /v1/proofs/authority` is unauthenticated. A client compares its
    value with its own configured value and refuses on any difference.
  - Configure the replay authority for each client in a file. Pass it with
    `--replay-authority-file` or `CHIO_DPOP_REPLAY_AUTHORITY_FILE`. It has
    no default, and the client commands never fetch it.
  - Run the sidecar as exactly one replica for the alpha. Handles are held
    per process. `chio api protect` refuses to start with more than one
    declared replica until a PostgreSQL handle store exists. Declaring fewer
    replicas than are actually running allows proof replay, so never run
    more copies than you declare. `TODO(pq-code)`: card a8n specifies the
    replica check. It is specified and not built.
  - Scripts use two commands. `HANDLE=$(chio capability present ...)` runs
    once. `PROOF=$(chio capability prove ...)` runs directly before each
    request. The request sends `X-Chio-Capability: $HANDLE` and
    `x-chio-proof-handle: $PROOF`. The group is `capability` because
    `chio proof` already names bundle verification.
  - `TODO(pq-code)`: cards a8a-6 and a8i-2 specify these routes and
    commands. They are specified and not yet shipped.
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
- **Passport revocation feed.** Feed pages stay unsigned. A partner mirror
  verifies the signed root (`chio.trust.passport-revocation-root.v1`),
  replays the leaves, and refuses unless the rebuilt tree equals the signed
  root. Before the cutover the trust service's public authority key signs
  the root. After it, a dedicated key in the Revocation role signs it. So
  partners pin a new key, and the feed names its signer by `KeyId`, not by
  the hex public key. `TODO(pq-code)`: specified, not built (cutover item).
- **Key-log time anchors.** `chio.key-log.artifact-time-anchor.v1` is
  signed by a dedicated key that the key-log policy pins. After the cutover
  that key holds the KeyLogTimeAnchor role. Neither a key-log operator key
  nor the routed signing key can sign an anchor.
- **Mobile.** No Chio key is held in a phone's secure hardware. The host
  application supplies a software seed.

## 5. Contracts

This section covers the escrow, bond vault and anchor contracts. The
normative text is section 14 of the spec. `TODO(pq-code)`: specified, not
built. Cards c1, c2, c3, c4 and c7 build it.

- **Release keys.** Each escrow and each bond gets its own LM-OTS release
  key. The key signs one release or one settlement, and nothing else.
- **The signed offer.** The operator binds each release key with an
  ML-DSA-87-signed offer. The terms commit to the offer as
  `releaseKeyOfferDigest`, and name the operator's key as `operatorKeyId`.
  The chain does not check the offer.
  - A depositor verifies the offer before funding. It pins the operator
    `KeyId` from its own configuration.
  - A beneficiary verifies the offer before performing. It pins the
    `operatorKeyId` it reads from the terms on chain, and checks that the
    on-chain terms equal the offered terms.
- **No operator check on chain.** Creating an escrow or locking a bond does
  not consult any registry. The depositor's offer check is the only operator
  check. A depositor that skips it has no other protection.
- **The release secret store.** The operator keeps one store per master
  secret. It records each issued key and the one message each key signs. It
  refuses a database file restored from an earlier copy. A whole-volume
  snapshot restore is not detected, and after any restore every issued and
  unsigned key is abandoned. Those escrows and bonds then return their funds
  after their deadlines. Never restore the store to sign again.
  `TODO(pq-code)`: the command that abandons unsigned keys, card c1.
- **Pause.** Pause blocks creation only. Release, settlement and every
  payment call keep working while the contract is paused.
- **Bonds settle once.** A bond has one settlement. That settlement carries
  the whole slash distribution, for up to 16 beneficiaries. A bond can no
  longer be impaired several times before release.
- **Payees claim.** Settling moves no tokens. It records what each payee is
  owed. Each payee then collects by a separate claim call. Anyone may send
  the call, and it pays only the recorded payee. A payee that cannot receive
  tokens today does not block anyone else, and can claim later. The
  depositor or principal collects the remainder by its own call. Update
  monitoring and reconciliation that expected settlement to move tokens.
- **Signed messages.** Every on-chain message is a Keccak digest with a type
  hash, the chain id and the contract address. `ecrecover`, EIP-712 release
  signing and `permit` are deleted. Approve the token before creating an
  escrow; there is no permit path. The Solana settlement path is deleted.
  The `chio-anchor` Solana memo lane stays (boundary register row 2).
- **Registries.** The identity registry is deleted and not replaced. Remove
  its address and any operator registration step from deployment
  configuration. The root registry is replaced by `ChioAnchorRegistry`.
  Anyone may anchor a checkpoint root there, and a repeat anchor keeps the
  first time. There are no delegate publishers and no on-chain sequence
  check. An anchor proves only when a root was first seen. A verifier also
  needs the ML-DSA-87-signed checkpoint for that root.
- **New deployment.** The contracts change their interfaces. Deploy the new
  contract set.

## 6. Releases

Verify a release with `verify-release.sh` and OpenSSL 3.5 or later. It checks
the builder's ML-DSA-87 signature, the SLH-DSA release seal and the manifest
sequence number. Registry signatures and provenance are not load-bearing. See
[install/VERIFY.md](../install/VERIFY.md).
