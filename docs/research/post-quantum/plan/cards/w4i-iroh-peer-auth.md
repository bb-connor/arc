# W4i. Retire the iroh transport

## Lead ruling: DELETE iroh whole (2026-12-12). This card is now an S-sized deletion card.

The only production mount of the iroh crate was the pheromone lane (`dispatch/pheromone/iroh_mount.rs:16-31`), and Q-A deletes pheromone transit. The revocation and bilateral lanes are library-only, so D1 applies. **The archived material below is kept as a design note for restoring iroh later. It is not work for this card.**

**Scope of the deletion card (S, owner WS3, wave 4; it changes the lock, so it rides a merge train):**
- Delete the iroh crate and every lane, example and test of it: gossip, blobs, revocation, bilateral, and the two endorsements with their schema files.
- Remove `iroh`, `iroh-gossip` and `iroh-blobs` (with their `tls-ring` features) from every manifest and from `Cargo.lock`. Drop the now-unused `bytes` and `n0-future` if nothing else uses them.
- Remove `iroh_mount.rs` together with the pheromone transit deletion (whichever lands first deletes it). Remove the ids `chio.iroh.transport-endorsement.v1`, the iroh revocation-signer endorsement and `chio.federation.transport.peer-auth.v1` from `IDS_DELETED_PENDING_REMOVAL`, along with the code.
- **Gate:** `ci-gates/pq-bans.toml` and `deny.toml` ban `iroh`, `iroh-gossip`, `iroh-blobs` and `iroh-relay`. The test `no_iroh_package_in_the_lock` parses `Cargo.lock`.
- **Docs:** boundary register row 11 is deleted (MASTER-PLAN §7), and §1 and CHIO-PQ-1 §16 name two classical keys. Security-properties rows 24 to 26 close as "no iroh lane exists", pinned by the gate test.
- **The PR body** lists every removed command, route, example and crate.
- The cut is in OWNER-QUESTIONS item 19.
### Register row 18 | QUIC after Iroh

**No active Quinn dependency appeared in 12 default-feature selections** on temporary combined tree `64189963a98da98e8054e1b79717a4465ae20773`. The root lock still lists `quinn 0.11.9` through two reqwest versions. Both architectures (`aarch64` and `x86_64`) were checked for each Linux ABI below.

| Workspace | Package selection | Linux ABI | Selections |
|---|---|---|---:|
| CLI Docker template | `chio-cli` | musl | 2 |
| Repository root | `chio-cli` | musl and GNU | 4 |
| Repository root | `chio-proof-room` | musl | 2 |
| Repository root | `chio-tee` | musl | 2 |
| Repository root | `chio-finding-market-server` and `chio-finding-market-migrator` together | GNU | 2 |

W4C checked all 36 saved locked, offline Cargo tree receipts. Every inverse query for `quinn@0.11.9` exited 0 with empty stdout. Each inverse `serde@1.0.228` control reached every selected package. Forward normal and build trees contained no Quinn, h3 or Iroh packages and no reqwest HTTP/3 feature. The earlier four musl selections at `6e50d02eab` used `reqwest@0.13.2` controls and are separate evidence.

**Keep row 18 open** for the final deployment graph and untested workspaces, targets and feature sets. Proof Room used the root manifest only. The market pair ran together. Require matching deployment evidence and steward review of any active consumer before closing the row.

### Integration evidence required

The parent `cd7a9815a1` still resolves 12 banned names in each of the root and CLI Docker locks. Local child `66d54d13a3` removes the same 127 packages and 744 resolved edges from both. No packages or edges were added and surviving checksums match. Proof Room remains unchanged. W4C found zero banned names in all three child locks. Require the integrated `cargo test --locked -p xtask --test no_iroh_package_in_the_lock` and verify both ban policies. The child has the four bans in `deny.toml` but lacks `ci-gates/pq-bans.toml`. Coordinate W1x on shared paths.

The child drops only obsolete Vet exemptions for `num_threads 0.1.7` and `postcard-derive 0.2.2`. Lead recorded frozen Vet success. The saved advisory check still failed with 57 findings. All 23 Hickory findings dropped with Iroh, so keep the main-only Hickory update out of this graph. The removed Curve25519 release candidate shared an advisory with retained `curve25519-dalek 4.1.3`.

**Duplicate inventory corrected locally.** Child `6e50d02eab` changes only `scripts/cargo-deny-duplicate-baseline.txt`. W4C reconstructed all 119 rows byte for byte. Of 138 original names, 19 now have one locked version and four rows shrink (`base16ct`, `der`, `pkcs8`, `spki`). The saved bans check passed with three skip warnings for `toml_edit` and `syn`. Advisory failures remain separate.

**Rehearsal only.** Both recorded combinations of W4i, W1x, A8AJ and A8AE-1 yield tree `64189963a98da98e8054e1b79717a4465ae20773`. W4C resolved every dependency in all six locks. Their package identities and edges match the pruned graph plus the additions from `6bff09ab55` against main. No Iroh package returned. The corrected duplicate inventory still applies. Keep any Smithy update separate and require fresh integrated tests and security digest review.

The deletion parent lacks the B3 support file `tests/support/pending_body_freeze.rs` in chio-core-types. On integration remove the peer-auth id from both pending lists and the catalog in one change. Require the W7 SDK negative controls and complete registry parity. Never fabricate a peer-auth body to satisfy generation.

## Archived design, superseded in full

### W4i: iroh peer identity is `PeerAuthV1` on every lane; the Ed25519 endpoint key carries no security weight

Master plan section 6, wave 4, the iroh row; section 2a D2 (a) to (e); section 5.3 (iroh); register row 11. Security-properties rows 24, 25 and 26 (`security-properties-tests.md`, new card N3). Size L: about 2,400 lines deleted (the gossip fan-out lane, its tests and example, the two endorsements), about 1,800 lines added or rewritten (`peer_auth.rs`, `endpoint.rs`, the directory, three lane handlers, catch-up, tests), an estimate. Owner WS3, one worker. WS4 reviews the `chio-tls` function.

Evidence tags: **[V]** read by the card author with `git show origin/main:<path>` on arc `origin/main` at `2949907fc5`, or on the w1b stack commit `65d064a493` where named; **[W]** read on docs.rs on 2026-12-12 (iroh 1.7.0, iroh-blobs 0.105.0); **[A0]** `a0-results.md` row 13; **[U]** not verified (section 9). `IR` = `crates/trust/chio-federation-transport-iroh`. `MNT` = `crates/products/chio-cli/src/cli/chio/dispatch/pheromone/iroh_mount.rs`.

## 1. Goal

On this branch no iroh connection carries application data until both ends have run `PeerAuthV1`: each side signs, with its ML-DSA-87 `TransportAuth` key, a wrapper-v2 body bound to the TLS exporter of this connection, both kernel ids, both endpoint ids, the ALPN, its direction and the directory it used. The verifier resolves the signing key by `KeyId` from its own current issuer-signed directory, never from the message. The Ed25519 endpoint id is only an address. It selects whom to dial and gives a cheap filter, and it grants nothing. Every lane is reached only through one gated router whose ALPN set is a closed enum, so a lane cannot be mounted without `PeerAuthV1`. The iroh-gossip fan-out lane is dropped because it cannot be gated. The iroh-blobs catch-up lane is served and fetched only over a connection that has passed `PeerAuthV1`. iroh is 1.7 on `tls-aws-lc-rs` with a `MLKEM1024`-only provider from `chio-tls`.

## 2. Branch

`pq/w4i`, from `project/pq-cutover` at the wave-4 frontier, after w1a, w1b, the body freeze and a7a (`chio-tls` on main and merged into the cutover branch) are in. Merges back into `project/pq-cutover`.

## 3. Files and crates

### 3.0 Findings on main: works, but not correct by construction

Each is fixed by the design in 3.1 to 3.3 and has a named negative test in section 7.

| # | Where [V] | What merely works |
|---|---|---|
| F1 | `IR/src/admission.rs:140-145`, `:111-137` | Admission is `directory.authorize(conn.remote_id())`: the Ed25519 `EndpointId` alone. The crate doc says so (`IR/src/lib.rs:5-7`: "iroh authenticates the peer key ... Chio authorizes above it"). Under register row 11 this key has no security weight, so on main every lane admits on a classical key alone. |
| F2 | `IR/src/lanes/pheromone.rs:445`; `IR/src/lanes/revocation.rs:799-803`; `IR/src/lanes/bilateral.rs:785, 809` | Each lane names its sender by re-resolving `conn.remote_id()` through the directory. The bilateral co-sign decision (`cosign(&remote, ..)`, `bilateral.rs:662-719`) is keyed on the Ed25519 id. |
| F3 | `IR/src/lanes/bilateral.rs:783-791`; `IR/src/lanes/pheromone.rs:820-829`; `IR/src/catchup.rs:216-219, 274-279`; `IR/src/lanes/fanout.rs:798-803` | Gating depends on the caller having built the `Endpoint` with `.hooks(gate)`. The mount functions say "must already be installed". The bilateral handler does no check of its own ("the gate hook has already run", `bilateral.rs:784`). Nothing in the types proves that the hook is installed. A `Router` mounted on a bare endpoint serves every lane ungated. |
| F4 | `IR/src/lanes/fanout.rs:70-100` | The gossip lane admits any connection that the endpoint gate admits. Its doc states that iroh-gossip 0.101 "admits inbound joins UNCONDITIONALLY" and has no admission hook. Gossip also dials peers itself, so Chio cannot run a handshake on the dialing side. |
| F5 | `IR/src/catchup.rs:209-213` (doc `:24-26, 225-226`); `IR/src/lanes/revocation.rs:405-410` | `BlobCatchupClient` and `RevocationHandler` hold an `Arc<VerifiedDirectory>` snapshot. The doc claims the client "tracks a bundle rotation because it holds the live directory". A snapshot does not see `DirectoryGate::swap` (`admission.rs:63-65`). A peer evicted by a reload stays resolvable in these two handlers. |
| F6 | `IR/src/identity.rs:42-49, 95-123, 125-181` | The passport-over-transport endorsement (`chio.iroh.transport-endorsement.v1`) binds a kernel to its Ed25519 endpoint id, and the oracle endorsement binds an oracle key. Both are signed only in `IR/examples/*` and in test modules [V `git grep`; role-table-ruled Q-D and row 111]. The binding that matters, kernel to an ML-DSA transport key, does not exist. |
| F7 | `IR/src/lanes/revocation.rs:538-550`; `IR/src/catchup.rs:359` | The signer-to-origin pin compares the signer's bound endpoint with the Ed25519 sender. It is described as structural security. Under register row 11 it is a routing hint only. |
| F8 | `IR/Cargo.toml:21`; `crates/products/chio-cli/Cargo.toml:46`; `crates/tooling/chio-conformance/Cargo.toml:228` | iroh 1.0 with `tls-ring`: the default groups, `ring` in the lock, and no `MLKEM1024` (A0 row 13: the default provider never offers it). |
| F9 | `IR/src/lanes/limits.rs:111-116`, `MNT:1102, 1250` | `max_concurrent_bidi_streams = 1` is "exact" only because no lane opens a second stream. This card adds the `PeerAuthV1` stream and sets the value to 2. |

### 3.1 The protocol

**Exporter.** After the TLS 1.3 handshake has completed, each side computes

```
cb = Connection::export_keying_material(out: 32 bytes,
        label   = b"EXPORTER-chio-federation-peer-auth-v1",
        context = ALPN bytes of this connection)
```

`export_keying_material` exists on the handshake-completed `Connection` [W]. It does not exist on the 0-RTT state types (`Connection<IncomingZeroRtt>`, `Connection<OutgoingZeroRtt>`) [W], so a 0-RTT connection cannot produce a binding. `cb` is held in `Zeroizing<[u8; 32]>`. A0 row 13 confirmed that both sides compute equal exporter values with the restricted provider.

**Body** (canonical JSON, `deny_unknown_fields`, camelCase). It is signed as wrapper v2 under `chio.federation.transport.peer-auth.v1` (registered with role `TransportAuth` on the w1b stack: `65d064a493:crates/core/chio-core-types/src/signed_artifact/roles.rs:276` and `schema_specs/pq_cutover.rs:14` [V]; registry dump line 145):

| Field | Type | Meaning |
|---|---|---|
| `direction` | `"dialer"` or `"acceptor"` | The signer's own side. A direction label, so a message cannot be reflected. |
| `kernelId` | string | The signer's kernel id. |
| `peerKernelId` | string | The kernel the signer believes it is talking to. |
| `authKey` | `KeyId` (64 hex) | The signer's `transport_auth_key`. |
| `alpn` | string (ASCII) | The negotiated ALPN. |
| `channelBinding` | 64 hex | `cb` as the signer computed it. |
| `directoryDigest` | 64 hex | SHA-256 of the directory body the signer used (master plan section 3: pins are SHA-256). |
| `endpointId`, `peerEndpointId` | z32 or hex as `EndpointId` prints | Both Ed25519 addresses. Checked for consistency only; they grant nothing. |

**Wire.** One frame each way on the first bidirectional stream of the connection: a 4-byte big-endian length, then `{"body": {..}, "signature": "sig1...."}`. The length cap `PEER_AUTH_MAX_FRAME = 16 KiB` is checked before any allocation. The ML-DSA-87 signature is 6,175 text characters; the body is under 1 KiB.

**Order.** The dialer opens the stream, writes its frame and finishes its send half. The acceptor reads and verifies, then writes its own frame and finishes. The dialer reads and verifies. Both sides then drop the stream. No lane code sees the `Connection` on either side until its own verification has returned `AuthenticatedPeer`. The acceptor's lane handler reads only streams that the dialer opens after the dialer has verified the acceptor.

**Replay protection.** No extra nonce. `cb` is a function of this connection's handshake transcript and its `MLKEM1024` shared secret, so it is fresh for each connection and differs for each ALPN (the context). A captured message fails `channelBinding` on any other connection or ALPN. A nonce would add nothing that `cb` does not already give.

**Verification** (every step refuses, in this order, cheapest first; `PeerAuthError` is a closed enum):

1. Frame length within the cap; JSON decodes with no unknown fields; `Signature::from_text` succeeds.
2. `direction` is the opposite of this side (`Connection::side()` [W]). Otherwise `RoleMismatch`.
3. `alpn` equals `conn.alpn()`. Otherwise `AlpnMismatch`.
4. `channelBinding` equals this side's `cb`, compared in constant time. Otherwise `ChannelBindingMismatch`.
5. `peerKernelId` equals this side's own kernel id, and `kernelId` is not this side's own id. Otherwise `PeerKernelMismatch` or `SelfConnection`. On the dialing side, `kernelId` must also equal the kernel the dialer meant to reach. Otherwise `UnexpectedPeer`.
6. `directoryDigest` equals the digest of this side's current directory, or the digest of the directory it replaced if that swap happened less than `DIRECTORY_GRACE = 300 s` ago. Otherwise `StaleDirectory`. This answers review-crypto m7 (b).
7. The current directory has a non-removed entry for `kernelId`, and that entry's `transport_auth_key` equals `authKey`. Otherwise `UnknownPeer` or `AuthKeyMismatch`. The key is always resolved from the current directory, never from the one the digest names, so a removed or rotated key fails at once whatever digest the peer cites.
8. `ensure_schema_role(PEER_AUTH_SCHEMA, AuthorityRole::TransportAuth)`, then `key = directory.resolve(AuthorityRole::TransportAuth, &authKey)` through `RoleKeyResolver` (w1b 3.1), then `verify_wrapped(&key, PEER_AUTH_SCHEMA, &body', &signature)`. Here `body'` is the received body with `channelBinding` replaced by this side's own `cb`. Even if step 4 were removed, a relayed message would still fail here. Otherwise `BadSignature`.
9. `endpointId` equals `conn.remote_id()`, and `peerEndpointId` equals this endpoint's id. Otherwise `EndpointMismatch`. This is a consistency check only.

The message carries no public key. A key that is not in the verifier's directory cannot verify.

**Deadline.** One `PEER_AUTH_DEADLINE = 5 s` covers the whole exchange on each side: opening or accepting the stream, both frames and verification. A caller can configure it lower, never higher. On a timeout, a refusal or any I/O error, the connection is closed with `PEER_AUTH_FAILED_ERROR_CODE = 401` and the fixed reason `b"peer auth failed"`. The reason does not say which step failed. The reason is logged locally under `TARGET_ADMISSION` with the endpoint short id.

**Signer.** `PeerAuthSigner::new(signer: RoleSigner, directory: &DirectoryGate, own_kernel: &str) -> Result<Self>`. It refuses unless `signer.role() == AuthorityRole::TransportAuth` and the signer's `KeyId` equals the own entry's `transport_auth_key` in the current directory. Signing goes through `RoleSigner`, which refuses every other schema (w1b 3.1), and the inner `Keypair` signs hedged (w1a 3.1). The `FederationIdentity` key, the passport key and the oracle key never sign this message: the directory refuses an entry that reuses one key in two places (3.3).

### 3.2 Public API after this card (`chio_federation_transport_iroh`)

```rust
// endpoint.rs (new): the only place in the workspace that builds an iroh Endpoint or Router.
/// Closed set of lane ALPNs. Adding a lane means adding a variant here; there is no other way to mount one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneAlpn { RevocationRoot, BilateralCosign, RevocationCatchupBlobs, PheromoneBatch }
impl LaneAlpn {
    pub const ALL: &'static [LaneAlpn];     // every variant; an exhaustive-match test keeps it complete
    pub const fn bytes(self) -> &'static [u8];
}
// "chio/federation/revocation-root/2", "chio/federation/bilateral-dsse-cosign/2",
// "chio/federation/revocation-catchup-blobs/2", "chio/federation/pheromone-batch/2"

pub struct ChioIrohEndpoint { /* iroh::Endpoint (private), DirectoryGate, PeerAuthSigner, own kernel id */ }
impl ChioIrohEndpoint {
    /// Injects chio_tls::iroh_quic_provider(), RelayMode::Disabled or a custom relay list (never n0),
    /// no DNS or DoH discovery, the transport config, and .hooks(gate). No other constructor exists.
    pub async fn bind(config: IrohEndpointConfig, gate: DirectoryGate, signer: PeerAuthSigner) -> Result<Self, EndpointError>;
    /// Dials the kernel's address from the directory, runs PeerAuthV1, and refuses unless the
    /// acceptor proves it is `kernel_id`.
    pub async fn dial(&self, kernel_id: &str, lane: LaneAlpn) -> Result<(Connection, AuthenticatedPeer), PeerAuthError>;
    pub fn router(self) -> ChioRouterBuilder;
}

pub trait ChioLane: Send + Sync + 'static {
    const ALPN: LaneAlpn;
    fn serve(&self, conn: Connection, peer: AuthenticatedPeer) -> impl Future<Output = Result<(), AcceptError>> + Send;
}
pub struct ChioRouterBuilder { .. }
impl ChioRouterBuilder {
    /// Wraps `lane` in PeerAuthGated<L>; ProtocolHandler::accept runs PeerAuthV1 first.
    /// Mounting one LaneAlpn twice is an error.
    pub fn lane<L: ChioLane>(self, lane: L) -> Result<Self, EndpointError>;
    pub fn spawn(self) -> ChioRouter;
}

// peer_auth.rs (new)
pub const PEER_AUTH_SCHEMA: &str = "chio.federation.transport.peer-auth.v1";
pub const PEER_AUTH_EXPORTER_LABEL: &[u8] = b"EXPORTER-chio-federation-peer-auth-v1";
pub const PEER_AUTH_DEADLINE: Duration = Duration::from_secs(5);
pub const PEER_AUTH_MAX_FRAME: usize = 16 * 1024;
pub const DIRECTORY_GRACE: Duration = Duration::from_secs(300);
pub const PEER_AUTH_FAILED_ERROR_CODE: u32 = 401;

/// Built only by a successful PeerAuthV1 verification. No public constructor, no Clone,
/// no Deserialize; holds no signature bytes.
pub struct AuthenticatedPeer { kernel_id: String, auth_key: KeyId, endpoint_id: EndpointId, alpn: LaneAlpn }
impl AuthenticatedPeer { pub fn kernel_id(&self) -> &str; pub fn auth_key(&self) -> &KeyId; pub fn alpn(&self) -> LaneAlpn; }

pub struct PeerAuthSigner { .. }
/// Closed: no #[non_exhaustive].
pub enum PeerAuthError { Frame, Decode, RoleMismatch, AlpnMismatch,
    ChannelBindingMismatch, PeerKernelMismatch, SelfConnection, UnexpectedPeer, StaleDirectory,
    UnknownPeer, AuthKeyMismatch, BadSignature, EndpointMismatch, Timeout, Transport(String) }
```

The exchange functions are `pub(crate) async fn run_dialer(conn: &Connection, ..)` and `run_acceptor(conn: &Connection, ..)`. They take the handshake-completed `Connection` type, so a 0-RTT connection type cannot reach them [W]. `PeerAuthGated<L>` does not override `ProtocolHandler::on_accepting`, so iroh's default awaits the full handshake [U, section 9].

**Gossip.** The fan-out lane is deleted (D2 (e): "A lane that cannot be gated is dropped"). iroh-gossip dials peers from inside its own actor and admits joins without any hook (F4). Chio therefore cannot run `PeerAuthV1` on the dialing side, and cannot refuse a join before it takes effect. The lane also carries only pheromone deposits, and the lead has ruled pheromone transit out (role-table-ruled, Q-A). `iroh-gossip`, `bytes` and `n0-future` leave `IR/Cargo.toml`: on main they are used only in `lanes/fanout*` [V `git grep`].

**Blobs.** Catch-up is served as `ChioLane` `RevocationCatchupBlobs`. Its `serve` hands the authenticated `Connection` to the inner `BlobsProtocol` accept. The follower calls `dial(authority_kernel, LaneAlpn::RevocationCatchupBlobs)` and then `store.remote().execute_get_many(conn, request)`, which takes a caller-supplied `Connection` [W]. `iroh_blobs::ALPN` is never mounted, and the `Downloader` (which dials by itself) is not used. If the inner `BlobsProtocol` refuses a connection whose ALPN is not `iroh_blobs::ALPN` [U], take the fallback in section 9: the signed roots go inline in lane b's catch-up response, which `REVOCATION_CATCHUP_MAX_EPOCHS` already bounds, and iroh-blobs leaves the crate.

**Relay.** A relayed connection carries the same end-to-end QUIC and TLS session as a direct one. The relay forwards packets and holds no session key, so `PeerAuthV1` runs unchanged and nothing in the crate looks at the path type. A relay operator has no `transport_auth_key` in any directory, so it cannot complete `PeerAuthV1` as any kernel. A relay that also forges Ed25519 endpoint keys can terminate both legs as a man in the middle. It then sees two different exporters, and each forwarded message fails step 4 (and step 8) on the far side. Relays stay disabled or self-hosted only (D2 (c), `MNT:208-224` [V]). The injected provider also governs relay HTTPS [A0], so a self-hosted relay must negotiate `MLKEM1024`.

### 3.3 Files

**`crates/security/chio-tls`** (a7a's crate; a7a section 4 leaves the iroh function to wave 4)

| Path | Change |
|---|---|
| `src/iroh.rs` (new), `src/lib.rs` | `pub fn iroh_quic_provider() -> Result<Arc<CryptoProvider>, TlsError>`, cached like `Profile::provider`. `kx_groups = vec![kx_group::MLKEM1024]`. `cipher_suites = [TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256]`, because RFC 9001 requires AES-128-GCM for QUIC Initial packets (D2 (b), register row 18). Signature verification algorithms: the ML-DSA-87 entry only. iroh verifies its Ed25519 raw key through its own dalek path [A0]. Doc comment: QUIC only; never used for a `rustls` TCP config. |

**`IR`**

| Path | Change |
|---|---|
| `Cargo.toml` | `iroh = { version = "1.7", default-features = false, features = ["tls-aws-lc-rs"] }`; `iroh-blobs = "0.105"`; remove `iroh-gossip`, `bytes`, `n0-future`; add `chio-tls`, `zeroize` (workspace). Rewrite the comment at lines 18-21. |
| `src/endpoint.rs` (new) | 3.2. `bind` sets `max_concurrent_bidi_streams` from `RECOMMENDED_MAX_BIDI_STREAMS`, the idle timeout, the receive window, and the provider. It builds the iroh `Router` with one `PeerAuthGated<L>` for each mounted lane. |
| `src/peer_auth.rs` (new) | 3.1 and 3.2. The body and frame types with `deny_unknown_fields`, the exporter, `run_dialer`, `run_acceptor`, the verification steps, `PeerAuthSigner`, `AuthenticatedPeer`. Constant-time compare through `aws_lc_rs::constant_time::verify_slices_are_equal` [U name] or the workspace's existing constant-time helper. |
| `src/admission.rs` | `DirectoryGate` stays as the `after_handshake` filter on unknown endpoint ids (F1). Its doc says it grants nothing. Delete `resolve` (lines 94-102): no lane derives a kernel from an endpoint id. Add `previous_digest_within_grace(now) -> Option<[u8; 32]>`: `swap` records the replaced digest and the swap time. |
| `src/identity.rs` | `TransportDirectoryEntry` becomes `{ kernel_id, transport_endpoint_id, transport_auth_key: KeyId, passport_key: KeyId, revocation_signers: Vec<{ signer_id, oracle_key: KeyId }>, removed }`. Delete `passport_endorsement`, `oracle_endorsement`, `TRANSPORT_ENDORSEMENT_SCHEMA`, `REVOCATION_SIGNER_ENDORSEMENT_SCHEMA`, and their body builders and signing helpers (lines 42-123). The bundle gains an unsigned `keys` side table, decoded through `KeySet::from_untrusted_entries`. `verify_bundle` refuses: an entry `KeyId` absent from `keys`; one `KeyId` used twice across all entries and fields (a key has one role); and a `transport_auth_key` equal to the entry's `passport_key`. The issuer signature is verified with `ensure_schema_role(TRANSPORT_DIRECTORY_BUNDLE_SCHEMA, DirectoryIssuer)` (w1b row). `VerifiedDirectory` implements `RoleKeyResolver`: `TransportAuth` resolves only a non-removed entry's `transport_auth_key`, and every other role returns `None` here. `directory_digest()` returns the existing body SHA-256 as `[u8; 32]`. The `NonEd25519OracleKey` path and `Ed25519RootVerifier` move with the oracle signer card (section 5). |
| `src/lanes/pheromone.rs`, `src/lanes/revocation.rs`, `src/lanes/bilateral.rs` | Each handler implements `ChioLane` and takes `&AuthenticatedPeer`. Delete every `conn.remote_id()` sender lookup: `pheromone.rs:445`, `revocation.rs:799-803`, `bilateral.rs:785, 809`. The sender is `peer.kernel_id()`. The per-peer limiter admission (`bilateral.rs:832` and its siblings) moves into `PeerAuthGated::accept` in `endpoint.rs`, before the exchange, keyed by the Ed25519 id and documented as a denial-of-service bucket only. ALPN constants move to `LaneAlpn` with `/2`. Handlers take `DirectoryGate` (live, F5). Each request takes one `directory()` snapshot and uses it to the end of that request. The pins at `revocation.rs:545-550` and `catchup.rs:359` compare `binding.kernel_id` with `peer.kernel_id()`, not endpoints (F7). Dial-side helpers (`pheromone.rs:866-912`, `revocation.rs:1054`, `bilateral.rs:483-503`) call `ChioIrohEndpoint::dial`. |
| `src/lanes/fanout.rs`, `src/lanes/fanout/tests.rs`, `examples/fanout_gossip.rs` | Delete. |
| `src/catchup.rs` | 3.2 Blobs. `BlobCatchupClient` holds `DirectoryGate` and `Arc<ChioIrohEndpoint>`. `blobs_protocol()` is replaced by a `ChioLane` impl. Fetch uses `dial` and then `execute_get_many(conn, ..)`. Rewrite the doc block at lines 31-39. |
| `src/lanes.rs`, `src/lib.rs`, `src/metrics.rs` | Docs. Remove `LANE_FANOUT` and the gossip-lag outcome (`metrics.rs:55, 70-72`). Peer-auth outcomes use the existing admission counter with outcomes `peer_auth_accept` and `peer_auth_reject`, if the registry in `chio-metrics-spec` already allows an outcome label; otherwise log only [U]. |
| `src/lanes/limits.rs` | `RECOMMENDED_MAX_BIDI_STREAMS = 2`: one `PeerAuthV1` stream and one lane stream. Rewrite the doc at lines 111-115. |
| `ARCHITECTURE.md`, `README.md`, `examples/README.md`, `examples/{admission_gate,bilateral_cosign,pheromone_exchange,revocation_catchup}.rs` | Use `ChioIrohEndpoint`; drop the endorsements; state register row 11. |

**Outside `IR`**

| Path | Change |
|---|---|
| `crates/products/chio-cli/Cargo.toml:46`, `MNT` | iroh 1.7 with `tls-aws-lc-rs`. `MNT:1115-1132, 1273-1286` build through `ChioIrohEndpoint::bind`. A new required flag `--iroh-transport-auth-key <seed file>` (0600, refuse otherwise) supplies the ML-DSA-87 seed. The startup refuses if its `KeyId` is not the own entry's `transport_auth_key`. If the pheromone cut lands first, `MNT` is deleted with it and this row does not apply (section 9, B-1). |
| `crates/tooling/chio-conformance/Cargo.toml:228`, `tests/metrics_registry_consumed.rs` | iroh 1.7 features. Delete the fan-out series check (`:1036-1038`). Replace endorsement fixtures with `transport_auth_key` entries. |
| `spec/schemas/chio-wire/v1/iroh/transport-endorsement.schema.json`, `.../revocation-signer-endorsement.schema.json` | Delete. |
| `crates/core/chio-core-types/src/signed_artifact/roles.rs` (w1b stack line 279), `schema_specs/ecosystem_artifacts.rs:403-407` | Remove the two endorsement ids. This is step 2 of the deletion process in `role-table-ruled.md` (the owning wave removes the code and the pending-removal entry). |
| Body freeze input | WS3 supplies the `PeerAuthV1` body of 3.1 as the schema file for `chio.federation.transport.peer-auth.v1`. If the freeze has already fixed a body, this card follows it and reports any difference to the steward. |
| `docs/adr/ADR-0014-iroh-federation-transport.md` | An amendment section: Option B's passport endorsement is replaced by `PeerAuthV1`; the endpoint id is an address only. The text at `:280-282` ("asserted, not validated") is closed. |

## 4. Plan corrections that apply

- Master plan 2a D2 (a) to (e): the injected provider on every endpoint; QUIC suites AES-256-GCM then AES-128-GCM; no n0 relays and no DoH; identity is ML-DSA-87 over the exporter; `PeerAuthV1` gates every lane or the lane is dropped.
- Master plan 5.3 (iroh): no 0-RTT and no application data before `PeerAuthV1`; `directoryDigest` is current or inside a stated bound (here 300 s, with the key always resolved from the current directory).
- Section 12, ws3 row: no hybrid fallback on iroh; digests are SHA-256 (so `directoryDigest` is SHA-256, not the SHA-512 of ws3 5.3).
- Register row 11: Ed25519 key held, no security reliance. Row 18: AES-128-GCM for QUIC Initial.
- Role table: `TransportAuth` signs `chio.federation.transport.peer-auth.v1` (w1b 3.4). `chio.iroh.transport-endorsement.v1` is DELETE (lead ruling Q-D); `chio.iroh.revocation-signer-endorsement.v1` is DELETE (row 111). Neither is used.
- Review-crypto m7: conditions (a) and (b) are met in 3.1. The register note on gossip and blobs is moot: gossip is dropped and blobs is gated.

## 5. Dependencies and overlaps

- **Must merge first:** w1a (signer, `KeyId`, wrapper v2), w1b (`RoleSigner`, `RoleKeyResolver`, `TransportAuth`, `DirectoryIssuer`, the peer-auth row), a7a (`chio-tls`), the body freeze. A2 edits `bilateral.rs` in Phase A; it is on main before this branch starts.
- **Revocation oracle signer** (WS2; master plan wave table; no card file found under `cards/` [U]): `Ed25519RootVerifier` at `IR/src/lanes/revocation.rs:51, 106, 109` and `identity.rs:30` belongs to that card. If it has not merged, this card does not touch the root verifier, and the frontier row waits for it.
- **Pheromone cut** (lead ruling Q-A; OWNER-QUESTIONS 19; not yet in any card): it deletes `lanes/pheromone.rs`, `LaneAlpn::PheromoneBatch`, `examples/pheromone_exchange.rs` and `MNT`. Whichever lands second removes the leftovers. The ALPN-enumeration test is written against `LaneAlpn::ALL`, so it stays correct in both orders.
- **Shared files:** `crates/products/chio-cli/Cargo.toml` and `crates/tooling/chio-conformance/Cargo.toml` (a7e and a7g own other lines; this card owns only the `iroh` lines). `deny.toml` `[[bans.features]]` for iroh `tls-ring` belongs to w9a; this card does not edit `deny.toml`.
- Lockfile: this card changes `Cargo.lock` and the workspace `.rs` file set. The README lockfile rule applies as the wave-4 build lane runs it on the cutover branch.

## 6. Must not change

- The per-frame verifiers above the transport: `chio-federation` revocation and pheromone verification, and the DSSE co-sign verification in `bilateral.rs` (only its sender input changes, from an endpoint to `AuthenticatedPeer`).
- The accept-limit bounds and close codes 1, 2, 3 and 403 (`limits.rs:44-54`, `admission.rs:31`).
- Relay default: `RelayMode::Disabled` when no URL is given; never the n0 map (`MNT:208-224`).
- The directory's issuer signature, validity window and anti-rollback rules (`identity.rs:561-620` [V the step list]), apart from the fields in 3.3.

## 7. Tests

All in `IR` unless named. Two-endpoint tests run in-process with `RelayMode::Disabled` and the real provider. The "raw peer" helper (`src/test_support.rs`, `#[cfg(test)]`) builds a bare iroh endpoint with `iroh_quic_provider()` whose Ed25519 id is in the directory. It passes the `after_handshake` filter but does not run `PeerAuthV1`, or runs a scripted variant of it.

**Security-properties rows (names fixed by `security-properties-tests.md`).**

| Row | Test | File | What it proves |
|---|---|---|---|
| 24 | `no_payload_byte_is_read_before_peer_auth_completes_on_any_lane` | `tests/peer_auth_lanes.rs` | For each `LaneAlpn::ALL`: the raw peer opens a stream and writes a full lane request, then (a) sends nothing more, or (b) sends a valid lane frame where the `PeerAuthV1` frame belongs. The connection closes with 401. A counting `ChioLane` double records zero `serve` calls and zero bytes read. |
| 24 | `gossip_and_blobs_lanes_are_gated_by_peer_auth` | `tests/peer_auth_lanes.rs` | Blobs: the raw peer dials `RevocationCatchupBlobs` and sends a blobs GET for a published root hash. It is closed with 401 and receives no blob byte. Gossip: a dial with `iroh_gossip`'s ALPN bytes fails ALPN negotiation, and `cargo tree -p chio-federation-transport-iroh -i iroh-gossip` prints nothing (acceptance 8.3). |
| 25 | `relayed_peer_auth_fails_on_channel_binding` | `tests/peer_auth_adversary.rs` | A man in the middle M: A's directory maps kernel B to M's endpoint id (this models a forged Ed25519 key). M accepts A, dials B, and forwards each `PeerAuthV1` frame byte for byte. B refuses with `ChannelBindingMismatch`, and so does A. A second variant rewrites `channelBinding` to the far leg's value: it then fails `BadSignature`. |
| 25 | `reflected_peer_auth_fails_on_role` | `tests/peer_auth_adversary.rs` | The acceptor echoes the dialer's own frame. The dialer refuses with `RoleMismatch` before signature work. |
| 26 | `ed25519_only_peer_is_refused_on_every_lane` | `tests/peer_auth_lanes.rs` | For each `LaneAlpn::ALL`, in both directions: a raw peer whose Ed25519 id is in the directory, with no `PeerAuthV1`, is refused. As a dialer it is closed with 401. As an acceptor, `ChioIrohEndpoint::dial` returns `Err` and the lane code never runs. |

**Downgrade and lane registry.**

- `lane_alpn_all_lists_every_variant` (an exhaustive `match` with no wildcard, plus a length check).
- `router_spawns_exactly_the_mounted_lane_alpns_and_refuses_a_duplicate`.
- `unmounted_alpn_and_v1_alpns_are_not_negotiated`: the four `/1` strings and `iroh_blobs::ALPN` fail at TLS ALPN.
- A `compile_fail` doctest on `AuthenticatedPeer`: it cannot be built outside the crate, so a `ChioLane::serve` call without verification does not compile.
- A `compile_fail` doctest: `run_acceptor` does not accept a 0-RTT connection type.
- Gate grep, acceptance 8.4: no `Endpoint::builder`, `Router::builder`, `IncomingZeroRtt`, `OutgoingZeroRtt`, `paths(` or `path_events` in `crates/` outside `IR/src/endpoint.rs` and `IR/src/test_support.rs`.

**Relay.**

- `relay_cannot_authenticate_as_a_peer`: an endpoint that has no directory entry signs a well-formed `PeerAuthV1` with its own fresh ML-DSA-87 key. It is refused with `UnknownPeer` when it claims its own id, and with `AuthKeyMismatch` or `BadSignature` when it claims kernel B.
- `peer_auth_runs_on_a_relayed_path`: two endpoints with `RelayMode::custom` pointing at an in-process `iroh-relay` server (dev-dependency, `server` feature, never `test-utils`), with direct addresses suppressed. The raw peer is refused and a real peer is admitted. If the dev-dependency cannot be built without `ring` or `test-utils` [U], drop this test, record that in the PR, and rely on the `paths(` grep.

**Replay, binding and confused deputy.**

- `peer_auth_replayed_on_a_new_connection_fails_on_channel_binding`.
- `peer_auth_for_one_alpn_fails_on_another` (`AlpnMismatch`; with `alpn` rewritten, `ChannelBindingMismatch`).
- `peer_auth_naming_another_peer_kernel_is_refused` (`PeerKernelMismatch`).
- `self_connection_is_refused`.
- `dialer_refuses_an_acceptor_that_proves_a_different_kernel` (`UnexpectedPeer`).
- `endpoint_id_mismatch_is_refused`.
- `unknown_field_and_oversized_frame_are_refused_before_allocation` (frame length `PEER_AUTH_MAX_FRAME + 1`; no read of the payload).
- `signature_under_another_schema_id_is_refused`.

**Keys and roles.**

- `peer_auth_signed_by_passport_key_is_refused`.
- `peer_auth_signer_refuses_a_non_transport_auth_role_and_a_foreign_key`.
- `transport_auth_role_signer_refuses_every_other_schema` (w1b's `transport_auth_and_cluster_peer_refuse_each_others_schema` covers the core; this one is at the crate edge).
- `directory_entry_reusing_a_key_across_fields_is_refused`.
- `directory_key_absent_from_side_table_is_refused`.
- `carried_key_is_never_used`: the frame has no key field, and a side table that holds a forged key under the right id is refused at `KeySet` decode.

**Directory freshness (row 24 and m7 (b)).**

- `stale_directory_digest_outside_grace_is_refused`.
- `previous_digest_inside_grace_is_accepted` (positive control).
- `removed_peer_is_refused_even_with_a_matching_old_digest`.
- `rotated_transport_auth_key_old_key_is_refused_after_swap`.
- `handlers_see_directory_swap` (F5): after `gate.swap` removes a peer, the revocation and catch-up handlers refuse it on the next request.

**Timeouts, all fail closed.**

- `silent_dialer_is_closed_at_peer_auth_deadline`.
- `dribbling_peer_auth_frame_is_closed_at_deadline`.
- `dialer_times_out_on_a_silent_acceptor`.
- `peer_auth_timeout_never_yields_an_authenticated_peer`.

Each uses `tokio::time::pause`. Each asserts close code 401 and zero `serve` calls.

**Classical and provider negatives (N3).**

- `handshake_with_classical_only_endpoint_fails` (an X25519-only peer).
- `handshake_with_x25519mlkem768_only_endpoint_fails`.
- In `chio-tls`: `iroh_quic_provider_offers_only_mlkem1024` and `iroh_quic_provider_cipher_suites_are_aes256_then_aes128`.

**Positive and hedging.**

- `mutual_peer_auth_yields_authenticated_peer_on_both_sides` (per lane).
- `resigned_peer_auth_by_the_same_key_verifies`: two signings may differ, and both verify. No test compares signature bytes.

**Tests deleted.** `src/lanes/fanout/tests.rs` in whole, and the endorsement tests in `identity.rs` and `admission.rs` that build `sign_transport_endorsement`. The crate has no `tests/regression_*.rs` [V file list], so `#2054` is not required. Cite it anyway in the PR body line that names `fanout/tests.rs`.

**Ordering model.** `loom_peer_auth_gate_publishes_before_serve` in `src/lanes/limits_loom.rs`, beside the existing models: the gate's "verified" flag is published before `serve` can observe the connection.

## 8. Acceptance evidence

Run by the wave-4 build lane on `pq/w4i`.

1. `cargo test -p chio-federation-transport-iroh -p chio-tls` must pass. The output lists every test named in section 7.
2. `cargo test -p chio-conformance --test metrics_registry_consumed` must pass. `cargo test -p chio-cli --features iroh` must pass, unless `MNT` has been deleted by the pheromone cut.
3. `cargo tree -p chio-federation-transport-iroh -i ring`, `-i iroh-gossip` and `-i ed25519-dalek -e normal` must print, in order: nothing; nothing; only paths through `iroh` and `iroh-base`.
4. `git grep -nE 'Endpoint::builder|Router::builder|IncomingZeroRtt|OutgoingZeroRtt|into_0rtt|\.paths\(|path_events|iroh_gossip|iroh_blobs::ALPN|remote_id\(\)' -- crates ':!crates/trust/chio-federation-transport-iroh/src/endpoint.rs' ':!crates/trust/chio-federation-transport-iroh/src/test_support.rs' ':!crates/trust/chio-federation-transport-iroh/src/peer_auth.rs' ':!*/tests.rs' ':!*/tests/*'` must print nothing. In `peer_auth.rs` the only allowed `remote_id()` is step 9; in `endpoint.rs` it is the limiter key and the hook filter.
5. `git grep -nE 'transport-endorsement|revocation-signer-endorsement|TRANSPORT_ENDORSEMENT|passport_endorsement|oracle_endorsement' -- crates spec` must print nothing.
6. `RUSTFLAGS="--cfg chio_iroh_transport_loom" cargo test -p chio-federation-transport-iroh --lib loom_` must pass (nightly lane).

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | The body is signed under its own schema id `chio.federation.transport.peer-auth.v1` (wrapper v2, role `TransportAuth`). The exporter has its own versioned label, and the ALPN is its context. The ALPNs are versioned `/2`. The two endorsement ids are deleted, not reused. |
| 2 | Identity over bodies | `AuthenticatedPeer` holds a kernel id and a `KeyId`, never signature bytes. No map or log is keyed by a signature. `directoryDigest` hashes the directory body (as `identity.rs` does on main), not its signature. |
| 3 | Hedged signing | Signing through `RoleSigner` over the hedged `Keypair`. `resigned_peer_auth_by_the_same_key_verifies` relies on hedging being allowed. No golden `PeerAuthV1` bytes outside the KAT build. |
| 4 | Constant time, zeroize, `Debug` | The exporter compare is constant time. `cb` is `Zeroizing`. The transport-auth seed is held by `Keypair` (seed zeroized, w1a). The CLI seed file must be 0600. `PeerAuthSigner` and the exporter have redacted `Debug`. The close reason does not say which step failed. |
| 5 | Fail closed | Each of the 9 steps refuses. A timeout, I/O error or decode error closes with 401. An unknown field, unknown direction or oversized frame refuses. A directory error refuses. There is no "skip auth" configuration. |
| 6 | Negative test per property | Section 7: every step of 3.1, every finding F1 to F9, and rows 24 to 26. |
| 7 | Illegal states unrepresentable | `LaneAlpn` closed enum; `ChioIrohEndpoint` the only endpoint constructor; `ChioLane::serve` requires `AuthenticatedPeer`, which has no public constructor; the 0-RTT connection types cannot reach the exchange; `PeerAuthSigner` built only for `TransportAuth`; `KeyId` not hex strings. Still runtime checks, flagged: `bind` is the only place that injects the provider, and the grep in 8.4 enforces that; the `kernelId != own` and endpoint-consistency checks are runtime comparisons. |
| 8 | No TOCTOU | One directory snapshot per verification and per lane request. The key is resolved from the same snapshot whose digest is checked. The `Connection` reaches lane code only together with the `AuthenticatedPeer` made from that connection's exporter. |
| 9 | Replay, downgrade, confused deputy | Replay: per-connection exporter, per-ALPN context. Reflection: `direction`. Downgrade: one provider with one group, no hybrid; the `/1` ALPNs are gone; no lane outside `LaneAlpn`; gossip dropped instead of left ungated. Confused deputy: `peerKernelId` must be the verifier; the dialer checks that the acceptor is the kernel it meant to reach; `ALPN` is bound. |

## 9. Unverified and blocked

- **B-1 (to the steward and the lead): does iroh survive the pheromone cut?** Lead ruling Q-A deletes pheromone transit, including the relay setup. On main the only production mount of this crate is `MNT`, under `dispatch/pheromone/`, and it wires only the pheromone lane (`MNT:16-31` [V]). The revocation and bilateral lanes are library-only today (`MNT:23-31`). After the cut, no binary reaches the crate. D1, applied as it was for other library-only crates (role-table-ruled, `chio.ag-ui-receipt.v1` row), would delete it. Recommendation: ask the lead before this card is released. If iroh is deleted, this card becomes: delete `IR`, its CLI feature and the conformance dev-dependency (ws3 5.5 lists the cost), and mark ADR-0014 withdrawn. Rows 24 to 26 then close as "no iroh lane exists", with a test that `cargo metadata` lists no `iroh` package. If iroh stays, a production mount for the revocation and bilateral lanes must be named. This card does not invent one.
- **[U] `ProtocolHandler::on_accepting` default.** Assumed to await the full handshake and never surface a 0-RTT connection to `accept`. Check on day one. If it can surface 0-RTT, `PeerAuthGated` overrides it to await `handshake_completed()`.
- **[U] Hooks are not used for the exchange.** iroh 1.7 documents `after_handshake` as taking `&Connection` "so that implementations can read any information they need synchronously" [W]. Running the exchange inside the hook would gate gossip's own dials, but stream I/O inside a hook is not documented. This card rejects that route. It is the only route that could keep gossip.
- **[U] `BlobsProtocol` under a non-blobs ALPN.** If it refuses, take the inline fallback in 3.2 and remove `iroh-blobs`.
- **[U] Constant-time helper name** in aws-lc-rs, and whether `chio-metrics-spec` admits the two new outcome values without a registry change.
- **[U] Self-hosted relay and `MLKEM1024`.** A0 did not test a relay. If `iroh-relay` cannot negotiate `MLKEM1024`, relays are off and `--iroh-relay-url` is refused. There is no hybrid fallback.
- **[U] Revocation oracle signer card**: not found in `cards/`. Named in section 5 as a dependency, not written here.
- Line numbers are `origin/main` `2949907fc5`. The w1b registry facts are from `65d064a493`.
