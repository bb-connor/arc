# W7 SDKs and bindings consumers

## 1. Goal

Every supported SDK consumes the same pinned wire contracts and enforces the same trust boundary for its advertised operations. Native implementations reproduce the Rust signing input and reject the same invalid corpus. An SDK that lacks archive verification must never claim it or silently downgrade the requested result.

## 2. Branch

Use `pq/w7-sdks-N` from the lead-selected `project/pq-cutover` head, one branch per numbered part below. Early work uses the w3x preview only for frozen cases. Hold affected families until the missing dependencies in section 5 clear. Re-run every applicable check against the wave 8 final corpus before closing the ledger.

## 3. Files and crates

[V] indicates source and manifest checks at ARC `2949907fc5` or the named stack revision. [R] denotes the [per-file inventory](skel-w7-sdks.md), [map](../crate-migration-order.md), freeze contracts and lead rulings. Implementation below is required work, not an execution receipt. Use the inventory sections 2.6-2.14 as the line-by-line checklist. Reconcile new files and generated consumers on the selected head.

The input inventory covers 63 package directories across ten families under `sdks/`, including the retiring passkey package. Treat the guard packages and framework wrappers as consumers even where they have no local crypto. The six Rust workspace crates under `crates/sdk/` have earlier owners. No Rust workspace frontier rows transfer here. The standalone Lambda workspace belongs here.

### 3.0 Shared API and evidence contract

1. **Wire.** One implementation per native family. Bound raw input before parsing. Reject duplicate members at every level, unknown fields, null in place of absence, unsafe integers, malformed Unicode and noncanonical encodings. Preserve the signed input through validation. Decode text in lead order, total UTF-8 byte length first, exact label, unpadded base64url alphabet and trailing bits, decoded length, then key validity. `pk1.` is 3,460 bytes of text for 2,592 key bytes. `sig1.` is 6,175 for 4,627 signature bytes. Use the separate core `rpk1.` and `rsig1.` types for seals. Never trim, case-fold, accept padding or strip `0x` from a KeyId.
2. **Keys.** Derive 64 lowercase hex KeyId with the w1a domain `chio.key-id.v1`, NUL, exact private kind constant and raw key bytes under SHA-256. Check against w3x key-id vectors. No serialized kind or algorithm switch. Validate the unsigned key table before use. Re-hash every key, reject duplicate or inconsistent ids and reject pin collisions across roles. Resolve trust from a separate immutable policy snapshot. A key present only in the input does not become a pin.
3. **Signing input.** Build exactly 152 bytes, UTF-8 `chio.signing-wrapper.v2` plus NUL, SHA-512 of the exact registered schema string, SHA-512 of the RFC 8785 canonical body. Require pure ML-DSA-87 with empty context, hedged randomness and post-sign verification. Refuse entropy failure. Keep the external pure zero-randomness KAT isolated to Rust and Go tests. Use one reviewed primitive provider per runtime. Never export a KAT switch, expose expanded keys or log secrets. Keep seed buffers mutable and wipe owned copies on every exit. Use native opaque signer handles where available. Record any residual managed-runtime copies. Use constant-time library operations for secret checks.
4. **Authority.** Require an operation-specific signer and typed verifier with expected schema, authority role, purpose, independent pins and caller context. The generated catalog supports discovery only. Derive separate signing and verification permissions from the live role table, approved custody routes and operation policy. Check both directions independently, including low-level public helpers. Refuse pending-removal, unclassified, unknown, deleted, exempt, unsigned and wrong-role inputs before either primitive runs. Require the dedicated typed path for both signing and verifying `chio.key-log.key-authorization.v1` and `chio.keyring.artifact-signature.v1`. Match the authenticated body key to the actual allowed signer under independent trust. Reject generic calls even for the correct key. Require closed types and matching runtime checks. Generic signing-input computation cannot confer authority to sign arbitrary bytes. No raw wrapper signer in a public constructor. JWS and DSSE have their own inputs and keys. Keep these outside the wrapper API.
5. **W1A.** Resolve only `(expected role, id)`. Both an absent key and a key enrolled elsewhere return `UnresolvedSigner { role }` internally, with zero verifier invocations. No global search and no role probing in public diagnostics. A resolved invalid signature fails separately. Require explicit nonempty `trustedIssuers` for capabilities, `trustedSigners` for receipts and independently configured server pins for manifests. Missing trust must fail even when a carried key verifies.
6. **Results.** Distinguish signature-verified records from archive-verified records. Bind the verified body and signer to the result and consume that same value. Use closed constructors. Capture policy version and verification time. Verification of a valid denial never authorizes execution. Require subject possession, scope, time, revocation, nonce and freshness at the actual decision point. Remote success alone, HTTP 200, a synthetic local denial or a parsed signature cannot create a verified record.
7. **Identity.** SHA-256 over each frozen, domain-separated body preimage. Never hash signature bytes, transport tables or nested signed envelopes into ids, content roots, deduplication keys or replay identities. Compare authenticated bindings first. Re-signing a body must preserve identity. Distinct bodies must remain distinguishable.

| Artifact or operation | Required signer and checks |
|---|---|
| `chio.receipt.v1`, `chio.http-receipt.v1` | Receipt. Separate domains. Recompute body id, parameter or content binding and signer. Preserve decision, tenant and request. No `kernel_key`, BBS signature or disclosure field. |
| `chio.capability.v1` and `chio.delegation-link.v1` | Capability for the pinned root and Subject for every authenticated parent link. Bind issuer, subject, delegator, delegatee, parent, depth, time and attenuation. Reject cycles, omitted links, escalation, expired ancestors and untrusted roots. |
| `chio.dpop_proof.v1` | Subject. Require `agent_key_id` equal to the expected subject. Bind the actual request and audience and enforce fresh single-use proof at the consumer. |
| `chio.manifest.v1` | Manifest. Require registered server and signer. A key supplied by that same manifest cannot enroll itself. |
| `chio.caller-dispatch-authorization.v1`, `chio.caller-delivery-report.v1` | Dispatch authorizes. Subject reports against the exact authorization, request and nonce. Receipt cannot authorize dispatch. |
| `chio.checkpoint_statement.v1` | Checkpoint. Verify the range and inclusion proof independently of the Receipt key. Apply the stronger archive rules below. |

**Cross-family cases.** Require the generated schema consumers and conformance runners to cover these contracts. Test the actual operation where it exists. A schema parser only demonstrates shape validation. Do not invent new signing authority for a format merely because it is generated.

- **D2.** Require `chio.workflow.vendor-attestation.v1` under Subject, with `schema`, `vendor_id`, `signer` and `workflow_digest`. Use lowercase hex SHA-256 of `chio.workflow.result.v1`, NUL and canonical unsigned workflow result including workflow and capability ids. Exclude signatures and sidecars. Bind the expected workflow, capability, grant, intersection, independent vendor identities and pins. Require every mandatory vendor and all thresholds. Reject duplicate, missing, foreign or substituted vendors. Keep old-path deletion held until the owning buyer package proves positive and negative verification. No dual reader.
- **N6, lead 00:01 ET.** Follow [whole-receipt presentation](f2-disclosure.md). For eligible receipts only, require `subject` KeyId sourced from verified effective `capability.subject`, inside both the signed Receipt body and the receipt ID input. Never infer it from a signer, metadata, presentation or legacy record. Only the independently pinned matching Subject may sign `chio.sd.presentation.v1`. Require the whole ordered receipt set, validate each Receipt pin, recompute each id and require exact equality among the signed list, complete records and expected verified workflow and grant coverage. Preserve workflow order separately. Check common subject, audience and a verifier-issued single-use nonce bound to that holder, purpose, workflow and grant with a short verifier-controlled lifetime. After all checks, atomically consume the still-valid nonce in shared durable state before acceptance. No state means no acceptance. Keep N6 held until all producers, buyers and replay controls pass.
- **P5.** Treat exact trust-root and passport file SHA-256 commitments as integrity checks only. Keep transport arguments byte-exact and reject substitutions. Derive durable identity independently from the verified canonical body and its frozen signer bindings. Use separate role-bound private files and independently pinned verification inputs for ExemptDsse and ProofBundleIssuer. No raw secret environment variables, key reuse or generated fallback. Verify DSSE PAE only through its own API. Never invent a wrapper for the bundle payload. Require joint W3a, W4 and W5 evidence in [W7 tests](w7-tests.md).
- **B3.** Use the [channel contract](w3e-channel-roles.md). The 36-role stack at `9897f9d648` precedes the 39-role checkpoint `c18fb537ed` adding ChannelFunding, ChannelReservation and ChannelReleasePublisher. B2 adds EconomicAnchor separately for 40 roles. Keep `chio.channel.reservation.v1` as an unsigned body. Verify both `chio.channel.reservation-payer.v1` under Subject and `chio.channel.reservation-authority.v1` under ChannelReservation over the identical canonical unsigned payload including ordered signer bindings. Require independently pinned distinct parties, keys, epochs, admitted open, state and operation replay context. Refuse either signature alone. Funding, publication and terminal Receipt authority stay separate. Preserve the Recovery split and CR-7 AuthorityRecovery in generated rows.
- **Broker.** Follow [f2-secret-broker](f2-secret-broker.md) for all twelve schemas. Verified role rows at `9897f9d648` put broker capability under Capability, proof under Subject, authority response and register-attempt under Dispatch, runner authorization under AuditRunner and the other seven under SecretBroker. Preserve the two exact envelope shapes. In the proposed execute form require exactly one re-hashed key for the authorized subject, outside the signed artifacts. Enforce independently pinned routes, audience, authority, invocation, request digest, expiry and replay state. No production loopback bearer. Require the final freeze for unresolved members before parity sign-off.
- **Archive.** Python and Go expose signature and unsealed inclusion verification only. Route explicit archive requests to a qualified CLI or sidecar with independent pins or return unsupported. Node and Rust-backed bindings may expose archive verification only after demonstrating the full path. Require SLH-DSA-SHA2-256s over the same subject wrapper in addition to the ordinary signature. No separate root-seal body. Verify the trusted cold root, delegation, receipt inclusion and consistency to the sealed head. Use the approved K7 unsigned Genesis without `log_id`, derived log id, cold-root out-of-log enrollment binding that id and bootstrap key, bootstrap slot signature over `event_body_hash` and size 1, and a distinct checkpoint operator. No enrollment leaf. Require witnessed consistent history and both signatures covering `receipt_key_log` with trusted `log_id`, `checkpoint_hash` and positive u53 `tree_size`. Require that exact historical head, never receipt count or a later head. Bind grant and revoke to that log, original grant and checkpoint, with explicit index to size conversion and grant inclusive, revoke exclusive at the artifact anchor. Reject future grants. Forbid `log_id` on release delegations. Refuse missing seals, forks, stale heads and log substitution. Never promote partial results.

### Part 1. Native APIs and conformance

- `go/chio-go/invariants/{signing,capability,receipt}.go`. Replace `crypto/ed25519`, the local v1 wrapper at `signing.go:11-12,42-55` [V], shape predicates and seed-hex exports. Use WS5 Go 1.27 and `crypto/mldsa`. Test byte reproduction of every supported Rust KAT using test-only deterministic signing. No cgo. Make the root policy mandatory for the entire chain and remove the skipped P-256 and P-384 vector set.
- `python/chio-py/src/chio/invariants/{signing,capability,receipt}.py` and `src/chio/mcp.py:52-83`. Replace `pure25519` with WS5 Python 3.11+ and `cryptography` 48+ ML-DSA-87. Require independent trust even for the MCP convenience method. Check hashed parameters, result metadata, request and signed decision before returning evidence. Reject disagreement between duplicated evidence projections.
- `typescript/chio-ts/src/invariants/{crypto,signing,capability,receipt}.ts` and `src/dpop.ts:103-139`. Use WS5 Node 24.15+ and OpenSSL 3.5+ with `node:crypto`. Drop Ed25519 prefixes, P-256/P-384 branches and seed-hex provisioning. Construct proofs only with the expected Subject signer. Update the workspace and package engines, examples, CI consumers and test doubles together. Gate any Node seal method on independent SLH vectors. No WebCrypto, Bun or Deno fallback to a different algorithm.
- Treat runtime floors as plan requirements. Verify concrete API availability, exact provider build and empty-context behavior on each supported target before acceptance. Python and Node verify the Rust bytes and test fresh signatures in both directions with Rust. Compare wrappers and bodies, never exact hedged signatures. No third-party pure-language fallback.
- `typescript/packages/conformance/src/browser-subset.ts` and `tests/bindings/matrix/sdk-feature-matrix.json`. Preserve case ids and negative controls through the verify-only projection. Report unsupported operations explicitly. Keep secret KAT data out of shipped bundles. Coordinate the matrix with the tests owner. Require executable evidence for each advertised feature. Generated outputs are listed in section 5.

### Part 2. Kubernetes admission and controller

**Lead 23:44 ET.** `k8s/webhooks/capability.go:147-212,237,255-308` [V] checks the issuer and accepts the chain member without verifying every delegation. Delete the second verifier and wrapper. Share `chio-go/invariants` via the reviewed module dependency. Update `go.mod`, `go.sum` and the consuming builds. Test both with workspace integration and against the actual selected module revision. No unchecked local module override in published packaging.

- `config.go` and `capability.go:75-106`. Require nonempty independently provisioned `CHIO_WEBHOOK_TRUSTED_KERNEL_KEYS` in `pk1.` form. Construct Capability policy by derived KeyId. Keep scopes mandatory. Reject malformed, ambiguous or cross-role pins. Require all delegation signatures and parent links. Verify the original token once, then use verified constraints for operation, namespace, resource, effective scope, parameter binding and time. Missing parent, cycle or scope expansion denies admission.
- `server.go:124` [V]. The pod template retains a whole `chio.world/capability-token`. Refuse over 65,536 bytes before decoding. Never accept a handle, pod-supplied exemption or authority from pod data. Preserve admission response semantics. Check total annotation size including names and other values against 262,144 bytes at the producer. Measure actual signed samples at supported depths.
- `k8s/controller/internal/reconciler/job_reconciler.go:238-276,505-524,639-650`, `internal/chio/types.go`, `README.md` and affected `k8s/crds/` examples. The subject-public-key annotation carries a canonical `pk1.` public key. Compare its derived id with the verified subject where bound. A public key string is no proof of possession. The advisory receipt is truncated today [V]. Over 32,768 bytes omit the payload entirely and signal oversize to the consumer. Preserve source and advisory status. Do not forward a prefix or promote annotations to evidence. Check suspended and active Job template updates separately.

### Part 3. Python execution and provider clients

- **Bedrock [V], lead 23:44 ET.** `python/packages/chio-bedrock/src/chio_bedrock/client.py:47-48,104-116` defaults the public `converse` flow to `issue_receipt` and `verify_receipt`. `receipt.py:22,136-142,187-263,472-490` places a fixed-default HMAC in `signature`. Remove that path and exports in `__init__.py`. Migrate the separate trusted path at lines 297-423 to part 1. Require an explicit authorized Receipt signer **and an independently configured verifier before invoking the provider**. Validate policy, signer id and operation bindings before the call. No implicit key, arbitrary success callback or allow-on-error. After the effect, bind the real request, response, tenant, capability, principal, account, model and policy to the frozen receipt. If issuance or verification fails, record an unresolved effect against the operation, block replay and refuse success and metering. Preserve a durable pending record or the owner's equivalent before dispatch so restart cannot turn uncertainty into a fresh invocation. Escalate an absent persistence contract. `metering.py:85` rechecks pinned evidence against the exact billable operation. No provider call in test fixtures.
- `python/chio-temporal/src/chio_temporal/executor.py:24-44,79-87` and `interceptor.py:495-505,617-618,645-665,720-731`. Separate Receipt and Dispatch trust. Replace generic executor signing with Subject delivery-report signing via part 1. Check the authorization against expected executor, tenant, request and consumed nonce before effect. At lines 645-649 [V] the current digest hashes the whole signed authorization. Apply w3a's SHA-256 of `chio.caller-authorization-digest.v2` plus NUL and canonical authorization body. Remove `bbs_signature` and v1 projections. Replays of a workflow history must not sign again or execute a second time. Test conflict outcomes with the original identity. Align both Python package dependency pins with part 1.
- `python/chio-sdk-python/src/chio_sdk/{client,models_supplemental,testing,cognition_market}.py`, `typescript/chio-ts/src/cognition_market.ts:313-322`. Update wire fields and test doubles. Keep finding verification via the qualified CLI. The TS client writes an ASCII seed to a temporary file today [V]. Coordinate private input with w6-cli. Forbid raw seeds in arguments, logs or seller profiles. Require bounded protected storage, cleanup on every exit and refusal of invalid permissions. No guessed format or zero-seed fallback. Remove former disclosure calls and tests' old assumptions in place. Do not substitute whole receipt claims for an unavailable selective-disclosure proof.

### Part 4. C++, browser and mobile

- `cpp/chio-cpp/src/{invariants,dpop,features,http_substrate}.cpp` and `include/chio/{invariants,features}.hpp`. Coordinate ABI 2 consumer changes atomically with w3-sweep-5. Replace `StaticSeedKeyProvider::ed25519_seed_hex`, use role-specific signers and checked buffers. Check ABI and exact exported symbols before use. Consume error codes without numeric reuse. The [w3x proposal](w3x-binding-helpers-vector-gen.md) keeps 1-30, retires 31, preserves 32, 33 and 255, and proposes 34-41 ending in UnresolvedSigner. Require actual Rust, C header, ABI manifest, C++ and vector agreement before freezing those numbers. Confine DPoP to Subject. Check nulls, length, invalid UTF-8, release ownership and secret wipe on failures.
- `cpp/chio-cpp-kernel/src/{kernel.cpp,kernel_request_json.hpp}`, `include/chio/kernel.hpp` and `examples/offline_evaluate.cpp`. Use the **separate** w3c kernel ABI 2. Retire kernel error 4, check the actual header, own one opaque configured kernel per replay scope, free once and propagate poisoned or unavailable proof state. Replace the example placeholder with a real external test policy. Do not reuse the helper error table. Never configure a fresh nonce store per call.
- `typescript/packages/{browser,workers,edge,deno,wasm-core}/src/index.ts`. Rebuild each WASM target and consume w3c stateful APIs. Delete mint-seed and passport calls, bare receipt-hex verification and trust-free overloads. Keep state across requests in the documented scope. Require no-store refusal, rollback and restart tests. Expose no local admission guarantee beyond the actual replay store. Never export a seed from Rust to JS.
- `swift/Sources/Chio/{Chio,Keystore}.swift`, `jvm/chio-kernel-mobile/src/main/kotlin/dev/chio/kernel/{Chio,Keystore}.kt`, `typescript/packages/mobile/src/{NativeChio,index}.ts` plus `android/src/main/java/dev/chio/ChioModule.kt` and `ios/Chio.swift` in that package. Regenerate UniFFI and checked headers from the same w3c UDL, including Swift `Sources/chio_kernel_mobile/chio_kernel_mobile.swift` and both XCFramework slices. Verify checksums and native symbols. Update `tests/bindings/kotlin-mobile/src/main/kotlin/Qualification.kt` with the test owner. Remove portable passport, seed-hex and unproven evaluation methods. Keep platform attestation separate. No EC device key authenticates a Chio wrapper. Mobile hardware signing is out. Use the approved software signer or refuse the operation. No seed-returning API, static test seed or raw seed in immutable strings.
- For every portable evaluator require actual subject proof, key, bound capability, target, timestamp and one-use nonce with w3c's retained replay state. Require fresh proof on retry, verify before effect and refuse expired, missing, wrong-audience and mismatched subjects. An unavailable binding, unqualified signature path or absent seal entry point is a blocker for that capability. Never synthesize a native method or emulate authority in a JS wrapper.

### Part 5. Sidecars, Lambda and framework adapters

Keep the a8a-3 presentation relays and a8h credential checks. Reserve `POST /v1/capabilities/present`, `POST /v1/proofs/present` and `GET /v1/proofs/authority` where the middleware implements that protocol. Relay the original body and authenticated caller. The authority validates a single-use subject proof and issues a random 32-byte handle. Only the handle goes into `X-Chio-Capability`. The middleware forwards it opaquely without logging, deriving an id or parsing it as a token. No query fallback. The authority binds use to the presenting mTLS identity or requires a fresh proof of the same subject on each non-mTLS use. No bearer-only session. Use uniform presentation refusals. Keep proof transport in the approved request body or proof-handle flow. Preserve TLS and redirect constraints.

For remote `/chio/verify` check the expected endpoint, authenticated transport, response schema, signer and requested evidence level, plus the same receipt and request. Failed transport, malformed response or reduced evidence refuses. No local success fallback. Coordinate an absent remote result contract with the sidecar owner.

| Family under `sdks/` | Consumption and tests |
|---|---|
| `go/chio-go-http/{chio,sidecar,helpers,manifest_validation}.go` | Retain the relay. Remove `public_key` shape checks in favor of signer id. Keep strict request and signed payload validation distinct from verification. |
| `python/chio-sdk-python/src/chio_sdk/client.py`, `typescript/packages/node-http/src/{sidecar-client,types}.ts` | Port receipt and chain methods and test doubles. Require explicit evidence results. Keep caller identity and provenance through interceptors. |
| `cpp/chio-drogon/src/drogon.cpp` and `dotnet/ChioMiddleware/src/ChioSidecarClient.cs` | Update remote verification and denial handling. Preserve identity extraction. Test sidecar failure without application dispatch. |
| `jvm/chio-sdk-jvm/src/main/kotlin/world/chio/sdk/{ChioClient,SidecarPaths}.kt`, `chio-spring-boot` and `chio-streaming-flink` | Port the sidecar contract and test replay and transport failures. Keep synthetic denials visibly unsigned and unable to become verified evidence. |
| `lambda/chio-lambda-extension/{Cargo.toml,Cargo.lock,src/main.rs,src/tests/numeric.rs}`, `lambda/chio-lambda-python` | Standalone workspace. Keep a8a-4's own body and configured resolution contract, no header-carried token. At lines 452-479 [V] check id, migrate `CHIO_TRUSTED_ISSUERS` to canonical independent Capability pins and supply verified chain and caller proof to kernel-core. Never derive authenticated caller identity from the token alone. Require a supported possession mechanism before live authorization. Regenerate its own lock using the reviewed stack. Check no retired signing dependency remains. |
| Remaining Python and TS packages, scripts and templates in inventory 1.2 | Update subject argument semantics and samples in Autogen, CrewAI, Hermes, LangGraph and LlamaIndex. Review every other adapter for transitive wire fields, handle relay, proof and error propagation. Preserve the code-agent private-file deny list. Do not introduce a crypto dependency into middleware. |
| `guard/chio-guard-{cpp,go,py,ts}` | Rebuild examples with the existing host WIT contracts. No signer or authentication service in a guest. Require the same host result and evidence boundary. |

### Part 6. Passkey removal

OQ 23 deletes the package and demo. Include the public removal in the OQ 19 cuts table and PR. Never publish or unpublish as part of this card.

- Delete `sdks/typescript/packages/passkey/` (manifest, README, tsconfig, `src/{errors,index,parse,request}.ts` and the four tests in section 7). Delete `docs/demo/passkey/{index.html,main.ts,passkey.css,test-double.ts}` [V].
- Remove the workspace from `sdks/typescript/package.json` and regenerate `package-lock.json` with the pinned npm toolchain. Remove the budget entry and comment from `scripts/size-budget.json` under that workspace. Keep other budget checks. At this base the workspace has 19 explicit entries [V]. Expect 18 if this is the sole delta. Compare the actual before and after sets, including private flags.
- At repository root remove the demo path in `scripts/check-sdk-release.sh:483`, package and stale comment in `.github/workflows/release-npm.yml:85,570`, and the source mapping in `fuzz/target-map.toml:69`. Update positive package matrix `scripts/tests/release-npm-package-matrix.test.sh:181` and fixture workspace `scripts/tests/check-sdk-release-ts-bun.test.sh:32` [V]. Keep the remaining exact-set check and negative controls. Coordinate with release and fuzz owners. Generated registry deletion includes `chio.passkey-capability.v1`.

## 4. Plan corrections that apply

Master sections 3, 5.1, 5.2, 5.4 and 12 override WS1, WS2, WS4, WS5, WS6 and WS7 where they differ. Apply mandatory issuers, two evidence results, body identities, custody checks, presenter-bound random handles, software-only mobile signing, no passkey package and the current suite. Keep any-role statements on dedicated typed paths that enforce own custody against the body key. Resolve the old skeleton's “no owner” rows via the migration map. Lead K7's cold-root out-of-log enrollment supersedes the earlier successor proposal. S-S4 and both delegation log bindings gate archive support. Apply W1A, B3, D2 and the 23:44 ET provider and admission rulings above.

## 5. Dependencies and overlaps

1. w1-sweep owns the two Rust guard crates and w2-sweep owns `chio-eval-receipt`. Its test-only SHA-256 comparison cannot establish a genuine archive signature. w3c owns Rust browser, mobile and C++ kernel ABI. w3x owns `chio-binding-helpers` and `xtask`. w3-sweep-5 owns `chio-bindings-ffi`, its C header and symbol list. Submit the paired `chio-cpp` ABI changes there, then verify the merged API here. Coordinate C++ shared files in one PR.
2. Require w1a and w1b registry, f1-key-log, f1-seal, f1-kernel-artifacts, f2-edge-guards, f2-secret-broker, w2c, w3a, w3e-channel-roles and D2 producers per affected case. Respect w4-platform HTTP and sidecar ownership. Require w6-cli decisions on private input and verified result format. Require Phase A credentials, transport and presentation cards in inventory 1.2. Reconcile drift with the selected integration base before editing.
3. Require a case manifest and recorded SHA-256 from w3x for each preview. W7 owns migrations and coverage assertions. Request generation from the registry and schema owners in scratch first. Wave 8 writes the final corpus, baselines and generated manifests. No hand editing generated schema lists. Coordinate generated bindings as part of their owning ABI and schema changes. Check the full live retired set, including federation exports and passkeys, against `go/chio-go/invariants/signed_artifact_schemas_gen.go`, `go/chio-go-http/types.go` (generated header [V]), `python/chio-py/src/chio/invariants/_generated_signed_artifact_schemas.py`, `python/chio-sdk-python/src/chio_sdk/_generated/` including workflow and federation modules, `typescript/chio-ts/src/invariants/_generated/signed_artifact_schemas.ts` and `typescript/packages/conformance/src/_generated/index.ts`. Verify new D2, broker, B3 and recovery rows against the actual registry instead of relying on historical counts.
4. **Holds.** Do not freeze a numerical ABI from a proposal. Require provisioned native surfaces for seal and subject proof, real Android and Swift qualification, Bedrock unresolved-effect semantics, final broker decisions, a qualified buyer path for D2 and every generated language contract before claiming full coverage. Escalate omitted exports or incompatible branch decisions with file and case id.
5. **Release order, lead 00:01 ET.** Before W8 require [c9 section 3.1](c9-release-manifest-verify-seal.md) canonical `chio.release-manifest.v1` schema, registry metadata, synthetic captures and ReleaseBuilder controls. Consume the shared [c11](c11-verify-release-sh.md) grammar fixtures. Permit exactly one ASCII colon only in `release_line` for `npm:<slug>` or `pypi:<slug>`, with `fleet` or `[a-z0-9]+(-[a-z0-9]+)*`. Keep literal `binaries` and `cpp`. Require the exact corresponding tag and version. Production verification, signing, ceremony and publication stay in Phase C. On integrated W4i deletion remove peer-auth from pending metadata and the catalog together. Never manufacture metadata to unblock a generator.

## 6. Must not change

No compatibility readers, silent downgrade, unsafe test bypass, new hardware-signing project, change to public TLS boundaries, weakening of replay or egress policy, live cloud transactions, signing keys in source or ignored parity failures. Keep externally governed proof formats and authenticators separate. No package release, hosted CI policy edit or baseline refresh. Preserve unrelated workspace edits and lockfile entries. Apply the README repin rule to any qualifying Rust workspace change.

## 7. Tests

### Catalog discovery, signing and verification authority

Pinned review of `f666cc93d0` on B3. Go, Python and TypeScript each project 411 wrapper ids, with 40 unsigned bodies and the exempt DSSE payload excluded. The 411 include 288 single-role ids, two own-custody ids and 121 pending removals. B2 moves three of the latter to EconomicAnchor without changing the wrapper set. Require exact set comparisons at the chosen commit, including differences from each predecessor. Never use these counts as authorization.

- Exercise public signing and verification operations in all three SDKs. At this pin inspect Go `signing.go:43,70,100`, Python `signing.py:69,87,103` and TypeScript `crypto.ts:122,140,172`. The generic v1 APIs accept catalog members without the required custody checks. Retire them or enforce the operation-specific authority boundary before shipping.
- Require `pending_peer_auth_cannot_sign_or_authorize` for `chio.federation.transport.peer-auth.v1`, and `foreign_key_authorization_is_refused` for `chio.key-log.key-authorization.v1`. For both custody ids require `generic_custody_sign_and_verify_refused`, `typed_own_key_sign_and_verify_succeed` and `typed_foreign_key_sign_and_verify_refused`. Use independently prepared valid signatures as verification inputs so signing refusal alone cannot satisfy the verifier test. For policy refusals assert zero signer and zero verifier calls, including pending and removed peer-auth, unclassified, wrong-role, unsigned, unknown and DSSE payload inputs. Test a permitted ordinary operation in both directions and a separate valid DSSE PAE through the authorized backend. Test every id in each class using an independent expected partition.
- Check the complete wrapper case inventory separately from signature cases. At this pin the old 705 wrapper ids include 304 outside the projection and miss ten. The schema and vector producers must refuse the missing metadata. Resolve each id by its approved freeze or deletion before regeneration. Require exact case membership and execute the resulting cases in each SDK.


Add the named cases in the listed files (paths relative to `sdks/` unless indicated). Use language-native naming conventions for shared vector ids, record the mapping, and retain all non-retired regressions. Test positive and negative paths on the actual public API. No result inferred solely from successful code generation.

| Files | Required test names and observations |
|---|---|
| `go/chio-go/invariants/vectors_test.go`, `python/chio-py/tests/test_vectors.py` and `typescript/chio-ts/test/vectors.test.ts` | `wrapper_v2_exact_bytes`, `rust_kat_verifies`, `unknown_and_wrong_role_skip_verifier`, `resolved_corruption_invokes_verifier`, `wrong_length_precedes_wrong_label`, `hedged_resign_preserves_identity`, `trust_cannot_come_from_keys`, `missing_issuers_refused`, `signed_denial_never_authorizes`, `proof_bound_to_subject_and_request`. Go additionally `TestReproducesRustExternalPureKAT`. Test fresh randomized signatures independently, including entropy refusal where injectable. |
| Same three runners and `typescript/packages/conformance/test/{wire_schema,verify}.test.ts` | `d2_requires_pinned_vendor_threshold_and_workflow`, `b3_requires_both_domains_and_ordered_signers`, `broker_execute_binds_one_subject_and_pinned_route`, `recovery_roles_cannot_substitute`, `archive_cannot_downgrade`. Require successful controls then mutate one binding at a time. Reject reuse, swapped payer, re-signed changed result, wrong capability, foreign vendor, repeated id, wrong role and carried-key substitution. |
| Same three native runners, with the buyer and stateful verifier integration tests in W7 tests | `n6_subject_changes_receipt_id`, `n6_presentation_requires_exact_ordered_set`, `n6_short_nonce_consumed_once`. Reject subjectless or mixed records, missing, extra, duplicate or reordered receipts, unauthorized holder, changed workflow or grant, wrong audience, expired challenge, races and restart replay. Require a fully verified positive. |
| Same three native runners with c9 and c11 shared fixtures | `release_line_matches_tag_and_version`. Accept literal binaries, cpp, both package prefixes and fleet. Reject double colon, Unicode lookalikes, whitespace, invalid slug, colon elsewhere and tag or version mismatch. Test schema and role eligibility with synthetic material only. |
| `typescript/chio-ts/test/vectors.test.ts` and each advertised archive backend's matching vector runner | `cold_root_enrollment_precedes_genesis`, `archive_requires_exact_receipt_key_log`, `same_seal_key_and_tree_size_wrong_log`, `cross_log_revocation_refused`, `grant_inclusive_revoke_exclusive`, `release_rejects_log_id`. Include valid original and mismatched checkpoint, revoked key, missing grant log id, stale history, fork, zero tree size, future grant and stripped seal. Require unsupported from incapable backends. |
| `k8s/webhooks/admission_test.go` | `TestAdmissionVerifiedDelegation`, `TestAdmissionRejectsInvalidParentCycleAndExpansion`, `TestAdmissionRejectsWrongIssuerKeyAndRole`, `TestAdmissionTokenByteLimit`. Break each link in turn, including missing parent and validly signed escalation. Exercise 65,535, 65,536 and 65,537 bytes and assert the rejection stage independently of syntax. |
| `k8s/controller/internal/reconciler/job_reconciler_test.go` | `TestPodSubjectCanonicalKey`, `TestOversizeReceiptFlaggedWithoutPayload`, `TestTotalAnnotationBudget`. Exercise exact boundaries and multibyte input. Capture actual Job API patch outcomes on disposable fixtures, including refusal. |
| `python/packages/chio-bedrock/tests/test_client.py` | `test_missing_or_mismatched_authority_never_calls_provider`, `test_signed_response_and_metering_share_binding`, `test_hmac_receipt_is_refused`, `test_post_effect_failure_persists_unresolved_and_blocks_retry`. Inject signer, verifier and journal failures. Count zero or one stub provider calls as appropriate, including restart. |
| `python/chio-temporal/tests/test_kernel_golden_vector.py` and `tests/test_interceptor.py` in the same package | `test_dispatch_digest_ignores_resigning`, `test_receipt_cannot_authorize_dispatch`, `test_subject_report_cannot_cross_request`, `test_replay_does_not_repeat_effect`. Check a Rust-produced body and signature with distinct pins. |
| `python/chio-py/tests/test_mcp.py` and `python/chio-sdk-python/tests/test_client.py` | `test_receipt_projections_cannot_disagree` and `test_unverified_response_cannot_promote_archive`. Reject ambiguous keys, unknown evidence levels and synthetic success. |
| `cpp/chio-cpp/tests/sdk_tests.cpp` and `cpp/chio-cpp-kernel/tests/kernel_tests.cpp` | `abi_2_rejects_old_exports_and_wrong_role`, `signing_seed_wiped_on_all_returns`, `evaluate_without_subject_proof_is_refused` and `second_use_of_nonce_is_denied`. Assert one free per buffer, no double free on errors and no alias of the two ABI error maps. |
| `typescript/packages/conformance/test/browser-subset.test.ts`, `packages/deno/test/smoke.test.ts` and `packages/workers/test/worker.mjs` under `typescript/` | `verify_only_subset_keeps_refusals`, `old_seed_and_passport_exports_absent`, `proof_replay_fails_across_requests`. Run the same backend scenarios against browser and edge artifacts instead of validating mocks only. |
| `swift/Tests/ChioTests/IntegrationTests.swift`, `jvm/chio-kernel-mobile/src/androidTest/kotlin/dev/chio/kernel/IntegrationInstrumentedTest.kt`, repository `tests/bindings/kotlin-mobile/src/main/kotlin/Qualification.kt` and new `typescript/packages/mobile/test/native-contract.test.mjs` | `evaluate_without_subject_proof_is_refused`, `native_abi_and_checksums_match`, `nonce_store_failure_blocks_admission`, `device_key_cannot_sign_receipts`. Require actual native runs in addition to Expo bridge contract checks. |
| `go/chio-go-http/sidecar_test.go`, `typescript/packages/node-http/test/sidecar-client.test.ts`, `cpp/chio-drogon/tests/smoke.cpp`, `dotnet/ChioMiddleware/tests/ChioMiddlewareCapabilityTests.cs`, `jvm/chio-sdk-jvm/src/test/kotlin/world/chio/sdk/ChioClientHttpTest.kt` | `presenter_bound_handle_only`, `proof_replay_and_caller_swap_refused`, `transport_failure_never_dispatches` and `lower_evidence_level_refused`. Exercise valid and malformed relays, reserved paths, no query fallback and no token or secret logs. Test actual binding refusal against the sidecar owner fixture. |
| `lambda/chio-lambda-extension/src/main.rs`, `src/tests/numeric.rs` there and `lambda/chio-lambda-python/tests/test_client.py` | `evaluate_without_subject_proof_is_refused`, `invalid_chain_is_denied`, `trust_and_numeric_bounds_are_strict`, `test_header_token_cannot_authorize`. Include positive caller proof and configured resolution, invalid environment, absent trust and unavailable replay store. |

Passkey test deletions only, under `sdks/typescript/packages/passkey/tests/` [V].

- #2054 `sdks/typescript/packages/passkey/tests/e2e.spec.ts`
- #2054 `sdks/typescript/packages/passkey/tests/errors.spec.ts`
- #2054 `sdks/typescript/packages/passkey/tests/revocation.spec.ts`
- #2054 `sdks/typescript/packages/passkey/tests/unit.test.ts`

If another guarded deletion or rename is unavoidable, amend the card first with the exact path, test and #2054. Retire obsolete positive assumptions by adding explicit invalid-input cases in the retained suites.

## 8. Acceptance evidence

Run only on the assigned build lanes in an isolated checkout at one SHA. No heavy Mac builds by research. Pre-provision the matching toolchains, reviewed generated outputs, dependency locks, test-only policy and vector directory. Keep each Python package in its own compatible environment with the selected sibling versions. Record the inputs and the exit code of each command, including failure. No publishing or live credentials. For Bash snippets below start at the repository root.

```bash
set -euo pipefail
git rev-parse HEAD
git diff --check
python3 scripts/check-pq-cutover-frontier.py validate
go version
node -p 'JSON.stringify(process.versions)'
python3 -c 'import sys, cryptography; print(sys.version, cryptography.__version__)'
for pkg in go/chio-go go/chio-go-http k8s/webhooks k8s/controller; do
  (cd "sdks/$pkg" && GOWORK=off CGO_ENABLED=0 go test -mod=readonly -count=1 -v ./...)
done
cargo test --locked --manifest-path sdks/lambda/chio-lambda-extension/Cargo.toml
cargo clippy --locked --manifest-path sdks/lambda/chio-lambda-extension/Cargo.toml --all-targets -- -D warnings
CHIO_CPP_REQUIRE_CBINDGEN=1 bash scripts/check-chio-cpp.sh
cargo build --locked -p chio-cpp-kernel-ffi
: "${SDK_BUILD:?absolute scratch directory}"
lib="${CARGO_TARGET_DIR:-$PWD/target}/debug/libchio_cpp_kernel_ffi.so"
test -s "$lib"
cmake -S sdks/cpp/chio-cpp-kernel -B "$SDK_BUILD/kernel" \
  -DCHIO_CPP_KERNEL_ENABLE_FFI=ON -DCHIO_CPP_KERNEL_BUILD_TESTS=ON \
  -DCHIO_CPP_KERNEL_FFI_INCLUDE_DIR="$PWD/crates/sdk/chio-cpp-kernel-ffi/include" \
  -DCHIO_CPP_KERNEL_FFI_LIBRARY="$lib"
cmake -S sdks/cpp/chio-drogon -B "$SDK_BUILD/drogon" -DCHIO_DROGON_REQUIRE_DEPS=ON
for target in kernel drogon; do
  cmake --build "$SDK_BUILD/$target"
  ctest --test-dir "$SDK_BUILD/$target" --output-on-failure --no-tests=error
done
dotnet test sdks/dotnet/ChioMiddleware/tests/ChioMiddleware.Tests.csproj
(cd sdks/jvm && ./gradlew --no-daemon test)
bash scripts/check-kotlin-mobile.sh
for lang in cpp go py ts; do
  bash "sdks/guard/chio-guard-$lang/scripts/build-guard.sh"
done
```

The C++ example uses Linux and an absolute target path. Confirm tests exercise actual FFI and Drogon. Run the following for each Python package with a test directory, including `python/{chio-py,chio-sdk-python,chio-temporal,packages/chio-bedrock}` and `lambda/chio-lambda-python`. Set `pkg` relative to `sdks/` and select its environment first. Record compile and example checks explicitly for packages without suites.

```bash
set -euo pipefail
(cd "sdks/${pkg:?package required}" && python -m pytest -v tests)
```

On a designated Linux web lane, use the workspace's locked dependencies with supported Node, Bun, Deno and WASM tools. Run the binding and consumer scripts with their Python prerequisites installed.

```bash
set -euo pipefail
(
  cd sdks/typescript
  npm ci
  npm run build
  npm test
  npm run test:deno --workspace packages/deno
  npm run test:miniflare --workspace packages/workers
  node --test packages/mobile/test/native-contract.test.mjs
  node -e 'const p=require("./package.json"),l=require("./package-lock.json"); if(p.workspaces.includes("packages/passkey") || Object.keys(l.packages).some(k=>k.endsWith("/passkey")))process.exit(1)'
)
test ! -e sdks/typescript/packages/passkey
test ! -e docs/demo/passkey
bash scripts/tests/release-npm-package-matrix.test.sh
bash scripts/tests/check-sdk-release-ts-bun.test.sh
bash scripts/check-bindings-parity.sh
bash scripts/check-sdk-parity.sh
bash scripts/check-consumer-sdk-parity.sh
git diff --check
```

For Android with native libraries and emulator provisioned run `sdks/jvm/gradlew --project-dir sdks/jvm/chio-kernel-mobile --no-daemon connectedDebugAndroidTest`. The server settings do not include that Android module [V]. On the designated Apple runner run `bash scripts/test-swift-sdk.sh`. Require separate native Expo and real browser and edge receipts from their harness owners. If a harness does not exist, add it and document the exact command before claiming that feature.

Require zero exit status, no unplanned tracked diff, all required cases executed, each expected negative at the specified refusal stage and no new ignored or filtered cases hiding failures. A matrix validator, typecheck or simulated native module is insufficient evidence for a cryptographic claim. Capture per-runtime versions, provider, supported features, fixture hashes, positive and negative counts, cross-verification results, omitted cases with named owners, ABI symbols and package-set delta. Match the final corpus again on wave 8. Require an independent reviewer to trace signed domains, body-only ids, hedged semantics, secret handling, fail-closed errors, negative coverage, typed results, verification-to-use consistency and replay controls to source and tests.

## 9. Unverified

No build, package installation, provider invocation, signing, hosted validation or publication occurred during planning. Remaining evidence includes exact toolchain support, provider behavior, ABI agreement, generated output parity, proof transport and persistence, archive exports and native-device coverage. Check the actual Job patch outcome on an unsuspended Job, post-effect persistence on restart and the protected CLI input contract on their integrated heads. The inventory is a scoped starting point. Recheck transitive consumers and any newly generated files by package.
