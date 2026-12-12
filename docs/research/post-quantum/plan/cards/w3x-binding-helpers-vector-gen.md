# W3x: verified binding helpers and the vector generator

Two crates, 74 map hits, M before the new corpus. Split into w3x-1 (helpers), w3x-2 (generator and preview), w3x-3 (integration and fixture handoff). See [site inventory](skel-w3x.md) and [map](../crate-migration-order.md). Inspect the exact stack chosen by the lead before porting. This is an implementation card, not a build receipt.

## 1. Goal

Expose one role-checked ML-DSA-87 signing and verification surface to the ABI and SDK owners. Produce independently verifiable, repeatable vector previews for frozen schemas with the Rust KAT signer. Keep final regeneration and coverage certification separate from previews.

## 2. Branch

Stack `pq/w3x-1`, `pq/w3x-2`, then `pq/w3x-3` from the lead's selected `project/pq-cutover` integration head. Each step compiles its owned targets. Add the helper frontier row after step 1 and xtask after all its production modules compile. Preserve parallel xtask edits, including the codemod and schema generators. No stub dependencies or temporary compatibility readers.

## 3. Files and crates

Evidence: [V] checked at `2949907fc5` or unchanged paths on the local stack `4a714068aa` and `9897f9d648`. [R] is a plan ruling or the cited skeleton. [P] is the interface this card asks the worker to implement. No Rust build was run by the reviewer.

### w3x-1. Helper API [P]

Paths under `crates/sdk/chio-binding-helpers`. Keep the existing 1 MiB per JSON argument limit (`src/lib.rs:24`), strict duplicate rejection including nested objects and canonical JSON. Apply the approved decoding order: total encoded byte length, exact expected label, canonical unpadded base64url alphabet and trailing bits, decoded length, then key validity. Check the encoded bound before allocating a decoded key buffer. Preserve the typed distinction between parsing, cryptographic evidence and authorization.

- `src/signing.rs:19-80`, `src/lib.rs:26-45`. Remove the Ed25519 exports, hex key/signature helpers and fields. Use `public_key_from_seed` for a 32-byte software seed, `key_id` for a canonical public key, and `is_valid_public_key`, `is_valid_signature`, `is_valid_key_id` for strict shape checks. Parse public keys and signatures through core `from_text`, emit `to_text`. Use `KeyId::from_hex` and `to_hex` for 64 lowercase hex characters. At `9897f9d648`, core-types `src/crypto/suite.rs` gives 2,592 and 4,627 binary bytes, 3,460 and 6,175 text bytes (`pk1.`, `sig1.`). Do not trim, normalize or infer an algorithm.
- `signing_input(schema_id, json)` validates the registered wrapper id and strict canonical body, then returns exactly the bytes from `SigningWrapper::new`. Input construction supplies no trust. `sign_json(schema_id, json, &RoleSigner)` signs once and returns `{schema_id, canonical_json, key_id, signature}`. Use immutable validated bytes throughout. `attach_signature` takes the same schema and JSON, independently expected role and signer, trusted resolver, and candidate signature. Reconstruct the input and verify before attaching. `verify_json` uses the same verification path. No arbitrary raw-sign function. Never infer the caller's signing authority from the supplied schema.
- Trust input comes from caller policy outside the artifact. Validate any supplied key table with `KeySet::from_untrusted_entries` before use. Reject duplicates even when identical, inconsistent ids, missing required keys, empty trusted sets and keys outside their role. For trusted id lists, intersect those independent pins with checked key bytes. Build `DisjointRoleKeys` from validated policy pins alone. Require the expected role from the operation and verify the resolved key id against the body or envelope. `crypto/role.rs:209-271` at `9897f9d648` provides `RoleKeyResolver`, `DisjointRoleKeys::from_pins` and `verify_single_role`. Never use a supplied key table as its own policy.
- Refuse unknown ids, unsigned bodies, retired ids, JWS and DSSE in the generic wrapper API. For any-role statements require the dedicated typed path with `ensure_schema_role` plus `ensure_own_custody_statement` on the body key and actual signer (`role.rs:276-310`). Reject any-role signing or attachment in generic code that cannot perform this check. No `Hash`, `Ord` or `PartialOrd` on types wrapping signature bytes or signature text.
- `src/capability.rs:39-69`. Both typed and JSON entry points require `keys`, independent nonempty `trusted_issuers`, caller time and the depth policy. Check root issuer under Capability, each delegation signer against its parent link, subject continuity, attenuation, depth, interval and proof bindings using the frozen rules. Never infer trust from the token. Keep a narrow evidence API if full admission requires kernel state. Return a typed failure when required evidence is absent. Do not claim revocation freshness or authorize execution from this helper.
- `src/receipt.rs:60-127`. Remove all no-trust and signer-hex overloads. Require `keys` and independent nonempty `trusted_signers` under Receipt. Recompute parameter hash and receipt id on the verified body. Return signer id and typed evidence. An authentic denial is still a denial. Remove generic `ok`. A signature check can produce only signature-verified evidence. Archive verification additionally requires the validated consistency path to a trusted sealed head. No fallback on a missing seal.
- `src/manifest.rs:30-55`. Consume w3-sweep-2's frozen `{manifest, signature}` with `manifest.signer: KeyId`. Require a configured server identity and Manifest role pin. Use the verified manifest for structure and permissions. Remove both embedded-key result flags and embedded-key verification. Valid signatures from another server refuse.
- `src/error.rs:5-38,92-117`. Exhaustively map the actual core and manifest error enums. At `9897f9d648` core `src/error.rs:82-116` has seven variants absent from the old helper match. ABI 2 handoff to w3-sweep-5 (lead approved 23:43 ET). Preserve 1-30, permanently retire 31 (`SignatureAlgorithmMismatch`), retain 32 SignatureRejected, 33 SignerKeyMismatch and 255 internal. Assign 34 RoleRefusedSchema, 35 NotOwnCustodySchema, 36 SigningFailed, 37 EntropyUnavailable, 38 InvalidKeyId, 39 ExemptFormatRejected, 40 ThresholdApprovalRefused and 41 UnresolvedSigner. Require agreement with Rust constants, header, C++ consumer and negative vectors before publishing values. Return the same unresolved result for absent and wrong-role keys without global lookup or verifier invocation. Malformed input and a resolved key with a bad signature are distinct refusals. No catch-all conversion.
- `src/canonical.rs`, `src/hashing.rs` keep the existing strict parser and SHA-256 helpers. Move production seed inputs through zeroizing secret storage, never into logs, errors, `Debug` or general JSON result objects. Retain core constant-time secret operations.

### W3x-1 review at `1189e74770`

The role check in `src/signing.rs:48-56` complements catalog membership. Preserve it in signing, attachment and verification. Extend the sign/input test at line 224 to cover attachment and verification, removed peer-auth, pending and unclassified ids, both custody ids, wrong roles and exempt DSSE. Assert zero primitive calls for ineligible ids and positive controls for both dedicated custody operations.

`src/capability.rs:34-75` accepts direct issuance only. Preserve explicit refusal without independent parent evidence. Require a complete chain verifier for delegated W7 callers before claiming support. In `src/receipt.rs:59-89`, recompute the ID directly on the verified body, including the N6 subject when present. Never rerun nonce binding during verification. A verified receipt alone cannot satisfy a presentation.

### w3x-2. Vector generation [P]

`xtask/src/pq_vectors.rs` is the new wave 3 owner module. Register in `xtask/src/{main,cli,dispatch}.rs` and route `signed_fixtures.rs` through it. Keep A4 `regen_signed.rs` as the sole public whole-tree orchestrator. Add a preview command `pq-vectors --out <new-directory>` for the build lane. Require an empty external destination, reject aliases into the checkout, and never overwrite a baseline. Emit a sorted coverage report naming input commit, exact schema and role registry digests, fixture paths and digests, expected outcomes, producer and omitted ids with explicit dependency owners. Unresolved ids prohibit a completeness claim.

At `9897f9d648` core-types gates `crypto::kat::KatSigner` behind `kat`. It implements `Signer` with deterministic pure signing and empty context. Enable it only for isolated generator and test builds. Use an explicit xtask generator feature forwarding to `chio-core-types/kat` and a test-only helper dependency. Default builds must still compile. A4 invokes the feature-enabled engine in its isolated scratch process. Never enable it globally through workspace defaults or in production consumers. Use separate public fixture seeds per role, `RoleSigner::new` and ordinary typed signing paths for all positive wrappers. Never use a KAT to implement real signing. Production entropy failures refuse. No equality assertion on independent hedged signatures.

| Source [V] | Change |
|---|---|
| `crates/sdk/chio-binding-helpers/tests/vector_fixtures.rs:46-77,200-268,286-350,498-595,787-996` | Separate case construction from file output. Replace fixed-seed ordinary signing with role-scoped KAT signing. Keep stable case ids, receipt tenant variants, allow and deny outcomes, missing-field and malformed cases. Write to the explicit preview tree or A4 scratch only. Keep canonical and hashing checks independent. |
| `xtask/src/signed_fixtures.rs:114-218` | Keep one owner for each bindings output. Rust writes wrapper and committed receipt vectors. Convert `scripts/gen-signing-wrapper-vectors.py` to independent checking of canonical bytes and wrapper construction. Keep its recorded Python version at 3.12. A check must never rewrite the expected value. |
| `xtask/src/broker_receipt_vectors.rs:32-34` | `chio.broker-execution-receipt.v1` uses SecretBroker. Require the frozen broker body and verify the emitted record against an external pin. |
| `xtask/src/cage_vectors.rs:51-53,90,132-134` | Cage launch policy uses OperatorConfig. The separate manifest seed uses Manifest. Sign the frozen signer-id body, remove the carried full-key hex and test swapped authorities. |
| `xtask/src/vector_seeds.rs:28-31,88-96,156-169` | Delete FROST seed projection with the retired family. Derive tenant receipt from its verified source, then sign the changed body under Receipt and check under a pinned key. Browser and fuzz outputs come from these same cases. |
| `xtask/src/recovery_authority_vectors.rs:117-149,313` | Grant, coverage and provider finality are FlowRecovery in `9897f9d648`. Keep separate fixture identities, test the other recovery roles as refusals. Remove the old declassification-grant signer. Preserve the negative case by mutating a valid recovery fixture and asserting the exact refusal without recreating a deleted signer. |
| `xtask/src/codegen/signed_ids.rs`, `xtask/src/vectors.rs:9-49` | Derive wrapper coverage from the actual registry, including the any-role path but excluding unsigned and exempt entries. Report the latter separately with signing refusal or format-specific tests. Preserve sorted workspace-relative paths in the SHA-256 manifest. |

**Identity defect requiring coordinated repair.** At `4a714068aa`, `recovery_authority_vectors.rs:127-136` hashes serialized signed coverage objects. `crates/security/chio-flow/src/recovery_authority.rs:460-469` repeats the error. A deterministic writer hides it. Require one common core helper on both paths, binding the sorted list of body references including signer ids. Preserve the principal and issuer order, reject duplicate identities, and remove signatures from the preimage. T2-10 approved `chio.recovery.authority-coverage.v2` at 23:43 ET. Follow [w1a](w1a-core-suite-types.md) for core-types `src/recovery/domains.rs:125`. Sort typed canonical body references by principal then issuer id. Reject duplicate principals or issuers, ambiguous ordering, missing and extra references and wrong domains. Verify each proof against independent FlowRecovery pins and its assigned bindings and obligations before counting. A valid digest cannot excuse an invalid proof. Do not unilaterally change the generator while the verifier hashes the old representation. Record owner agreement with w1a+ and w2-sweep-1 and require cross-checks before enabling this family.

### w3x-3. Integration and handoff

- `xtask/src/signed_fixtures.rs` owns step ordering and closed-set declarations. Remove FROST steps and corresponding seed sets (538-581, 613), retired Sigstore root pattern (999 at the pinned stack) and removed pheromone sets (858-865) with their owners. Preserve unrelated steps. Keep A4's exact owner coverage and refusal of path overlap. No unowned outputs at final regeneration.
- `xtask/src/{fixtures_facets,fixtures_facets_meta,fixtures_runtime_policy}.rs`: remove retired pheromone fixture producers with the matching cut. Resolve the runtime admission report in `fixtures_runtime.rs` against the final registry before removal. `launch_acceptance.rs:23` keeps the agent-web external projection manifest as unsigned-body at `4a714068aa`. The proof-room bundle remains an exempt DSSE payload. Neither is wrapper-signed. These are fixture consumers. The deleting owner must supply Step 1 evidence before a registered family disappears.
- `xtask/src/adapter_no_bypass/nonce_signing.rs`: update the census and its synthetic source tests to match w3a's Dispatch issuer. Keep independent wrong-location and untracked-constructor failures. `xtask/src/codegen/`: preserve a3 and the freeze's Rust wire generation. Require the signature-trait assertions on generated types and SDK lists partitioned by the live registry.
- `xtask/src/proof_fixtures.rs` [P] owns the development-only replacement for `chio proof fixture`. w3x defines its task and output contract now. Coordinate the actual move with w6-cli when proof dependencies compile. Replace the two CLI subprocesses in `signed_fixtures.rs:705-729` atomically with that removal. Do not introduce a normal dependency on the CLI or proof-room into the early xtask frontier. w6-cli verifies release CLI command removal and absence of fixture seed material in its build. w3x checks output coverage with the A4 owner set.
- Build the WS5 corpus under `tests/bindings/vectors/` in preview space. Cover `signing/wrapper`, `signing`, `receipt`, `receipt/committed`, `capability`, `capability/delegation`, `manifest`, `keyid`, `checkpoint`, `dpop` and `negative`, each with `v1.json`. Keep the file version separate from wrapper version 2. Import pinned ACVP and Wycheproof results through the cross-check owner for `mldsa/kat` and `slhdsa/kat`. Preserve original case identities and provenance. No synthetic substitute for an unavailable reference case. Provide explicit pinned test policy alongside untrusted case data. Check every case independently on read.
- w3x publishes only a preview receipt to the lead and SDK lane. The wave 8 owner alone writes final vectors, seed files, manifests, hashes and baselines. A preview reports each missing family as blocked. SDK work may start against covered frozen families only.

## 4. Plan corrections that apply

- Master plan sections 3, 5, 8 and 12 govern. `trustedIssuers` is mandatory despite the optional WS5 spelling. Signature verification and archive verification have distinct results. Identity uses body-only rules, with signer id where the approved reference requires it. Exact file hashes apply to distribution bytes only.
- “First” in wave 3 means first SDK deliverable. It cannot be the first compiled crate. At `9897f9d648`, `crates/platform/chio-manifest/Cargo.toml:20` depends on `chio-core`. Both w3x crates depend on `chio-manifest`, and helpers also depend on `chio-core`. Prepare in parallel, then land w3d-1, w3-sweep-2's manifest slice, w3x, and finally w3-sweep-5.
- New helper error arms belong here. C numbers, ABI 2 symbols, headers, ABI test list and C++ callers are the coordinated w3-sweep-5 change. The KAT signer never crosses that boundary. A public software seed operation must use the normal hedged implementation.
- Do not manually edit generated coverage files. Follow the cutover whole-workspace generator ruling in `cutover-wave-items.md`. Coordinate lock changes and non-generated pins with the lead. Record `pq_vectors.rs`, `proof_fixtures.rs` and any lock change for the final proof-coverage refresh and security CI contract check.

## 5. Dependencies and overlaps

1. Verify the integrated equivalents of a1a, a3, a4, a4b and the applicable Solana and fixture removals on the actual base. At `8289ac7a64`, neither a4 tip `407f0f9b05` nor a3 tip `2db7393e7a` was an ancestor. Inspect content for squashes. The stack evidence above does not establish a remote merge.
2. w1a/w1b and the envelope layer supply the signer, role and typed artifact APIs. `9897f9d648` has 36 roles versus 33 at `4a714068aa`. Retain this 36-role checkpoint. Lead B3 adds ChannelFunding, ChannelReservation and ChannelReleasePublisher at `c18fb537ed` (39). Preserve that checkpoint too. B2 adds EconomicAnchor (40) for the three v1 economic ids and the v2 unsigned checkpoint identity in w1a. Require exact role assignments and distinct pins, re-signing stability, bad-proof refusal and single-use CAS evidence from the consuming lane. Verify disjoint pin checks, the three FlowRecovery rows used here, the channel changes and all unsigned-body transitions before declaring final registry coverage. Count the actual registry. Do not hardcode a historical row total.
3. w3x-1 requires w2c's receipt and capability forms, w3d-1 and w3-sweep-2 manifest. Align with the frozen kernel artifacts and f2-edge-guards section 3.8. w3x-2 also needs w2-sweep-2 (`chio-eval-receipt`), w1-sweep tooling and the generated schema contracts. Do not add a kernel dependency to the binding helpers merely to claim admission.
4. Freeze each family before admitting its preview. Require f1-key-log, f1-seal, f1-quorum and f1-kernel-artifacts for the corresponding evidence, T2-6 for additional receipt and capability forms, T2-10 for recovery and cage, f2-secret-broker for broker and the DPoP owner for proof expectations. Hold incomplete families. Require all final rows and the w6-cli handoff before wave 8.
5. `xtask/Cargo.toml` has a later dev edge to `chio-formal-diff-tests`. Apply map rule 4. Run production binaries on the committed stack. Probe independent tests only in a disposable lane copy excluding that dev edge. List each test target, exact probe command and result in the ledger. w4-sweep reruns all xtask tests against the committed graph and clears the ledger with a SHA.

## 6. Must not change

Keep the JSON bound, RFC 8785 canonical bytes, existing hash helpers, scoped trust and policy checks, A4 scratch protections, pinned external corpora, vector case identity, SHA-256 manifest ordering and exact workspace-relative path format. Preserve the old negative semantics as refusals. Do not add a version fallback, a second registry, opaque success booleans, private key logging or a test-only path in shipped libraries.

## 7. Tests

Add the following cases. Keep existing tests in `tests/duplicate_keys.rs` and `tests/vector_fixtures.rs` under their current names, porting fixtures and expectations. No guarded regression removal is authorized.

| File | Required cases and evidence |
|---|---|
| Helper `src/signing.rs` | `strict_text_roundtrip_and_malformed_refusals`, `wrapper_matches_frozen_152_bytes`, `attachment_rejects_changed_body_schema_or_pin`, `generic_signing_refuses_custody_and_unsigned_ids`, `entropy_failure_returns_no_signature`. Test valid hedged signatures twice without comparing bytes. |
| Helper `src/receipt.rs`, `src/capability.rs`, `src/manifest.rs` | `receipt_denial_verifies_without_authorizing`, `unsealed_receipt_cannot_claim_archive`, `capability_requires_independent_root_and_every_link`, `manifest_refuses_another_servers_valid_key`. For each include wrong role, missing pin, empty trust, duplicate id, key-id mismatch, nested duplicate member, limit and limit plus one, and one verified positive. |
| Helper `src/error.rs` | `core_errors_have_distinct_binding_codes`. Pin names and variant coverage. Add `unresolved_signer_is_indistinguishable_across_roles`. Use well-formed bad signatures with absent and wrong-role ids, identical redacted public errors, one scoped lookup, zero verifier calls. Repeat with the resolved key and require signature rejection. Exercise dual-fault wrong length plus wrong label on both wire forms with zero decoding and no resolution. No leaked credential, id or alternate role in output. Test ABI numbers separately in w3-sweep-5. |
| `xtask/src/pq_vectors.rs` | `two_preview_runs_match_byte_for_byte`, `registry_partition_has_no_holes_or_overlap`, `preview_refuses_checkout_alias`, `unknown_case_and_duplicate_case_fail`, `omitted_family_blocks_completeness`, `manifest_detects_one_byte_change`. Verify the independent wrapper recipe: 24 bytes including terminal NUL, SHA-512(schema id), SHA-512(canonical body). |
| `xtask/src/recovery_authority_vectors.rs` | `coverage_digest_survives_resigning`, `coverage_digest_binds_signer_and_body`, `coverage_matches_flow_verifier`, `coverage_rejects_ambiguous_missing_extra_duplicate_and_wrong_domain`, `bad_coverage_proof_cannot_count`. Compare a shared case with the production verifier in the chio-flow lane without adding an xtask dependency on it. |
| `xtask/src/adapter_no_bypass/nonce_signing.rs` and `xtask/src/vector_seeds.rs` | `dispatch_issuer_census_refuses_an_extra_mint`, `tenant_projection_refuses_unknown_source_signer`. |

Negative corpus cases require exact expected errors. Include a valid signature over the former 88-byte input, wrong registered id, unknown id, old key, algorithm field, changed body, changed key, changed signature, wrong role, expired capability, bad delegation at each position, stripped archive seal, forged unsealed revocation, omitted provisional revocation, roster link lacking inclusion, and a content hash supplied as a bearer handle. Verify the expected rejection stage. A fixture invalid for multiple unrelated reasons is insufficient. For Genesis, test the approved out-of-log enrollment, wrong cold root, swapped bootstrap and checkpoint keys, changed role, wrong derived log id and enrollment failure before activation. No enrollment leaf.

Include the independent f1-seal grant and revoke controls. Bind both checkpoint actions to the trusted log, original grant and checkpoint. Vary only the derived log id with identical seal key and tree size. Refuse a swapped revocation, omitted log id, stale grant digest and any log id on the release branch. Enforce the receipt coordinate `receipt_key_log` with positive u53 tree size. For text validation use a dual-fault wrong-length and wrong-label input and require the length error first. For B3 check both reservation wrappers over identical canonical content and ordered signer identities. Refuse one missing signature, swapped roles, reused keys, changed body or substituted payer, even when the remaining signature is valid.

Review bar: role and domain separation, verified-value consumption and key pinning are in section 3. Signature-independent identity and hedged behavior have distinct tests. Keep secret handling inside core. Bind each verification to the same immutable policy snapshot and canonical input used for the operation. Replay and archive semantics remain the consumer's explicit responsibility.

## 8. Acceptance evidence

Run on the assigned build lane only. Commands below specify the target interface. Require exit 0 and preserve output and exact SHA per step. Use the helper KAT dev dependency in tests only. Designate fixture-bound checks that cannot run until wave 8 by name and path, with no blanket skips.

```sh
cargo test --locked -p chio-binding-helpers --lib
cargo test --locked -p chio-binding-helpers --test duplicate_keys
cargo clippy --locked -p chio-binding-helpers --all-targets -- -D warnings
cargo build --locked -p xtask --bins
cargo clippy --locked -p xtask --bins -- -D warnings
cargo build --locked -p xtask --bins --features pq-vectors
preview=$(mktemp -d)
cargo run --locked -p xtask --features pq-vectors -- pq-vectors --out "$preview/one"
cargo run --locked -p xtask --features pq-vectors -- pq-vectors --out "$preview/two"
diff -ru "$preview/one" "$preview/two"
python3 scripts/check-pq-cutover-frontier.py validate
```

Require named tests executed, builds clean, no diff, no tracked baseline writes and no undeclared registry gap. Inspect normal release feature graphs for helpers, FFI and CLI and reject any path to `chio-core-types/kat`. For the SDK handoff record Rust vector digests, exact Go byte reproduction and Python and Node verification separately. Pending consumers remain open.

After the formal dev edge clears, and then after final regeneration on the wave 8 head respectively:

```sh
cargo test --locked -p xtask --all-targets --features pq-vectors
cargo test --locked -p chio-binding-helpers --test vector_fixtures
cargo xtask regen-signed --check --scratch /srv/build/cargo/pq-regen-scratch
cargo xtask freeze-vectors --check
sha256sum -c tests/bindings/vectors/MANIFEST.sha256
```

The command above assumes a4b removed the completeness switch and every signed file now has exactly one owner. On A4 before a4b, include `--require-complete`. Never retry a completeness failure by dropping the flag.

Require all targets green, every guarded deferral restored, zero unowned or stale outputs, every hash OK, and no change in checkout status. Run the A4 check with the scratch lease and outside any concurrent write pass. Full cross-architecture, SDK and release gates remain separate.

## 9. Unverified and held

No implementation, test execution, CI status or artifact acceptance is asserted. Confirm the actual integrated APIs and ABI numbers, A4 feature propagation, preview isolation, external corpus pins and per-family freezes on the selected base. The approved recovery coverage digest requires coordinated implementation and replay. The proof fixture relocation depends on the w6-cli dependency graph. These obligations cannot be waived by a partial preview.
