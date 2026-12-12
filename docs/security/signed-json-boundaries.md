# Signed JSON input boundaries

This inventory accompanies correction 1F of the security assurance work. It
records the actual input check before signature verification or digesting. It is
not a claim that the whole TCB migration is complete. Production simulation now
uses the signed receipt boundary described below.

The October 2 [HTTP ingress contract](http-ingress-contracts.md) additionally
records 109 request extractors, original-byte validation on all 104 control-plane
JSON bindings, explicit format/transport dispositions and shared-reader callers.
Remaining API-protect JSON and form-reader work stays explicit. Decoder census
counts below are historical observations, not the total remaining ingress scope.

## Numeric contract decision (2026-10-04)

This decision records the contracts implemented at `9552bf14eccaca117471859f2ff78bd695503b79`
and reconciles [SF6](../reviews/2026-10-01-execution-review-signed-input-frost.md).
For current boundary work, it supersedes the uniform strict-form selection rule
and simulation entry-point requirement in
[correction 1F](../superpowers/plans/2026-09-26-security-engineering-excellence.md#correction-1f-name-the-strict-canonicalization-boundaries-before-adding-a-new-signed-payload-s2).
The original plan and dated execution assertions remain historical records.

Select the reader from the producer's numeric and byte-identity contract:

- External signed producers that promise the I-JSON profile use `canonicalize`
  or `decode_external` before typed projection and signature verification.
- Native signed artifacts use `decode_signed` to reject original duplicate keys
  and unsupported numeric lexemes while preserving full-width `u64` and supported
  canonical/Serde number spellings, including whole-valued floats. Their owners
  still verify signatures, trusted issuers, bindings and authority windows.
- Chio-owned canonical wire and storage records use `decode_canonical` or
  `decode_canonical_with`, requiring the complete typed canonical export to equal
  the original bytes. This contract preserves native integer width.
- Unsigned documents use `decode_document` for duplicate rejection and ordinary
  Serde numeric conversion, including decimal spellings such as `0.50` and
  `1e-05`. Mixed documents retain separate original-byte checks on signed slices
  before the surrounding document is projected.

The simulation report uses the native signed receipt contract. SQLite receipt
readback applies `decode_signed`; the kernel's
`validate_response_simulation_receipt_binding` reconstructs the complete receipt
body from closed report metadata and checks its canonical identity.
`verify_response_simulation_receipt` additionally requires an independently
selected signer and configuration digest. The resulting report remains advisory
and cannot supply live admission authority. The original simulation checklist
item is superseded by this named contract; no new simulation execution is claimed.

`from_wire` establishes only the requested byte bound and UTF-8, while `new`
marks an existing buffer without enforcing a bound. Closed typed readers and
private producer reparses retain their explicitly checked owner contracts.
Parsing and exact-byte equality do not establish authentication by themselves.
The [checked decoding contracts](#checked-decoding-contracts-october-2-2026) gate
pins source-observed methods and reader evidence; it remains lexical and does not
prove control flow, same-byte use, signature validity or complete ingress coverage.

This is a documentation reconciliation of current behavior. Exhaustive ingress
enumeration, the remaining reader queue, owning runtime regressions and required
exact-candidate full/native/hosted qualification remain open. Historical test
counts below retain their original source scope. Correction 1F's unchecked items
are preserved; this decision does not mark unexecuted work complete.

Choose the decoder from the producer and its numeric contract.
`UntrustedJsonText::from_wire` checks the original byte limit and UTF-8;
the separate `new` constructor does not enforce a size bound.
Parsing alone never authenticates a signature, issuer, tenant or authority window.

| Method | Contract and intended producer |
| --- | --- |
| `canonicalize` | Validate original I-JSON and return canonical bytes. Reject duplicate keys and numeric aliases outside that strict external signing profile. |
| `decode_external` | Apply `canonicalize`, then project into a DTO. Use only when the producer promises the external I-JSON signing profile. |
| `decode_document` | Reject original duplicate keys, then use ordinary Serde numeric conversion. Unsigned provider responses, tool arguments, MCP requests, OpenAPI documents and operator policy JSON accept finite floats and full-width native integers. |
| `decode_signed` | Parse native signed JSON without losing numeric information. Preserve native `u64`, reject duplicate keys and unsupported numeric lexemes, then run the owner's signature and authorization checks. |
| `decode_canonical` | Decode a complete typed native document, serialize it canonically and require exact original-byte equality. Intended for Chio-owned canonical wire and storage formats. |
| `decode_canonical_with` | The same exact-byte contract using an owner-supplied canonical serializer, including serializers for private types. |

Ordinary producers may emit `21.0`, `0.0`, `0.50` or `1e-05`; unsigned document
readers accept these spellings. They also preserve `9007199254740993` as an integer.
These examples are not interchangeable with signing-profile acceptance tests.
Normalized tool invocations use the native canonical encoder and validator, with
exact bytes and object shape checked before evaluation. Streaming gates retain
the original forwarding bytes while evaluating the normalized invocation.

API-protect request bodies contain unsigned `arguments` or `parameters` alongside
signed credentials. Governed intent context and normalized runtime evidence are
also unsigned. The reader validates credential slices before document projection,
including the reserved call-chain proof and continuation keys inside context.
Signed plan/outcome fields, headers, delivery reports, receipts and nonces retain
their signed reader. CLI operator policies and normalized runtime evidence use
an explicit document reader; signed appraisal and mixed imports remain strict.
Private relay/iroh seed DTOs have a separate closed, direct typed reader so secret
strings enter zeroizing fields without an intermediate JSON value tree. Formatting
is permitted; duplicate/unknown fields and insecure file custody are rejected.

| Boundary | Current entry point and protection | Disposition |
|---|---|---|
| Authority deployment file | `chio-active-response-authority/config.rs::load_runtime_config`: bounded no-follow file, typed decode, validate, `canonical_json_bytes(&deployment) == original bytes` | Equality rejects aliases before the configuration digest is used; retain required mode and schema v2. |
| Authority SQLite payloads | `chio-active-response-authority/store.rs::decode_canonical`: bounded decode and exact canonical byte equality | Retain equality before logical-store digest and signature checks. `prepare_logical_records` only reparses bytes this process just constructed. |
| Signed tool/cage manifest file | `chio-manifest/admission.rs::read_existing_signed_manifest`: bounded file, then `UntrustedJsonText::decode_signed` before typed decoding; `input_schema` contains arbitrary JSON | Token validation rejects nested duplicate keywords and rounded fractional aliases. Existing signed schemas permit whole-valued floats and full-width integers, so the precision-preserving parser is required here too. All 68 manifest unit/integration tests passed, including alias refusal and ordinary/pretty/canonical serializer roundtrips. |
| Broker daemon configuration and authenticated payloads | `daemon_runtime.rs::load_existing`, `daemon.rs::decode_canonical_payload`, `authority_ipc.rs` request/response, and `ipc_client.rs::decode_canonical_response`: typed or value canonicalization followed by original-byte equality | Equality already prevents normalization aliases. Keep it before signature/reservation or dispatch. It also preserves the established full-width integer wire contract. |
| Broker direct execute and prepared connection | `service_parts/part_03.rs::decode_canonical_ipc_request` parses the exact bounded envelope; daemon `execute` and `prepare_dispatch` use `decode_canonical_payload` before authority checks. Prepared execution additionally compares the entire frame digest; client outcome payloads use `decode_canonical_response`. | Existing canonical equality covers the signed payload before dispatch. The prepared endpoint's preliminary typed decode does not grant execution authority; the production handler still applies canonical and signed-registration checks. This disposition is source review, not a new native-runner qualification. |
| Active-response authority IPC | `active_response_authority/protocol.rs` and `client.rs`: bounded frame, typed decode, exact original-byte equality before exchange verification | Retain equality and authenticated tenant/deployment/store/request binding. |
| Tool and child receipt `raw_json` | `receipt_store/support/receipt_verify.rs::decode_verified_chio_receipt` and `decode_verified_child_receipt`: `UntrustedJsonText::decode_signed` validates tokens before typed decoding and existing signature/action-hash verification | P1 repair implemented. The full receipt-store library subset passed 350 tests (2 existing scale tests ignored) before equivalent shared-module relocation. Nested duplicate and precision-alias refusal, full-u64 preservation and both historical writer encodings have dedicated regressions. All four relocated-reader regressions, both default/no-default shared-parser tests, the unchanged 43 canonical tests and strict all-target Clippy passed. Independent review accepted this bounded repair. No history is rewritten. |
| Receipt checkpoint `statement_json` | `parse_persisted_checkpoint_row`: directly decodes `KernelCheckpointBody`, then cross-checks columns, signature and chain. The cached-head append path directly decodes the same type and compares its authenticated body digest and mirrored columns. | Source review found a closed `deny_unknown_fields` body with integer and string/hash/key fields, no floats or arbitrary JSON maps. Direct struct decoding already rejects duplicate fields and fractional integer aliases. Ordinary whitespace/key ordering remain compatible; no blanket I-JSON narrowing or extra per-append signature verification was added. |
| Signed receipt lineage readback | Both ordinary and retained `ReceiptLineageStatement` readers share `decode_verified_lineage_statement`: token-preserving parsing, signature verification, and requested-child binding. | Rejects changed signed bodies and valid statements substituted for another child. The mixed lineage table also contains unsigned backfill metadata; this change covers APIs that return signed statements. |
| Signed economy readback | `decode_verified_signed_export` protects all 40 stored export readers in `underwriting_credit.rs`, `liability_market.rs` and `liability_claims.rs`, including reports, provider resolution, supersession and predecessor comparisons. | Token parsing rejects duplicate keys and precision aliases before typed decode; signature verification now runs on read as well as insertion. Embedded signer integrity is not independent signer authorization. Historical ordinary/pretty/canonical encodings and full-width monetary values are retained. |
| Keyring stored canonical records | `chio-keyring/lib.rs::from_bounded_json`, used by signed event/checkpoint/activation/time/router and witness/verifier readers: bounded typed decode, then exact original-byte equality with canonical serialization | All writers use canonical bytes. The shared reader now rejects whitespace, escaped-string and ordering aliases before returning the signed value, while preserving full-width `u64`. The alias regression failed before repair; all 79 keyring tests pass, including signed timestamp preservation, durable restart, coherent synchronization snapshots and semantic vectors. |
| Keyring canonical IPC and enterprise receipts | `ipc.rs::read_canonical_frame`, `enterprise_receipt.rs::from_canonical_bytes`: bounded typed decode plus exact original-byte equality | Alias rejection is explicit. Signature and role checks remain separate and required. |
| Simulation report | The native receipt store applies `UntrustedJsonText::decode_signed` before typed receipt decoding and signature verification; `validate_response_simulation_receipt_binding` decodes closed report metadata, reconstructs the complete receipt body and recomputes the model. | Uses the native signed receipt numeric contract. Independent verification requires the expected signer and deployment digest. The advisory report cannot be decoded as live admission or dispatch authority. See [production response simulation](../reviews/2026-09-27-production-response-simulation.md). |

The direct broker execute/prepared, checkpoint, signed lineage and economy
entries above were inspected in the next execution batch. The [readback
checkpoint](../reviews/2026-09-27-signed-readback.md) records the implementation
and focused evidence. This is a census of the named entry points, not a proof
that every signed JSON decoder in the workspace has been enumerated. The
[simulation checkpoint](../reviews/2026-09-27-production-response-simulation.md)
records the report implementation and its focused verification separately.

## Constrained input migration (2026-09-27)

`chio_core_types::canonical::UntrustedJsonText` now owns the parsing decision.
It borrows the original text, so database readback does not copy a large
string just to mark it untrusted. It has no raw accessor, implicit string
conversion, serde implementation or payload-bearing Debug. `from_wire` checks
byte bounds and UTF-8; `new` only marks an owner buffer and does not enforce a
size bound. Neither constructor asserts signature validity or authorization.

- `canonicalize`: strict external I-JSON.
- `decode_signed`: token-preserving native JSON with full-width integers.
- `decode_canonical`: exact canonical wire/storage bytes, followed by the
  caller's existing signature, role and binding checks.

Receipt, signed export, lineage, manifest, keyring, broker IPC/config and
response-authority owners use this API. The old public parser entry point was
removed. Broker credential mutation retains its dedicated zeroizing parser;
closed checkpoint bodies retain their typed integer-only decoder. These are
explicit contracts, not permissive fallbacks. The constructor census and the
remaining raw decoders in migrated files are pinned in
[trust-boundary-inventory.json](trust-boundary-inventory.json), checked by
`scripts/check-trust-boundaries.py`. The September 28 expansion below also pins decoder-bearing files across
`crates/`. The gate requires review when a new file or decoder spelling appears;
it does not infer the trust classification of arbitrary APIs.

`UntrustedJsonError` supplies registered rule codes, redacted Display/Debug and
inspectable sources. Receipt-store waiter snapshots share the original parser
error through `Arc`, preserving its variant and source. Wire `PortError` remains
a deliberate code-only projection; response-authority decode/canonical/frame
rules retain their existing protocol codes.

Broker IPC has its own bounded diagnostic grammar. JSON and clock errors map to
distinct `signed_json_*` and `clock_*` reasons, with `chio.broker.` on signed
execute-failure receipts. Their local typed sources retain the registered URNs.
Putting a full URN after the broker prefix would create an invalid diagnostic;
the signed-envelope regression rejects that former mapping and verifies the
correctly bound failure receipt.

## September 28 continuation

The bounded reader now also owns federation authority profiles, issuance and
revocation requests, peer pins, portable passport envelopes, classifier field
paths, declassification request hashes, and broker audit/provision/receipt readers.
Public signed input keeps the lossless native integer contract. Stored and IPC
canonical records enforce exact bytes before their existing signatures and bindings.
Broker and authority input errors retain the structured parser source.

Authority private-key custody now uses exact canonical JSON and zeroizing seed
fields. Its Debug output is redacted, and its serialized writer returns a
zeroizing string. Canonical private decoding also wipes string values and keys
in the intermediate value tree. String escaping writes directly into the output.
No compatibility parser accepts older pretty-printed custody.
The quorum-certificate store uses constrained readers for all persisted record forms.
`TODO(pq-code)`: confirm the quorum-certificate store's reader inventory.

At that checkpoint the source gate inventoried 44 constrained constructors and ten sealed
result types; it ignores decoder spellings inside comments and literals. This
expands the reviewed owners, not the claim to every decoder in the workspace.

## Signed-reader batch (2026-09-28)

At the preceding `f16d4e781c` checkpoint, the source gate pinned 114 constrained-reader constructor occurrences in 88
registered signed-reader files. Its wider lexical census contains 556 files and
1,881 decoder spellings, including imported serde aliases, `from_reader`,
`Deserializer` and custom `Deserialize` implementations. Multiplicity is retained.
New decoder files fail until their disposition is recorded. The source filter
excludes named test modules and masks `cfg(test)` items; it is not Rust name
resolution and can include test fragments with unconventional names.

That checkpoint separated 447 `raw-input-baseline` files,
86 typed-value conversion files, 14 example/fuzz files and nine reviewed signed
owners that still contain individually classified raw conversions. A baseline
entry does not establish that input is unsigned, authenticated or safe. Those 447
files formed the semantic review queue; the continuation below reduces it. Packet 10.2 remains open.

| Migrated owner | Enforced boundary |
| --- | --- |
| Credentials and financial passports | Bounded original bytes before `Value`; native integers retained; bundled source artifacts require exact canonical bytes, artifact digests and existing source-signer checks. |
| JWT and SD-JWT | Shared strict header/payload reader; segment bounds before base64 allocation; Chio-issued tokens are RFC 9964 JOSE (`kty` `AKP`, `alg` `ML-DSA-87`, `kid` = signer `KeyId`) with the signature over the original compact preimage, an exempt format of [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 4. SD-JWT also requires its supported signed header, bounds disclosures and preserves holder/disclosure-digest checks. |
| Passport, issuance and certification registries | Bounded file reads, strict JSON, existing artifact validation plus exact map-key identity. Lifecycle timestamps must be present and nonzero. Stored challenge/request identity and expiry must agree with their row projections. |
| Reputation policy files | Explicit YAML extension remains local operator configuration. JSON determines signed shape before typed decoding; malformed signed documents cannot fall through to a plain-policy/YAML interpretation. |
| Finding purchase, recovery, status and finding artifacts | Shared exact typed-canonical reader with existing explicit I-JSON preflight. Duplicate canonical serialization was removed. |
| DSSE | Bounded DSSE payload before base64 allocation and PAE construction (an exempt format, [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 4); exact statement and embedded-receipt canonical bytes. Existing signature and binding checks remain separate. |
| Quorum certificates | Exact certificate bytes: exactly `t` ML-DSA-87 signatures from distinct members in ascending `member_id`. Existing roster, epoch and binding checks remain separate. |
| Federation transport | Catchup, fanout, revocation and bilateral messages apply bounded strict decoding before their existing authenticated lane checks. |
| Durable SQLite evidence | Tool outcomes, admission participants and projections, nonce/output/egress evidence, attested Finding batches and outbox use bounded original-byte decoding while retaining canonical/digest/row checks. These records are not all independently signed. |
| IOU settlement | Insert/read verify the envelope signature; readback requires canonical bytes and matches receipt ID, tenant, IOU ID, amount, currency, timestamp and issuer to their stored projections. Embedded issuer integrity is not independent issuer authorization. |

The [execution record](../reviews/2026-09-28-signed-reader-tenant-execution.md)
records focused tests and calibrated production-reader bypasses. No hosted or
workspace-wide qualification follows from this reader migration.

## Kernel and SQLite continuation (2026-09-28)

All 73 baseline reader files in the kernel and SQLite store now have semantic
contracts. Original-byte inputs use bounded native or exact canonical decoding;
retained typed conversions, strict I-JSON preflights and closed checkpoint
readers retain explicit owner contracts. The gate pins 240 constrained-reader
constructors across 162 registered files and rejects unregistering a reviewed
owner or returning it to the raw-input baseline. The remaining baseline is 374
files in other owners, not 374 demonstrated vulnerabilities.

Retained admission requests require the v4 authority profile. Old persisted
schema acceptance and optional-profile branches are removed from these readers
and their producers. Current cryptographic hash layers retain their original
domain strings. Transient credentials remain excluded; retained evidence still
requires fresh authority verification before dispatch.

Terminal authorization consumption retains the signed source receipt and checks
its source/consumer signatures, exact operation and context, capability, request,
tenant, parameter hash, outcome and version. The proof has private fields and no
Deserialize implementation. Its private wire DTO must pass source verification
and exact canonical equality before a proof is constructed. SQLite readback
reconstructs only the historical predecessor and repeats verification.

Touched local parser errors preserve structured causes with redacted display
and debug output. String-only external adapters retain registered redacted
projections. The [execution record](../reviews/2026-09-28-kernel-admission-reader-execution.md)
records runtime checks and the deliberate parser and tenant-binding mutations.

## Checked decoding contracts (October 2, 2026)

The inventory now records `path::reader::constructor#occurrence::method` in
`decoding_contracts`. Function bodies are balanced, and repeated function names
receive occurrence suffixes. Each constructor is matched to its own method
chain, closure receiver or local binding, including direct local aliases.
Switching signed, canonical or external decoding to `decode_document` changes
the contract even when all constructor and method totals remain equal.
Unresolved constructor receivers fail the check and cannot be approved by
copying their observation into the inventory.

Unsigned provider and operator documents keep their explicit document methods.
Discarded `from_wire` results are recorded as `bounds_only`: they enforce size
and UTF-8 but do not establish duplicate rejection or a numeric contract. This
preserves the direct private seed, YAML and streaming readers without claiming
that every `UntrustedJsonText` construction decodes JSON.

Each non-baseline `decoder_file_contracts` entry also supplies named `readers`
and their checked source APIs. The scanner independently derives their raw
decoder sites and requires the evidence in the same function, or an actual
call to a named constrained helper. A declaration, comment, string, nested
uninvoked helper or unrelated function cannot supply that evidence. Closed
checkpoint decoding also checks the source DTO's denied unknown fields and
integer/string/hash/key field types. Private producer re-parses have explicit
source rules linking the named producer and validation APIs. The inventory
cannot define new API patterns or turn an unchecked observation into evidence.

Typed `from_value` projections and `Deserializer` callbacks retain their
existing classifications. Their evidence establishes a typed conversion site,
not original-byte validation, a byte limit or authentication. Example/fuzz and
test-only dispositions require matching source location or conditional scope.
Repeated identical callback evidence is compacted only after checking every
function body. A failed body remains a separate failed observation.

These checks close the documented inventory-only promotion and method-downgrade
paths without changing the 45 raw-input baseline classifications. They remain
lexical review tripwires. They do not resolve Rust types, expand macros, follow
arbitrary re-exports, prove control flow, or establish that a constrained call
consumes the same bytes as another call in its function. A source and inventory
change together still requires review. Runtime tests own duplicate/number
semantics, signature and issuer verification, row identity and authority checks.

## Execution review (October 1, 2026)

Reviewed at `a2630c20a1` in the [signed input and FROST review](../reviews/2026-10-01-execution-review-signed-input-frost.md), [trust, guard, platform and economy readers review](../reviews/2026-10-01-execution-review-trust-guard-platform-economy-readers.md), [campaign audit](../reviews/2026-10-01-execution-review-campaign-audit.md). The cross-cutting verdict is in the [pass 9 execution review](../reviews/2026-10-01-execution-review.md).

**Review verdict at that checkpoint:** The document omitted ten later reader batches and three methods added to `UntrustedJsonText` (`decode_external`, `decode_document`, `decode_canonical_with`). The method table above now records all six contracts; historical batch counts below their dated headings remain checkpoint observations.

Findings at that review checkpoint:

- **TR10, Low.** This document still describes three of the six decode methods.
- **SF1, Medium (review snapshot).** The gate then pinned constructors only.
  The October 2 contract gate above adds scoped method and raw-reader evidence.
- **CA8, Medium.** Its counts disagree with the inventory and the working queue.

The checked-contract section above records the subsequent SF1/CA2 gate changes.
It does not close the remaining raw-reader migration or establish exhaustive
workspace ingress coverage.
