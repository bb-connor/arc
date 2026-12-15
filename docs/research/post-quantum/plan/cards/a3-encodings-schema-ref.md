# A3: canonical encodings file, site map and equality gate

The whole of master plan item A3, in the form the plan steward ruled on 2026-12-11: stamped patterns, not cross-file `$ref`. Schema files stay self-contained and no consumer changes.

## 1. Goal

`spec/schemas/chio-crypto/v1/encodings.schema.json` exists and holds today's 19 key, signature and `did:chio` patterns, byte for byte. A committed site map names every place under `spec/schemas` that carries one of them (261 sites in 148 files), and a committed script fails unless each mapped site is byte-equal to its definition and no unmapped key or signature pattern exists. No schema file's validation changes: nothing is loosened, nothing is tightened, no generated file moves.

## 2. Branch

`pq/a3`, from `main`.

## 3. Files and crates

All paths and counts checked on arc `origin/main` at `2949907fc5`. Paths in the tables are relative to `spec/schemas/` unless they start with another folder.

### New file `spec/schemas/chio-crypto/v1/encodings.schema.json`

Exact content. The folder already exists and holds `verification-context.schema.json`. Every definition is exactly `{"type": "string", "pattern": ...}`; the script rejects any other shape.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://chio.world/schemas/chio-crypto/v1/encodings.schema.json",
  "title": "Chio key, signature and DID string encodings",
  "description": "Canonical string patterns for public keys, signatures and did:chio identifiers. scripts/check-schema-encodings.py keeps every mapped site in spec/schemas byte-equal to the definition it is mapped to.",
  "$defs": {
    "publicKey": {
      "type": "string",
      "pattern": "^([0-9a-f]{64}|p256:[0-9a-f]{130}|p384:[0-9a-f]{194}|hybrid:([0-9a-f]{64}|p256:[0-9a-f]{130}|p384:[0-9a-f]{194}):[0-9a-f]{3904}:(ed25519|p256|p384)\\+mldsa65)$"
    },
    "publicKeySec1": {
      "type": "string",
      "pattern": "^([0-9a-f]{64}|p256:04[0-9a-f]{128}|p384:04[0-9a-f]{192}|hybrid:[0-9a-f]{64}:[0-9a-f]{3904}:ed25519\\+mldsa65|hybrid:p256:04[0-9a-f]{128}:[0-9a-f]{3904}:p256\\+mldsa65|hybrid:p384:04[0-9a-f]{192}:[0-9a-f]{3904}:p384\\+mldsa65)$"
    },
    "publicKeyLooseHybrid": {
      "type": "string",
      "pattern": "^([0-9a-f]{64}|p256:[0-9a-f]{130}|p384:[0-9a-f]{194}|hybrid:.+:[0-9a-f]{3904}:(ed25519|p256|p384)\\+mldsa65)$"
    },
    "publicKeyDelegation": {
      "type": "string",
      "pattern": "^([0-9a-f]{64}|p256:[0-9a-f]{130}|p384:[0-9a-f]{194}|hybrid:[a-z0-9_-]+:[a-z0-9_-]+:[a-z0-9_+.-]+:[0-9a-f]+)$"
    },
    "publicKeyClassical": {
      "type": "string",
      "pattern": "^([0-9a-f]{64}|p256:[0-9a-f]{130}|p384:[0-9a-f]{194})$"
    },
    "ed25519PublicKey": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "ed25519PublicKeyAnyCase": {
      "type": "string",
      "pattern": "^[0-9a-fA-F]{64}$"
    },
    "signature": {
      "type": "string",
      "pattern": "^([0-9a-f]{128}|p256:[0-9a-f]+|p384:[0-9a-f]+|hybrid:([0-9a-f]{128}|p256:[0-9a-f]+|p384:[0-9a-f]+):[0-9a-f]{6618}:(ed25519|p256|p384)\\+mldsa65)$"
    },
    "signatureEvenHex": {
      "type": "string",
      "pattern": "^([0-9a-f]{128}|p256:([0-9a-f]{2})+|p384:([0-9a-f]{2})+|hybrid:[0-9a-f]{128}:[0-9a-f]{6618}:ed25519\\+mldsa65|hybrid:p256:([0-9a-f]{2})+:[0-9a-f]{6618}:p256\\+mldsa65|hybrid:p384:([0-9a-f]{2})+:[0-9a-f]{6618}:p384\\+mldsa65)$"
    },
    "signatureBounded": {
      "type": "string",
      "pattern": "^([0-9a-f]{128}|p256:([0-9a-f]{2}){8,72}|p384:([0-9a-f]{2}){8,104}|hybrid:([0-9a-f]{128}|p256:([0-9a-f]{2}){8,72}|p384:([0-9a-f]{2}){8,104}):[0-9a-f]{6618}:(ed25519|p256|p384)\\+mldsa65)$"
    },
    "signatureLooseHybrid": {
      "type": "string",
      "pattern": "^([0-9a-f]{128}|p256:[0-9a-f]+|p384:[0-9a-f]+|hybrid:.+:[0-9a-f]{6618}:(ed25519|p256|p384)\\+mldsa65)$"
    },
    "signatureOpaqueHybrid": {
      "type": "string",
      "pattern": "^([0-9a-f]{128}|p256:[0-9a-f]+|p384:[0-9a-f]+|hybrid:.+)$"
    },
    "signatureDelegation": {
      "type": "string",
      "pattern": "^([0-9a-f]{128}|p256:[0-9a-f]+|p384:[0-9a-f]+|hybrid:[a-z0-9_-]+:[a-z0-9_-]+:[a-z0-9_+.-]+:[0-9a-f]+:[0-9a-f]+)$"
    },
    "signatureClassical": {
      "type": "string",
      "pattern": "^([0-9a-f]{128}|p256:[0-9a-f]+|p384:[0-9a-f]+)$"
    },
    "ed25519Signature": {
      "type": "string",
      "pattern": "^[0-9a-f]{128}$"
    },
    "ed25519SignatureAnyCase": {
      "type": "string",
      "pattern": "^[0-9a-fA-F]{128}$"
    },
    "didChio": {
      "type": "string",
      "pattern": "^did:chio:[0-9a-f]{64}$"
    },
    "didChioAnyCase": {
      "type": "string",
      "pattern": "^did:chio:[0-9a-fA-F]{64}$"
    },
    "didChioKeyFragment": {
      "type": "string",
      "pattern": "^did:chio:[0-9a-f]{64}#key-1$"
    }
  }
}
```

Sites per definition on `origin/main` (total 261):

| Definition | Sites |
|---|---|
| `publicKey` | 65 |
| `publicKeySec1` | 4 |
| `publicKeyLooseHybrid` | 2 |
| `publicKeyDelegation` | 2 |
| `publicKeyClassical` | 1 |
| `ed25519PublicKey` | 38 |
| `ed25519PublicKeyAnyCase` | 2 |
| `signature` | 64 |
| `signatureEvenHex` | 3 |
| `signatureBounded` | 1 |
| `signatureLooseHybrid` | 2 |
| `signatureOpaqueHybrid` | 3 |
| `signatureDelegation` | 1 |
| `signatureClassical` | 1 |
| `ed25519Signature` | 57 |
| `ed25519SignatureAnyCase` | 2 |
| `didChio` | 10 |
| `didChioAnyCase` | 2 |
| `didChioKeyFragment` | 1 |

### New file `scripts/check-schema-encodings.py`

Python 3, standard library only, same header style as `scripts/check-wire-schemas.py`. Run with `python3 -I`.

```
check-schema-encodings.py [--check | --write | --init-sites] [--root DIR]
```

- `--check` (default). Writes nothing. Exit 0 when all rules below hold, exit 1 with one line per violation otherwise.
- `--write`. For every mapped site, replaces the site's `pattern` string with its definition's pattern. The edit is textual: the script locates the JSON string token and replaces only that token, so indentation, member order and every other byte of the file stay as they are. On a tree that passes `--check` it changes nothing. This is the command the cutover runs after editing the encodings file.
- `--init-sites`. Builds `scripts/schema-encoding-sites.json` from the classification rules below and writes it. Refuses to run when the file already exists.
- `--root DIR`. Repository root, default two levels above the script. Used by the self-test.

Scanned set: every `*.json` file under `spec/schemas`, except `spec/schemas/signed-artifact-examples/**`, `spec/schemas/registry.json` and the encodings file itself. A "pattern site" is any JSON object with a string member `pattern`, at any depth, addressed by file path and RFC 6901 JSON pointer to the object.

Classification rules used by `--init-sites`:

1. **By text.** A site whose pattern contains `p256:`, `hybrid:`, `{128}` or `did:chio:` maps to the definition whose pattern is the identical string. If no definition has that string the script stops with `unknown key or signature pattern` and names the site. On `origin/main` 17 distinct strings match and each has a definition.
2. **By location.** `^[0-9a-f]{64}$` is also the SHA-256 digest pattern (448 uses), so 64-hex key sites are listed explicitly. The script embeds this table and maps each entry to `ed25519PublicKey`, or to `ed25519PublicKeyAnyCase` for the two `chio-web3` entries. An entry that does not exist, or whose pattern is not the expected one, stops the script.

   `$defs/ed25519PublicKey` in these 19 files:

   - `chio-finding/v1/admission.schema.json`
   - `chio-finding/v1/audit-epoch.schema.json`
   - `chio-finding/v1/audit-report.schema.json`
   - `chio-finding/v1/audit-round-authorization.schema.json`
   - `chio-finding/v1/authority-status.schema.json`
   - `chio-finding/v1/bond-backing.schema.json`
   - `chio-finding/v1/challenge-enforcement.schema.json`
   - `chio-finding/v1/challenge-outcome.schema.json`
   - `chio-finding/v1/challenge-verifier-profile.schema.json`
   - `chio-finding/v1/challenge.schema.json`
   - `chio-finding/v1/failed-delivery.schema.json`
   - `chio-finding/v1/finalized-bond-snapshot.schema.json`
   - `chio-finding/v1/key-revocation.schema.json`
   - `chio-finding/v1/market-penalty.schema.json`
   - `chio-finding/v1/pool-allocation.schema.json`
   - `chio-finding/v1/purchase-record.schema.json`
   - `chio-finding/v1/seller-authorization.schema.json`
   - `chio-finding/v1/status-epoch.schema.json`
   - `chio-finding/v1/verifier-report.schema.json`

   Other entries (file, pointer):

   | File | Pointer |
   |---|---|
   | `chio-finding/v1/finding.schema.json` | `/properties/issuer` |
   | `chio-finding/v1/market-terms.schema.json` | `/properties/body/properties/seller` |
   | `chio-finding/v1/market-terms.schema.json` | `/properties/signerKey` |
   | `chio-federation/v1/treaty-scope.schema.json` | `/properties/participantPublicKeys/items` |
   | `chio-frost/v1/roster.schema.json` | `/$defs/key` |
   | `chio-http/v1/http-receipt.schema.json` | `/properties/kernel_key` |
   | `chio-proof-room/v1/receipt-evidence.schema.json` | `/$defs/ed25519_public_key` |
   | `chio-runtime/v1/peer-weights.schema.json` | `/properties/signerKey` |
   | `chio-runtime/v1/pheromone-policy.schema.json` | `/properties/signerKey` |
   | `chio-runtime/v1/terminal-receipt.schema.json` | `/$defs/public_key` |
   | `chio-transaction/v1/verifier-policy.schema.json` | `/properties/trusted_market_authority_keys/items` |
   | `chio-trust/v1/financial-agent-passport-source-manifest.schema.json` | `/properties/signerKey` |
   | `chio-trust/v1/financial-passport-presentation-challenge.schema.json` | `/properties/signerKey` |
   | `chio-web3/v1/settlement-proof-bundle.schema.json` | `/$defs/bundleSignature/properties/signer_key` (any case) |
   | `chio-web3/v1/settlement-proof-bundle.schema.json` | `/$defs/identityBinding/properties/certificate/properties/chio_public_key` (any case) |
   | `chio-wire/v1/trust/fincred-settlement-reliability-body.schema.json` | `/properties/evidence/properties/sourceCompletenessAttestations/items/properties/body/properties/sourceSignerKey` |
   | `chio-wire/v1/trust/fincred-settlement-reliability-body.schema.json` | `/properties/evidence/properties/sourceCompletenessAttestations/items/properties/body/properties/checkpointAuthorityKey` |
   | `chio-wire/v1/trust/fincred-settlement-reliability-body.schema.json` | `/properties/evidence/properties/sourceCompletenessAttestations/items/properties/signerKey` |

3. **Generator input.** `spec/schemas/signed-artifact-schemas.json` is the input of `scripts/gen-signed-artifact-schemas.py`; its `overrides` are schema fragments copied into generated body schemas. It holds 5 sites, all under the artifact `chio.fincred.settlement-reliability.v1`, override key `/evidence/sourceCompletenessAttestations`: 2 by text and the 3 key members named in the last three rows above. A site in this file is addressed by artifact `schema` id, override key and pointer inside the fragment, never by array index, so adding an artifact row does not move it.

Site map format, `scripts/schema-encoding-sites.json`, sorted by file then pointer, two-space indent, trailing newline:

```json
{
  "version": 1,
  "encodings": "spec/schemas/chio-crypto/v1/encodings.schema.json",
  "exempt": [
    {"file": "spec/schemas/chio-trust/v1/passport-revocation-root.schema.json", "pointer": "/properties/signedRoot/properties/signature/properties/signer_id", "reason": "64-hex identifier, not confirmed to be a public key"}
  ],
  "sites": [
    {"file": "spec/schemas/chio-wire/v1/capability/token.schema.json", "pointer": "/properties/issuer", "def": "publicKey"},
    {"file": "spec/schemas/signed-artifact-schemas.json", "artifact": "chio.fincred.settlement-reliability.v1", "override": "/evidence/sourceCompletenessAttestations", "pointer": "/items/properties/signerKey", "def": "ed25519PublicKey"}
  ]
}
```

`--check` rules, each a separate error message:

1. The encodings file parses, its `$id` is `https://chio.world/schemas/chio-crypto/v1/encodings.schema.json`, and every `$defs` entry is exactly `{"type": "string", "pattern": <string>}`.
2. Every site in the map exists, is a JSON object with `"type": "string"`, names a definition that exists, and its `pattern` is byte-equal to that definition's pattern.
3. No site outside the map has a pattern that contains `p256:`, `hybrid:`, `{128}` or `did:chio:`.
4. No site outside the map sits at a location in the rule 2 table.
4a. **New 64-hex key sites, caught by name.** A site outside the map whose pattern is `^[0-9a-f]{64}$` or `^[0-9a-fA-F]{64}$` fails when its member name matches the key-name expression below, unless the map's `exempt` list names it. The member name is the last pointer segment, or the one before it when the last is `items` or an array index. Expression, case-insensitive: `(key|keys|signer|issuer|subject|authority|seller|buyer|witness|delegator|delegatee|operator)$|key_?id$|signer_?id$`. On `origin/main` it matches 42 of the 462 64-hex pattern sites: the 40 mapped ones and exactly two others, which `--init-sites` writes to `exempt` with a reason: `chio-trust/v1/passport-revocation-root.schema.json` `/properties/signedRoot/properties/signature/properties/signer_id` and `chio-wire/v1/federation/bilateral-signature-slice-envelope.schema.json` `/properties/signatures/items/properties/keyid` (both "64-hex identifier, not confirmed to be a public key"). An author who adds such a site must either map it or exempt it with a reason, so the choice is visible in review.
4b. **What the gate cannot catch, stated plainly.** A new 64-hex key member is missed when its name does not match the expression, or when it has no inline pattern and takes its type from a local digest definition by `$ref` (four such members exist today and are listed in section 9). These two cases are a review item: a reviewer of any PR that adds a schema must ask whether each 64-hex member is a key. The error text of rule 4a and the script's `--help` say so.
5. Every definition is used by at least one site.
6. The map is sorted and has no duplicate site.
7. The map's site count per definition is printed on success, one line per definition, then `schema encodings: 261 sites in 148 files match 19 definitions`.

Rule 3 is what keeps a new schema from adding an inline key or signature pattern that the cutover would miss: the author must add the site to the map (`--init-sites` after deleting the map, or by hand).

### New file `scripts/schema-encoding-sites.json`

Produced by running `python3 -I scripts/check-schema-encodings.py --init-sites` once on the branch, then committed. 261 entries. The worker runs this script locally; it is a few seconds of standard-library Python and is not a build.

### New file `scripts/tests/check-schema-encodings.test.py`

`unittest`, same layout as `scripts/tests/check-root-authority-schema-examples.test.py`: copies a small fixture tree into a temp folder and runs the script with `--root`.

### `spec/schemas/MANIFEST.sha256`

Regenerated in this card, because `scripts/check-chio-schema-registry.sh` recomputes it from every file under `spec/schemas` and fails on a missing entry. Run `python3 scripts/gen-signed-artifact-schemas.py` (it rewrites the manifest in the form the registry check recomputes; on a clean tree it changes nothing else). The diff must be exactly: one added line for `spec/schemas/chio-crypto/v1/encodings.schema.json` and the changed self-hash line. This is the "unless the card says otherwise" case of the house rule on manifests.

### `.github/workflows/spec-drift.yml`

The gate is a required check: `spec-drift` job `codegen-no-diff` already gates merges, and the step fails the job. In job `codegen-no-diff`, after the step "Assert Chio-owned schemas stay v1-only before release" (line 42), add:

```yaml
      - name: Assert key and signature patterns match the canonical encodings
        run: |
          python3 -I scripts/tests/check-schema-encodings.test.py
          python3 -I scripts/check-schema-encodings.py --check
```

### Not touched

No file under `spec/schemas` other than the two named above. No Rust, TypeScript, Python or Go source. No generated file: `crates/core/chio-core-types/src/_generated/chio_wire_v1.rs`, `sdks/typescript/packages/conformance/src/_generated/index.ts`, `sdks/python/chio-sdk-python/src/chio_sdk/_generated/**` and `sdks/go/chio-go-http/types.go` are derived from `spec/schemas/chio-wire/v1` only (`xtask/src/codegen/mod.rs`, `CHIO_WIRE_V1_SCHEMAS`), which this card does not edit, so the four `cargo xtask codegen --lang <rust|ts|python|go> --check` runs stay green without a regeneration.

### How the cutover uses this

The cutover card edits the patterns in `encodings.schema.json`, runs `python3 -I scripts/check-schema-encodings.py --write`, then `python3 scripts/gen-signed-artifact-schemas.py`, then `cargo xtask codegen --lang rust`, `--lang ts`, `--lang python`, `--lang go`. Definitions that the suite collapses (the hybrid, SEC1, loose and classical variants) are merged in the encodings file and the map at that point.

## 4. Plan corrections that apply

- Section 6, A3: "Add `spec/schemas/chio-crypto/v1/encodings.schema.json` with today's patterns; point all 388 schema files at it by `$ref`. No loosened interval; the cutover edits one file." Ruled 2026-12-11: A3 is delivered as stamped patterns. The encodings file is the canonical table, sites keep inline patterns, and the gate proves byte equality. No `$ref` is written, because a cross-file `$ref` breaks the codegen catalog and every validator without a resolver, and nothing downstream needs it. The count is corrected from 388 to 148 files; digests are out of scope.
- Section 11, S3 to S8: "A3 by `$ref`" is superseded by the same ruling.
- Section 5, hashes: SHA-256 stays for every identifier and digest. Digest sites (`^[0-9a-f]{64}$` used as a hash) are therefore not mapped; they do not change at the cutover.
- Section 5.1, key identity: signed bodies will carry a 64-hex `KeyId`. Which mapped key sites become `KeyId` and which become `pk1.` is a cutover decision; the map gives that card the complete list to decide over.
- Section 12 has no row that changes this card.

## 5. Dependencies and overlaps

- No card must merge first. This card should merge before A1.
- A1 deletes hybrid, P-256 and P-384. If A1 edits any mapped pattern, it must edit the definition in `encodings.schema.json` and run `--write` in the same PR, or `--check` fails. A1 owns those pattern edits; this card owns the script, the map and the encodings file's existence. If A1 has already merged when this branch is cut, rule 1 of `--init-sites` stops on the first changed pattern: stop and ask the plan steward for the new definition list instead of guessing.
- A1 also removes `crypto_floor` from the compliance-certificate schema. No overlap: that member is not a key or signature pattern.
- A4 (`cargo xtask regen-signed`) regenerates signed examples under `spec/schemas/signed-artifact-examples`, which this script does not scan.
- `spec/schemas/MANIFEST.sha256` is rewritten by every card that adds or edits a schema file. Whichever merges second regenerates it.
- `.github/workflows/spec-drift.yml`: this card adds one step. WS7 owns the rest of the file.

## 6. Must not change

- Every existing schema file: bytes unchanged.
- Validation behaviour of every schema: identical before and after.
- `spec/schemas/registry.json`, `spec/schemas/COVERAGE.md`, `spec/wire-schemas.lock`, `spec/schemas/signed-artifact-schemas.json`.
- All generated code and all vectors.
- `crates/tooling/chio-spec-codegen` and `crates/tooling/chio-spec-validate`.
- `scripts/gen-signed-artifact-schemas.py` and `scripts/check-chio-schema-registry.sh`.

## 7. Tests

Add `scripts/tests/check-schema-encodings.test.py` with:

- `test_clean_fixture_passes`
- `test_real_tree_passes_and_reports_261_sites_in_148_files`
- `test_mapped_site_with_different_pattern_fails`
- `test_unmapped_hybrid_pattern_fails`
- `test_unmapped_128_hex_pattern_fails`
- `test_unmapped_did_chio_pattern_fails`
- `test_unmapped_key_location_fails`
- `test_unmapped_64_hex_site_with_key_like_name_fails`
- `test_exempt_64_hex_site_with_key_like_name_passes`
- `test_exempt_entry_without_reason_fails`
- `test_64_hex_key_typed_by_local_ref_is_not_caught` (pins the stated limit)
- `test_digest_site_is_not_flagged`
- `test_definition_with_extra_keyword_fails`
- `test_unused_definition_fails`
- `test_missing_site_fails`
- `test_unsorted_or_duplicate_map_fails`
- `test_write_is_a_no_op_on_a_clean_tree`
- `test_write_restamps_every_site_after_a_definition_edit_and_keeps_other_bytes`
- `test_write_restamps_override_fragment_addressed_by_artifact_id`
- `test_init_sites_refuses_to_overwrite`
- `test_init_sites_stops_on_unknown_key_pattern`
- `test_examples_folder_is_not_scanned`

No test is deleted.

## 8. Acceptance evidence

```
python3 -I scripts/tests/check-schema-encodings.test.py
```
Prints `OK`.

```
python3 -I scripts/check-schema-encodings.py --check
```
Exits 0; last line is `schema encodings: 261 sites in 148 files match 19 definitions`.

```
python3 -I scripts/check-schema-encodings.py --write && git diff --exit-code -- spec/schemas
```
Exits 0 with no output.

```
python3 scripts/gen-signed-artifact-schemas.py --check
bash scripts/check-chio-schema-registry.sh
```
Both exit 0.

```
git diff --stat origin/main -- spec/schemas
```
Lists exactly two files: `spec/schemas/MANIFEST.sha256` and `spec/schemas/chio-crypto/v1/encodings.schema.json`.

```
make codegen-check
```
Exits 0 with no regenerated file (`git status --porcelain -- crates/core/chio-core-types/src/_generated sdks/typescript/packages/conformance/src/_generated sdks/python/chio-sdk-python/src/chio_sdk/_generated sdks/go/chio-go-http/types.go` prints nothing).

```
git diff --name-only origin/main
```
Prints exactly:
```
.github/workflows/spec-drift.yml
scripts/check-schema-encodings.py
scripts/schema-encoding-sites.json
scripts/tests/check-schema-encodings.test.py
spec/schemas/MANIFEST.sha256
spec/schemas/chio-crypto/v1/encodings.schema.json
```

## 9. Unverified

- Site count. The ruling message says 253 sites; this card maps 261. The 8 extra are 64-hex key sites found after the first count: 2 in `chio-web3/v1/settlement-proof-bundle.schema.json`, 3 in `chio-wire/v1/trust/fincred-settlement-reliability-body.schema.json` and the 3 override fragments in `spec/schemas/signed-artifact-schemas.json` that generate them. The file count stays 148.
- Why no `$ref`, for the record: `crates/tooling/chio-spec-codegen/src/schema_catalog.rs` rejects a `$ref` that leaves `spec/schemas/chio-wire/v1`, and the workspace builds `jsonschema` 0.46 with `resolve-file` only, so at least 14 Rust test files with their own registries, two Python gates and `sdks/typescript/packages/node-http/src/wire-schema.ts` would each need an edit.
- The plan's "388" counted files with any 64-hex or 128-hex pattern (373 by this scan). Digest sites are out of scope by ruling.
- Key-named members that are typed through a shared digest definition, and so are not pattern sites: `signerKey` and `body.seller` in `chio-finding/v1/liability.schema.json`, `verified-fix-submission.schema.json` and `voluntary-retraction.schema.json` (`$ref` to `#/$defs/sha256`), and `$defs/publicKey` in `financial-credential-defs.v1.schema.json` (`$ref` to `#/$defs/digest`). Not mapped; listed for the cutover card.
- 64-hex members that may be key identifiers and were left unmapped because their meaning was not confirmed in code: `signedRoot.signature.signer_id` in `chio-trust/v1/passport-revocation-root.schema.json`, `signatures[].keyid` in `chio-wire/v1/federation/bilateral-signature-slice-envelope.schema.json`, `kernelIdentity.passport_key_fingerprint` in `chio-wire/v1/federation/bilateral-signature-slice.schema.json`, `clusterAuthenticator` in `chio-wire/v1/trust-control/budget-snapshot-anchor-provenance.schema.json`, `$defs/seedHex` in `chio-federation/v1/local-signing-keys.schema.json`.
- The rule 2 table was built by reading member names and descriptions in the schema files, not by tracing each member to its Rust type.
- Whether a defs-only schema file needs a row in `spec/schemas/registry.json` or `spec/schemas/COVERAGE.md`. `scripts/check-chio-schema-registry.sh` lists `spec/schemas/chio-crypto/` among the folders whose files must be in the manifest (line 135); no rule requiring a registry row was seen, and `spec/schemas/fiscal-defs.v1.schema.json` is an existing defs-only file. The acceptance commands settle it.
- Whether `python3 scripts/gen-signed-artifact-schemas.py` on a clean `main` changes only the manifest was taken from the script's own header ("a second run is a no-op"), not run.
- Whether `codegen-no-diff` is marked required in branch protection (repository settings, not readable from the tree), and whether a CI contract check pins the step list of `spec-drift.yml` (`scripts/check-security-ci-contract.py` and `scripts/tests/check-process-ci-inventory.test.py` exist and were not read). If one does, add the new step to its inventory in the same PR.
- `.github/workflows/schema-breaking-change.yml` runs `json-schema-diff-validator` on changed schema files; an added file is skipped by the workflow's own `A` branch.
- Schema copies outside `spec/schemas` are not scanned. `crates/trust/chio-pheromone-runtime/schemas/transit-policy.schema.json` and `peer-weights.schema.json` are byte-identical to the `spec/schemas/chio-pheromone/v1` files today and carry a mapped signature pattern; the cutover card must restamp them by hand or extend the scanned set.
- Counts (261, 148, 19, 448, 373) come from an in-memory scan of `git archive origin/main spec/schemas`; the script written from this card is the authority, and `test_real_tree_passes_and_reports_261_sites_in_148_files` pins them.

## 10. Corrections after implementation (steward, 2026-12-11)

- The canonical table lives at `spec/schemas/crypto-encodings.v1.schema.json`, with `$id` `https://chio.world/schemas/crypto-encodings.v1.schema.json`, not under `spec/schemas/chio-crypto/v1/`. `scripts/check-chio-schema-registry.sh` requires a `registry.json` row for every `*.schema.json` under its checked roots, and a registry row would make the table an accepted signed-artifact id. Every definitions-only schema on main sits outside the checked roots (`fiscal-defs.v1.schema.json`, `financial-credential-defs.v1.schema.json`). Read the old path as the new one everywhere in this card.
- The generator input holds 8 mapped sites, not 5. Totals are unchanged.
- `chio-finding/v1/challenge-outcome.schema.json` has a duplicate `$defs/ed25519PublicKey` member on main with equal values. The script checks and restamps both and fails if they differ. The schema is not edited by this card.
