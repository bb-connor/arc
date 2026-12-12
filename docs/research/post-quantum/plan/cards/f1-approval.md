# F1-approval: governed approval token, threshold approval proposal, verified approval set (body freeze, tranche 1)

Freeze tranche 1, threshold approval family in `capability/`. Size S (3 hand-written schema files edited; 2 generator-owned bodies changed through examples and overrides; about 20 example files). Rules, commands and the shared step are in `freeze-README.md`.

Status: freeze tranche 1, final per author; not yet reviewed by the steward.

Sources: w1a "Quorum counting", "Amendment after the worker's second stop" and "ApprovalSetBody has no raw constructor" [R]; cutover-wave-items "digests changed or kept by the hedged-signing rule" [R]; role-table-ruled (`chio.governed-approval-token.v1`: `Subject`; `chio.threshold-approval-proposal.v1`: `Capability`) [R]. Schema facts are [V] on `origin/main` `2949907fc5`; Rust facts are [V] on the accepted w1a stack commit `e5f8383728` (`crates/core/chio-core-types/src/capability/governance.rs`).

## 1. Goal

The approval token names its approver and subject by `KeyId`, the proposal names its subject and policy authority by `KeyId`, signatures are `sig1.` text, and the unsigned verified approval set has one closed wire form. Every identity digest covers its canonical body. Verify signatures separately.

## 2. Branch

`pq/f1-approval`, from `project/pq-cutover` after w1a, w1b and the shared step. Merges into `project/pq-cutover`.

## 3. Files

Under `spec/schemas/chio-wire/v1/capability/` unless the path starts with `spec/` or `scripts/`.

| File | Change |
|---|---|
| `governed-approval-token.schema.json` | Edit (4.1) |
| `governed-approval-token-body.schema.json` | Gen: overrides and examples (4.1) |
| `threshold-approval-proposal.schema.json` | Edit (4.2) |
| `threshold-approval-proposal-body.schema.json` | Gen: overrides and examples (4.2) |
| `verified-approval-set.schema.json` | Edit (4.3) |
| `examples/valid/`, `examples/invalid/`, `examples/invalid-expectations.json`, `examples/schemas.json` | Extend (section 7) |
| `spec/schemas/signed-artifact-schemas.json` | Overrides for `chio.governed-approval-token.v1` and `chio.threshold-approval-proposal.v1` |
| `spec/schemas/signed-artifact-examples/chio.governed-approval-token.v1/captured-1.json`, `captured-2.json`, `chio.threshold-approval-proposal.v1/captured-1.json` | Delete [V]; add `freeze-<n>.json` (section 7) |
| `scripts/schema-encoding-sites.json` | Remap the five key sites to `keyId` and the two signature sites (shared step) |

Generated outputs: `MANIFEST.sha256`, registry rows, README block; `chio_wire_v1.rs`; TS index; `sdks/go/chio-go-http/types.go`; Python `capability/governed_approval_token_schema.py`, `governed_approval_token_body_schema.py`, `threshold_approval_proposal_schema.py`, `threshold_approval_proposal_body_schema.py`, `verified_approval_set_schema.py` [V module names].

## 4. Schema changes

### 4.1 Governed approval token

Before [V]: `approver` and `subject` use `$defs/governedApprovalPublicKey` (classical/hybrid pattern); `signature` uses `$defs/governedApprovalSignature`. No `schema` member (the Rust body has none either [V]).

After (envelope; the Gen body gets the same members through overrides):

```json
"approver": {"$ref": "#/$defs/keyId", "description": "KeyId of an eligible approver of the proposal's ThresholdApprovalRequirement. The verifier takes the key from the requirement, never from the token."},
"subject": {"$ref": "#/$defs/keyId", "description": "The holder's KeyId; equals the proposal's subject."},
"threshold_proposal_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "The proposal digest (4.2), required when the token answers a threshold proposal."},
"signature": {"$ref": "#/$defs/signature", "description": "By the approver (role Subject), over wrapper v2 of chio.governed-approval-token.v1 and the token without signature."},
"$defs": {"keyId": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/keyId"},
          "signature": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/signature"}}
```

`governedApprovalPublicKey` and `governedApprovalSignature` are deleted. Body overrides: `"/approver"` and `"/subject"` to `{"$ref": "governed-approval-token.schema.json#/$defs/keyId"}`; `"/threshold_proposal_hash"` to the 64-hex pattern; `"/governed_intent_hash"` to the 64-hex pattern [U: the intent hash is 64 hex in every example on main; confirm against `GovernedIntent` hashing before pinning, else leave it a string].

Token digest (identity and counting): SHA-256(`"chio.governed-approval-token-digest.v2"` || 0x00 || canonical token body without `signature`) [R w1a, as built]. Two signings of one body have one digest; the verifier counts distinct approver `KeyId`s and refuses a duplicate key or a duplicate token id.

Rust follows: `GovernedApprovalTokenBody.approver` and `.subject` become `KeyId` (w1a has `PublicKey` [V]). The f1-approval implementation owns this type change and its callers in the same layer on w1b (freeze ruling 3).

### 4.2 Threshold approval proposal

Before [V]: `subject` and `policy_authority` use `$defs/thresholdProposalPublicKey`; `signature` `$defs/thresholdProposalSignature`; `threshold` integer (1 to 32 per the Rust requirement bound).

After: `subject` and `policy_authority` to `keyId` (`policy_authority` is resolved by role `Capability`); `signature` to the encodings def; `threshold` `{"type": "integer", "minimum": 1, "maximum": 32}`; `eligible_set_digest`, `authorizing_capability_digest` to the 64-hex pattern with descriptions:

- `eligible_set_digest`: SHA-256(`"chio.approver-set.v1"` || 0x00 || canonical(eligible approvers `[{identifier, public_key}]` sorted as w1a sorts them)), where `public_key` is the approver's `pk1.` text. The verifier recomputes it from the stored `ThresholdApprovalRequirement` and never reads a carried digest (Amendment [R]).
- `authorizing_capability_digest`: unchanged definition [U: not re-read].

Proposal identity (`threshold_proposal_hash`): lowercase hex of SHA-256(UTF-8("chio.threshold-approval-proposal.v1") || 0x00 || RFC 8785 canonical bytes of the complete unsigned proposal body). Include the policy authority KeyId. Exclude the signature and envelope key material. Require the stored policy to authorize that exact signer under Capability and verify its signature before accepting any token. Re-signing identical bytes cannot create a second proposal or bypass replay accounting.

At `4a714068aa`, `governance.rs:1830-1832` hashes the signed envelope. In the f1-approval layer change `ThresholdApprovalProposal::artifact_digest` to hash `self.body()` under the existing domain. Keep `proposal_hash`, token issuance, `verify_approvals`, set construction, replay reservation and reload on this one implementation. Reject old envelope hashes. Do not substitute the eligible-set digest or trust caller-supplied values. Use this preimage in every schema description of `threshold_proposal_hash`.

Body overrides: `"/subject"`, `"/policy_authority"` to the envelope's `keyId`; `"/threshold"` to the bounded integer; `"/eligible_set_digest"`, `"/authorizing_capability_digest"` to the 64-hex pattern.

### 4.3 Verified approval set (`chio.verified-approval-set.v1`, unsigned)

Before [V]: closed, all members strings or integers; `subject` a bare string; `token_digests` 1 to 32, unique.

After: `subject` to `keyId`; every digest member (`token_digests[]`, `eligible_set_digest`, `authorizing_capability_digest`, `threshold_proposal_hash`, `policy_hash` [U for `policy_hash`: keep a string if not always 64 hex]) to the 64-hex pattern with the description of its preimage; `threshold` 1 to 32. This is `ApprovalSetBodyWire` (`deny_unknown_fields`, `governance.rs:2040` [V]). The schema adds a `description`: "Unverified wire form. Decoding it never yields an `ApprovalSetBody`; only `verify_approvals` over the tokens, the proposal and the stored requirement does (w1a)."

Set digest: SHA-256(`"chio.verified-approval-set.v1"` || 0x00 || canonical set body) [V w1a constant]. Neither proposal nor token signatures contribute to set identity.

No `keys` table anywhere in this family: approver keys come from the requirement, the policy authority by role.

`ThresholdApprovalRequirement` has no wire schema on main [V: `eligible_approvers` appears in no schema]. The Amendment persists it with the retained proposal (wave 3 reservation field, wave 5 SQLite column [R]); it needs a schema only if it crosses a process boundary (S-A2).

## 5. Dependencies and overlaps

Before: w1a, w1b, a3, shared step. Shares the `capability/examples/` directory with f1-kernel-artifacts (different files; whichever lands second rebases `schemas.json` and `invalid-expectations.json`).

## 6. Must not change

`id`, `request_id`, `governed_intent_hash`, `issued_at`, `expires_at`, `decision` values; the proposal's time members; the at most 32 approvers; the three digest domains above.

## 7. Tests (examples)

Signed-artifact examples: `chio.governed-approval-token.v1/freeze-1.json` (approved, with `threshold_proposal_hash`), `freeze-2.json` (denied, without it); `chio.threshold-approval-proposal.v1/freeze-1.json`.

Valid (`capability/examples/valid/`): `governed-approval-token.approved.json`, `governed-approval-token.denied.json`, `threshold-approval-proposal.json`, `verified-approval-set.json`.

Invalid, pinned `{path, keyword}`:

| File | Path | Keyword |
|---|---|---|
| `governed-approval-token.approver-public-key.json` (pk1 text) | `/approver` | `pattern` |
| `governed-approval-token.subject-hex-ed25519.json` (64 hex with `0x`) | `/subject` | `pattern` |
| `governed-approval-token.signature-hybrid.json` | `/signature` | `minLength` |
| `governed-approval-token.algorithm-member.json` | `` | `additionalProperties` |
| `threshold-approval-proposal.threshold-33.json` | `/threshold` | `maximum` |
| `threshold-approval-proposal.policy-authority-public-key.json` | `/policy_authority` | `pattern` |
| `threshold-approval-proposal.eligible-approvers-inline.json` | `` | `additionalProperties` |
| `verified-approval-set.empty-token-digests.json` | `/token_digests` | `minItems` |
| `verified-approval-set.duplicate-token-digest.json` | `/token_digests` | `uniqueItems` |
| `verified-approval-set.subject-public-key.json` | `/subject` | `pattern` |

Retain the six counting and two reload tests. Add independent expected bytes computed from a fixed canonical body without using the Rust digest helper. Verify two distinct valid signatures over that body produce one proposal hash, one set identity and one replay reservation. Changing the authority, threshold or eligible set changes identity. Reject a valid token naming the signed-envelope hash, an invalid proposal signature on unchanged bytes, a substituted signer, and a stored requirement mismatch on reload.

## 8. Acceptance evidence

`freeze-README.md` section 5, each exiting 0, plus:
- `git grep -nE 'governedApprovalPublicKey|thresholdProposalPublicKey|governedApprovalSignature|thresholdProposalSignature' HEAD -- spec/schemas` prints nothing.
- `python3 scripts/check-schema-examples.py` matches section 7.

## 9. Unverified

`governed_intent_hash`, `policy_hash` and `authorizing_capability_digest` text forms (marked [U] above); the worker pins a pattern only where every producer on the w1a stack writes 64 lowercase hex, and lists the producers in the PR.

## For the steward

- **S-A1 resolved.** The f1-approval layer owns the KeyId changes and proposal identity together.
- **S-A2. `ThresholdApprovalRequirement` has no schema.** If the stored requirement is ever exported (evidence bundle, replication), it needs one; not frozen here.
- **S-A3 resolved.** The set commits to the proposal body digest. No envelope identity exception.
