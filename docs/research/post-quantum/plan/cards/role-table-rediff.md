# Role table: the 206 registered ids without a role (2026-12-12)

The source is the compiled registry dump from the w1b stack run at `65d064a493` (`role-table-registry-dump.txt`): 449 registered ids, 243 with a role, 206 without. Two authors read the 206 on arc `origin/main` `2949907fc5` and applied the lead's per-id criterion. Their tables, with file:line evidence for every row, are in `role-table-part1.md` and `role-table-part2.md`. This file merges them and lists what the lead must rule. The plan steward wrote it.

The two `any-role` ids in the dump (`chio.key-log.key-authorization.v1`, `chio.keyring.artifact-signature.v1`) are intended. They are w1b's own-custody ids.

## Totals

| Class | Part 1 | Part 2 | Total |
|---|---|---|---|
| DELETE | 57 | 48 | 105 |
| EXISTING role | 31 | 31 | 62 |
| NEW role proposed | 7 | 5 | 12 |
| QUESTION | 8 | 18 | 26 |
| Already ruled | 0 | 1 | 1 |
| **Total** | 103 | 103 | 206 |

Existing-role placements:
- Capability 33
- Receipt 8
- Subject 8
- OperatorConfig 2
- Swarm 2
- Dispatch 2
- GovernanceAuthority 2
- FederationIdentity 2
- ActiveResponse 1
- DirectoryIssuer 1
- TransportAuth 1

**Schedule effect.** About half of the ids without a role leave the registry instead of entering the freeze. If the lead rules D1 and D2 as recommended, about 125 ids are deleted, about 65 go to existing roles, and the rest go to roughly five new roles. The body freeze then covers the 243 ids with roles plus about 75. That is about 1.6 times the 54-id first estimate's share of the work, not 3 times. The steward re-estimates once the lead rules.

## Decisions for the lead, with the steward's recommendation

**D1. What counts as production.** Many ids have sign or verify code in an exported library that no binary, service or route reaches (part 1 Q8, part 2 Q1).
- *Recommend:* not production, so DELETE. Chio has no outside users, so a library-only path is dead code. If a flow is deleted, it is deleted whole: the financial passport challenge goes with its response id (part 1 Q9), unless the response has a production producer.

**D2. Verify-only ids.** Some ids are verified in production, but nothing signs them in production and no outside party is named as the signer: part 2 Q2 (the eight runtime-security ids), Q5 (the pheromone cost statement), Q6 (the detector, if it is not wired), Q7 (trace observation) and Q10; part 1 Q4 (active-response policy request), Q5 (the Agent Web envelope) and Q7 (the economy anchor).
- *Recommend:* DELETE the id and its verifier branch, as was done for the portable passport. A verifier with no producer is an attack surface with no use.
- Exception: where the signer is by design an outside party that Chio pins (an attester or an oracle), the id stays and gets a role under D3.
- Each worker confirms "no production signer" with one more read before deleting.

**D3. New roles, one batch (the enum is closed at 30, so this reopens it once).**

| Proposed role | Ids | Holder, and why its compromise must not reach another role | Steward |
|---|---|---|---|
| SecretBroker | 7 broker receipts, audit and authority request | `chio-secret-brokerd`'s sealed identity key. The broker holds raw provider credentials, and main already forces its key to differ from the issuer, the authority and the audit runner (`daemon_runtime.rs:293-300`). | Approve |
| AttestationAuthority | `chio.runtime-attestation-evidence.v1` | An outside attestation verifier that Chio pins. A forged record raises the assurance tier. Main refuses the key if it equals the appraisal key. | Approve |
| ProofBundleIssuer | `chio.transaction-passport.v1`, `chio.proof.first-run.trust-roots.v1`; candidates `chio.trust.root.v1` and the three proof ids of part 1 Q6, if the same seed produces them | The operator's proof-bundle seed (its own environment variables, pinned as `trusted_root_signer_keys`). A kernel must not issue the passport that vouches for its own evidence. | Approve. The alternative, OperatorConfig, merges two holders. |
| AuditRunner | the external audit runner id (part 1 Q3) | An outside key that main requires to differ from every broker-side key. Subject would lose that rule. | Approve |
| PriceOracle | `chio.oracle-conversion-evidence.v1` | An outside oracle, pinned as `trusted_oracle_keys` in settlement proofs. | Approve only if settlement verification is reached in production. Otherwise D2. |
| SecurityEventProducer | `chio.signed-security-event.v1` | The tripwire detector. A forged event drives active response. | Only if production wiring is found (part 2 Q6). Otherwise D2. |
| TraceObserver | `chio.trace-observation.v1` | The observer that checks the kernel. | Defer: today only the conformance tool signs, with a checked-in key. Recommend D2 now, and a new role when a production observer exists. |

B1 (the seal-key delegation statement) and B2 (operator-key enrolment) from card w2a need no `AuthorityRole`. Both are made by the SLH-DSA cold root, whose artifacts are seals, not role signatures. They need seal schema registration in the freeze, not a role.

**D4. The trust service authority key signs far more than capabilities.** On main it is the capability authority key. It also signs the 15 `chio.market.*` ids, the behavioural feed, credit, risk, exposure, capital and underwriting, reputation, discovery documents, and registry governance (part 1 Q1, part 2 Q8). It is also used as a trusted kernel key for scoring.
- *Recommend:* EXISTING:Capability for now, by the holder rule. Correct w1b's Subject row where it assumed `chio.credit.*` and `chio.risk.*` were subject-signed. Move the registry governance charter and case to GovernanceAuthority (CR-1 reasoning: they can freeze or sanction a listing).
- Splitting this key belongs to the owner-list item "SettlementOperator split". It is a key-custody change after the freeze, not a freeze row.

**D5. Ids with two signers on main** (registry listing, fee schedule, penalty: the capability key in the trust-control issue routes, and venue keys in the finding market; part 2 Q3).
- *Recommend:* one signer per id. Since the finding market venue is its own process, the venue key signs, and the trust-control issue routes stop signing these ids. If the venue is not a production process, the capability key keeps them and the venue path is deleted.
- This needs one evidence read before the ruling.

**D6. Kernel-signed configuration** (`chio.process.swarm-profile.v1`, part 2 Q9). The holder rule says Receipt; CR-3 says OperatorConfig.
- *Recommend:* Receipt. The criterion is by holder, and CR-3 moved ids whose holder was the operator. If the lead wants all configuration under OperatorConfig, the process host needs an operator key.

## Evidence follow-ups (no lead decision; the next author settles them)

- Part 1 Q2: is the host's `authority_seed_file` the capability seed? If yes, the two broker authority ids go to Capability; if not, Dispatch.
- Part 2 Q2 sub-questions (tool-server ack, revocation freshness, trusted time): needed only if D2 is not taken.
- Part 2 Q5: the relay alert and archive manifests are signed by the relay transport key, so they join TransportAuth by the holder rule. Apply.
- Part 2 Q10: fold `chio.proof.first-run.capability-proof.v1` into `chio.capability.proof.v1` (an alias). Apply in the freeze.
- `chio.registry.namespace.v1` is signed and served with no verifier. Under D1 and D2 reasoning it needs a verifier or deletion; decide with D4.

## What happens after the rulings

1. The w1b worker moves ids out of `IDS_WITHOUT_ROLE` into role rows, only from the ruled table. Deletes are removed from the registry, not left on the list.
2. If D3 adds roles, they are added to the enum in one change request.
3. Body freeze schema authoring starts on the settled families.
