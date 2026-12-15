# S-3 purchase evidence contract, review draft 1

**Purchase HOLD.** The 00:47 ET ruling requires independent consent, authenticated reservation time and separate authorities. This proposal assigns no schema IDs, roles, keys or release approval. Names below identify candidate shapes for coordinated schema review. No current producer is assumed to emit them.

## Decision requested

Adopt one closed purchase evidence version, proposed `2`, across the job, purchase context, durable slot, record, challenge standing and offline proof. Use two signed statements even when the same principal acts twice. Bind a single reservation to both statements and both admitted authority policies. Retain a verifiable history of status at each decision. Never infer debit permission from buyer acceptance, seller authorization, bearer identity, DPoP, a receipt or a successful replay.

Review must settle the following before implementation.

1. Approve purpose-specific domains for buyer acceptance and payer mandate, changed reservation and record bodies, the nested token reference in the ask, and the versioned carriers. Prefer new major versions for incompatible bodies. Preserve the six live market IDs in the migration inventory. No reinterpretation of existing signed bytes, silent v1 fallback or automatic registry additions.
2. Approve the independent payer credential and debit-account enrollment source, the allowed payment rail and the one-shot partial capture rule below. Keep sponsorship disabled where no authenticated mandate is available.
3. Name the trusted clock and rollback fence, status signer custody, authenticated revocation source, maximum reading age and historical head anchor. The other hosted authority assignments remain held. A missing decision closes the affected route.

## Statement graph and identities

Use the repository's canonical signing and verification rules. Require closed, duplicate-free bodies and exact expected schema, purpose, signer KeyId, role and enrollment. Verify originals before using any reference. Resolve keys from authenticated deployment and party policy outside the presented package. Distinguish unavailable keys or history from invalid signatures. Neither permits an effect or verified standing.

Use `SignedBodyRef` from `chio-core-types/src/receipt/lineage.rs:415–449` for signed links. It commits to schema, signer and canonical body. A signature over an identical body by the same key leaves its reference stable. Each original signature still requires verification. For unsigned structures use a separately versioned domain per type and SHA-256 over domain, a zero byte and the canonical structure. Keep body-only digests distinct from signer-bound references. No concatenation of variable fields without framing.

The directed order is request and goods → bid and token → ask → intent → buyer → payer → reservation → accepted bid → delivery and purchase record → retained standing. Status evidence enters at the decision where it was available. Nothing before reserve references a future accepted bid, delivery, record or settlement.

| Object | Required inputs and checks |
|---|---|
| Canonical request and goods | Bind deployment, venue, pool, buyer principal, caller request ID, finding and listing IDs, exact finding and listing references, pricing, market terms, fees, seller and backing, seller authorization, payout destination, requested scope and admission snapshot. Include verifier profile and report references. Recompute from authenticated originals. Hash the request payload before adding credentials, signatures or derived IDs. |
| Bid, token and ask | Buyer signs bid. Authorized seller signs the ask and minted token under Capability. Token subject and bid signer equal the installed buyer key. Retain the complete signed token once. Replace the embedded signed token in the proposed ask body with its signer-bound reference. Check token ID, issuer, audience, subject, scope, validity and all restrictions separately. The current ask at `chio-open-market/src/bidding.rs:174–188` embeds a signature. Hashing that whole body is unstable. |
| Operation allocation | Derive reservation ID from a domain-separated, typed tuple of deployment, pool, ask reference and payer KeyId. Derive purchase intent ID and authoritative payment operation ID from that reservation ID under separate domains, following `purchase_verification.rs:33–48`. Derive the encumbrance ID once. Neither the rail nor a retry can select a replacement ID. |
| Purchase intent | Bind version, audience, action, request digest, goods digest, buyer and payer KeyIds and principal bindings, bid, ask and token references, payout, exact quoted amount and currency, fee allocation, rail and opaque debit account binding, reservation, intent, operation and encumbrance IDs, activation reference and validity interval. Use canonical MonetaryAmount with checked arithmetic. Reject rounding, denomination substitution and undisclosed fees. |
| Buyer acceptance | Extend the proposed `FindingBuyerAskAcceptance` in [F2](cards/f2-commerce-finding.md) with intent digest, explicit accept purpose, buyer nonce, issued time and expiry. Verify every repeated member against the intent. Require the independently resolved buyer Subject, also the bid signer and token subject. |
| Payer mandate | Separate debit purpose and signed body containing intent digest, buyer acceptance reference, payer and buyer IDs, rail and account binding, operation ID, authorized quoted amount and currency, one-use nonce, validity and explicit self or sponsor mode. Verify under the enrolled account controller's Subject key independently of buyer lookup. Require sponsor mode exactly when the principals differ. Deny ambiguous mappings, missing debit rights or reused approval. The same key may sign both only for a verified self purchase, under distinct purposes. |
| Reservation receipt | Pinned FindingPool reservation authority signs reservation ID, operation and intent IDs, encumbrance, intent digest, both consent references, buyer, payer, pool, ask, amount and currency, activation reference, both admission status references, authenticated reservation time and expiry. Match the durable slot. Never infer reservation time from record time. |
| Accepted bid and purchase record | Buyer signs accepted bid referencing the reservation and ask after reserve. Separately enrolled purchase Subject signs the record linking reservation receipt, intent, accepted bid, admission, backing, price, spend, parties, payout, operation, delivery, payment and terminal status references. Preserve the existing purchase-key derivation from accepted bid and operation. Require a successful delivery and matching rail evidence for a purchase record. Keep denial and failed-delivery evidence separate. |

Do not reuse a buyer, payer, status, allocation or other hosted slot as either authority. Verify distinct purpose pins, key material and backend identities at startup, activation and restore. A shared role name never selects an authority. The signed activation snapshot must match the independently pinned deployment, verifier profile and venue admission for the exact pool. Bind each authority ID, KeyId, epoch, rotation policy, revocation status reference and validity window. Resolve past rotations against authenticated history.

### Proposed version boundaries

The following are logical names, not registered wire identifiers. Each signed row requires a distinct reviewed signing domain. The version must be authenticated by the domain and body, never chosen only by an outer flag. Reject mixed versions and unknown fields. Reuse unchanged inputs only through a reviewed version allowlist. A status pair means exactly one reading for each policy, in reservation then purchase order. Decision snapshots include the specified readings and their authenticated source proofs.

| Candidate shape | Bound predecessors |
|---|---|
| RequestV2 | none |
| GoodsV2 | none |
| BidV2 | RequestV2, GoodsV2 |
| TokenRef | BidV2 |
| AskV2 | BidV2, TokenRef |
| IntentV2 | RequestV2, GoodsV2, AskV2 |
| BuyerAcceptanceV2 | IntentV2 |
| PayerMandateV1 | IntentV2, BuyerAcceptanceV2 |
| AdmissionSnapshotV2 | IntentV2 |
| ReservationV2 | BuyerAcceptanceV2, PayerMandateV1, AdmissionSnapshotV2 |
| AcceptedBidV2 | ReservationV2, AskV2 |
| ContextV2 | AcceptedBidV2, ReservationV2 |
| Delivery | ContextV2 |
| TerminalSnapshotV2 | Delivery, ReservationV2 |
| PurchaseRecordV2 | Delivery, TerminalSnapshotV2, AcceptedBidV2 |
| StandingV2 | PurchaseRecordV2, ContextV2 |

These are construction dependencies. The token is issued for the bid and remains independently verified under its own schema. Each carrier includes the transitive evidence required for its phase. A pre-reserve job stops at the two approvals. Challenge-specific checkpoints and applicable settlement evidence enter only downstream of the record.

## Time and status trust

Use bounded integer Unix seconds and half-open windows `validFrom <= t < validUntil`. Validate ordering and checked arithmetic. No implicit skew allowance. The reservation service must use an authenticated, health-checked clock with a durable high-water mark scoped to the authority and pool across restarts and replicas. Refuse regression, unavailable synchronization, uncertainty spanning a validity boundary or an untrusted epoch reset. Persist the clock source, epoch, observation and fence in the signed reservation binding. The reservation signer attests the decision instant at durable slot creation. A signed clock claim alone cannot independently establish wall time. If this trust delegation is unacceptable, require an independently authenticated timestamp covering the reservation commitment before enabling purchases.

At reserve, sample the clock inside the serialized decision. Verify the request, buyer and payer windows, seller and token, profile, activation, admission, both authority policies and their status signer windows at that instant. Retain all existing listing, venue, failed-delivery, backing, status-feed and rail gates. Bound expiry by the minimum of the requested TTL and every applicable expiry, including both consents and both authority windows. Reject an empty intersection. Refresh any reading that ages out before an effect. Never extend the original reservation by refreshing status.

**Two readings per decision.** Obtain separately authenticated reservation and purchase status statements even if served by one feed. Pin the status signer independently. Match each reading to purpose, pool, activation, status reference, authority ID, KeyId and key epoch. Require a signed observation time, revocation effective time or explicit good standing, and a verifiable source checkpoint with sequence and coverage. Existing `FindingAuthorityStatus` in `chio-finding/src/key_revocation.rs:63–76` lacks that full binding. Propose a signed extension or independently authenticated inclusion evidence tied to its exact reference. A feed epoch alone cannot replace either reading. Never accept a service that merely echoes the requested pin with no revocation.

- **New work.** Require the current authenticated source head, monotonic sequence and consistent history against a durable trusted checkpoint. Reject conflicting heads at one sequence, rollback, gaps without proof, future observations, unknown state or effective revocation through trusted now. Require `0 <= now - observedAt <= maxAge`. Propose an upper bound of 3,600 seconds from the coordinator's current cap, subject to a stricter approved policy. An age limit alone does not prove currency. Require coverage through the decision or a source guarantee of validity through it. Refuse if neither is available.
- **Completion.** Recheck before revealing, charging or issuing a new record. Verify the original reservation at its signed time. Require fresh authorization for each new effect and no expiry or revocation through that effect. For a terminal rail or delivery event, obtain readings observed at or after that event and no later than the record decision. Bind them into the record. Never require a status statement about a record before it exists. If post-effect evidence is unavailable, quarantine for reconciliation and prevent another debit.
- **Historical proof.** Check signed action times against archived policies and readings as of each action. Require independently trusted checkpoint coverage through the requested audit horizon, including subsequent corrections effective at or before the action. A later effective revocation blocks new work without erasing a valid earlier action. A backdated revocation covering the action invalidates standing. Without authenticated history, withhold standing. Report the verified horizon, never current permission. Challenge submission or settlement still requires its own current authorization.

## Durable replay and recovery

1. Authenticate the caller, validate the canonical request and resolve the existing request mapping before minting anything again. Persist the first signed bid, token, ask and both approvals. Persist a canonical request binding scoped to deployment, pool, buyer and request ID. Reject reuse with a changed body, actor, account, goods or amount. Never compare newly minted signature bytes to decide equality.
2. After both consents and status checks, atomically claim the reservation, intent, operation, encumbrance and each purpose-specific nonce under its signer and audience. Enforce uniqueness across replicas for the request, ask consumption, operation and nonce claims. A nonce cannot authorize a second operation. Persist the signed reservation and evidence with the slot before emitting it. A prepared but uncommitted signature gives no permission. Use serializable transactions or equivalent compare-and-set and durable uniqueness in both stores.
3. Fence any external rail request behind a committed outbox entry with the immutable operation ID and binding. Require rail idempotency and authoritative lookup. After timeout, recover that operation before retrying. On unknown outcome stop effects and reconcile. No new ID, second hold, second capture or guessed success. Propose a single capture bounded by the approved amount in the same currency, with any remainder released exactly once. Partial capture requires explicit mandate terms. Otherwise require exact full capture.
4. On exact replay authenticate access again and verify the stored originals, operation mapping, consent uses and historical time/status evidence. Return only the authorized retained result. A consumed or denied slot cannot initiate new work. Expiry, revocation or a changed activation prevents fresh effects. Pending work must satisfy current gates and the original terms. A lost response, orphaned job or incomplete slot never authorizes re-signing, a new debit or a manufactured receipt.
5. Preserve terminal tombstones and nonce claims through backup restore, failover, rotation and compaction. Refuse if rollback protection or uniqueness history is unavailable. Separate immutable evidence from mutable dispatch state. Keep credentials, bearer values, private account material and signing keys outside evidence exports.

## Carriers and owner handoff

| Boundary | Required evidence |
|---|---|
| W2E finding and open market | A closed context carries originals for request and goods, activation, bid, token, ask, both consents, both readings and checkpoint proofs, reservation and accepted bid. Authenticate each reference independently. The context itself is untrusted. Keep pure verification deterministic against explicitly supplied trusted inputs. |
| W5 control plane and stores | Implement separate local and hosted slots, credential and account resolution, fenced time, status history, durable claims and recovery. Compare profile, admission and deployment at activation. Preserve originals at ingest in SQLite and PostgreSQL. A store key alone proves nothing. |
| W3 kernel and W4 trust | Bind the verified intent, consent and reservation references into the governed operation and delivery evidence. Check the live slot separately before effects. Add the record, payment, delivery, challenge and applicable settlement evidence to retained standing. Verify both authorities and both parties again for challenge, appeal and recovery. |
| W6 CLI, passport and offline verifier | Require independent trust inputs and historical evidence for the purchase claim. Withhold the claim if unavailable. Keep unrelated verified claims separate. The alias check in `chio-finding-verifier/src/verify.rs:257–279` cannot provide enrollment. |

Retain exact canonical originals, including every signature. Deduplicate by reference without discarding original verification material. Preserve the current 262,144-byte canonical purchase context bound and pre-decode transport limit until measured with final signatures and proofs. If it cannot fit, require a reviewed bounded manifest and independently verified attachments before use. Missing attachments fail closed. Never silently raise the cap or omit evidence.

## Evidence required to leave HOLD

- Exercise same-party and sponsored positives, each with distinct authorities, through admission, delivery, restart, challenge and offline review. Show independent denial when either consent is missing, swapped, expired, signed by a foreign same-role key or supplied only as a bearer, receipt or identity match.
- Mutate each party, account, pool, goods reference, currency, amount, operation, payout, activation, policy epoch, timestamp and status reference separately. Check exact expiry, future and stale readings, rollback, missing history, revocation before versus after the action and conflicting heads. Change only signatures on the same bodies and require stable identities plus genuine signature verification.
- Exercise concurrent duplicate requests, reused nonce under a different request, lost rail reply, crash before and after commit, consumed replay, superseded admission, denied terminal, unavailable resolver and restored stale database. Assert measured counts of holds, debits, releases and signatures and unchanged state on rejected requests. No settlement is required to reserve.
- Reconcile the [F2 body](cards/f2-commerce-finding.md), [W2E producers](cards/w2e-economy-leaves.md), [W5 coordinator](cards/w5-control-plane.md) and [W4 standing](cards/w4-trust.md) together. Require independent review of versions, role and custody decisions, generated schemas, vectors and bounded transport before any freeze.

Source baseline for this proposal is `23b56d176c0455bf9b6d85ea989eefcbfcd07882`. In particular, compare `finding_purchase_coordinator.rs:1016–1179,1536–1629`, `finding_operator_status.rs:16–70`, `chio-finding/src/purchase_context.rs:24–61`, `chio-open-market/src/purchase_verification.rs:33–48,271–410` and `chio-finding-challenge/src/standing.rs:117–259`. These are design inputs. No runtime, migration or purchase clearance is claimed.
