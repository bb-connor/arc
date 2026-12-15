# Owner questions (chio-pq-1)

For Connor. Collected 2026-12-12 by chio-docs for chio-lead. Each item gives the decision, the options, the default the work runs on until you answer, who raised it, and where it lives in the plan. Items 1 to 12 are product or design choices. Items 13 to 18 are housekeeping and access.

## Product and design

**1. Hide call parameters and content in receipts?**
Decision: should the kernel commit call parameters and content as salted commitments in the receipt body, opened by `chio.receipt-disclosure.v1`? The code exists on main and has no caller. Options: commit them (real hiding, a body change at the freeze), or keep them in the clear. Default: in the clear; this applies at the wave-1 body freeze. Raised by chio-docs; ruled to you by chio-lead. Plan: ASSUMPTIONS "Open design gap: selective disclosure"; MASTER-PLAN 5.2.

**2. Real range proofs or hidden predicates?**
Decision: is a real hidden-predicate feature wanted? The one on main (`amount_lte_100`) is a fixture with no proof behind it and is removed. Options: build one later with a proven construction, or drop the idea. Default: none is promised in any doc. Raised by chio-research. Plan: ASSUMPTIONS, same section.

**3. The bilateral-receipt-admission paper.**
Decision: revise, withdraw or archive `docs/papers/bilateral-receipt-admission/`. Its BBS hiding, hidden-predicate and Ed25519 plus BBS split claims no longer hold. Default: unchanged text with a notice at the top listing the claims that fail. Raised by chio-docs. Plan: ASSUMPTIONS owner list item 6.

**4. Product statements withdrawn from the docs.** Review only; revert if you disagree. They are on the draft branches, so a revert is easy.
- Market docs: the projected-disclosure evidence mode (a buyer checks selected receipt fields against a Merkle root).
- Market docs: the hidden-predicate "future profile".
- `AGENT_REPUTATION.md`: zero-knowledge reputation proofs and their roadmap items.
- `AGENT_PASSPORT_GUIDE.md`: the zero-knowledge "not shipped yet" item.
- `CHIO_PHEROMONE.md` section 11: zero-knowledge proofs over deposits.
- Desktop-integration `CAPABILITIES.md` and `NORTH-STAR-FLOWS.md`: BBS selective disclosure listed as shipped.
- `CHIO_SELECTIVE_DISCLOSURE.md`: field hiding, predicates, range proofs and unlinkability.
- Leakage ledger described as a measurement (it is a declared budget of hand-assigned scores).
Raised by chio-docs under lead ruling. Plan: docs-follow-the-code.md section 5.

**5. Bonds settle once; payees claim by pull.**
Decision: accept two contract behaviour changes. A bond settles once, with one LM-OTS-signed settlement carrying the whole slash distribution (on main a bond can be impaired several times). Settling moves no tokens; each payee collects by a pull call, so one address that cannot receive cannot block settlement. Options: accept, or keep partial release (needs a Merkle verifier and stateful keys in Solidity). Default: accepted by chio-lead. Raised in review of card c3. Plan: MASTER-PLAN section 2 row 2; ASSUMPTIONS "Rulings of 2026-12-12 on contracts".

**6. A hosted public finding venue?**
Decision: is one planned? Control and finding endpoints speak the Chio TLS profile only, so a venue behind a public-certificate proxy is unreachable. Options: yes (a post-cutover card gives `chio finding` an External-profile client), or no. If yes, its home is the trust service's public-profile `--web-listen` listener (card a7i). Default: no. Raised by chio-lead. Plan: ASSUMPTIONS owner question 8.

**7. Kubernetes admission: require proof of possession?**
Decision: should admission check that a pod holds the subject key? Today anyone who can read a pod can copy its `chio.world/capability-token` annotation onto another workload; RBAC on pod read is the only control. Options: add a possession check (a card), or keep the stated limit. Default: limit stated in the k8s docs, no check. Raised by chio-research. Plan: ASSUMPTIONS owner question 3.

**8. Runtime configuration artifacts on a process host.**
Decision: how does a host load the runtime verifier trust bundle and its pinned keys, and are they bound into the signed swarm profile? Pheromone policy, peer weights and the query report leave with w1x. No production code loads them today; card a8r only makes the hook refuse artifacts without keys. Options: a loader with pinned `OperatorConfig` keys, bound into the profile or not. Default: nothing loads them. Raised by chio-lead. Plan: ASSUMPTIONS owner question 7 (a8r part 2).

**9. A `SettlementOperator` role.** *(Update 2026-12-12: the report-signing split is done by lead ruling, with the new `TrustServiceAttestation` role for the trust service's signed facts. The settlement split is still open.)*
Decision: split settlement signing out of the existing roles after the cutover? Options: add the role in a post-cutover change request, or keep the current mapping. Default: no split before the cutover. Raised by chio-lead under CR-4. Plan: MASTER-PLAN 3.1; ASSUMPTIONS CR-4.

**10. Multi-hop delegation across organisations?**
Decision: should federated multi-hop delegation work between two organisations? On main it has only ever worked within one: issuance through an imported capability requires the delegation policy signer to equal the imported federation policy's signer and to be the local trust service's own authority key, and the only test uses one seed file for both organisations. Options: build cross-organisation delegation (a design card), or keep it same-organisation only. Default: docs say same organisation only, before and after the cutover. Raised by chio-research. Plan: ASSUMPTIONS CR-9 and "Delegation path".

**11. Non-Rust clients on a pure post-quantum listener?**
Decision: should SDKs in other languages ever connect directly to a Chio-profile (pure `MLKEM1024`, ML-DSA certificates) listener? Today no SDK uses TLS to a sidecar. Options: add PQ TLS support to the SDKs, or keep Chio-profile links Rust to Rust. Default: no. Chio-profile links are Rust to Rust; an `https` SDK URL works only against a listener started with the public (External) profile. Reason: at the runtime versions the SDKs pin, no non-Rust TLS stack completes a Chio-profile handshake. This scopes owner decision 1 (pure ML-KEM between Chio processes) and does not change it. Raised by chio-lead. Plan: MASTER-PLAN 5.4, "Scope of the Chio profile".

**12. SCIM provisioning from an external identity provider.**
Decision: should an external identity provider be able to provision users (SCIM create and delete) after the cutover? SCIM is an operator write, so it stays on the trust service's Chio-profile control listener, which an identity provider cannot reach. Options: a dedicated public-profile SCIM endpoint with its own credential (a card), or provision by operator tooling only. Default: control listener only; no external SCIM. Raised by chio-lead with card a7i. Plan: MASTER-PLAN 5.4, "Trust service listeners".

A further design item from the same list: **a redeeming approval decorator for the Python SDK.** The presence-only `chio_approval` decorator (a8l) and the LangGraph `chio_approval_node` (a8t) are deleted because they did not enforce approval. Default: no replacement; the sidecar `/approvals` flow is documented. Plan: ASSUMPTIONS owner question 4.

**19. Product cuts made by the cutover (summary; lead rulings 2026-12-12; for your information).**
In short, three features are removed whole because nothing in production reaches them, plus several flows that no production code signs. Nothing needs a decision unless you want one kept.

| Cut | Why | Restore by |
|---|---|---|
| Pheromone transit (`chio pheromone receive`, the relay setup, 5 ids) | Production verifies the inputs, but nothing produces them | Signing commands plus ids, after the cutover |
| iroh P2P transport (all lanes, gossip, blobs, both endorsements; iroh leaves the lock) | Its only production mount was pheromone | The PeerAuthV1 design kept in card `w4i` |
| Vault Transit remote-signing backend | Its ML-DSA mode is unverified and it has no named user | A new card proving pure, hedged ML-DSA-87 |
| Active-response authority daemon, CLI and request/response protocol | The daemon signs replies, but the identified client constructor is test-only. Q-E retires the dedicated flow. | Explicitly approved replacement client and protocol |
| Runtime-security signature checks (8 ids plus the terminal receipt) | Only fixture signers | A production attester |
| Financial passport presentation flow | Library code nothing reaches | A production producer |
| Signed nodes of the minimal governed action graph, except trust roots | No production producer of `chio.capability.proof.v1` | A production proof producer |
| Portable agent passport verify (public Swift SDK `Chio.verifyPassport`, mobile and C ABI bindings) | Never signed in production, and the verifiers took a caller-supplied issuer key | A production passport issuer and a pinned issuer role |
| `chio proof verify` branches for the eight commerce D2 ids and the four risk ids | Signed only by the proof fixture generator | A production commerce or risk signer |
| Passkey capability issuance and WebAuthn (`chio-custody-hw`), OQ 23 | No production caller; classical ES256 | A login-only boundary design, if wanted |
| BBS selective-disclosure projections (`chio-selective-disclosure`), including the buyer proof package requirement (`chio-attest-buyer-core/src/proof_package.rs:52-54`) and CLI and loopback fixtures | Pairing-based, classical | A PQ selective-disclosure scheme |
| Public SDK package `@chio-protocol/passkey` 0.1.0, with `docs/demo/passkey/` and its release, CI and fuzz references (deleted by w7-sdks) | Passkeys deleted (OQ 23). Not published: the npm registry returns 404 for the package (checked 2026-12-12), so no registry deprecation is needed | A login-only boundary design, if wanted |
| Destructive admission: gated by a refusal now | The pheromone policy gate (`chio-runtime-core` `pheromone_policy.rs:30-34`) goes with pheromone. Destructive admission refuses (`DestructiveAdmissionGateUnavailable`) until the replacement gate lands | The GovernanceAuthority-signed destructive-action approval (recommended to chio-lead 2026-12-12) |

Each deletion PR lists the CLI commands and routes it removes. The full id list is in `cards/role-table-ruled.md`.

**20. Pending review (not a question): your second review of the body freeze and the gate allowlists.**
MASTER-PLAN §8 names you as second reviewer. While you are away, chio-lead reviews each freeze tranche and the waves build against it on the cutover branch. Your review is a hard gate on the cutover PR to main (w9 checklist). Any format change you require goes through the waves before that merge. The steward lists the tranches for review here as each is frozen.

**21. Release-signing questions raised by the Phase C cards (c8 to c11; they go with item 17).**
- Is a deliberate downgrade to an older release supported?
- What are the starting sequence numbers for each release line?
- Does the builder job need a human reviewer in addition to the seal?
- Who may run the publish workflow?
- Keep or delete the SLSA generator?
- Should the KVM qualification evidence be signed?

Phase C waits until after the cutover, so none of these blocks current work.

## Housekeeping and access

**13. cargo-vet justifications to be posted under delegated authority.**
Decision: review and confirm, or replace, three `cargo-vet-exemption-justification:` comments. None is posted yet. chio-lead will post each one when the PR's cargo-vet CI job reports its delta, attributed to the lead agent under delegated authority and pending your review:
- #2065 (a7a): 2 in-place version bumps.
- #2061 (a8e): 59 new keys, including classical crates (p256, p384, p521, rsa 0.10.0, ecdsa, sha1, md5) reached only through WebAuthn verification, one pre-release, and syn 3.
- #2067 (a6): 11 exemptions that replace 8 agent-written audits, removed under the rule that agents do not write audits.
Plan: ASSUMPTIONS "Items for the owner to review after the fact".

**14. Pre-existing advisories on main (78 distinct advisories).**
Decision: what to do about the advisories already on arc main: 78 distinct advisories in 81 error diagnostics (71 vulnerability, 7 unmaintained, 2 unsound, 1 yanked crate). Source: `cargo deny --format json check advisories` with the repo's `deny.toml`, cargo-deny 0.19.4, on main `2949907fc5`, run by chio-workers on workstation2 on 2026-12-11 (log `ws2:~/data/chio-pq/lane-evidence/deny-advisories-main-2949907fc5.log.json`, beside the earlier parsed list `adv-main.txt`). An earlier run during the a8e review agrees. Options: (a) keep the current rule, no new advisory compared with main, and leave them alone; (b) a triage card that upgrades or removes the affected crates before the cutover; (c) an explicit ignore list with a reason for each advisory. Default: (a) until the cutover, then re-count, because the cutover deletes many of the affected classical crates. Raised by chio-workers. Plan: MASTER-PLAN section 8 gate (`cargo deny check ... advisories`).

**15. CI jobs failing on arc main itself.**
Decision: fix them now or leave them? At least eight jobs fail on main before any PQ change: the Windows authority guard (`chio-store-sqlite` test compile errors); runtime policy, spine and orchestration; Cognition market PostgreSQL isolation; live-treaty-buyer-closure; SDKs and examples (missing `mcp` module); and probably the apalache response-lifecycle and nonce-fips inventory jobs. PQ PRs merge over them as pre-existing failures. Options: (a) a "main CI health" card set, separate from PQ, that fixes them; (b) leave them until the cutover rewrites those areas. Default: (b), and every merge comment names each pre-existing failure. Raised by chio-lead.

**16. Branch protection on arc main.**
Decision: turn it on? main has no protection and no rulesets, so no CI check is required to merge. Options: protect main with the named required checks, or keep merging by convention. Default: a PR merges only with the named checks green and the steward's review, by convention. Raised by chio-workers. Plan: ASSUMPTIONS 2026-12-11 entry.

**17. KMS account and key holders.**
Decision: which KMS account holds the release-builder key, and who holds the cold project root and the release-seal key, with how many copies. No default. These block release signing, Phase C and `0.2.0-alpha.1`. External audit of `ml-dsa`, `slh-dsa` and the on-chain verifier comes before any long-lived key is generated. Plan: MASTER-PLAN section 2 rows 5 to 7.

**18. Stray files in the workspace (not chio).**
Decision: archive or delete `~/backbay/lor-merge-backup-20261126` (a directory, about 69 MB, dated 2026-11-26) and `~/backbay/cc401.txt` (1.4 KB, 2026-12-01). The workspace rules forbid backup copies in `~/backbay`; retiring means archiving to `~/backbay/archive/` with a `path-index.tsv` line. Default: left in place. Raised by chio-lead.

**22. Quorum for destructive admission?**
Decision: should destructive runtime admission need a governance quorum (k of n GovernanceAuthority approvals) instead of one key? Default: one key at the cutover, with the hook left in if it is cheap. Raised by chio-lead, 2026-12-12. Plan: cutover-wave-items "Destructive admission after pheromone".

**23. Passkeys (ruled: deleted).**
chio-lead, 2026-12-12: Step 1 found no production passkey surface (webauthn-rs is a dependency of chio-custody-hw only, and `chio.passkey-capability.v1` is minted only in tests). `webauthn-rs`, `webauthn-rs-proto` and `chio.passkey-capability.v1` are deleted at the cutover, and register row 6 is dropped. Connor may reintroduce passkeys later as a login-only boundary (never a Chio role key). Confirm.