# A7i: the trust service gets a web listener for browsers and third parties

Master plan: section 5.4 (lead ruling 2026-12-11, option (a)), section 6 item A7, section 7 rows 12, 13 and 22. Size L. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[D]** library docs, not compiled; **[U]** not verified (section 9).

Card of the TLS track. The split is in `a7a-chio-tls.md`. **Lands in one merge with a7c, a7d, a7e, a7f and a7h.** Without this card that merge makes the trust service unreachable for every browser, wallet and SDK client.

Short names used below: `T/` is `crates/platform/chio-control-plane/src/trust_control/`.

## 1. Goal

`chio trust serve` has three listeners, each with one audience and one TLS profile:

| Listener | Flag | Audience | Profile | Router |
|---|---|---|---|---|
| control | `--listen` (exists) | kernel hosts, `chio trust` commands, followers forwarding to the leader | Chio | every operator (Caller) and kernel-host (Deployment) row |
| internal | `internal_listen` in the access configuration (exists) | cluster peers, admission authority | Chio | every `/v1/internal/*` row (11 today, 12 after this card) |
| web | `--web-listen` (new) | browsers (the dashboard), wallets, finding buyers and sellers, SDK receipt query clients | public (`Profile::External`), always | the rows marked web in section 3, the dashboard files, nothing else |

After this card:

- The web listener serves no operator write row, no admin row, no kernel-host row, no peer row and no metrics row. A request for any route not marked web gets 404 there.
- The control listener serves no route whose only authenticator is a third-party protocol or nothing, except health. Those rows get 404 there. The one such route that followers forward to the leader moves its forwarding to a new peer-signed internal route.
- With no `--web-listen` the process has no browser or third-party surface at all, and says so in one startup line.
- No handler loosens a check. One handler checks earlier: finding challenge submission authenticates the bearer before it reads the body. The rest of the change is in the route table, the router wiring, startup, forwarding of one route, the CLI, the Docker entry script and the dashboard.

Why a third listener and not a profile switch: the route table has 213 rows [V]. 11 are internal. Of the other 202, the same listener today serves 143 operator rows, 21 kernel-host rows and 38 rows with no Chio credential [V]. The control client is Chio profile only (`a7h-ureq3-direct-users.md`), and no browser or wallet can speak the Chio profile, so one profile cannot serve both groups.

## 2. Branch

`pq/a7i`, from arc `main` after `pq/a7a` and `pq/a7b` have merged, stacked on `pq/a7c` (it needs `ServerTransportArgs`, `TlsProfileArg`, `ListenerProfile` and `server_transport::prepare` in their a7c form). One of the branches of the joint merge; the build lane runs section 8 on `pq/a7-joint`.

## 3. Files and crates

### What is there today [V]

- `T/service_runtime/init.rs:75-77` prepares two transports from the one `config.transport`; lines 175-176 bind `config.listen` and `internal_listen`; lines 325-358 serve `router::build_router` and `router::build_internal_router`. The internal server's exit drains the whole service.
- `T/service_runtime/router.rs:33` `build_router`: one chain of routes, `.merge(finding_market_routes())` (line 158, function at line 774), then the dashboard as the fallback service when `dashboard/dist/index.html` exists (lines 619-633, `DASHBOARD_DIST_DIR` in `T/service_types/paths.rs:251`), then the layers `refuse_unrouted_api_path`, `json_ingress::validate`, `json_ingress::authenticate`, `authorize_route`, and a Content-Security-Policy header. Line 668 `build_internal_router`.
- `T/route_authorization.rs:32` `pub enum Listener { Public, Internal }`. Every route has one `route!(Method, PATH, Listener, Credential, scope, tenant)` row. The middleware refuses a row on the other listener as absent.
- Credential kinds on the `Public` listener: `Caller` 143, `Deployment` 21, `Anonymous` 31, `WalletHolder` 2, `FindingSeller` 2, `FindingBuyerOrCaller` 3.
- Followers forward writes to the leader's advertised URL with the control client and the caller's own bearer (`T/report_rendering.rs:282-372`, about 33 call sites). One forwarded route is anonymous: `forward_public_passport_challenge_to_leader` (lines 318-330), called by `handle_public_verify_passport_challenge` (`T/passport_handlers.rs:853-864`). Authority writes are also confirmed with a peer-signed client to the leader's internal listener (`build_cluster_peer_client`, `T/service_runtime/client/factory.rs:23-41`, used at `T/report_rendering.rs:484-486`).
- `--advertise-url` is both the node's cluster identity (it must equal the access configuration's node id, `T/service_types/config.rs:184-191`) and the public issuer URL for passport issuance (`T/passport_handlers.rs`, "passport issuance requires --advertise-url").
- The dashboard is built into the trust image (`deploy/docker/Dockerfile:66-77, 106`) and the image's default command is `deploy/docker/chio-trust-serve.sh` (lines 108-110).

### crates/platform/chio-control-plane

| Path | Change |
|---|---|
| `T/route_authorization.rs` | (1) `pub enum Listener { Control, Internal, Web }`: rename `Public` to `Control` everywhere (203 uses in this file, 13 in other files under `crates` [V]) and add `Web`. (2) `RouteRule.listener: Listener` becomes `RouteRule.listeners: ListenerSet`, a small `Copy` type with exactly these constructors: `CONTROL`, `INTERNAL`, `WEB`, `CONTROL_AND_WEB`. No `Default`, no `ALL`, and no constructor that puts `Internal` with another listener. (3) The `route!` macro keeps its six arguments; the third takes one of `Control`, `Internal`, `Web`, `ControlAndWeb`. (4) The lookup the middleware does ("a row on the other listener refuses as absent") tests `rule.listeners.contains(self.listener)`. (5) Mark the rows as in "The web table" below; every other row keeps `Control` or `Internal`. (6) New rule in `authorize_route` for `RouteCredential::FindingBuyerOrCaller` on `Listener::Web`: a bearer that is a caller credential is refused with 401 and never reaches the handler; any other bearer reaches the handler unchanged. On `Listener::Control` the reverse: a bearer that is not a caller credential is refused with 401. This keeps the operator form of those three routes off web and the buyer form off control. |
| `T/service_runtime/router.rs` | (1) Extract the route chain of `build_router` (lines 44 to 617 [V], including the `finding_market_routes()` merge) into `fn api_routes() -> Router<TrustServiceState>` with no behaviour change. (2) `build_router` becomes `build_control_router(state)`: `api_routes()`, **no dashboard fallback**, the same layers, authorizer for `Listener::Control`. Delete the `warn!` about a missing dashboard from this function. (3) New `pub(crate) fn build_web_router(state: TrustServiceState) -> Router`: `api_routes()`, the dashboard fallback block moved here unchanged (lines 619-633), the same layers in the same order, authorizer for `Listener::Web`, the same Content-Security-Policy layer. Both routers register every handler; the table decides which rows answer, so a row can never be reachable on a listener by a wiring mistake alone. (4) `build_internal_router` gains one route, `INTERNAL_PASSPORT_CHALLENGE_VERIFY_PATH` (see "Forwarding"). (5) `handle_trust_control_metrics` and its doc comment: "public listener" becomes "control listener". |
| `T/service_types/paths.rs` | Add `pub(crate) const INTERNAL_PASSPORT_CHALLENGE_VERIFY_PATH: &str = "/v1/internal/passport/challenges/verify";`. |
| `T/service_types/config.rs` | `TrustServiceConfig` gains `pub web: Option<WebListenerConfig>` where `pub struct WebListenerConfig { pub listen: SocketAddr, pub transport: chio_http_serve::ServerTransportConfig, pub advertise_url: String }`. `validate_bootstrap` (lines 168-195 [V]) also checks: `web.transport.validate(web.listen)`; `web.transport` profile is `ListenerProfile::Public` whenever it has a TLS identity (anything else is a configuration error, not a silent correction); `web.listen` differs from `listen` and from `internal_listen`; `web.advertise_url` is an `https://` URL with a host, no user info, query or fragment, or `http://` only when the web transport is plaintext; `web.advertise_url` differs from `advertise_url`. |
| `T/service_runtime/init.rs` | After line 77: `let web_transport = config.web.as_ref().map(|web| crate::server_transport::prepare(&web.transport, web.listen)).transpose()?;`. Bind it next to the other two (line 176). Build `apply_server_hygiene(router::build_web_router(state.clone()), &hygiene)` only when `config.web` is `Some`. Serve it in its own task with the same `MaxConnListener` bound and the same shutdown coupling the internal listener has (lines 344-358): the web server's exit triggers the controller, and the controller's signal stops the web server. Startup log, exactly one of: `info!(listen_addr = %web_addr, "serving Chio trust web listener (public TLS profile)")` or `info!("web listener disabled: no browser, wallet or third-party surface is served")`. When the web listener is enabled and `dashboard/dist/index.html` is absent, keep the existing warning text. |
| `T/passport_handlers.rs` | New handler `handle_internal_verify_passport_challenge` (see "Forwarding"). Every use of `state.config.advertise_url` as an issuer, verifier or wallet-facing URL: see "Two advertised URLs". |
| `T/report_rendering.rs` | `forward_public_passport_challenge_to_leader` (lines 318-330 [V]): see "Forwarding". |
| `T/finding_challenge_handlers.rs` | `handle_submit_finding_challenge`: see "Finding challenge submission: credential before body". |
| `T/config_and_public.rs`, `T/config_and_public/generic_listing.rs`, `T/config_and_public/portable_issuer_fetch.rs`, `T/passport_handlers/issuer_authority.rs`, `T/json_ingress.rs`, `T/finding_status_handlers.rs`, `T/underwriting_and_support.rs`, `T/stop_routes.rs`, `T/budget_handlers.rs` | The files that read `advertise_url` [V, counts only: 48, 6, 1, 1, 1, 1, 1, 1, 1]. See "Two advertised URLs". |
| `T/route_authorization_tests.rs`, `T/service_runtime/router_tests.rs`, `T/service_runtime/ingress_tests/**` | Rename `Listener::Public`; add the tests in section 7. |
| `crates/platform/chio-control-plane/ARCHITECTURE.md` | A "Listeners" paragraph: the table in section 1, and the two rules (web serves nothing operator, kernel-host, peer or metrics; control serves nothing third-party). |

### The web table

Web only (the row's third argument becomes `Web`; it answers 404 on control). 34 rows, all with no Chio credential today [V]:

- OID4VP and passport, GET: `OID4VP_VERIFIER_METADATA_PATH`, `CHIO_PASSPORT_JWT_VC_JSON_TYPE_METADATA_PATH`, `PASSPORT_SD_JWT_TYPE_METADATA_PATH`, `PASSPORT_ISSUER_JWKS_PATH`, `PASSPORT_ISSUER_METADATA_PATH`, `PUBLIC_PASSPORT_CHALLENGE_PATH`, `PUBLIC_PASSPORT_ISSUER_DISCOVERY_PATH`, `PUBLIC_PASSPORT_DISCOVERY_TRANSPARENCY_PATH`, `PUBLIC_PASSPORT_VERIFIER_DISCOVERY_PATH`, `PUBLIC_PASSPORT_OID4VP_LAUNCH_PATH`, `PUBLIC_PASSPORT_OID4VP_REQUEST_PATH`, `PUBLIC_PASSPORT_STATUS_RESOLVE_PATH`, `PUBLIC_PASSPORT_REVOCATION_ROOT_PATH`, `PUBLIC_PASSPORT_REVOCATION_LEAVES_PATH`, `PUBLIC_PASSPORT_WALLET_EXCHANGE_PATH`.
- Certification and listings, GET: `PUBLIC_CERTIFICATION_METADATA_PATH`, `PUBLIC_CERTIFICATION_RESOLVE_PATH`, `PUBLIC_CERTIFICATION_SEARCH_PATH`, `PUBLIC_CERTIFICATION_TRANSPARENCY_PATH`, `PUBLIC_GENERIC_LISTINGS_PATH`, `PUBLIC_GENERIC_NAMESPACE_PATH`.
- Findings, GET: `FINDINGS_SEARCH_PATH`, `FINDING_STATUS_PROOF_PATH`, `FINDING_STATUS_ROOT_PATH`, `FINDING_PATH`, `FINDING_ADMISSION_PATH`, `FINDING_PROOF_BUNDLE_PATH`.
- The seven third-party POST rows that are web only: see the POST table.

Control and web (`ControlAndWeb`). 10 rows:

| Row | Method | Credential and scope [V] | Why on web |
|---|---|---|---|
| `HEALTH_PATH` | GET | Anonymous | Probes on both listeners. |
| `RECEIPT_QUERY_PATH` | GET | Caller, `ReceiptsRead`, tenant scoped | Dashboard (`api.ts:145`); TypeScript and Python receipt query clients (`sdks/typescript/chio-ts/src/receipt_query_client.ts:147`, `sdks/python/chio-py/src/chio/receipt_query.py:258`). |
| `AGENT_RECEIPTS_PATH` | GET | Caller, `ReceiptsRead`, tenant scoped | Dashboard (`api.ts:175`). |
| `LINEAGE_PATH` | GET | Caller, `LineageRead` | Dashboard (`api.ts:153`). |
| `LINEAGE_CHAIN_PATH` | GET | Caller, `LineageRead` | Dashboard (`api.ts:161`). |
| `RECEIPT_ANALYTICS_PATH` | GET | Caller, `ReportsRead` | Dashboard (`api.ts:195`). |
| `OPERATOR_REPORT_PATH` | GET | Caller, `ReportsRead` | Dashboard (`api.ts:214`). |
| `FINDING_CHALLENGES_PATH` | POST | FindingBuyerOrCaller, `FindingsWrite` | On web: only a finding buyer bearer is legal; a caller credential is refused 401 before the handler. On control: only a caller credential holding `FindingsWrite` is legal; any other bearer is refused 401 before the handler. |
| `FINDING_CHALLENGE_PATH` | GET | FindingBuyerOrCaller, `FindingsRead` | On web: only a finding buyer bearer. On control: only a caller credential holding `FindingsRead`. |
| `FINDING_PURCHASE_PATH` | POST | FindingBuyerOrCaller, `FindingsWrite` | On web: only a finding buyer bearer. On control: only a caller credential holding `FindingsWrite`. |

The six bearer-authenticated read rows (the second to seventh above) are the complete set of operator rows on web (lead ruling: accepted; the hybrid key exchange gives confidentiality and the bearer authenticates the caller). They are all GET. No operator write row, no other Caller row and no Deployment row is on web. The two SCIM rows (`SCIM_USERS_PATH` POST, `SCIM_USER_PATH` DELETE) are operator writes and stay control only (lead ruling 2026-12-11): SCIM provisioning from an external identity provider is not reachable.

Everything else: `Control` (137 Caller rows, all 21 Deployment rows) or `Internal` (12 rows: the 11 of today and the new one).

### Every POST on the web listener, with its authenticator (read from the handler)

| Row | Handler [V] | What authenticates the request | Listener |
|---|---|---|---|
| `PASSPORT_ISSUANCE_TOKEN_PATH` | `handle_redeem_passport_issuance_token`, `T/passport_handlers.rs:243-271` | The OID4VCI pre-authorized code in the body, redeemed against the stored offer under the registry lock (`registry.redeem_pre_authorized_code(&metadata, &payload, clock_now, 300)`). No transport credential. | Web |
| `PASSPORT_ISSUANCE_CREDENTIAL_PATH` | `handle_redeem_passport_issuance_credential`, lines 273-310 | The bearer access token issued by the row above (`bearer_token_from_headers`, then `registry.validate_credential_entitlement(issuer, &access_token, clock_now)` under the registry lock). | Web |
| `PUBLIC_PASSPORT_CHALLENGE_VERIFY_PATH` | `handle_public_verify_passport_challenge`, lines 853-864, then `verify_public_passport_challenge`, line 901 | A stored verifier challenge named by `challenge_id` (`stored_public_challenge`), and the holder's presentation checked against it (`verify_passport_challenge_payload(.., Some(&stored_challenge), ..)`). No transport credential. Bounded by its own non-queued lane. | Web |
| `PUBLIC_PASSPORT_OID4VP_DIRECT_POST_PATH` | `handle_public_submit_oid4vp_response`, lines 1215 onward | An active verifier request found by `presentation_submission.id` (`store.fetch_active(&request_id, now)`), and the `vp_token` verified against issuer keys chosen before any network I/O (the local issuer, or the request's signed issuer allowlist). No transport credential. | Web |
| `FINDING_VERIFIED_FIX_SUBMISSION_PATH` | `handle_submit_verified_fix`, `T/finding_operator_seller_routes.rs:252-275` | A seller bearer, checked by `executor.authenticate(&bearer)` before the body is read. 409 when no seller executor is configured. | Web |
| `FINDING_VOLUNTARY_RETRACTION_PATH` | `handle_submit_voluntary_retraction`, lines 348-371 | The same seller bearer check, before the body is read. | Web |
| `FINDING_PURCHASE_PATH` | `handle_purchase_finding`, `T/finding_purchase_routes.rs:851-883` | With a purchase executor: a buyer bearer, `executor.authenticate_buyer(token)`, before the body is read. Without one the handler falls back to a caller credential with `FindingsWrite`; on web rule 6 refuses that credential first, so with no purchase executor every web request is refused. | Control and web |
| `FINDING_CHALLENGES_PATH` | `handle_submit_finding_challenge`, `T/finding_challenge_handlers.rs:247-365` | `BuyerSubmission`: a buyer bearer (`authenticate_buyer`) whose key must equal the challenger in the body, then `verify_signed_challenge` under the audit authority key. `VenueAudit`: a caller credential with `FindingsWrite`, which rule 6 refuses on web, so a venue audit can be submitted only on control. Today the body is read (under the lane's permit and deadline) before the credential is checked; this card moves the bearer check first (next subsection). | Control and web |
| `FINDINGS_SEARCH_PATH` | `handle_search_findings_post`, `T/finding_search_routes.rs:26-31` | **None.** It is the POST form of the public search, the same function as the GET (`search_findings_in_lane`); it reads and writes nothing. Bounded by a lane of 8 non-queued permits. | Web |

**Flag for the lead before release:** `POST FINDINGS_SEARCH_PATH` has no authenticator. It is a query, not a write. The card puts it on web with the GET form; if the lead refuses an unauthenticated POST on web, the row becomes control only and the web surface keeps the GET.

No other POST, PUT or DELETE is on web. In particular `REPUTATION_COMPARE_PATH` (POST, Caller, `ReputationWrite`, `T/route_authorization.rs:325` [V]) stays control only.

### Forwarding (plan steward ruling 2026-12-12: the one third-party route that forwards goes over the internal listener)

Rule: a follower forwards to the leader only over a Chio-profile listener, and a web-only row never needs the control listener.

- Operator and kernel-host forwarding is unchanged: the control client, the leader's `--advertise-url` (its control listener), the caller's bearer. Every `forward_*_to_leader` call under `T/` was listed [V]: they are in the authority, budget, structured budget, certification, fiscal, receipt and underwriting handlers and at `T/passport_handlers.rs:200, 610, 792, 1015, 1408` (all take the caller's bearer), plus line 857. No finding handler and no wallet issuance handler forwards.
- Exactly one row with no Chio credential forwards: `PUBLIC_PASSPORT_CHALLENGE_VERIFY_PATH` (`handle_public_verify_passport_challenge`, `T/passport_handlers.rs:853-864`, through `forward_public_passport_challenge_to_leader`, `T/report_rendering.rs:318-330`, which sends no bearer [V]). It moves to the internal listener:
  - New row `route!(Post, INTERNAL_PASSPORT_CHALLENGE_VERIFY_PATH, Internal, Peer, Some(Scope::ClusterReplicate), NotApplicable)` and a route in `build_internal_router`. The internal listener then has 12 rows.
  - Handler `handle_internal_verify_passport_challenge(State, Json<VerifyPassportChallengeRequest>)` in `T/passport_handlers.rs`: it calls the existing `verify_public_passport_challenge_in_lane(&state.public_passport_challenge_lane, state, payload)` and never forwards again. The leader runs the same verification function as for a direct submission.
  - `forward_public_passport_challenge_to_leader` builds `service_runtime::client::build_cluster_peer_client(&state.config.access, &leader_url)` (`T/service_runtime/client/factory.rs:23-41` [V]; the same client authority forwarding already uses at `T/report_rendering.rs:484-486` [V]) and posts **the original request body unchanged** to the internal path, inside the same `public_passport_challenge_lane`, with the same retry-on-leader-change loop. `leader_client`'s `None` arm goes away. `build_public_client` stays only if non-test code still calls it; otherwise delete it and its tests, citing `#2054`.
  - The peer signature authenticates the follower, not the holder; the holder's proof is still checked by the leader. The route's body limit equals the public route's.
  - The internal route refuses a request without a valid peer signature (test in section 7).
- Follow-up, not in this card: move operator and kernel-host forwarding to the internal listener too, so a follower no longer resends a caller's bearer over a second hop. Recorded in `cutover-wave-items.md`.

### Finding challenge submission: credential before body

`handle_submit_finding_challenge` (`T/finding_challenge_handlers.rs:247-365` [V]) takes the lane permit, reads the whole body under the lane's deadline, parses it, and only then authenticates. On a listener open to the internet that is an unauthenticated body read. The authorization kind and the challenger key are in the body, but the bearer is in the header and can be checked first.

Change, in this order inside the handler, before `collect_challenge_body`:

1. Take the bearer from the `Authorization` header. None: 401 with the existing text "buyer challenge authentication failed", no body read.
2. Classify it without the body. If a purchase executor is configured, try `executor.authenticate_buyer(token)`; keep the authenticated buyer for step 4. If that fails, or no purchase executor is configured, try `access.credentials().validate_caller(&headers, Scope::FindingsWrite)`. If both fail: 401, no body read. (Rule 6 in the route table has already refused the wrong kind for the listener, so on web only the buyer branch can succeed and on control only the caller branch.)
3. Only then take the lane permit and read the body, with the existing size bound (`FINDING_CHALLENGE_SUBMIT_MAX_BODY_BYTES`), lane and deadline (`FINDING_CHALLENGE_BODY_READ_DEADLINE`), all unchanged.
4. After parsing, keep every existing check: for `BuyerSubmission` the authenticated buyer's key must equal `submission.challenger` (a caller credential is accepted here only when no purchase executor is configured, as today), then `verify_signed_challenge`; for `VenueAudit` the request must have authenticated as a caller with `FindingsWrite`, so a buyer bearer with a `VenueAudit` body is 401.

The checks are the same set as today; a request that passed before still passes and one that failed still fails, but a request with no valid bearer is refused before any body byte is read. `handle_purchase_finding` and the two seller handlers already authenticate before the body [V] and do not change.

### Reputation compare (plan steward ruling 2026-12-12: off web, no scope change in this card)

`REPUTATION_COMPARE_PATH` is `Post, Caller, Some(Scope::ReputationWrite)` (`T/route_authorization.rs:325` [V]) and the handler checks the same scope itself (`T/risk_finance_handlers/reputation.rs:74` [V]). It is an operator write row by its scope, so it stays `Control` and the dashboard shows the feature as unavailable. Recorded for a later card, not done here: the handler body writes nothing (it calls `inspect_local_reputation_with_store`, `query_shared_evidence_report`, `build_imported_trust_report`, `build_reputation_comparison` and returns the result [V]; the four callees were not opened), so correcting the row and the handler check to `ReputationRead` and marking the row `ControlAndWeb` would be a two-line change plus a credential-semantics note.

Dashboard change: delete `fetchReputationComparison` from `api.ts` and its test (`api.test.ts:26, 707-710` [V], citing `#2054`: the route it exercised is no longer reachable from a browser). `PortableReputationPanel.tsx` (the only caller, line 73 [V]) keeps its layout and renders, in place of the compare control, the fixed text "Reputation comparison is not available on the web listener." It sends no request. Its test asserts the text and that `fetch` is not called. The dashboard holds no code path that issues a non-GET request to `/v1/`.

### Two advertised URLs

`--advertise-url` stays the node's cluster identity and the address followers and the control client dial: it is the control listener's URL. Wallets and browsers cannot use it. New flag `--web-advertise-url` (required with `--web-listen`, refused without it) is the base URL third parties are told.

Every non-test read of `advertise_url` on origin/main, classed (84 lines match in `T/` and `crates/products/chio-cli/src` outside test files [V]; the table groups consecutive lines of one function; test modules inside these files are listed last):

| File and lines | Function or item | What the value is used for | Class |
|---|---|---|---|
| `T/service_types/config.rs:106` | field `TrustServiceConfig.advertise_url` | the field | cluster (keeps its name) |
| `T/service_types/config.rs:185` | `validate_bootstrap` | must equal the access configuration's cluster node id | cluster |
| `T/cluster/consensus.rs:147` | cluster state setup | `self_url`: this node's id in consensus, and the URL followers dial when it leads | cluster |
| `T/budget_handlers.rs:1154` | `BudgetAuthorityMetadataView.leader_url` | names this node as budget authority in a response view | cluster |
| `T/stop_routes.rs:82` | `requested_via` | `host_id` of a stop request's path record | cluster |
| `crates/products/chio-cli/src/cli/types/trust.rs:43`, `dispatch/trust.rs:43, 100`, `runtime.rs:1506, 1580` | flag plumbing into `TrustServiceConfig` | passes the flag through | cluster (plumbing; add the parallel `web` plumbing beside each) |
| `crates/products/chio-cli/src/cli/dispatch/finding/operator.rs:1219` | `trust_config` for `chio finding operator serve` | sets `advertise_url` to `http://{profile.listen}` | cluster; see "Finding operator service" for the web value |
| `T/config_and_public.rs:465, 478` | `passport_credential_issuer_with` | issuer of passport credentials | third-party |
| `T/config_and_public.rs:507, 513, 516` | `configured_public_certification_metadata` | registry URL in public certification metadata | third-party |
| `T/config_and_public.rs:692, 694, 696` | `default_passport_status_distribution` | status and revocation URLs put into credentials | third-party |
| `T/config_and_public.rs:753, 769, 770` | `passport_presentation_transport_for_service` | challenge and submit URLs given to holders | third-party |
| `T/config_and_public.rs:811, 818` | `oid4vp_wallet_exchange_url` | wallet exchange URL | third-party |
| `T/config_and_public.rs:832, 839` | `oid4vp_cross_device_url` | cross-device launch URL | third-party |
| `T/config_and_public.rs:942, 949, 956, 962, 966-977` | `build_oid4vp_verifier_metadata`, `.._from_status`, `oid4vp_verifier_metadata_from_status` | `verifier_id` and the metadata endpoints | third-party |
| `T/config_and_public.rs:997, 1004, 1012, 1018` | `build_oid4vp_verifier_jwks`, `.._from_status` | JWKS issuer | third-party |
| `T/config_and_public.rs:1153` | `build_public_discovery_transparency_with_status` | `publisher` of the signed transparency document | third-party |
| `T/config_and_public.rs:1197-1283` (six reads) | `build_oid4vp_request_for_service` | request id seed, `client_id`, `response_uri`, `request_uri` in the signed request object | third-party |
| `T/config_and_public/generic_listing.rs:10, 16, 19, 49, 55, 58` | public generic registry and namespace | `registry_url` and `namespace` of signed public listings | third-party |
| `T/config_and_public/portable_issuer_fetch.rs:219` | `plan_portable_issuer_keys` | "is this credential's issuer this service": equality with a credential's `iss` | third-party |
| `T/json_ingress.rs:352` | `wallet_credential_entitlement` | issuer for the wallet access token check | third-party |
| `T/passport_handlers.rs:153, 165, 174, 186` | the two type-metadata handlers | base URL in SD-JWT and JWT VC type metadata | third-party |
| `T/passport_handlers.rs:290` | `handle_redeem_passport_issuance_credential` | issuer for the entitlement check | third-party |
| `T/passport_handlers.rs:1270` | `handle_public_submit_oid4vp_response` | "is the presented credential's issuer this service" | third-party |
| `T/passport_handlers/issuer_authority.rs:62` | `issuer_authority::run` | presence check before issuer metadata is built | third-party |
| `T/passport_handlers.rs:1423-1424, 1464-1465` | `execute_federated_issue` | equality of this service's verifier identity with the `verifier` named in a signed passport challenge and in a federated delegation policy | **other: third-party identity read on an operator (control) route. Reads the web value.** |
| `T/cluster_and_reports.rs:52, 63`; `T/finding_status_handlers.rs:960`; `T/service_runtime/init.rs:610`; `T/service_types/config.rs:370`; `T/underwriting_and_support.rs:1602`; `T/config_and_public.rs:1642-1884` | test fixtures and test modules | build configurations for tests | each gains `web: None`, or a `web` value where the test exercises a third-party read |

Every third-party read becomes `config.web.as_ref().map(|web| web.advertise_url.as_str())` through one new helper, `TrustServiceConfig::third_party_base_url(&self) -> Option<&str>`, so no call site reads `advertise_url` for a third-party purpose. When the web listener is disabled the helper returns `None` and each feature answers as it does today when `--advertise-url` is absent; the error texts that name `--advertise-url` for these features (for example "passport issuance requires --advertise-url on the trust-control service", `T/passport_handlers.rs` and `T/json_ingress.rs:354-357` [V]) name `--web-listen` and `--web-advertise-url` instead.

Reads flagged, as asked, where one value could feed both a signed artifact and a dial address:

1. **No read feeds a third-party signed artifact and a Chio dial address from the same use.** The cluster reads (consensus, budget view, stop record) are never put in a credential, request object or listing; the third-party reads are never dialed by a Chio process.
2. **`execute_federated_issue` (`T/passport_handlers.rs:1423, 1464`)** is the one place a control-route handler compares against the identity third parties signed over. If it kept reading `advertise_url` it would compare a challenge's `verifier` (the web URL, from `oid4vp_verifier_metadata_from_status`) with the control URL and refuse every federated issue. It reads the web value.
3. **Issuer and verifier identity are also what wallets dial** (metadata, JWKS, status, `response_uri`). Both roles are third-party, so both take the web value; the consequence is that `--web-advertise-url` must be the URL at which the web listener is actually reachable, and `validate_bootstrap` cannot check that.
4. **A cluster has one node id per node but should have one issuer.** Today issuer equals `advertise_url`, which must equal the node id, so each node is a different issuer [V, `config.rs:184-191`]. After this card every node can be given the same `--web-advertise-url` (for example the load balancer's name). The card does not require that; `docs/security/http-transport.md` says that nodes behind one name must share it and that credentials issued under one value are refused by a node configured with another.
5. **Stored artifacts.** Credentials, offers, statuses and verifier challenges issued before this change carry the old control URL as issuer or verifier. With no external users (owner decision: no backward compatibility) they are regenerated; the pull request lists the stored files a test deployment must discard (`passport_issuance_offers_file`, `passport_statuses_file`, the verifier challenge database).

Worker rule: if a read turns up that is not in this table (the tree moved), class it by the same test (does a Chio process dial it or key a cluster structure by it: cluster; is it told to or compared with something from a wallet, browser or other third party: third-party) and name it in the pull request. If one value must be equal for peers and for third parties, stop and report.

### Finding operator service

`chio finding operator serve` runs the same trust service with its own configuration: `trust_config` (`crates/products/chio-cli/src/cli/dispatch/finding/operator.rs:1182-1230` [V]) builds a `TrustServiceConfig` with `transport: Default::default()` (plaintext) and `listen: profile.listen`, and serves through `serve_with_finding_operator_market_runtime` (line 1111 [V]). After this card the finding search, purchase, challenge and seller rows are web rows, so that service would answer 404 for every buyer and seller unless it has a web listener.

- `FindingOperatorProfile` (the struct holding `listen`, around line 890 [V]) gains `web_listen: SocketAddr`; `chio finding operator init` gains `--web-listen <addr>` (argument struct at `crates/products/chio-cli/src/cli/types/finding.rs:275` [V]), required, and `require_matching_init_request` (line 1282 [V]) compares it like `listen`.
- `trust_config` sets `web: Some(WebListenerConfig { listen: profile.web_listen, transport: Default::default(), advertise_url: format!("http://{}", profile.web_listen) })`. Both listeners stay plaintext exactly as `listen` is today; this card does not add TLS to the finding operator profile.
- The operator's own calls stay on `profile.listen` (`post_operator_bytes` to the status intents route, line 519-524 [V], an operator row). The status output (lines 991, 1004 [V]) prints both addresses, labelled `control` and `web`.
- Anything in the tree that calls a finding buyer, seller or search route on a finding operator's `listen` address moves to `web_listen`. The worker finds these by searching `crates/products/chio-cli/src/cli/dispatch/finding`, `crates/products/chio-cli/tests`, `examples` and `scripts` (each as its own folder) for `findings/search`, `/purchase`, `/challenges`, `verified-fix` and `retraction` paths. They were not searched for this card (section 9).

### crates/products/chio-cli

| Path | Change |
|---|---|
| `src/cli/types/trust.rs` | On `trust serve` (the variant holding `transport: ServerTransportArgs` at line 8 and `listen` at line 11 [V]) add: `/// Address of the web listener for browsers, wallets and third parties. Always the public TLS profile.` `#[arg(long)] web_listen: Option<SocketAddr>`; `#[arg(long, requires = "web_listen", requires = "web_tls_key")] web_tls_cert: Option<PathBuf>`; `#[arg(long, requires = "web_listen", requires = "web_tls_cert")] web_tls_key: Option<PathBuf>`; `#[arg(long, requires = "web_listen")] web_advertise_url: Option<String>`. There is no `--web-tls-profile` and no `--web-tls-client-ca`. Correct the doc comment on `advertise_url` (line 41 [V], "Public base URL this trust-control node advertises to peers and clients") to "Base URL of the control listener, advertised to peers and to Chio clients". |
| `src/cli/dispatch/trust.rs` | Build `WebListenerConfig` when `web_listen` is set: transport from `web_tls_cert` and `web_tls_key` with `ListenerProfile::Public`; with neither, plaintext only if the command's existing `--allow-plaintext` is set, else the error `--web-listen needs --web-tls-cert and --web-tls-key (or --allow-plaintext behind a protecting proxy)`. `--web-listen` without `--web-advertise-url` is an error naming the flag. `--tls-profile public` on `trust serve` is now an error: `--listen is the control listener and is always the chio profile; use --web-listen for browsers and third parties`. |
| `src/main_tests_parsing.rs` | Parsing tests in section 7. |
| `dashboard/src/components/PortableReputationPanel.tsx`, `dashboard/src/api.ts`, their tests | See "Dashboard". |

### Dashboard: every network call in `crates/products/chio-cli/dashboard/src`, settled

Read in full: `api.ts` (1,264 lines) and the two other files that call `fetch` [V].

| Call | Route on the trust service | Result |
|---|---|---|
| `api.ts:145` GET `/v1/receipts/query` | `RECEIPT_QUERY_PATH` | Web. Works. |
| `api.ts:153` GET `/v1/lineage/{id}` | `LINEAGE_PATH` | Web. Works. |
| `api.ts:161` GET `/v1/lineage/{id}/chain` | `LINEAGE_CHAIN_PATH` | Web. Works. |
| `api.ts:175` GET `/v1/agents/{id}/receipts` | `AGENT_RECEIPTS_PATH` | Web. Works. |
| `api.ts:195` GET `/v1/receipts/analytics` | `RECEIPT_ANALYTICS_PATH` | Web. Works. |
| `api.ts:214` GET `/v1/reports/operator` | `OPERATOR_REPORT_PATH` | Web. Works. |
| `api.ts:219, 227, 909, 934` GET of static files | the dashboard files | Served by the web router's fallback. |
| `api.ts:961-1201`, seventeen GETs under `/v1/chio/pheromone/` | none: the trust route table has no such row [V] | Found, not fixed here: 404 from `refuse_unrouted_api_path`, as today. Carded separately as a8w (pq-ws5-sdks). |
| `api.ts:1216-1217` POST `/v1/reputation/compare/{id}` | `REPUTATION_COMPARE_PATH`, Caller, `ReputationWrite` | **Off web.** The dashboard shows the feature as unavailable ("Reputation compare"). |
| `components/ProofRoomView.tsx:549`, `proofRoomArtifactEvidence.ts:158` | `/proof-room/...`, served by the separate `chio-proof-room` binary | Not a trust-service route. Unchanged. See the proof room note below. |

**Proof room.** `chio-proof-room` (`crates/products/chio-proof-room`) serves the same dashboard build and its own `/proof-room/...` routes. It binds a plain `tokio::net::TcpListener` and serves with `axum::serve` (`src/server.rs:56-71` [V]); it builds no TLS configuration at all and its default address is `0.0.0.0:7391` (`src/main.rs:54` [V]). It uses `chio-http-serve` only for connection hygiene. So it has no TLS profile before or after a7c, a7c and this card do not change it, it is not a `chio trust serve` listener, and it needs no row in this card's table. That it is plaintext on all interfaces by default is reported to the plan steward as a finding outside the TLS track.

### Deploy and docs

| Path | Change |
|---|---|
| `deploy/docker/chio-trust-serve.sh` | New environment variables `CHIO_WEB_LISTEN` (for example `0.0.0.0:8942`), `CHIO_WEB_TLS_CERT`, `CHIO_WEB_TLS_KEY`, `CHIO_WEB_ADVERTISE_URL`. Rules, each a `refuse` with exit 64: (1) `CHIO_WEB_TLS_CERT` or `CHIO_WEB_TLS_KEY` set without the other, or either set without `CHIO_WEB_LISTEN`; (2) **both listeners enabled and only one certificate pair supplied**: `CHIO_WEB_LISTEN` set with `CHIO_TLS_CERT`/`CHIO_TLS_KEY` but no `CHIO_WEB_TLS_CERT`/`CHIO_WEB_TLS_KEY`, or the reverse; the message is "the control listener needs an ML-DSA-87 certificate from chio pki and the web listener needs its own public certificate; set both pairs"; (3) `CHIO_WEB_TLS_CERT` equal to `CHIO_TLS_CERT` (the same file cannot serve both profiles); (4) `CHIO_WEB_LISTEN` set without `CHIO_WEB_ADVERTISE_URL`. With `CHIO_DEMO=1` or `CHIO_ALLOW_PLAINTEXT=1` and no certificates, both listeners are plaintext as the control listener is today. The header comment (line 2 [V], "Starts the trust service and dashboard") becomes: the dashboard is served only when `CHIO_WEB_LISTEN` is set. Without `CHIO_WEB_LISTEN` the script passes no web flag. |
| `deploy/docker/Dockerfile` | Line 108 [V] `EXPOSE 8940` becomes `EXPOSE 8940 8942`. Nothing else. |
| `scripts/tests/chio-trust-serve.test.sh` | Cases for the four refusals and for the two accepted forms (web off; web on with both pairs). |
| `docs/security/http-transport.md` | A "Trust service listeners" section: the table in section 1; which certificate each listener takes (`chio pki issue-leaf` for control and internal, a public CA certificate for web); the six bearer-authenticated read routes on web; the sentence "SCIM provisioning from an external identity provider is not reachable; the two routes are on the control listener only."; and the sentence "On the web listener a bearer credential is protected in transit by hybrid key exchange and a classical certificate, as on any public HTTPS endpoint"; and that `--tls-profile public` is refused on `trust serve`. |
| `sdks/python/chio-py/README.md`, `sdks/typescript/chio-ts/README.md` | After the receipt query example (lines 26 and 44 [V]) add: "Receipt query uses the trust service's web listener (`chio trust serve --web-listen`); pass that listener's URL, not the control URL." Where the READMEs set `CHIO_CONTROL_URL=http://127.0.0.1:8940` for an example that only queries receipts (lines 75 and 74 [V]), the worker reads the example and, if it calls only receipt query, renames nothing and adds the same sentence beside it. No other text changes. |

## 4. Plan corrections that apply

- Master plan 5.4 carries the ruling (option (a), 2026-12-11). This card is its implementation.
- `a7c-servers.md` said `trust serve` keeps the Chio default and nothing breaks. True for Chio clients; false for the dashboard, wallets and SDK receipt query, which is why this card exists.
- The code's word "public" for the main listener is retired (`Listener::Control`), so "public" means one thing in this track: the TLS profile for browsers and third parties.
- Full text for master plan section 7 row 22 (the plan steward put a shortened form in the register; this card keeps the full text and does not edit that file): "Trust service web listener (`chio trust serve --web-listen`): TLS 1.3 with `X25519MLKEM768` or `SECP384R1MLKEM1024` and a classical WebPKI certificate, because browsers, wallets and third-party clients cannot speak the Chio profile. Server authentication on this listener is classical. It serves only the third-party protocol routes (passport issuance and presentation, public certification and listing lookups, finding search, purchase, challenge and seller submission), the dashboard files, and six bearer-authenticated read routes (receipt query, agent receipts, lineage, lineage chain, receipt analytics, operator report). On those six, confidentiality rests on the hybrid key exchange and the caller is authenticated by a bearer credential; an attacker who can forge the classical certificate in real time can read and replay that bearer for those six read routes. No operator write, admin, kernel-host, peer or metrics route is served there (table-driven test in card a7i). Off unless `--web-listen` is given. Exit: none planned; it closes when WebPKI issues ML-DSA certificates that browsers accept."

## 5. Dependencies and overlaps

**Must merge first:** `a7a-chio-tls.md`, `a7b-chio-pki.md`. **Stacked on:** `a7c-servers.md`. **Same merge:** a7c, a7d, a7e, a7f, a7h.

| File | Other card | Owner |
|---|---|---|
| `crates/products/chio-cli/src/cli/types/trust.rs`, `src/cli/dispatch/trust.rs` | a7c passes `ProfileWhenAbsent::Chio` for `trust serve` (`trust.rs:70` [V]) | a7c owns that call; a7i adds the web arguments and the refusal of `--tls-profile public`. |
| `crates/products/chio-cli/src/main_tests_parsing.rs` | a7b, a7c, a7h add other tests | Different tests. |
| `deploy/docker/chio-trust-serve.sh`, `scripts/tests/chio-trust-serve.test.sh`, `docs/security/http-transport.md` | a7c edits all three | a7c makes its edits first; a7i adds the web parts on top. |
| `T/service_runtime/init.rs` | a8i-1b adds `--tls-client-ca` plumbing to the control-plane transport; a7c's test module `init/tests.rs` | a7i owns the web bind and serve; it adds no client CA to the web listener. |
| `T/service_runtime/client/**`, `T/report_rendering.rs` | a7h converts the control client to ureq 3 | a7h owns the client type and every request builder; a7i changes one caller (`forward_public_passport_challenge_to_leader`). Apply a7i on top of a7h's form. |
| `T/route_authorization.rs` | none found in the cards folder | a7i. |
| `sdks/python/chio-py/README.md`, `sdks/typescript/chio-ts/README.md` | a7c's README sentence list excludes these two; `a8a-3a` to `a8a-3d` may edit them for other text | a7i owns the one sentence. |
| `crates/products/chio-cli/dashboard/**` | `a8w-dashboard-dead-pheromone-calls.md` (pq-ws5-sdks) edits `api.ts` for the pheromone calls | a7i owns `fetchReputationComparison`, `PortableReputationPanel.tsx` and their tests only. |
| `crates/products/chio-cli/src/cli/dispatch/finding/operator.rs`, `src/cli/types/finding.rs` | none found in the cards folder | a7i, for the `web_listen` field only. |
| `scripts/tls-constructors-allowlist.tsv` | A5 | Not touched. |

## 6. Must not change

- Any handler's own checks: credential validation, scope, tenant rule, lanes, body limits, clock use. This card moves rows between listeners, moves one forwarding call to the internal listener, and moves one credential check earlier.
- The internal listener's existing eleven rows and their Peer and Deployment rules. It gains exactly one row.
- The control client's Chio-only rule (`a7h-ureq3-direct-users.md`). No operator, kernel-host or peer client dials the web listener.
- `chio-proof-room` and the proof-room parts of the dashboard.
- The Content-Security-Policy value.
- The access configuration file format (`internal_listen`, credentials, cluster peers). The web listener is configured by flags only.
- No fallback: a missing web flag never causes a web row to be served on control, and a failed web bind is a startup error, not a warning.

## 7. Tests

No `unwrap` or `expect` in test code under `crates/platform/chio-control-plane` beyond what the file's existing lint allowances permit; no bare `assert!(x.is_err())`. Deleted tests cite `#2054`.

`T/route_authorization_tests.rs`:

| Test | Asserts |
|---|---|
| `every_row_names_its_listeners` | Every `RouteRule` has a non-empty `ListenerSet`; no row has `Internal` together with another listener. |
| `web_rows_are_exactly_the_reviewed_set` | The set of `(method, path)` with `Web` in its listeners equals a literal list in the test: the 34 web-only rows and the 10 control-and-web rows of section 3. For each of the three `FindingBuyerOrCaller` rows the list entry also names the credential kind legal on each listener (web: finding buyer bearer; control: caller credential with the row's scope), and the test checks the authorizer against it. Adding a web row means editing this list. |
| `no_operator_write_kernel_host_peer_or_metrics_row_is_on_web` | For every row with `Web`: credential is not `Deployment` and not `Peer`; if credential is `Caller`, method is `Get` and scope is one of `ReceiptsRead`, `LineageRead`, `ReportsRead`; path is not `/metrics`. |
| `third_party_rows_are_absent_from_control` | The only row whose credential is `Anonymous`, `WalletHolder` or `FindingSeller` and that has `Control` in its listeners is `HEALTH_PATH`. |
| `internal_listener_has_twelve_rows` | Exactly 12 rows have `Internal`; 11 are today's (a literal list) and the twelfth is `Post INTERNAL_PASSPORT_CHALLENGE_VERIFY_PATH` with `Peer`. |
| `buyer_or_caller_rows_split_by_listener` | On `Listener::Web` a request to each of the three `FindingBuyerOrCaller` rows with a valid caller credential holding the row's scope is refused 401 before the handler; with a non-caller bearer it reaches the handler. On `Listener::Control` the reverse. |

`T/service_runtime/router_tests.rs` (in-process routers, no sockets):

| Test | Asserts |
|---|---|
| `every_route_not_marked_web_is_404_on_the_web_router` | Table driven over all rows: for each row without `Web`, a request with that method and a concrete path, carrying a valid operator credential with every scope, returns 404 from `build_web_router`. The loop asserts it visited at least 158 Caller and Deployment rows and all internal rows. |
| `every_web_only_row_is_404_on_the_control_router` | For each web-only row, the same request to `build_control_router` returns 404. |
| `internal_rows_are_404_on_control_and_web` | Each `/v1/internal/*` row returns 404 on both. |
| `dashboard_is_served_on_web_only` | With a temporary `dashboard/dist/index.html`: `GET /` on the web router returns the file with the Content-Security-Policy header; on the control router it returns 404. |
| `receipt_query_with_a_bearer_works_on_web` | `GET /v1/receipts/query` with a credential holding `ReceiptsRead` returns 200 on the web router and on the control router; without a bearer 401 on both. |
| `reputation_compare_is_404_on_web` | `POST /v1/reputation/compare/x` with a credential holding `ReputationWrite` returns 404 on the web router and is routed on control. |
| `internal_challenge_verify_refuses_a_request_without_a_peer_signature` | `POST INTERNAL_PASSPORT_CHALLENGE_VERIFY_PATH` on the internal router: with no peer signature headers, with a bearer credential in place of a signature, and with a signature from an unpinned key, each is refused with the status the other internal rows give for the same fault, and `verify_public_passport_challenge_in_lane` is not entered (the lane's permits are unchanged). With a valid peer signature the request reaches the verification function. |
| `metrics_is_404_on_web` | `GET /metrics` with `MetricsRead` returns 404 on web. |
| `every_forwarding_handler_is_reachable_without_the_web_listener` | A literal list in the test of every path constant passed to `forward_post_to_leader`, `forward_authority_post_to_leader`, `forward_scim_post_to_leader` and `forward_scim_delete_to_leader` (built by `git grep` when the test is written; the test file's comment says how to rebuild it): each has `Control` in its listeners. `PUBLIC_PASSPORT_CHALLENGE_VERIFY_PATH` has no `Control`, and its forward target `INTERNAL_PASSPORT_CHALLENGE_VERIFY_PATH` is `Internal` with `Peer`. A later change that makes a web-only row forward through the control client fails here. |

`T/service_runtime/init/tests.rs` (real listeners on `127.0.0.1:0`; certificates from `chio_pki::fixtures`):

| Test | Asserts |
|---|---|
| `three_listeners_negotiate_their_profiles` | One process with `--listen` (Chio fixture), internal (Chio fixture) and web (`external_fixture`): `chio_tls::chio_client` completes on control and internal and `ensure_negotiated(.., Profile::Chio)` passes; `chio_tls::external_client` with the fixture root completes on web and `ensure_negotiated(.., Profile::External)` passes. |
| `chio_client_is_refused_on_web_and_external_client_on_control` | The Chio client fails its handshake against web; the external client fails against control and internal. |
| `stock_classical_client_is_refused_on_all_three` | A rustls client with the stock provider restricted to X25519 fails on each. |
| `no_web_listen_binds_two_listeners` | With `config.web == None` the service binds exactly two sockets and the web-disabled log line is emitted once (capture with the file's existing log capture, or assert on the returned startup summary if the file has no capture). |
| `web_bind_failure_is_a_startup_error` | `web.listen` equal to an address already bound: `serve` returns an error and no listener stays up. |
| `follower_forwards_public_challenge_verify_over_the_internal_listener` | Two-node fixture already used by `cluster_and_reports_tests/leader_forward_admission.rs` [V, name only]: a holder submission to the follower's web router reaches the leader through `INTERNAL_PASSPORT_CHALLENGE_VERIFY_PATH` with a peer signature; the body the leader receives is byte-equal to the body the follower received; the leader's control and web routers saw no request. |

`T/finding_challenge_handlers.rs` tests:

| Test | Asserts |
|---|---|
| `challenge_without_a_bearer_is_refused_before_the_body_is_read` | A request with no `Authorization` header and a body that would block forever (a stream that never yields) returns 401 at once; the submission lane's permits are unchanged. |
| `challenge_with_an_unknown_bearer_is_refused_before_the_body_is_read` | The same with a bearer that is neither a buyer token nor a caller credential. |
| `challenge_body_read_is_still_bounded_after_authentication` | With a valid buyer bearer: a body over `FINDING_CHALLENGE_SUBMIT_MAX_BODY_BYTES` is refused with the existing status, and a body slower than `FINDING_CHALLENGE_BODY_READ_DEADLINE` is refused with the existing status. |
| `buyer_bearer_with_a_venue_audit_body_is_refused` | 401; nothing is submitted. |
| `buyer_key_must_still_equal_the_challenger` | The existing 401 "buyer challenge credential does not match the challenger" is unchanged. |

`T/service_types/config.rs` tests: `web_listener_needs_the_public_profile`, `web_listen_must_differ_from_listen_and_internal_listen`, `web_advertise_url_must_be_https_with_tls`, `web_advertise_url_must_differ_from_advertise_url`: each asserts the specific configuration error.

`crates/products/chio-cli/src/main_tests_parsing.rs`:

| Test | Asserts |
|---|---|
| `trust_serve_web_flags_parse` | `--web-listen 127.0.0.1:8942 --web-tls-cert w.pem --web-tls-key w.key --web-advertise-url https://trust.example` parses into the four fields. |
| `trust_serve_web_tls_needs_web_listen` | `--web-tls-cert` and `--web-tls-key` without `--web-listen` is a clap error. |
| `trust_serve_web_listen_needs_an_advertise_url` | Dispatch error names `--web-advertise-url`. |
| `trust_serve_web_listen_without_a_certificate_is_refused` | Dispatch error is the text in section 3; with `--allow-plaintext` it converts to a plaintext web transport. |
| `trust_serve_refuses_the_public_profile_on_listen` | `--tls-cert c --tls-key k --tls-profile public` on `trust serve` returns the text in section 3. |

Dashboard (`npm test` in `crates/products/chio-cli/dashboard`): `PortableReputationPanel` renders the unavailable text and calls `fetch` zero times; a test over `api.ts` exports asserts no exported function issues a request with a method other than GET to a path starting `/v1/` (drive each export with a mocked `fetch` and assert the recorded methods).

`crates/products/chio-cli` finding operator tests (in the file that already tests `trust_config` or the operator profile; create `#[cfg(test)]` tests beside `trust_config` if none): `finding_operator_profile_needs_a_web_listen`, `finding_operator_trust_config_has_a_plaintext_web_listener` (the config's `web` is `Some`, its `listen` is the profile's `web_listen`, and `validate_bootstrap` accepts it), `finding_operator_init_refuses_a_changed_web_listen`.

`T/service_types/config.rs`: `third_party_base_url_is_the_web_advertise_url` (with `web` set it returns the web value; with `web == None` it returns `None` even when `advertise_url` is set). `T/passport_handlers.rs` or its test module: `issuer_metadata_uses_the_web_url` (issuer, JWKS and status URLs start with the web value and none contains the control value) and `federated_issue_compares_the_verifier_with_the_web_url`.

`scripts/tests/chio-trust-serve.test.sh`: `refuses_web_listen_with_only_the_control_certificate`, `refuses_web_certificate_with_no_control_certificate`, `refuses_the_same_certificate_for_both`, `refuses_web_listen_without_advertise_url`, `starts_without_web_and_passes_no_web_flag`, `starts_with_both_pairs`.

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a7-joint`.

1. `cargo check -p chio-control-plane -p chio-cli --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-control-plane --lib route_authorization
   cargo test -p chio-control-plane --lib service_runtime::router
   cargo test -p chio-control-plane --lib service_runtime::init
   cargo test -p chio-control-plane --lib service_types::config
   cargo test -p chio-control-plane --lib leader_forward
   cargo test -p chio-control-plane --lib finding_challenge_handlers
   cargo test -p chio-control-plane --lib passport_handlers
   cargo test -p chio-cli --lib finding_operator
   cargo test -p chio-cli --lib trust_serve
   ```
   Each must end with `test result: ok` and `0 failed`, and every test named in section 7 must appear as `... ok`.
3. The old listener name is gone: `git grep -n 'Listener::Public' HEAD -- crates` must print nothing.
4. The web table in the code is the reviewed one: `git grep -c -E 'route!\([A-Za-z]+, [A-Z_0-9"/a-z]+, (Web|ControlAndWeb),' HEAD -- crates/platform/chio-control-plane/src/trust_control/route_authorization.rs` must print 44 (34 web only, 10 control and web). If rows are wrapped over several lines so the pattern undercounts, the count comes from the test `web_rows_are_exactly_the_reviewed_set` and the pull request says so.
5. No third-party read of the control URL is left: `git grep -n 'advertise_url' HEAD -- crates/platform/chio-control-plane/src/trust_control` must print, outside test modules, only lines in `service_types/config.rs`, `cluster/consensus.rs`, `budget_handlers.rs` and `stop_routes.rs` (the cluster class of section 3) and lines that read `web.advertise_url` inside `third_party_base_url`. And `git grep -n 'build_public_client' HEAD -- crates/platform/chio-control-plane/src/trust_control/report_rendering.rs` must print nothing.
6. The dashboard sends no write: `git grep -n -E "method: *'(POST|PUT|DELETE|PATCH)'" HEAD -- crates/products/chio-cli/dashboard/src/api.ts` must print nothing; `git grep -n 'reputation/compare' HEAD -- crates/products/chio-cli/dashboard/src` must print nothing.
7. Dashboard tests: `npm ci --ignore-scripts --no-audit --no-fund && npm test` in `crates/products/chio-cli/dashboard`, on a host with Node (not the Rust build lane if it has none; then the pull request links the CI job that ran it). Must pass.
8. `sh scripts/tests/chio-trust-serve.test.sh` must exit 0.
9. `python3 scripts/check-negative-assertions.py` and `python3 -I scripts/check-tls-constructors.py --mode report` (from A5) must exit 0; no line for the files of this card may be `new`.
10. The two SDK READMEs: `git grep -c -F 'Receipt query uses the trust service' HEAD -- sdks/python/chio-py/README.md sdks/typescript/chio-ts/README.md` must print two lines, each ending `:1`.
11. No em dash in touched docs and scripts: `git grep -n $'\xe2\x80\x94' HEAD -- docs/security/http-transport.md deploy/docker/chio-trust-serve.sh crates/platform/chio-control-plane/ARCHITECTURE.md` must print nothing.
12. The pull request text holds: the `advertise_url` classification list (section 3, "Two advertised URLs"); any read not in that table and its class; the list of forwarding path constants used by the table test; the stored files a test deployment must discard; and the statement that `POST FINDINGS_SEARCH_PATH` is unauthenticated on web by lead decision (or that it was moved to control).

## 9. Unverified

- **Flagged for the lead: one POST on web has no authenticator.** `POST FINDINGS_SEARCH_PATH` (section 3). The card is not released until the lead confirms it on web or moves it to control.
- **`advertise_url` classes.** Every non-test read is classed in section 3 from the line and its enclosing function [V]. The functions' full bodies were read only where the line alone did not settle the class (consensus, budget view, stop route, portable issuer fetch, wallet entitlement, federated issue, issuer authority). `BudgetAuthorityMetadataView.leader_url` is classed cluster; whether that view is embedded in a signed record was not read, and it does not change the class.
- **[U]** `Scope::ClusterReplicate` is the right peer scope for the new internal route. The peer scopes read are `ClusterReplicate` and `ClusterOpeningsReplicate` [V]; how a pinned peer is granted scopes (`T/caller_credentials.rs`) was not read. If peer scopes are granted per peer, add a scope `ClusterForward` granted to every pinned peer and use it.
- **[U]** `executor.authenticate_buyer(token)` and `validate_caller` can both run before the body with what the handler holds at entry (headers, state). Read: both take only the token or the headers [V, call sites at `finding_challenge_handlers.rs:318-331`]. Whether `authenticate_buyer` has a side effect that makes calling it before the lane permit unsafe (a counter, a lock) was not read; if it has, take the lane permit first and still authenticate before the body read.
- **[U]** Finding operator service: callers of buyer, seller and search routes on a finding operator's `listen` address were not searched; the profile's on-disk format and its tests were read only at the lines cited. If the profile is a signed or digest-pinned file, adding `web_listen` changes that digest; with no external users that is accepted.
- **[U]** The hosted edge (`crates/platform/chio-finding-hosted-edge`) serves its own `/v1/findings` routes (`src/server.rs:362-366` [V]); one search of its `src` found no call to a trust-service finding route, so it is assumed not to depend on the rows this card moves to web. Not traced further.
- **Forwardable rows.** The list of `forward_*_to_leader` call sites is complete for `T/` by search [V]; the table test in section 7 guards it.
- The GET handlers of the 27 web-only GET rows were read (subsection "Anonymous GET routes: side-effect read"): none makes an outbound call; seven write local state, handled by the steward ruling at the end of this card.
- **[U]** `axum` returns the table's 404 for a registered route whose row is on another listener because `authorize_route` runs as a `route_layer` before the handler [V, layer order read at `router.rs:636-651`]; the exact status and body were not run. The tests assert 404; if the middleware's "absent" answer is a different status today, keep today's status and say so in the pull request.
- **Found, not fixed.** The seventeen `/v1/chio/pheromone/` dashboard calls (`api.ts:961-1201`) have no trust-service route today. Carded separately as a8w (pq-ws5-sdks). The `/proof-room/...` calls (`ProofRoomView.tsx:549`, `proofRoomArtifactEvidence.ts:158`) belong to the `chio-proof-room` binary. This card touches neither.
- **SCIM (lead ruling 2026-12-11: off web).** `SCIM_USERS_PATH` and `SCIM_USER_PATH` are operator writes and are control only. SCIM provisioning from an external identity provider is not reachable; the sentence is in `docs/security/http-transport.md` (section 3) and the gap is on the owner list. Putting them on web later is two row changes and a ruling.
- **Docker port.** `8942` for the web listener is this card's choice (8940 control and 8941 internal are taken [V]).

## Added by the plan steward after lead rulings (2026-12-12)

**Search POST: confirmed on web (lead ruling).** `POST FINDINGS_SEARCH_PATH` stays on the web listener with the GET form, on the same lane of 8. It needs a stated request body cap. The handler already bounds the body at 1,048,576 bytes (1 MiB) [V]: `json_ingress::contract` holds `("POST", FINDINGS_SEARCH_PATH) => Some((Mode::Document, 1024 * 1024))` (`T/json_ingress.rs:167`), and `json_ingress::validate` (`T/json_ingress.rs:367`, installed as a `route_layer` at `T/service_runtime/router.rs:639-641`) reads the body through `read_body` (lines 40-55, called at line 382) and refuses a larger body with 413 "JSON request body exceeds its limit" (lines 22 and 33) before the handler's `Json` extractor (`T/finding_search_routes.rs:28`) parses it. The service-wide `DefaultBodyLimit` of the same 1 MiB also applies (`T/service_runtime/init.rs:332`, applied by `apply_server_hygiene`, `crates/protocol/chio-http-serve/src/hygiene.rs:86-89`). The route adds no layer of its own (`T/service_runtime/router.rs:783-785`). No new constant is needed. The web router keeps both bounds because it takes the same layers and the same hygiene (section 3). The worker adds `findings_search_post_body_over_the_cap_is_refused`: a body of 1,048,577 bytes to `POST FINDINGS_SEARCH_PATH` on the web router returns 413 and the search lane's permits are unchanged. The flag in sections 3 and 9 is closed by this ruling.

**Protocol-authenticated POSTs (lead ruling).** The three POSTs with no bearer (passport issuance token, public passport challenge verify, OID4VP direct-post) are authenticated by a single-use protocol artifact, not "none". Each gets a replay test in `T/route_authorization_tests.rs` or the handler's own test file:

| Test | Asserts |
|---|---|
| `issuance_token_pre_authorized_code_is_single_use_on_web` | A pre-authorized code redeemed once on the web listener is refused when submitted a second time; the second answer is the route's existing refusal. |
| `public_challenge_response_is_single_use_on_web` | A holder presentation accepted for a challenge is refused when submitted again for the same challenge. |
| `public_challenge_response_is_single_use_through_the_internal_forward` | On a two-node cluster, a presentation accepted through a follower's web listener (forwarded over the internal route) is refused when replayed to the follower, to the leader's web listener and to the internal route directly. |
| `oid4vp_direct_post_presentation_is_single_use_on_web` | A `vp_token` accepted for a verifier request is refused when posted again for that request. |

If any of the three is not single use today, the worker stops and reports: that is a finding for the lead, not a change this card makes silently.

**Release gate still open.** The 27 anonymous GET handlers on web must each be read and marked "read only: no write, no outbound call" with the line that shows it; any exception goes to the lead before release.

## Anonymous GET routes: side-effect read (2026-12-12)

Read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073`. Count: the web-only lists in section 3 hold 15 + 6 + 6 = **27** GET rows, and all 27 are `Get, .., Public, Anonymous` in `T/route_authorization.rs` (lines 123-127, 190, 193-195, 197, 202, 259-262, 264-267, 269-276) [V]. The table's 28th anonymous GET is `HEALTH_PATH` (line 128), which is `ControlAndWeb`, so it is outside the 27; see the note after the table.

Short names: `PH` is `T/passport_handlers.rs`; `PV` is `crates/platform/chio-control-plane/src/passport_verifier.rs`; `R` is `T/service_runtime/router.rs` (route registration).

### For the lead

Seven of the 27 are **not** read only. None makes an outbound call. Each "no" is a local write:

1. `PUBLIC_PASSPORT_CHALLENGE_PATH`: `PassportVerifierChallengeStore::open` (`PH:840`) runs `fs::create_dir_all` and `Connection::open` (`PV:1307-1311`), so it creates the verifier challenge database if it is absent, and runs `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` (`PV:1066-1089`). `fetch_active` (`PH:844`) runs `UPDATE .. SET status = expired` and commits when the stored challenge has expired (`PV:1169-1176`) [V].
2. `PUBLIC_PASSPORT_OID4VP_LAUNCH_PATH`: `Oid4vpVerifierTransactionStore::open` (`PH:1201`; `PV:1316-1336`, `PV:1611-1615`): the same directory, file and table creation. `fetch_active` (`PH:1205`) marks an expired request expired and commits (`PV:1428-1435`) [V].
3. `PUBLIC_PASSPORT_OID4VP_REQUEST_PATH`: the same store open (`PH:1146`) and `fetch_active` (`PH:1150`, `PV:1428-1435`) [V].
4. `PUBLIC_PASSPORT_WALLET_EXCHANGE_PATH`: the same store open (`PH:1088`). `snapshot` (`PH:1092`) runs `UPDATE .. SET status = expired` for an issued, expired transaction (`PV:1491-1498`) and commits at `PV:1511` [V].
5. `PUBLIC_PASSPORT_STATUS_RESOLVE_PATH`: `resolve_passport_status_for_service` (`T/config_and_public.rs:720-734`) calls `check_registered_passport_revocation` (`crates/platform/chio-control-plane/src/passport_revocation.rs:141-151`, then `check_passport_revocation` lines 94-102). That function opens a **new** `SqliteRevocationOracle` beside the registry (`passport_revocation.rs:35-41`) whenever the registry state is not `Revoked`. `SqliteRevocationOracle::open` (`crates/trust/chio-revocation-oracle/src/sqlite.rs:120-141`) opens with `SQLITE_OPEN_CREATE`, sets `journal_mode = WAL` and runs an `IMMEDIATE` transaction. On an absent or empty file, `initialize` writes the schema and the meta row (`sqlite.rs:438-442`). So the first anonymous status lookup can create the oracle file. Every lookup takes the oracle's write lock for the length of the open [V]. The revocation feed rows do not do this, because they use the oracle opened at startup (`T/passport_handlers/revocation_feed.rs:50-66`).
6. `FINDING_STATUS_ROOT_PATH`: `observe_status_route_time` (`T/finding_status_handlers.rs:663`, function at lines 414-423) calls `SqliteFindingStatusStore::observe_trusted_time_with_clock` (`crates/platform/chio-store-sqlite/src/finding_status_store/trusted_time.rs:23-42`). That call opens a write transaction (`begin_write`, line 30), advances the durable trusted-time floor (`advance_trusted_time_floor_tx`, line 34) and commits (`commit_write` and `sync_after_write`, lines 38-39) unless the observation is an exact replay [V].
7. `FINDING_STATUS_PROOF_PATH`: the same write, twice per request (`T/finding_status_handlers.rs:721` and `751`) [V].

The writes in items 1 to 4 are a lazy expiry mark and a create-if-absent. The writes in item 5 are a create-if-absent plus a write lock. The writes in items 6 and 7 are a monotonic clock floor. None of them stores data that the caller supplies except the path id it names. All seven write to local storage. They are the lead's decision for release: accept them as written, or file a change in a later card that makes them read only. This card does not change any handler (section 6).

### Table

"Read only" means no write and no outbound call. A lane permit or an in-memory cache refresh is not a write and is named where it occurs. `run_public_authority_trust_read` (`T/passport_handlers/public_authority_trust.rs:53-63`) takes a non-queued permit of `public_passport_challenge_lane` (line 15). It then reads authority status through `inspect_authority_state_blocking` (`T/authority_admission.rs:114-137`) and `load_authority_status_for_state` (`T/report_validation.rs:547-608`). On SQLite, those use `SqliteAuthorityInspection::open_existing_with_clock_and_replication_policy`, a read-only connection that never migrates or creates (`crates/platform/chio-store-sqlite/src/authority/read_only.rs:1-7`, `:125`). With a seed file only, they read the existing seed (`crates/platform/chio-control-plane/src/signing_custody.rs:11-17`) [V]. Below, the short form "authority read" means that path.

| # | Route constant | Registration | Handler | Read only | Line that shows it |
|---|---|---|---|---|---|
| 1 | `OID4VP_VERIFIER_METADATA_PATH` | `R:287-289` | `handle_oid4vp_verifier_metadata`, `PH:93-107` | yes | Authority read (lane permit), then `build_oid4vp_verifier_metadata[_from_status]` (`T/config_and_public.rs:938-991`) builds from config and status [V]. |
| 2 | `CHIO_PASSPORT_JWT_VC_JSON_TYPE_METADATA_PATH` | `R:220-222` | `handle_passport_jwt_vc_json_type_metadata`, `PH:171-190` | yes | Config fields only, then a pure builder (`PH:186`) [V]. The builder's body was not opened [U]. |
| 3 | `PASSPORT_SD_JWT_TYPE_METADATA_PATH` | `R:216-218` | `handle_passport_sd_jwt_type_metadata`, `PH:150-169` | yes | Config fields only, then a pure builder (`PH:165`) [V]. The builder's body was not opened [U]. |
| 4 | `PASSPORT_ISSUER_JWKS_PATH` | `R:214` | `handle_passport_issuer_jwks`, `PH:109-134` | yes | Authority read (lane permit), then `build_oid4vp_verifier_jwks[_from_status]` (`T/config_and_public.rs:993-1021`) [V]. |
| 5 | `PASSPORT_ISSUER_METADATA_PATH` | `R:199-201` | `handle_passport_issuer_metadata`, `PH:23-37` | yes | Authority read (lane permit), then `public_passport_credential_issuer_with_status` (`T/config_and_public/public_authority_read.rs:160-171`): existing-only key load, then the metadata builder (`T/config_and_public.rs:461-483`) [V]. |
| 6 | `PUBLIC_PASSPORT_CHALLENGE_PATH` | `R:279-281` | `handle_public_get_passport_challenge`, `PH:828-851` | **no** | For the lead, item 1. |
| 7 | `PUBLIC_PASSPORT_ISSUER_DISCOVERY_PATH` | `R:203-205` | `handle_public_passport_issuer_discovery`, `PH:39-53` | yes | Authority read (lane permit). `build_public_issuer_discovery_with_status` (`T/config_and_public.rs:1038-1064`) loads the existing signer and signs in memory [V]. |
| 8 | `PUBLIC_PASSPORT_DISCOVERY_TRANSPARENCY_PATH` | `R:211-213` | `handle_public_passport_discovery_transparency`, `PH:71-91` | yes | Authority read (lane permit). `build_public_discovery_transparency_with_status` (`T/config_and_public.rs:1136-1158`) builds the issuer and verifier documents and signs in memory [V]. |
| 9 | `PUBLIC_PASSPORT_VERIFIER_DISCOVERY_PATH` | `R:207-209` | `handle_public_passport_verifier_discovery`, `PH:55-69` | yes | Authority read (lane permit). `build_public_verifier_discovery_with_status` (`T/config_and_public.rs:1094`, signer load at line 1107) [V]. The rest of that function was not opened [U]. |
| 10 | `PUBLIC_PASSPORT_OID4VP_LAUNCH_PATH` | `R:303-305` | `handle_public_launch_oid4vp_request`, `PH:1189-1213` | **no** | For the lead, item 2. |
| 11 | `PUBLIC_PASSPORT_OID4VP_REQUEST_PATH` | `R:299-301` | `handle_public_get_oid4vp_request`, `PH:1123-1187` | **no** | For the lead, item 3. Also takes the lane permit (authority read). |
| 12 | `PUBLIC_PASSPORT_STATUS_RESOLVE_PATH` | `R:245-247` | `handle_public_resolve_passport_status`, `PH:441-458` | **no** | For the lead, item 5. The registry load itself is a bounded read (`T/config_and_public.rs:598-608`, `PV:359-380`). |
| 13 | `PUBLIC_PASSPORT_REVOCATION_ROOT_PATH` | `R:249-251` | `handle_public_passport_revocation_root`, `T/passport_handlers/revocation_feed.rs:68-95` | yes | Lane permit (authority read). `sign_passport_revocation_root` (`crates/platform/chio-control-plane/src/passport_revocation_feed.rs:191-225`): file metadata check, snapshot of the oracle opened at startup, registry read, and an in-memory signature. The snapshot refreshes the oracle's in-memory replay cache (`chio-revocation-oracle/src/sqlite.rs:171-175`), which is not a write [V]. |
| 14 | `PUBLIC_PASSPORT_REVOCATION_LEAVES_PATH` | `R:253-255` | `handle_public_passport_revocation_leaves`, `revocation_feed.rs:97-124` | yes | Lane permit (line 105). `passport_revocation_leaves_page` (`passport_revocation_feed.rs:230-270`) calls `oracle.leaves_after` and serializes [V]. The body of `leaves_after` (`sqlite.rs:263`) was not opened [U]. |
| 15 | `PUBLIC_PASSPORT_WALLET_EXCHANGE_PATH` | `R:295-297` | `handle_public_get_wallet_exchange`, `PH:1076-1121` | **no** | For the lead, item 4. |
| 16 | `PUBLIC_CERTIFICATION_METADATA_PATH` | `R:115-117` | `handle_public_certification_metadata`, `T/certification_handlers.rs:98-105` | yes | `configured_public_certification_metadata` (`T/config_and_public.rs:503-530`) builds from config and the clock [V]. |
| 17 | `PUBLIC_CERTIFICATION_RESOLVE_PATH` | `R:119-121` | `handle_public_resolve_certification`, `certification_handlers.rs:87-96` | yes | `load_certification_registry_for_admin` (`T/config_and_public.rs:610-620`), then `CertificationRegistry::load`, a bounded file read (`crates/platform/chio-control-plane/src/certify/registry.rs:52-73`) [V]. |
| 18 | `PUBLIC_CERTIFICATION_SEARCH_PATH` | `R:123-125` | `handle_public_search_certifications`, `certification_handlers.rs:107-121` | yes | The same registry read, then `search_public` on the loaded value [V]. |
| 19 | `PUBLIC_CERTIFICATION_TRANSPARENCY_PATH` | `R:127-129` | `handle_public_certification_transparency`, `certification_handlers.rs:123-136` | yes | The same registry read, then `transparency` on the loaded value [V]. |
| 20 | `PUBLIC_GENERIC_LISTINGS_PATH` | `R:135-137` | `handle_public_generic_listings`, `certification_handlers.rs:147-160` | yes | `build_public_generic_listing_report` (`T/config_and_public/generic_listing.rs:340-406`): existing-only signer load, registry read, discovery builders, and `query_liability_providers`, a `SELECT` (`crates/platform/chio-store-sqlite/src/receipt_store/liability_market.rs:123-133`) [V]. No lane: it runs on the async worker. |
| 21 | `PUBLIC_GENERIC_NAMESPACE_PATH` | `R:131-133` | `handle_public_generic_namespace`, `certification_handlers.rs:138-145` | yes | `build_signed_generic_namespace` (`generic_listing.rs:74-103`): existing-only signer load and an in-memory signature [V]. |
| 22 | `FINDINGS_SEARCH_PATH` (GET) | `R:783-785` | `handle_search_findings_get`, `T/finding_search_routes.rs:18-23` | yes | Lane permit (`finding_search_routes.rs:44`). `run_finding_search` (`T/finding_handlers.rs:569-640`) calls `search_findings` (a `SELECT`, `crates/platform/chio-store-sqlite/src/finding_market_store.rs:462`) and `current_admission_view` (`T/finding_admission_view.rs:187-262`), whose store calls open `begin_read` transactions (`finding_status_store.rs:1050`, `finding_market_store.rs` `paid_through_epoch`, `finding_purchase_store.rs:1388`) or the companion read (`finding_market_status_read.rs:42-72`). The authority-status resolver signs locally; its only implementation is `FindingOperatorAuthorityStatusResolver` (`T/finding_operator_status.rs:48-71`), which makes no network call [V]. |
| 23 | `FINDING_STATUS_PROOF_PATH` | `R:845-847` | `handle_get_finding_status_proof`, `T/finding_status_handlers.rs:694` onward | **no** | For the lead, item 7. |
| 24 | `FINDING_STATUS_ROOT_PATH` | `R:841-843` | `handle_get_finding_status_root`, `T/finding_status_handlers.rs:646-691` | **no** | For the lead, item 6. |
| 25 | `FINDING_PATH` | `R:781` | `handle_get_finding`, `T/finding_handlers.rs:503-521` | yes | `store.get_finding_bytes` (`finding_market_store.rs:448`, a `SELECT`) [V]. No lane. |
| 26 | `FINDING_ADMISSION_PATH` | `R:805` | `handle_get_finding_admission`, `T/finding_handlers.rs:2341-2398` | yes | The same `current_admission_view` and resolver as row 22 [V]. No lane. |
| 27 | `FINDING_PROOF_BUNDLE_PATH` | `R:807-809` | `handle_get_finding_proof_bundle`, `T/finding_purchase_routes.rs:603-614` | yes | Egress lane permit, then `serve_public_proof` (`T/finding_purchase_routes/bounded_serving.rs:73-108`) calls `executor.public_proof`. The operator implementation is `bundle_store.get_proof` (`T/finding_operator_purchase.rs:1610-1621`), and the default is at `T/finding_purchase_routes.rs:591` [V]. The body of `get_proof` was not opened [U]. Executors that a deployment installs from outside this crate were not searched [U]. |

Depth not read, for all rows [U]: the store getter bodies past their transaction kind, `inspection_cluster_context`, and the pure document builders in `chio_credentials` and `chio_core`. No HTTP client, DNS lookup, or JWKS or metadata fetch appears on any path above. The issuer key and status come from local storage only (`public_authority_read.rs:1-6`) [V].

**Outside the 27: `HEALTH_PATH`.** It is anonymous, GET and on web (`ControlAndWeb`), so it is also an anonymous GET on the web listener. `handle_health` (`T/health.rs:11-45`) takes `authority_health_lane` (line 51) and also calls `trust_federation_health_snapshot`, `trust_store_health_snapshot`, `receipt_query_service::health` and `trust_cluster_health_snapshot`. These were not read [U]. The release gate names 27 routes. If the lead wants all anonymous GETs on web read, health is the 28th.

This subsection settles the section 9 item "The GET handlers of the 27 web-only GET rows were not read" for the rows marked yes. The seven rows marked no wait on the lead.

## Steward ruling on the seven anonymous GETs that write (2026-12-12)

The seven writes are housekeeping the server chooses (expiry flags, a monotonic time floor, schema creation), not content the caller chooses, and none makes an outbound call. They stay on web with two changes in this card, both fail closed:

1. **No store is created by a request.** The passport verifier store, the OID4VP store and the passport revocation oracle are opened, with their schema created, once at service start when the web listener is enabled. A missing or unopenable store refuses start with `trust_web_store_unavailable: <store>`. Request handlers open existing stores only; a store that vanished after start is a 503, never a create. Test: `web_get_routes_never_create_a_store` (delete the store file after start, call each of rows 1 to 5, assert 503 and that no file was created).
2. **The status-resolve lookup takes no write lock.** `PUBLIC_PASSPORT_STATUS_RESOLVE_PATH` reads the revocation oracle through a read-only connection; the write lock stays with the writers. If the oracle crate has no read-only open, add one in this card (`open_read_only`, SQLite `mode=ro`). Test: `status_resolve_holds_no_write_lock` (hold a write transaction open from a second connection and assert the GET still answers within the route deadline).

Accepted as they are: the expiry updates in rows 1 to 4 (bounded to the row the request names, idempotent) and the trusted-time floor write in rows 6 and 7 (moves forward only, one row). Both run inside the routes' existing lanes. `HEALTH_PATH` (control and web) is read in `T/health.rs:11-45` only to the lane; the worker confirms it writes nothing and reports otherwise.

With this, the release gate is closed: the advertise_url classes, the credential-before-body change, the search cap (1 MiB, `T/json_ingress.rs:167`), the replay tests and the GET read are in the card. a7i is released into the joint set with a7c, a7d, a7e, a7f and a7h.

## Steward ruling: the readiness probe (2026-12-12, from the a7e worker)

`chio security supervise --ready-http` and `deploy/reference-runtime/systemd/chio-trust-control.service:34` probe `/health` on the **web listener** over TLS, as soon as a7i lands. `/health` is ControlAndWeb, and the web listener is the one listener whose trust store an external probe can hold. The plain-HTTP loopback probe is deleted in the same PR, with no fallback. Test: `ready_probe_against_plain_http_is_refused`.
