# A8v: the Kubernetes admission webhook serves TLS 1.3 only and never serves plain HTTP

Size S. Owner WS6 (boundary register row 21). Small Phase A item, on `main`.

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read or not measured. Nothing was built or run.

## 1. Goal

The admission webhook's listener accepts TLS 1.3 only, and the binary refuses to start without a certificate and key. Nothing else about the webhook changes.

Why. `sdks/k8s/webhooks/server.go:190-198` [V] is a Go `http.Server` with `tls.Config{MinVersion: tls.VersionTLS12}`. Its one client is the cluster's kube-apiserver, a third party that chooses the handshake. Under TLS 1.2 the key exchange is classical only. Under TLS 1.3, Go 1.24 and later offer and accept the `X25519MLKEM768` hybrid group by default, and the webhook is built with Go 1.26.9 (`sdks/k8s/webhooks/go.mod:3` [V]); an API server built with Go 1.24 or later then negotiates the hybrid group with no configuration on either side (Go 1.24 release notes, `crypto/tls`: `X25519MLKEM768` is enabled by default when `CurvePreferences` is nil; confirmed by the plan's library survey). The link stays a boundary-register row either way: the server certificate is whatever CA the cluster's webhook configuration trusts (`validating-webhook.yaml:18-19`, `mutating-webhook.yaml:18-19` [V], a `caBundle` the operator injects), and its signature is classical.

Second change. `server.go:200-207` [V] serves plain HTTP with a warning when `TLS_CERT_FILE` or `TLS_KEY_FILE` is unset. kube-apiserver calls webhooks over HTTPS only, so that branch can serve nothing in a cluster; it is a way to run the admission decision unauthenticated by accident. House rule: fail closed.

## 2. Branch

`pq/a8v`, from `main`.

## 3. Files and crates

| Path | Change |
|---|---|
| `sdks/k8s/webhooks/server.go` | `:195` [V]: `MinVersion: tls.VersionTLS13`. No `CipherSuites` and no `CurvePreferences` member: Go's defaults stand, so the hybrid group stays on and no list has to be maintained. `:200-207` [V]: delete the plain-HTTP branch; when either variable is unset, `RunServer` returns the error `webhook_tls_unconfigured: TLS_CERT_FILE and TLS_KEY_FILE are required; the admission webhook does not serve plain HTTP`. Move the `tls.Config` into a small function `webhookTLSConfig() *tls.Config` so a test can read it. |
| `sdks/k8s/webhooks/admission_test.go` | The tests of section 7. |
| `sdks/k8s/controller/README.md` or a short `sdks/k8s/webhooks/README.md` [U which exists for the webhook; none was listed in the folder] | One paragraph: TLS 1.3 only; both variables required; supported clusters (section 9). |

No Deployment manifest for the webhook exists under `sdks/k8s` [V: the folder holds the two webhook configuration files, no workload manifest], so there is no probe or sidecar configuration to change in this repo.

## 4. Plan corrections that apply

- Master plan section 7, new row 21 (this card is its containment note).
- Card `w7-k8s-webhook-mldsa-verifier` (in `cutover-wave-items.md`) is what makes the admission decision post-quantum: the webhook verifies the ML-DSA-87 capability itself. This card only hardens the link.

## 5. Dependencies and overlaps

- No card must merge first.
- `w7-k8s-webhook-mldsa-verifier` edits `capability.go`, `config.go`, `server.go:124` and `admission_test.go` in wave 7; this card edits `server.go:165-208` and adds tests. Different lines.

## 6. Must not change

- The admission logic, `capability.go`, `config.go`, the two webhook configuration files, `failurePolicy: Fail`.
- No environment variable or flag that re-enables TLS 1.2 or plain HTTP.
- `sdks/k8s/controller`.

## 7. Tests

In `sdks/k8s/webhooks/admission_test.go`:

- `TestWebhookTLSConfigIsTLS13Only`: `webhookTLSConfig().MinVersion == tls.VersionTLS13`, and `CipherSuites` and `CurvePreferences` are nil.
- `TestTLS12ClientIsRefused`: start `httptest.NewUnstartedServer` with `webhookTLSConfig()`, `StartTLS`; a client with `MaxVersion: tls.VersionTLS12` fails the handshake.
- `TestTLS13ClientIsServed`: a default Go client reaches `/healthz` or the validate route [U the route names] and the connection state reports TLS 1.3.
- `TestRunServerRefusesWithoutCertificate`: with both variables unset, and with only one set, `RunServer` returns an error that starts with `webhook_tls_unconfigured` and no listener is opened.

Deleted tests: any test that asserted the plain-HTTP start [U whether one exists], #2054.

## 8. Acceptance evidence

Run by the build lane on `pq/a8v`.

| Command | Must print |
|---|---|
| `go test ./...` in `sdks/k8s/webhooks` | `ok`, with the four tests by name under `-v`. |
| `go vet ./...` in `sdks/k8s/webhooks` | Nothing. |
| `git grep -n 'VersionTLS12\|ListenAndServe(' HEAD -- sdks/k8s/webhooks` | Nothing outside test files. |

## 9. Unverified

- Nothing was built or run.
- **Compatibility.** kube-apiserver is a Go program and its webhook client uses Go's TLS defaults, which have included TLS 1.3 since Go 1.13; every Kubernetes minor release still in upstream support is built with a far newer Go. So a stock API server connects. Not checked: a cluster whose API server is a FIPS-restricted build. Older Go FIPS modes limited TLS to 1.2, and such an API server could not reach a TLS 1.3-only webhook. The README paragraph must say this.
- **Stop condition (chio-lead ruling 2026-12-12).** The webhook is TLS 1.3 only, with no TLS 1.2 fallback and no switch. Before merging, the worker checks the Go FIPS behaviour for the API server builds of supported distributions. If the worker finds a supported FIPS API server build that can speak only TLS 1.2, the worker reports that to chio-lead as a fact before the merge and does not change this card or the code: no fallback, no flag, no environment variable, no lowered minimum. What happens next is the lead's decision.
- Whether a load balancer, service mesh sidecar or ingress in a user's cluster terminates TLS in front of the webhook. If one does, the listener's minimum version constrains only the hop from that proxy.
- Which Kubernetes versions Chio states it supports; no such statement was found under `sdks/k8s` [U].
- Whether `verdict-matrix.yml` (it triggers on `sdks/k8s/**` [V `:19, 37`]) runs the webhook's Go tests or needs a line for them.
