# Chio admission webhook

The webhook serves `/validate`, `/mutate` and `/healthz` over TLS 1.3 only.
It never serves plain HTTP. `TLS_CERT_FILE` and `TLS_KEY_FILE` are both
required; if either is unset, the binary refuses to start with
`webhook_tls_unconfigured`. No setting re-enables TLS 1.2 or plain HTTP.
Cipher suites and key exchange groups are Go's defaults, so a kube-apiserver
built with Go 1.24 or later negotiates the `X25519MLKEM768` hybrid key
exchange with no configuration. The server certificate is the one your
webhook configuration's `caBundle` trusts, and its signature is classical.

Supported clusters: any kube-apiserver that can speak TLS 1.3 to webhooks.
Stock Kubernetes builds have done so for every release still in upstream
support. A FIPS-restricted API server build must allow TLS 1.3 in its FIPS
mode. Older Go FIPS modes (Go+BoringCrypto `fipsonly` before Go 1.21.6, and
Red Hat Go FIPS builds of Go 1.18 and earlier) allowed TLS 1.2 only, and an
API server built that way cannot reach this webhook. If a proxy or service
mesh sidecar terminates TLS in front of the webhook, the TLS 1.3 minimum
applies only to the hop from that proxy.
