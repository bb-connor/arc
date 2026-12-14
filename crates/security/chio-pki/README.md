# chio-pki

`chio-pki` issues the certificates that the `Chio` TLS profile of `chio-tls`
needs, and writes them to disk. The `chio pki` commands in `chio-cli` are its
front end.

## What it issues

| | Algorithm | Lifetime | Signed by |
|---|---|---|---|
| Root (`RootCa::generate`) | ML-DSA-87 | 1 day to 2 years, 1 year by default | itself |
| Leaf (`RootCa::issue_leaf`) | ML-DSA-87 | 60 seconds to 7 days | the root |
| Pinned leaf (`self_signed_leaf`) | ML-DSA-87 | 60 seconds to 90 days, 30 days for `chio pki pinned-leaf` | itself |
| Public listener key (`public_listener_request`) | P-384 key and a certificate request | set by the CA that signs it | a public or operator CA |

A root may sign end-entity certificates only (path length 0). There is no
intermediate CA and no revocation list. A root-signed leaf lives at most seven
days, so a stolen leaf key stops working within seven days without anyone
acting.

A pinned leaf is for a loopback link whose client trusts that one
certificate by its SHA-256 (`IssuedLeaf::certificate_sha256`, the value
`chio_tls::ChioTrust::with_leaf_pin` takes). Its revocation is a change of
the pin, so it may live longer. The weakness: a stolen key of a pinned leaf
works until the pin is changed.

## Files

`write_private_new` creates a file with mode 0600 and `write_public_new` with
mode 0644. Both refuse a path that exists, including a symbolic link, and
never truncate a file. On a target without unix file modes,
`write_private_new` always fails, so a key is never written with default
permissions. Private keys are PKCS#8; ML-DSA-87 keys are in the 54-byte
seed-only form, and `RootCa::from_pem` accepts no other form.

## Test fixtures

With the `fixtures` feature, `chio_pki::fixtures` gives ready roots and
leaves for tests: `chio_fixture`, `chio_fixture_pair` and
`chio_self_signed_fixture` for the `Chio` profile, and `external_fixture`
(P-384) for the `External` profile.
