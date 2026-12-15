# Hosted market server architecture

## Responsibility and boundary

The binary owns process startup, private profile loading, database connection
selection, release identity binding, and shutdown notification.
`chio-finding-hosted-edge` owns authentication and HTTP handling.
`chio-finding-market-store-postgres` owns durable market state and role checks.
The executable has no exported library API.

HTTP serving requires a trusted proxy profile and binds only loopback.
An external proxy owns HTTPS termination and forwards authenticated traffic.
The profile's native TLS variant cannot start this executable's HTTP path:
`run` requires `load_trusted_proxy` to return a configured proxy.

## Structure

`src/main.rs` contains `Args`, `ServerError`, and the startup functions.
`read_profile` and `open_private_regular` implement the configuration-file gate.
`deployed_release_identity` constructs the identity reported by the edge.
`shutdown_signal` handles SIGINT and, on Unix, SIGTERM.
The package declares no Cargo features.

## Data and control flow

Startup reads an absolute private canonical profile and validates the complete
`FindingHostedProfile`.

The HTTP path loads trusted proxy credentials, configures a TLS PostgreSQL
runtime pool, and connects the store. It creates a `HostedAuthenticator` using
profile-derived authority configuration and an API-key pepper.
It checks the deployed candidate and artifact environment bindings, parses
the kernel receipt and penalty authority `pk1.` public keys, and creates
`HostedHttpServerState`.
Only after those steps does it bind the loopback socket and serve with a
shutdown future.

## Trust and invariants

The profile reader requires effective-user ownership, a regular file, and
zero group or other permissions before and after opening with `O_NOFOLLOW`.
It matches device and inode, reads at most 4 MiB plus one byte, rejects a
length change, and compares the bytes with canonical JSON serialization.
`FindingHostedProfile::validate` then checks configuration semantics.

Serving compares `CHIO_FINDING_DEPLOYED_CANDIDATE_SHA` and
`CHIO_FINDING_DEPLOYED_ARTIFACT_SHA256` to the profile release fields.
This validates supplied identity strings; the executable does not measure its
own binary digest. The profile's kernel and penalty keys enter the HTTP state.
The configured HTTP body and concurrency limits are 4 MiB and 1024.

`ServerError` preserves contextual causes; missing secrets name the environment
binding. Errors produce a failing process exit code.

## Dependencies

`chio-control-plane` validates the hosted profile and loads credentials and
credentials. `chio-core-types` provides canonical JSON and public keys. The
server signs nothing. The hosted edge provides the listener, authentication,
metrics, and release identity types. The PostgreSQL store supplies durable
state and authority checks.
Clap parses flags, Tokio supplies sockets and signals, and `zeroize` wraps database URL copies loaded by the executable.

## Verification

Run `cargo test -p chio-finding-market-server --all-targets` for the in-file
tests. They exercise relative-path rejection, private canonical regular-file
requirements, symlink and oversized-file rejection, and release drift.

The README runs the pre-I/O relative-path rejection and checks its diagnostic.
The package's unit tests do not establish a deployed proxy, database role
configuration, or network reachability. A complete
startup and an external authenticated request require those operator systems.
