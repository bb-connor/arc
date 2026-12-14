# chio-custody-hw

This crate verifies Apple App Attest and Google Play Integrity evidence and
manages mobile challenges. Use `MobileChallengeAuthority` to bind evidence
to a server-issued challenge. See [Architecture](ARCHITECTURE.md) for the
verification and persistence boundaries.

The default `sqlite-store` feature provides durable storage. Disable default
features for an in-memory store. The `dev-fixtures` feature accepts synthetic
evidence and must stay disabled in production.
