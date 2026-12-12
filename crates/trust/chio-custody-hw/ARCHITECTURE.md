# Mobile attestation

The attestation module parses mobile receipt envelopes and verifies provider
evidence. Apple certificate and Google token checks use the providers' formats.
The pinned Google key is a placeholder. The production verifier refuses it.

The mobile challenge authority binds evidence to an issued challenge and
tracks challenge consumption and App Attest counters. The in-memory store
loses state at restart. The SQLite store persists these checks across restarts
and uses file identity checks when opening the database.

Run the attestation and challenge tests both with default features and with
`--no-default-features`. Integration tests enable synthetic fixtures through
a development dependency.
