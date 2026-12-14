# chio-lms

LM-OTS one-time signatures (RFC 8554 section 4) for releasing Chio escrows
and settling Chio bonds on chain. Each escrow or bond has its own single-use
release key.

On-chain only. Never used for a Chio-native artifact.

## Parameter set

The crate compiles one parameter set and refuses every other typecode.

| Item | Value |
|---|---|
| Algorithm | LM-OTS, RFC 8554 section 4, `LMOTS_SHA256_N32_W4` = `0x00000003` |
| n, w, p, ls | 32, 4, 67, 4 |
| Signature | 2,180 bytes: `u32str(3)`, then `C` (32 bytes), then `y[0..66]` (67 x 32 bytes) |
| Identifier `I` | 16 bytes |
| `q` | Chio's own keys always use `q = 0`. The verifier takes `q` as an input so the RFC test data (`q = 3`) runs through the same code |
| Public key | `K` is 32 bytes. The serialised form is 56 bytes: `u32str(3)`, `I`, `u32str(q)`, `K` |
| Domain constants | `D_PBLC = 0x8080`, `D_MESG = 0x8181` |
| Private elements | RFC 8554 Appendix A: `x[i] = H(I \|\| u32str(q) \|\| u16str(i) \|\| u8str(0xff) \|\| SEED)` |
| Randomizer | `C = H(I \|\| u32str(q) \|\| u16str(0xfffd) \|\| u8str(0xff) \|\| SEED)`, fixed per key |

Each release key comes from the operator's master secret:
`okm = HKDF-SHA-512(ikm = master, salt = "chio.lms.release-key.v1", info, 48)`,
with `SEED = okm[0..32]` and `I = okm[32..48]`. The `info` is 137 bytes of
fixed-width fields: purpose (1), chain id (32), contract (20), subject (32),
party (20) and a fresh nonce (32).

## The one-time rule

A key signs at most one message. `OneTimeSigner` is the only signing path,
and it does this, in this order:

1. Derive the key and compute `SHA-256(message)`.
2. Refuse a key that this store did not issue. A key signs only in the store
   that issued it, so a master secret restored next to an empty store cannot
   sign any key issued before the restore.
3. Refuse an abandoned key. If the key already signed this message, return
   the stored signature. If it signed a different message, refuse and compute
   nothing.
4. Sign, verify the signature, and commit it to the store. Return the
   signature only after the commit is durable. On any store error, return the
   error and drop the signature.

## The restore rule

`SqliteStateStore` is bound to one master secret and to a marker file. The
marker file holds the store's random instance id and its last commit counter.
Each commit and each abandonment increments the counter in the same SQLite
transaction. After that transaction is durable, the store rewrites the marker
atomically and durably. `open` refuses these cases:

- a database whose counter is lower than the marker's counter (a database
  file restored from an earlier copy),
- a marker that names a different instance,
- either file missing while the other exists.

All handles for one database must use the same marker path. Each handle
acquires the SQLite writer lock before checking or repairing the marker.
After a commit it takes that lock again and reads the latest durable counter,
so a slower writer cannot overwrite a newer marker with an older value.
If marker publication fails, the key stays used. A retry must finish the
marker update and sync its directory before returning the stored signature.

A restored backup of the database file therefore cannot re-arm a used key.

A whole-volume snapshot restore is not detected, and after any restore every issued and unsigned key is abandoned.

After a restore, run `SqliteStateStore::abandon_unsigned`. The escrow or
bond then pays out at its deadline. No call moves a key out of the abandoned
state.

## Tests

- `tests/rfc8554.rs`: RFC 8554 Appendix F, Test Case 2, `sig[0]`. The
  candidate key from the signature folds up to the published root, and the
  published seed regenerates the same key.
- `tests/differential.rs`: agreement in both directions with RustCrypto
  `lms-signature`, which is a dev-dependency only.
- `tests/negatives.rs`, `tests/one_time.rs`, `tests/derive.rs` and
  `tests/vectors_file.rs`: rejection cases, the one-time and restore rules,
  key derivation, and the vector file for the contract tests.

`vectors/lmots_sha256_n32_w4.json` is the output of
`cargo run -p chio-lms --example write_vectors -- crates/economy/chio-lms/vectors/lmots_sha256_n32_w4.json`.
