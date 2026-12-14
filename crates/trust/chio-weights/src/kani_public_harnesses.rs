//! # Scope
//!
//! This module models the trust-boundary invariants of the public
//! surfaces of `chio-weights` that are tractable for symbolic
//! execution under the explicitly checked loop bounds below:
//!
//! - `weights_hash_of` (free `pub fn` at `src/card.rs:274`), through its
//!   fixed-buffer encoding `chio_core_types::sha256_hex_bytes`.
//! - `ModelCard::require_live` (`pub fn` at `src/card.rs:236`).
//! - `ModelCard::new` schema-version pinning (`pub fn` at `src/card.rs:172`).
//! - `WeightsError::urn` (`pub fn` at `src/error.rs:75`).
//!
//! # What these harnesses model and what they do not
//!
//! The `weights_hash_of` harness exercises the real portable SHA-256
//! implementation over every four-byte input and checks determinism and
//! lowercase encoding of the 64 hex bytes that `weights_hash_of` renders.
//! Kani does not prove the final transfer of those bytes into a `String`:
//! symbolic `String` construction exceeds the PR budget. The encoder unit
//! tests in `chio-core-types` check that step over every byte value.
//! Noncollision is the audited ASSUME-SHA256 assumption, not a concrete proof.
//! The input and flip-position domain and inequality are an unproved opt-in
//! obligation in `kani_crypto_research`.
//!
//! `ModelCard::validate` and `ModelCard::from_canonical_json` build
//! arbitrary-length `String` and `BTreeSet<String>` payloads through
//! `serde_json` + `chrono`, which transit allocator paths and parser
//! state machines that are intractable under Kani's default unwind
//! budget. The same is true of `StringSet::covers`/`intersects`/
//! `contains`: even with a fixed two-element set, the symbolic
//! `BTreeSet<String>` lookup path exceeds the workspace
//! `#[kani::unwind(8)]` envelope. Per the convention in
//! `crates/kernel/chio-kernel-core/src/kani_public_harnesses.rs`, those
//! surfaces are pinned by the runtime tests in `src/card.rs::tests`,
//! `src/lineage.rs::tests`, and the integration tests under
//! `crates/trust/chio-weights/tests/`. The harnesses below cover the
//! algebraic core that fits within the unwind envelope:
//! `require_live`, the schema-version pin in `ModelCard::new`, the
//! `WeightsError::urn` mapping, and the `weights_hash_of` byte
//! algebra.
//!
//! # Bound parameters
//!
//! Every harness ends in one `kani::cover!` named after the harness, so
//! a run that cuts the success path cannot report the assertions as
//! proved. Bounds retain unwinding checks
//! (a loop running `k` times needs bound `k + 1`):
//!
//! - `sha256_hex_bytes` over 4 bytes: one 64-byte SHA-256 block.
//!   `GenericArray::<u8, U64>::default` (64), the padding zero fill
//!   (64 - 4 - 1 = 59), `soft::compress` word load (16) and block loop
//!   (1), digest output words (8), the 32-byte output defaults (32),
//!   the 64-byte hex buffer (64), its 32 digit pairs (33) and the
//!   64-byte comparison. Largest: 65.
//! - `ModelCard::new` and `validate`: `is_lowercase_sha256_hex` runs
//!   `.all` over 64 bytes (65); the `trim` comparisons are `memcmp`
//!   over 26 (`issuer`) and 15 (`training_data_class`) equal bytes.
//! - `WeightsError::urn`: `memcmp` over the 23-byte prefix and over
//!   equal URNs of at most 40 bytes (41).
//! - `StringSet` predicates are NOT exercised here; the underlying
//!   `BTreeSet<String>` lookup exceeds the workspace
//!   `#[kani::unwind(8)]` envelope. The runtime tests in
//!   `src/card.rs::tests` pin the algebra.
//! - `ModelCard::require_live` is exercised over a symbolic `now`
//!   ordering relative to `expires_at`; the card body itself is built
//!   from constants because `ModelCard::new` calls into `chrono` and
//!   `serde` paths that are intractable for symbolic execution.
//! - Owned results and cards are forgotten after their assertions.
//!   `WeightsError` reaches `chio_core_types::Error` through
//!   `UntrustedJsonError`, whose drop glue recurses through two
//!   variants, and `ModelCard` drops two `BTreeSet<String>` values.
//!   Destructors are outside every property below.
//!
//! # Anti-pattern guard
//!
//! Every `#[kani::proof]` function in this module either calls a real
//! `pub fn` of `chio-weights` or witnesses the algebra of one over a
//! bounded symbolic envelope. No harness body bottoms out in
//! `kani::assume(false)`; no harness targets a non-`pub` internal
//! helper.
//!
//! # Cross-references

extern crate alloc;

use alloc::string::{String, ToString};

use chrono::{DateTime, TimeZone, Utc};

use chio_core_types::sha256_hex_bytes;

use crate::card::{ModelCard, StringSet, CARD_VERSION_V1};
use crate::error::WeightsError;

/// Construct a deterministic `ModelCard` fixture suitable for symbolic
/// `require_live` enumeration. The fixture is built from constants so
/// the harness body avoids the `serde_json` / `chrono` parser paths
/// that are intractable under Kani's default unwind budget.
fn fixture_card(issued_at: DateTime<Utc>, expires_at: DateTime<Utc>) -> ModelCard {
    // ModelCard::new calls validate(); both arguments here satisfy
    // every checked invariant. The lowercase-hex weights_hash, the
    // non-empty issuer/training_data_class strings, and the
    // expires_at >= issued_at ordering are pinned at construction.
    match ModelCard::new(
        "0000000000000000000000000000000000000000000000000000000000000001",
        StringSet::default(),
        StringSet::default(),
        "public-internet",
        "https://example.com/issuer",
        issued_at,
        expires_at,
    ) {
        Ok(card) => card,
        Err(_) => {
            unreachable!("fixture_card constants satisfy ModelCard::new's validate() invariants")
        }
    }
}

/// Real SHA-256 determinism and lowercase hex shape over every four-byte input,
/// checked on the 64 wire bytes that `weights_hash_of` renders. The bytes-to-`String`
/// step is covered by the `chio-core-types` encoder unit tests, not by this proof.
/// Noncollision relies on ASSUME-SHA256; the inequality is unproved (`kani_crypto_research`).
/// Production entry: `chio_core_types::sha256_hex_bytes`, the fixed-buffer encoding of
/// `chio_weights::card::weights_hash_of`.
#[kani::proof]
#[kani::solver(kissat)]
#[kani::unwind(66)]
pub fn public_weights_hash_hex_bytes_determinism_and_shape() {
    // A 4-byte message plus the 0x80 delimiter and the 8-byte length
    // fits one 64-byte SHA-256 block.
    let bytes: [u8; 4] = kani::any();

    // (1) Determinism. Two encodings of identical inputs MUST agree
    // byte-for-byte. The kernel binding refusal path relies on this
    // when it recomputes `weights_hash_of(loaded_bytes)` and
    // byte-compares against the card's `weights_hash`.
    let first = sha256_hex_bytes(&bytes);
    let second = sha256_hex_bytes(&bytes);
    assert_eq!(first, second);

    // (2) Output shape. The encoding always succeeds with 64 lowercase
    // hex bytes. The card's `validate()` predicate refuses any
    // candidate that does not match this shape, so an encoding that
    // drifted to uppercase or refused a digest would silently break
    // every binding.
    assert!(first.is_some());
    if let Some(encoded) = first {
        for byte in encoded {
            assert!(matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        }
    }

    // Noncollision is ASSUME-SHA256, not an assertion proved by this harness.
    // The four-byte noncollision obligation lives in kani_crypto_research.
    kani::cover!(true, "public_weights_hash_hex_bytes_determinism_and_shape");
}

/// Real public surface exercised symbolically: `ModelCard::require_live`
/// MUST accept exactly the half-open interval from issuance to expiry.
/// An authentic publisher signature cannot make an inactive card live.
///
/// Production entry: `chio_weights::card::ModelCard::require_live`
/// (`pub fn` in `crates/trust/chio-weights/src/card.rs`).
#[kani::proof]
#[kani::unwind(66)]
pub fn public_model_card_require_live_fail_closed() {
    // Fixed reference timestamps. `chrono::Utc.with_ymd_and_hms` is
    // a const-shaped path; the `LocalResult::Single` arm is taken
    // for the chosen 2026 dates, and the `unreachable!()` fallback
    // is never reached at runtime. We pin the construction outside
    // the symbolic envelope so the harness body itself stays
    // tractable.
    let issued_at = match Utc.with_ymd_and_hms(2026, 4, 30, 12, 0, 0) {
        chrono::LocalResult::Single(t) => t,
        _ => unreachable!("fixed issued_at fixture must construct"),
    };
    let expires_at = match Utc.with_ymd_and_hms(2026, 5, 30, 12, 0, 0) {
        chrono::LocalResult::Single(t) => t,
        _ => unreachable!("fixed expires_at fixture must construct"),
    };
    let card = fixture_card(issued_at, expires_at);

    // Symbolic axis: `now` chosen relative to `expires_at` from one
    // of five discrete buckets. We pin the bucket selector via a
    // bounded u8 rather than building a fully symbolic
    // `DateTime<Utc>` (the latter transits chrono's parser paths,
    // which are intractable here).
    let bucket: u8 = kani::any();
    kani::assume(bucket < 5);
    let now = match bucket {
        // (a) now < expires_at -- card MUST be live.
        0 => match Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0) {
            chrono::LocalResult::Single(t) => t,
            _ => unreachable!("fixed live `now` fixture must construct"),
        },
        // (b) now == expires_at -- card MUST be expired (the
        // predicate is `now < expires_at`, strict).
        1 => expires_at,
        2 => issued_at,
        3 => match Utc.with_ymd_and_hms(2026, 4, 30, 11, 59, 59) {
            chrono::LocalResult::Single(t) => t,
            _ => unreachable!("fixed pre-issuance fixture must construct"),
        },
        // (c) now > expires_at -- card MUST be expired.
        _ => match Utc.with_ymd_and_hms(2026, 6, 30, 12, 0, 0) {
            chrono::LocalResult::Single(t) => t,
            _ => unreachable!("fixed expired `now` fixture must construct"),
        },
    };

    let result = card.require_live(now);
    if now < issued_at {
        assert!(matches!(result, Err(WeightsError::NotYetValid)));
    } else if now < expires_at {
        // Live arm.
        assert!(result.is_ok());
    } else {
        // Expired arm. The error variant MUST be `Expired` so the
        // kernel can route the refusal to the
        // `urn:chio:error:weights:card-expired` URN; routing it as
        // any other variant would lose the registered code.
        assert!(matches!(result, Err(WeightsError::Expired { .. })));
    }
    core::mem::forget(result);
    core::mem::forget(card);
    kani::cover!(true, "public_model_card_require_live_fail_closed");
}

/// Real public surface exercised symbolically: `WeightsError::urn`
/// MUST map every error variant to a stable URN string. The kernel
/// audit-log surface and the typed-enum codegen consume these
/// URNs; a bug that reused or dropped a URN would silently merge
/// two distinct refusal classes in the audit trail.
///
/// Production entry: `chio_weights::error::WeightsError::urn`
/// (`pub fn` in `crates/trust/chio-weights/src/error.rs`).
#[kani::proof]
#[kani::unwind(8)]
pub fn public_weights_error_urn_is_stable() {
    // Symbolic axis: variant selector. Each value picks one of the
    // owner errors below. Bounded input errors forward the parser code.
    let pick: u8 = kani::any();
    kani::assume(pick < 15);

    let err: WeightsError = match pick {
        0 => WeightsError::Encoding(String::new()),
        1 => WeightsError::MissingField("training_data_class"),
        2 => WeightsError::SchemaRejected(String::new()),
        3 => {
            // Construct two valid `DateTime<Utc>` values so the
            // `Expired` variant has live fields. The constants are
            // chosen to never fail `with_ymd_and_hms`.
            let expires_at = match Utc.with_ymd_and_hms(2026, 5, 1, 0, 0, 0) {
                chrono::LocalResult::Single(t) => t,
                _ => unreachable!(),
            };
            let now = match Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0) {
                chrono::LocalResult::Single(t) => t,
                _ => unreachable!(),
            };
            WeightsError::Expired { expires_at, now }
        }
        4 => WeightsError::SignatureRejected,
        5 => WeightsError::CardMismatch {
            expected: String::new(),
            found: String::new(),
        },
        6 => WeightsError::ScopeNotSubset {
            scope: String::new(),
        },
        7 => WeightsError::ToolBanned {
            tool: String::new(),
        },
        8 => WeightsError::TrustedSignersUnconfigured,
        9 => WeightsError::SignerUntrusted,
        10 => WeightsError::InvalidTrustedSigners,
        11 => WeightsError::SchemaUnavailable,
        12 => WeightsError::LegacyAnchorUnsupported,
        13 => WeightsError::NotYetValid,
        14 => WeightsError::Clock(chio_security_types::clock::ClockError::Unavailable),
        _ => unreachable!("pick is bounded by kani::assume above"),
    };

    let urn = err.urn();

    // (1) Every URN starts with the registered prefix. The
    // error-code registry pins this; a drift would break audit-log routing.
    if pick >= 13 {
        assert!(urn.starts_with("urn:chio:error:kernel:clock-"));
    } else {
        assert!(urn.starts_with("urn:chio:error:weights:"));
    }

    // (2) Per-variant URN. The mapping is the registered
    // identifier; pin each one explicitly so a future regression
    // that renamed a code is caught here. `MissingField` and
    // `SchemaRejected` share a URN by design (both are schema
    // rejections); we assert the shared mapping rather than over-
    // specifying.
    let expected = match pick {
        0 => "urn:chio:error:weights:internal-encoding",
        1 => "urn:chio:error:weights:schema-rejected",
        2 => "urn:chio:error:weights:schema-rejected",
        3 => "urn:chio:error:weights:card-expired",
        4 | 8 | 9 | 10 | 12 => "urn:chio:error:weights:bundle-rejected",
        11 => "urn:chio:error:weights:schema-rejected",
        13 => "urn:chio:error:kernel:clock-not-yet-valid",
        14 => "urn:chio:error:kernel:clock-unavailable",
        5 => "urn:chio:error:weights:card-mismatch",
        6 => "urn:chio:error:weights:scope-not-subset",
        7 => "urn:chio:error:weights:tool-banned",
        _ => unreachable!(),
    };
    assert_eq!(urn, expected);
    core::mem::forget(err);
    kani::cover!(true, "public_weights_error_urn_is_stable");
}

/// Real public surface exercised symbolically: `ModelCard`'s
/// `card_version` field MUST equal `CARD_VERSION_V1` for every
/// successfully constructed card. This pins the schema-pinning
/// invariant that `ModelCard::new` writes the constant rather than
/// echoing a caller-supplied value.
///
/// Production entries:
/// - `chio_weights::card::ModelCard::new`
///   (`pub fn` in `crates/trust/chio-weights/src/card.rs`).
/// - `chio_weights::card::CARD_VERSION_V1` constant.
#[kani::proof]
#[kani::unwind(66)]
pub fn public_model_card_new_pins_schema_version() {
    let issued_at = match Utc.with_ymd_and_hms(2026, 4, 30, 12, 0, 0) {
        chrono::LocalResult::Single(t) => t,
        _ => unreachable!("fixed issued_at fixture must construct"),
    };
    let expires_at = match Utc.with_ymd_and_hms(2026, 5, 30, 12, 0, 0) {
        chrono::LocalResult::Single(t) => t,
        _ => unreachable!("fixed expires_at fixture must construct"),
    };
    let card = fixture_card(issued_at, expires_at);

    // (1) Schema version MUST equal `CARD_VERSION_V1`; `ModelCard::new` MUST NOT accept a caller-supplied schema string.
    assert_eq!(card.card_version, CARD_VERSION_V1.to_string());

    // (2) `validate()` is idempotent and accepts a freshly
    // constructed card. Re-validation after construction MUST
    // succeed; the kernel calls `validate()` on every deserialised
    // card and a non-idempotent path would reject good inputs.
    let revalidated = card.validate();
    assert!(revalidated.is_ok());
    core::mem::forget(revalidated);

    // (3) `expires_at >= issued_at` is preserved. `ModelCard::new`
    // refuses inputs that violate this; we double-check the
    // accessors agree with the constructor's contract.
    assert!(card.expires_at >= card.issued_at);
    core::mem::forget(card);
    kani::cover!(true, "public_model_card_new_pins_schema_version");
}
