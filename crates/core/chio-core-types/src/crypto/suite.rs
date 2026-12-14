//! The constants of the one Chio signature suite, ML-DSA-87 (FIPS 204), and
//! of the verify-only seal, SLH-DSA-SHA2-256s (FIPS 205).

/// Encoded ML-DSA-87 public key length in bytes (FIPS 204 `pkEncode`).
pub const PUBLIC_KEY_LEN: usize = 2592;

/// Encoded ML-DSA-87 signature length in bytes (FIPS 204 `sigEncode`).
pub const SIGNATURE_LEN: usize = 4627;

/// Length of the FIPS 204 key-generation seed, the only stored private form.
pub const SEED_LEN: usize = 32;

/// Text label that opens a public key.
pub const PUBLIC_KEY_LABEL: &str = "pk1.";

/// Text label that opens a signature.
pub const SIGNATURE_LABEL: &str = "sig1.";

/// Length of a public key in text: `pk1.` followed by 3,456 base64url
/// characters without padding.
pub const PUBLIC_KEY_TEXT_LEN: usize = 3460;

/// Length of a signature in text: `sig1.` followed by 6,170 base64url
/// characters without padding.
pub const SIGNATURE_TEXT_LEN: usize = 6175;

/// Encoded SLH-DSA-SHA2-256s public key length in bytes (FIPS 205:
/// `PK.seed || PK.root`, 32 bytes each).
pub const SEAL_PUBLIC_KEY_LEN: usize = 64;

/// Encoded SLH-DSA-SHA2-256s signature length in bytes (FIPS 205, table 2).
pub const SEAL_SIGNATURE_LEN: usize = 29_792;

/// Text label that opens a seal public key.
pub const SEAL_PUBLIC_KEY_LABEL: &str = "rpk1.";

/// Text label that opens a seal.
pub const SEAL_SIGNATURE_LABEL: &str = "rsig1.";

/// Length of a seal public key in text: `rpk1.` followed by 86 base64url
/// characters without padding.
pub const SEAL_PUBLIC_KEY_TEXT_LEN: usize = 91;

/// Length of a seal in text: `rsig1.` followed by 39,723 base64url
/// characters without padding.
pub const SEAL_SIGNATURE_TEXT_LEN: usize = 39_729;

/// Number of base64url characters, without padding, that encode `bytes` bytes.
pub(crate) const fn base64url_len(bytes: usize) -> usize {
    (bytes / 3) * 4
        + match bytes % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        }
}

const _: () =
    assert!(PUBLIC_KEY_TEXT_LEN == PUBLIC_KEY_LABEL.len() + base64url_len(PUBLIC_KEY_LEN));
const _: () = assert!(SIGNATURE_TEXT_LEN == SIGNATURE_LABEL.len() + base64url_len(SIGNATURE_LEN));
const _: () = assert!(
    SEAL_PUBLIC_KEY_TEXT_LEN == SEAL_PUBLIC_KEY_LABEL.len() + base64url_len(SEAL_PUBLIC_KEY_LEN)
);
const _: () = assert!(
    SEAL_SIGNATURE_TEXT_LEN == SEAL_SIGNATURE_LABEL.len() + base64url_len(SEAL_SIGNATURE_LEN)
);
