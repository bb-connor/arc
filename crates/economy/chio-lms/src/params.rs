//! The one LM-OTS parameter set this crate compiles: `LMOTS_SHA256_N32_W4`
//! (RFC 8554 section 4.1, Table 1).

/// RFC 8554 typecode of `LMOTS_SHA256_N32_W4`.
pub const LMOTS_SHA256_N32_W4: u32 = 3;

/// `n`: bytes of SHA-256 output.
pub const N: usize = 32;

/// `p`: number of `n`-byte chain elements in a signature.
pub const P: usize = 67;

/// `ls`: left shift applied to the checksum.
pub(crate) const LS: u32 = 4;

/// Largest digit value, `2^w - 1` with `w = 4`; also the chain length.
pub(crate) const CHAIN_MAX: u8 = 15;

/// Length of the identifier `I`.
pub const IDENTIFIER_LEN: usize = 16;

/// Length of a signature: `u32str(type) || C || y[0] || ... || y[p-1]`.
pub const SIGNATURE_LEN: usize = 4 + N * (P + 1);

/// Length of a serialised public key: `u32str(type) || I || u32str(q) || K`.
pub const PUBLIC_KEY_LEN: usize = 4 + IDENTIFIER_LEN + 4 + N;

/// `D_PBLC`, the domain of the public key hash.
pub(crate) const D_PBLC: u16 = 0x8080;

/// `D_MESG`, the domain of the message hash.
pub(crate) const D_MESG: u16 = 0x8181;

/// Chain index used for the private elements in RFC 8554 Appendix A.
pub(crate) const PRIVATE_ELEMENT_J: u8 = 0xff;

/// Index used to derive the randomizer `C` from the seed. Outside the range
/// of element indices (`0..p`), so `C` never equals a private element.
pub(crate) const RANDOMIZER_INDEX: u16 = 0xfffd;

const _: () = assert!(SIGNATURE_LEN == 2180);
const _: () = assert!(PUBLIC_KEY_LEN == 56);
// p = u + v: u = n * 8 / w = 64 hash digits, v = 3 checksum digits
// (RFC 8554 Appendix B with w = 4).
const _: () = assert!(P == N * 8 / 4 + 3);
const _: () = assert!(CHAIN_MAX == (1 << 4) - 1 && LS == 4);
const _: () = assert!(RANDOMIZER_INDEX as usize >= P);
