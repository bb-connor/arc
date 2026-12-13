//! LM-OTS `LMOTS_SHA256_N32_W4`, written from RFC 8554 section 4 and
//! Appendix A.
//!
//! Every hash is SHA-256. `u32str`, `u16str` and `u8str` are big-endian.
//! The public functions here verify; signing is `pub(crate)` and is reached
//! only through [`crate::OneTimeSigner`].

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::LmsError;
use crate::key::{LmotsIdentifier, LmotsPublicKey, LmotsSignature};
use crate::params::{
    CHAIN_MAX, D_MESG, D_PBLC, IDENTIFIER_LEN, LMOTS_SHA256_N32_W4, LS, N, P, PRIVATE_ELEMENT_J,
    RANDOMIZER_INDEX, SIGNATURE_LEN,
};

/// `I || u32str(q)`, the prefix of every hash in one key.
const PREFIX_LEN: usize = IDENTIFIER_LEN + 4;

fn prefix(identifier: &LmotsIdentifier, q: u32) -> [u8; PREFIX_LEN] {
    let mut out = [0_u8; PREFIX_LEN];
    let (i_part, q_part) = out.split_at_mut(IDENTIFIER_LEN);
    i_part.copy_from_slice(identifier.as_bytes());
    q_part.copy_from_slice(&q.to_be_bytes());
    out
}

fn hash(parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// `Cksm(Q)` (RFC 8554 Algorithm 2) for `w = 4`, `ls = 4`: the sum of
/// `15 - coef(Q, i, 4)` over the 64 digits of `Q`, shifted left by 4.
#[must_use]
pub(crate) fn checksum(q: &[u8; N]) -> u16 {
    let sum: u16 = q
        .iter()
        .map(|byte| u16::from(CHAIN_MAX - (byte >> 4)) + u16::from(CHAIN_MAX - (byte & 0x0f)))
        .sum();
    // At most 64 * 15 = 960, so the shift cannot overflow 16 bits.
    sum << LS
}

/// The 67 Winternitz digits `coef(Q || u16str(Cksm(Q)), i, 4)` for
/// `i` in `0..67`, high nibble first.
#[must_use]
pub(crate) fn digits(q: &[u8; N]) -> [u8; P] {
    let cksm = checksum(q).to_be_bytes();
    let mut out = [0_u8; P];
    let nibbles = q
        .iter()
        .chain(cksm.iter())
        .flat_map(|byte| [byte >> 4, byte & 0x0f]);
    for (slot, digit) in out.iter_mut().zip(nibbles) {
        *slot = digit;
    }
    out
}

/// Advances chain element `i` from position `start` to position `end`:
/// `tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)` for `j` in
/// `start..end`.
fn chain(prefix: &[u8; PREFIX_LEN], i: u16, start: u8, end: u8, tmp: &mut [u8; N]) {
    let index = i.to_be_bytes();
    for j in start..end {
        let mut next = hash(&[prefix, &index, &[j], tmp.as_slice()]);
        tmp.copy_from_slice(&next);
        next.zeroize();
    }
}

/// `Q = H(I || u32str(q) || u16str(D_MESG) || C || message)`.
fn message_hash(prefix: &[u8; PREFIX_LEN], c: &[u8], message: &[u8]) -> [u8; N] {
    hash(&[prefix, &D_MESG.to_be_bytes(), c, message])
}

/// `x[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)`
/// (RFC 8554 Appendix A).
fn private_element(prefix: &[u8; PREFIX_LEN], i: u16, seed: &[u8; N]) -> Zeroizing<[u8; N]> {
    Zeroizing::new(hash(&[
        prefix,
        &i.to_be_bytes(),
        &[PRIVATE_ELEMENT_J],
        seed,
    ]))
}

/// `C = H(I || u32str(q) || u16str(0xfffd) || u8str(0xff) || SEED)`.
///
/// Fixed per key, so signing one message twice gives the same bytes. It is
/// unpredictable to anyone without the seed until the one signature is
/// published (RFC 8554 section 7.1 allows any unpredictable process).
fn randomizer(prefix: &[u8; PREFIX_LEN], seed: &[u8; N]) -> [u8; N] {
    hash(&[
        prefix,
        &RANDOMIZER_INDEX.to_be_bytes(),
        &[PRIVATE_ELEMENT_J],
        seed,
    ])
}

/// RFC 8554 Algorithm 1: `K` for the key `(I, q, SEED)`.
pub(crate) fn public_key_from_seed(
    identifier: &LmotsIdentifier,
    q: u32,
    seed: &[u8; N],
) -> [u8; N] {
    let prefix = prefix(identifier, q);
    let mut k = Sha256::new();
    k.update(prefix);
    k.update(D_PBLC.to_be_bytes());
    for i in (0_u16..).take(P) {
        let mut tmp = private_element(&prefix, i, seed);
        chain(&prefix, i, 0, CHAIN_MAX, &mut tmp);
        k.update(tmp.as_slice());
    }
    k.finalize().into()
}

/// RFC 8554 Algorithm 3 with the randomizer of [`randomizer`].
///
/// Crate-private: the only caller is [`crate::OneTimeSigner::sign`], which
/// checks and records the one-time state around it.
pub(crate) fn sign(
    identifier: &LmotsIdentifier,
    q: u32,
    seed: &[u8; N],
    message: &[u8],
) -> LmotsSignature {
    let prefix = prefix(identifier, q);
    let c = randomizer(&prefix, seed);
    let q_hash = message_hash(&prefix, &c, message);
    let digits = digits(&q_hash);

    let mut out = Box::new([0_u8; SIGNATURE_LEN]);
    let (typecode, body) = out.split_at_mut(4);
    typecode.copy_from_slice(&LMOTS_SHA256_N32_W4.to_be_bytes());
    let (c_slot, elements) = body.split_at_mut(N);
    c_slot.copy_from_slice(&c);
    let (elements, _) = elements.as_chunks_mut::<N>();
    for ((i, slot), digit) in (0_u16..).zip(elements.iter_mut()).zip(digits) {
        let mut tmp = private_element(&prefix, i, seed);
        chain(&prefix, i, 0, digit, &mut tmp);
        slot.copy_from_slice(tmp.as_slice());
    }
    LmotsSignature::from_checked(out)
}

/// Checks the typecode field of an encoding.
pub(crate) fn check_typecode(typecode: [u8; 4]) -> Result<(), LmsError> {
    let found = u32::from_be_bytes(typecode);
    if found == LMOTS_SHA256_N32_W4 {
        Ok(())
    } else {
        Err(LmsError::UnsupportedTypecode { found })
    }
}

/// Parses a signature encoding without copying it: at least four bytes,
/// typecode 3, then exactly 2,180 bytes (RFC 8554 Algorithm 4b, step 2).
pub(crate) fn parse_signature(bytes: &[u8]) -> Result<&[u8; SIGNATURE_LEN], LmsError> {
    let length = || LmsError::Length {
        what: "LM-OTS signature",
        expected: SIGNATURE_LEN,
        actual: bytes.len(),
    };
    let typecode = bytes.first_chunk::<4>().ok_or_else(length)?;
    check_typecode(*typecode)?;
    <&[u8; SIGNATURE_LEN]>::try_from(bytes).map_err(|_| length())
}

/// RFC 8554 Algorithm 4b, step 3, on an already parsed signature.
fn candidate(
    identifier: &LmotsIdentifier,
    q: u32,
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> [u8; N] {
    let prefix = prefix(identifier, q);
    let (_typecode, body) = signature.split_at(4);
    let (c, elements) = body.split_at(N);
    let q_hash = message_hash(&prefix, c, message);
    let digits = digits(&q_hash);

    let mut kc = Sha256::new();
    kc.update(prefix);
    kc.update(D_PBLC.to_be_bytes());
    let (elements, _) = elements.as_chunks::<N>();
    for ((i, y), digit) in (0_u16..).zip(elements).zip(digits) {
        let mut tmp = *y;
        chain(&prefix, i, digit, CHAIN_MAX, &mut tmp);
        kc.update(tmp);
    }
    kc.finalize().into()
}

/// RFC 8554 Algorithm 4b: the public key candidate `Kc` for `signature` over
/// `message` under identifier `I` and leaf `q`.
///
/// Errors on a wrong length or typecode. Never panics on any input.
///
/// # Errors
///
/// [`LmsError::Length`] or [`LmsError::UnsupportedTypecode`].
pub fn public_key_candidate(
    identifier: &LmotsIdentifier,
    q: u32,
    message: &[u8],
    signature: &[u8],
) -> Result<[u8; N], LmsError> {
    let signature = parse_signature(signature)?;
    Ok(candidate(identifier, q, message, signature))
}

/// RFC 8554 Algorithm 4a: accepts only if the candidate computed from
/// `signature` equals `K`, compared in constant time.
///
/// # Errors
///
/// [`LmsError::Length`], [`LmsError::UnsupportedTypecode`] or
/// [`LmsError::InvalidSignature`].
pub fn verify(
    public_key: &LmotsPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), LmsError> {
    let kc = public_key_candidate(public_key.identifier(), public_key.q(), message, signature)?;
    if bool::from(kc.as_slice().ct_eq(public_key.k().as_slice())) {
        Ok(())
    } else {
        Err(LmsError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::{checksum, digits};

    #[test]
    fn checksum_digits_match_a_hand_computed_case() {
        // All-zero Q: every digit is 0, so the sum is 64 * 15 = 960, and
        // Cksm = 960 << 4 = 0x3c00, whose first three digits are 3, 0xc, 0.
        let zero = [0_u8; 32];
        assert_eq!(checksum(&zero), 960 << 4);
        assert_eq!(checksum(&zero), 0x3c00);
        let zero_digits = digits(&zero);
        assert!(zero_digits[..64].iter().all(|&digit| digit == 0));
        assert_eq!(&zero_digits[64..], &[3, 0xc, 0]);

        // All-0xff Q: every digit is 15, so the sum is 0.
        let ones = [0xff_u8; 32];
        assert_eq!(checksum(&ones), 0);
        let ones_digits = digits(&ones);
        assert!(ones_digits[..64].iter().all(|&digit| digit == 15));
        assert_eq!(&ones_digits[64..], &[0, 0, 0]);

        // Q = 0x1f then 31 zero bytes: digits 1, 15, then 62 zeros. The sum
        // is 14 + 0 + 62 * 15 = 944, and 944 << 4 = 0x3b00.
        let mut mixed = [0_u8; 32];
        mixed[0] = 0x1f;
        assert_eq!(checksum(&mixed), 0x3b00);
        let mixed_digits = digits(&mixed);
        assert_eq!(&mixed_digits[..2], &[1, 15]);
        assert!(mixed_digits[2..64].iter().all(|&digit| digit == 0));
        assert_eq!(&mixed_digits[64..], &[3, 0xb, 0]);

        // High nibble first: 0xa5 is digit 0xa, then digit 0x5.
        let mut order = [0_u8; 32];
        order[31] = 0xa5;
        assert_eq!(&digits(&order)[62..64], &[0xa, 0x5]);
    }
}
