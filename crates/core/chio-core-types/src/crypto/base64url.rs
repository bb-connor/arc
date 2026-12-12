//! Strict base64url (RFC 4648 section 5) without padding.
//!
//! The decoder accepts exactly one spelling per byte string: the URL-safe
//! alphabet only, no padding, no whitespace, an exact output length and
//! zero unused bits in the last character.

use alloc::string::String;

use crate::error::{Error, Result};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_sextet(value: u8) -> char {
    let index = usize::from(value & 0x3f);
    char::from(ALPHABET.get(index).copied().unwrap_or(b'A'))
}

fn decode_sextet(character: u8) -> Option<u8> {
    match character {
        b'A'..=b'Z' => Some(character - b'A'),
        b'a'..=b'z' => Some(character - b'a' + 26),
        b'0'..=b'9' => Some(character - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Append the unpadded base64url encoding of `bytes` to `out`.
pub(crate) fn encode_into(bytes: &[u8], out: &mut String) {
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        if let [a, b, c] = chunk {
            out.push(encode_sextet(a >> 2));
            out.push(encode_sextet((a << 4) | (b >> 4)));
            out.push(encode_sextet((b << 2) | (c >> 6)));
            out.push(encode_sextet(*c));
        }
    }
    match chunks.remainder() {
        [a] => {
            out.push(encode_sextet(a >> 2));
            out.push(encode_sextet(a << 4));
        }
        [a, b] => {
            out.push(encode_sextet(a >> 2));
            out.push(encode_sextet((a << 4) | (b >> 4)));
            out.push(encode_sextet(b << 2));
        }
        _ => {}
    }
}

fn invalid(reason: &str) -> Error {
    Error::InvalidHex(alloc::format!("base64url: {reason}"))
}

/// Decode `text` into exactly `out.len()` bytes.
///
/// Refuses a wrong length, any character outside the URL-safe alphabet
/// (padding and whitespace included) and a last character whose unused bits
/// are not zero.
pub(crate) fn decode_exact(text: &str, out: &mut [u8]) -> Result<()> {
    if text.len() != super::suite::base64url_len(out.len()) {
        return Err(invalid("wrong encoded length"));
    }
    let mut sextets = text.bytes().map(decode_sextet);
    let mut next = || -> Result<u8> {
        sextets
            .next()
            .flatten()
            .ok_or_else(|| invalid("character outside the base64url alphabet"))
    };
    let mut groups = out.chunks_exact_mut(3);
    for group in &mut groups {
        let (a, b, c, d) = (next()?, next()?, next()?, next()?);
        if let [x, y, z] = group {
            *x = (a << 2) | (b >> 4);
            *y = (b << 4) | (c >> 2);
            *z = (c << 6) | d;
        }
    }
    match groups.into_remainder() {
        [x] => {
            let (a, b) = (next()?, next()?);
            if b & 0x0f != 0 {
                return Err(invalid("nonzero trailing bits"));
            }
            *x = (a << 2) | (b >> 4);
        }
        [x, y] => {
            let (a, b, c) = (next()?, next()?, next()?);
            if c & 0x03 != 0 {
                return Err(invalid("nonzero trailing bits"));
            }
            *x = (a << 2) | (b >> 4);
            *y = (b << 4) | (c >> 2);
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test fixtures")]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn rfc4648_vectors_round_trip() {
        for (plain, encoded) in [
            (&b""[..], ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff], "-_8"),
        ] {
            let mut text = String::new();
            encode_into(plain, &mut text);
            assert_eq!(text, encoded);
            let mut out = vec![0; plain.len()];
            decode_exact(encoded, &mut out).unwrap();
            assert_eq!(out, plain);
        }
    }

    #[test]
    fn every_byte_round_trips_at_every_remainder() {
        let bytes: Vec<u8> = (u8::MIN..=u8::MAX).collect();
        for len in [0, 1, 2, 3, 4, 5, 254, 255, 256] {
            let mut text = String::new();
            encode_into(&bytes[..len], &mut text);
            let mut out = vec![0; len];
            decode_exact(&text, &mut out).unwrap();
            assert_eq!(&out[..], &bytes[..len]);
        }
    }

    #[test]
    fn non_canonical_spellings_are_refused() {
        let mut one = [0u8; 1];
        let mut two = [0u8; 2];
        assert!(decode_exact("Zh", &mut one).is_err());
        assert!(decode_exact("Zm9", &mut two).is_err());
        assert!(decode_exact("Zg==", &mut one).is_err());
        assert!(decode_exact("Z+", &mut one).is_err());
        assert!(decode_exact("Z/", &mut one).is_err());
        assert!(decode_exact("Z ", &mut one).is_err());
        assert!(decode_exact("Zg", &mut two).is_err());
    }
}
