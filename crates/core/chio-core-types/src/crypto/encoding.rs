//! Lowercase hex for digests and key ids.

use alloc::string::String;

/// Lowercase hex of `bytes`.
pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let (high, low) = hex_byte_pair(*byte);
        encoded.push(char::from(high));
        encoded.push(char::from(low));
    }
    encoded
}

/// Fill an exactly sized buffer with the lowercase hex of `bytes`.
pub(crate) fn fill_lower_hex(bytes: &[u8], encoded: &mut [u8]) -> Option<()> {
    if encoded.len() != bytes.len().checked_mul(2)? {
        return None;
    }
    for (output, byte) in encoded.chunks_exact_mut(2).zip(bytes) {
        let [high, low] = output else {
            return None;
        };
        (*high, *low) = hex_byte_pair(*byte);
    }
    Some(())
}

fn hex_byte_pair(byte: u8) -> (u8, u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digit = |nibble: u8| DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0');
    (digit(byte >> 4), digit(byte & 0x0f))
}

#[cfg(test)]
mod tests {
    use super::{fill_lower_hex, lower_hex};
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn every_byte_matches_the_hex_crate() {
        let bytes: Vec<u8> = (u8::MIN..=u8::MAX).collect();
        for len in [0, 1, 31, 32, 64, 255, 256] {
            let expected = hex::encode(&bytes[..len]);
            assert_eq!(lower_hex(&bytes[..len]), expected);
            let mut filled = vec![0; expected.len()];
            assert_eq!(fill_lower_hex(&bytes[..len], &mut filled), Some(()));
            assert_eq!(&filled[..], expected.as_bytes());
        }
        let mut short = [0u8; 3];
        assert_eq!(fill_lower_hex(&[1, 2], &mut short), None);
    }
}
