//! Keep the digest hex encoder byte-compatible with the `hex` crate.

use chio_core_types::crypto::sha256_hex;
use sha2::{Digest, Sha256};

#[test]
fn digest_hex_preserves_all_byte_values_and_sha_block_boundaries() {
    let all_bytes: Vec<u8> = (u8::MIN..=u8::MAX).collect();
    for len in [
        0, 1, 31, 32, 55, 56, 63, 64, 65, 97, 127, 128, 129, 255, 256,
    ] {
        let input = &all_bytes[..len];
        assert_eq!(sha256_hex(input), hex::encode(Sha256::digest(input)));
    }
}
