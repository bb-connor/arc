//! Canonical text forms shared by escrow and bond offers.

use crate::ReleaseError;
use alloy_primitives::{Address, B256, U256};

fn decode<const N: usize>(text: &str) -> Result<[u8; N], ReleaseError> {
    if text.len() != N * 2 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ReleaseError::Encoding);
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes).map_err(|_| ReleaseError::Encoding)?;
    Ok(bytes)
}

fn prefixed<const N: usize>(text: &str) -> Result<[u8; N], ReleaseError> {
    decode(text.strip_prefix("0x").ok_or(ReleaseError::Encoding)?)
}

/// # Errors
/// Require a 20-byte address in lower-case, prefixed hex.
pub fn address(text: &str) -> Result<Address, ReleaseError> {
    Ok(Address::from(prefixed::<20>(text)?))
}

/// # Errors
/// Require 32 bytes in lower-case, prefixed hex.
pub fn bytes32(text: &str) -> Result<B256, ReleaseError> {
    Ok(B256::from(prefixed::<32>(text)?))
}

/// # Errors
/// Require exactly 32 lower-case hex digits without a prefix for LM-OTS identifiers.
pub fn identifier(text: &str) -> Result<[u8; 16], ReleaseError> {
    decode(text)
}

/// Format the full byte string with a lower-case prefix.
#[must_use]
pub fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn decimal(text: &str, max_digits: usize) -> Result<&str, ReleaseError> {
    if text.is_empty()
        || text.len() > max_digits
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ReleaseError::Encoding);
    }
    Ok(text)
}

/// # Errors
/// Reject non-canonical unsigned decimal or an amount beyond 256 bits.
pub fn amount(text: &str) -> Result<U256, ReleaseError> {
    U256::from_str_radix(decimal(text, 78)?, 10).map_err(|_| ReleaseError::Encoding)
}

/// # Errors
/// Require exactly the EIP-155 prefix and canonical decimal within a u64.
pub fn chain_id(text: &str) -> Result<u64, ReleaseError> {
    let number = text.strip_prefix("eip155:").ok_or(ReleaseError::Encoding)?;
    decimal(number, 20)?
        .parse()
        .map_err(|_| ReleaseError::Encoding)
}
