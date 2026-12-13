//! Canonical text for every fixed-width field and decimal bound.

use alloy_primitives::{Address, B256, U256};
use chio_web3_release::encoding::{address, amount, bytes32, chain_id, hex0x, identifier};
use chio_web3_release::ReleaseError;

#[test]
fn upper_case_checksummed_and_unprefixed_addresses_are_refused() {
    let valid = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
    assert!(address(valid).is_ok());
    for invalid in [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED",
        "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
        "0X5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
        "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beae",
        "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed0",
        "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beae_",
        " 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
    ] {
        assert!(
            matches!(address(invalid), Err(ReleaseError::Encoding)),
            "{invalid}"
        );
    }
}

#[test]
fn decimal_amounts_refuse_leading_zeros_signs_and_overflow() -> Result<(), ReleaseError> {
    assert_eq!(amount("0")?, U256::ZERO);
    assert_eq!(
        amount("115792089237316195423570985008687907853269984665640564039457584007913129639935")?,
        U256::MAX
    );
    for invalid in [
        "",
        "00",
        "01",
        "+1",
        "-1",
        "-0",
        " 1",
        "1 ",
        "1\n",
        "0xff",
        "1.0",
        "1_000",
        "１",
        "1e0",
        "115792089237316195423570985008687907853269984665640564039457584007913129639936",
        "1000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ] {
        assert!(
            matches!(amount(invalid), Err(ReleaseError::Encoding)),
            "{invalid:?}"
        );
    }
    Ok(())
}

#[test]
fn chain_id_text_must_be_eip155_decimal() -> Result<(), ReleaseError> {
    assert_eq!(chain_id("eip155:0")?, 0);
    assert_eq!(chain_id("eip155:8453")?, 8453);
    assert_eq!(chain_id("eip155:18446744073709551615")?, u64::MAX);
    for invalid in [
        "eip155",
        "eip155:",
        "eip155:01",
        "eip155:00",
        "eip155:+1",
        "eip155:-1",
        "EIP155:1",
        "eip155: 1",
        "eip155:0x1",
        "eip155:1:",
        "eip155:1\n",
        "1",
        "eip155:18446744073709551616",
        "eip155:11_22",
    ] {
        assert!(
            matches!(chain_id(invalid), Err(ReleaseError::Encoding)),
            "{invalid:?}"
        );
    }
    Ok(())
}

#[test]
fn round_trip_of_every_field() -> Result<(), ReleaseError> {
    for byte in u8::MIN..=u8::MAX {
        assert_eq!(address(&hex0x(&[byte; 20]))?, Address::from([byte; 20]));
        assert_eq!(bytes32(&hex0x(&[byte; 32]))?, B256::from([byte; 32]));
        assert_eq!(identifier(&hex::encode([byte; 16]))?, [byte; 16]);
        let units = U256::from_be_bytes([byte; 32]);
        assert_eq!(amount(&units.to_string())?, units);
        let chain = u64::from_be_bytes([byte; 8]);
        assert_eq!(chain_id(&format!("eip155:{chain}"))?, chain);
    }
    Ok(())
}

#[test]
fn binary_fields_refuse_ambiguous_width_case_and_prefix() {
    for invalid in [
        "ab".repeat(32),
        format!("0x{}", "AA".repeat(32)),
        hex0x(&[0; 31]),
        hex0x(&[0; 33]),
        format!("0X{}", "00".repeat(32)),
        format!("0x{}é", "00".repeat(31)),
    ] {
        assert!(
            matches!(bytes32(&invalid), Err(ReleaseError::Encoding)),
            "{invalid}"
        );
    }
    for invalid in [
        hex0x(&[0; 16]),
        "aa".repeat(15),
        "aa".repeat(17),
        "AA".repeat(16),
        "a_".repeat(16),
    ] {
        assert!(
            matches!(identifier(&invalid), Err(ReleaseError::Encoding)),
            "{invalid}"
        );
    }
}
