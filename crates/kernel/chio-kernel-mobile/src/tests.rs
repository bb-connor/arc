#![forbid(unsafe_code)]

use super::*;
use chio_core_types::crypto::sha256_hex;
use std::mem::ManuallyDrop;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[path = "../tests/support/receipt.rs"]
mod receipt;

#[test]
fn signing_seed_is_zeroized_on_every_path() -> Result<(), Box<dyn std::error::Error>> {
    let key = Keypair::from_seed(&[0x73; 32]);
    let body = receipt::make_receipt_body_with_content_hash(&key, sha256_hex(b"{}"))?;
    let body = serde_json::to_string(&body)?;
    for relay in [false, true] {
        let sign = |body: &str, seed: Vec<u8>| {
            LAST_SEED_WIPE.set(None);
            let len = seed.len();
            let result = if relay {
                sign_receipt_relaying_trusted_body(body.into(), seed)
            } else {
                sign_receipt(body.into(), hex::encode(b"{}"), seed)
            };
            assert_eq!(LAST_SEED_WIPE.take(), Some((len, true, true)));
            result
        };
        sign(&body, key.seed_bytes().to_vec())?;
        assert!(matches!(
            sign(&body, vec![0; 32]),
            Err(ChioMobileError::WeakEntropy { .. })
        ));
        for length in [0, 31, 33] {
            assert!(matches!(
                sign(&body, vec![0x73; length]),
                Err(ChioMobileError::InvalidSeed { .. })
            ));
        }
        assert!(matches!(
            sign("{", key.seed_bytes().to_vec()),
            Err(ChioMobileError::InvalidJson { .. })
        ));
        assert!(matches!(
            sign(&body, vec![0x81; 32]),
            Err(ChioMobileError::SignerKeyMismatch { .. })
        ));
    }
    Ok(())
}

/// Call the UDL-generated exports. Each buffer crosses the ownership boundary
/// exactly once, including the error buffer on success.
fn sign_through_uniffi(
    relay: bool,
    body: &str,
    declared_len: i32,
    payload: &[u8],
) -> (uniffi::RustCallStatusCode, Vec<u8>, Vec<u8>) {
    use signing_seed::SeedWire;
    use uniffi::RustBuffer;

    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&declared_len.to_be_bytes());
    frame.extend_from_slice(payload);
    let seed = SeedWire::from_buffer(RustBuffer::from_vec(frame));
    let input = RustBuffer::from_vec(body.as_bytes().to_vec());
    let mut status = uniffi::RustCallStatus::default();
    LAST_SEED_WIPE.set(None);
    let result = if relay {
        uniffi_chio_kernel_mobile_fn_func_sign_receipt_relaying_trusted_body(
            input,
            seed,
            &mut status,
        )
    } else {
        uniffi_chio_kernel_mobile_fn_func_sign_receipt(
            input,
            RustBuffer::from_vec(hex::encode(b"{}").into_bytes()),
            seed,
            &mut status,
        )
    };
    let output = result.destroy_into_vec();
    let error = ManuallyDrop::into_inner(status.error_buf).destroy_into_vec();
    assert_eq!(LAST_SEED_WIPE.take(), Some((payload.len(), true, true)));
    (status.code, output, error)
}

#[test]
fn generated_receipt_exports_wipe_the_frame_before_return() -> Result<(), Box<dyn std::error::Error>>
{
    use chio_core_types::receipt::body::ChioReceipt;
    use uniffi::RustCallStatusCode::{Error, Success};

    let seed = [0x73; 32];
    let key = Keypair::from_seed(&seed);
    let body = receipt::make_receipt_body_with_content_hash(&key, sha256_hex(b"{}"))?;
    let json = serde_json::to_string(&body)?;
    for relay in [false, true] {
        let (status, output, error) = sign_through_uniffi(relay, &json, 32, &seed);
        assert_eq!(status, Success);
        assert!(error.is_empty());
        let receipt: ChioReceipt = serde_json::from_slice(&output)?;
        assert!(receipt.verify_signature(&key.public_key())?);
        assert_eq!(receipt.signer, key.public_key().id());

        for (input, declared, payload) in [
            (json.as_str(), 31, seed),
            (&json, 32, [0; 32]),
            (&json, 32, [0x74; 32]),
            ("{", 32, seed),
        ] {
            let (status, output, error) = sign_through_uniffi(relay, input, declared, &payload);
            assert_eq!(status, Error);
            assert!(output.is_empty());
            assert!(!error.is_empty());
            assert!(!error.windows(payload.len()).any(|w| w == payload));
        }
    }
    Ok(())
}

#[test]
fn generated_receipt_exports_wipe_the_frame_on_lift_panic() {
    for relay in [false, true] {
        signing_seed::SeedWire::panic_on_next_lift();
        let (status, output, error) = sign_through_uniffi(relay, "{}", 32, &[0x73; 32]);
        assert_eq!(status, uniffi::RustCallStatusCode::UnexpectedError);
        assert!(output.is_empty());
        assert!(!error.is_empty());
    }
}

#[test]
fn uniffi_rust_call_turns_a_panic_into_an_error_status() {
    let mut status = uniffi::RustCallStatus::default();
    let _: u32 = uniffi::rust_call(&mut status, || panic!("intentional binding panic"));
    assert_eq!(status.code, uniffi::RustCallStatusCode::UnexpectedError);
    let message = ManuallyDrop::into_inner(status.error_buf).destroy_into_vec();
    assert!(!message.is_empty());
}

#[test]
fn poisoned_kernel_refuses_every_later_call() -> Result<(), Box<dyn std::error::Error>> {
    let config = serde_json::json!({
        "capability_issuers": [Keypair::generate().public_key().to_text()],
        "proof_replay_authority": {
            "destination_store_uuid": "ac4d086f-65cd-4699-abb2-d3bc44063e50",
            "dpop_authority_id": "test-domain", "expectation_id": "test",
            "proof_ttl_secs": 300, "max_clock_skew_secs": 30
        }
    });
    let kernel = PortableKernel::from_config(
        KernelConfigJson::decode(&config.to_string())?,
        Arc::new(chio_kernel_core::FixedClock::new(1_700_000_000)),
    )?;
    let poison = catch_unwind(AssertUnwindSafe(|| {
        let _guard = kernel
            .nonces
            .lock()
            .unwrap_or_else(|_| panic!("fresh mutex"));
        panic!("intentional mutex poison");
    }));
    assert!(poison.is_err() && kernel.nonces.is_poisoned());
    assert!(matches!(
        kernel.evaluate(String::new()),
        Err(ChioMobileError::Internal { .. })
    ));
    assert!(matches!(
        kernel.verify_capability(String::new()),
        Err(ChioMobileError::Internal { .. })
    ));
    assert!(matches!(
        kernel.verify_capability_with_context(String::new()),
        Err(ChioMobileError::Internal { .. })
    ));
    Ok(())
}

#[test]
fn exported_api_has_no_clock_parameter() {
    let udl = include_str!("chio_kernel_mobile.udl");
    let object = udl
        .split("interface PortableKernel {")
        .nth(1)
        .and_then(|text| text.split("};").next())
        .unwrap_or_default();
    let signatures: Vec<_> = object
        .lines()
        .map(str::trim)
        .filter(|line| line.contains('('))
        .collect();
    assert_eq!(
        signatures,
        [
            "constructor(string config_json);",
            "string evaluate(string request_json);",
            "CapabilityVerificationRecord verify_capability(string token_json);",
            "CapabilityVerificationRecord verify_capability_with_context(string request_json);",
        ]
    );
    for parameter in ["clock", "now_secs", "unix_secs"] {
        assert!(!udl.contains(parameter));
    }
}
