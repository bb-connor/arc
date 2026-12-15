//! Trust-boundary fuzz target for the TEE quote parsers in `chio-attest-verify`.
//!
//! The first input byte selects the TDX, SEV-SNP or Nitro backend; the rest
//! is the quote. Every backend is fail-closed, so the only outcomes of
//! interest are `Err(_)` or a panic, which libFuzzer reports as a crash.

#![no_main]

use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use chio_attest_verify::nitro::{NitroCollateral, NitroVerifier};
use chio_attest_verify::sev_snp::{SevSnpCollateral, SevSnpVerifier};
use chio_attest_verify::tdx::{TdxCollateral, TdxDcapVerifier};
use chio_attest_verify::{QuoteTcbStatus, QuoteVerificationContext, QuoteVerifier};
use chio_core_types::crypto::KeyId;
use libfuzzer_sys::fuzz_target;

const KERNEL_KEY: [u8; 32] = [9; 32];
const RECEIPT_ROOT: [u8; 32] = [8; 32];
const NITRO_ROOT_PEM: &[u8] =
    include_bytes!("../../crates/trust/chio-attest-verify/fixtures/nitro/aws-nitro-root.pem");

struct Backends {
    tdx: TdxDcapVerifier,
    sev_snp: SevSnpVerifier,
    nitro: NitroVerifier,
}

static BACKENDS: OnceLock<Backends> = OnceLock::new();

// A fixed clock and fixed collateral keep corpus inputs stable across runs.
fn backends() -> &'static Backends {
    BACKENDS.get_or_init(|| {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let not_before = now - Duration::from_secs(60);
        let not_after = now + Duration::from_secs(60);
        let intel_root = b"intel-root-ca-fixture".to_vec();
        let amd_root = b"amd-kds-root-fixture".to_vec();
        let nitro_root = NITRO_ROOT_PEM.to_vec();
        Backends {
            tdx: TdxDcapVerifier::with_verification_time(
                TdxCollateral::new(
                    intel_root.clone(),
                    vec![b"pck-leaf-fixture".to_vec(), intel_root.clone()],
                    vec![b"tcb-info-signing-fixture".to_vec(), intel_root],
                    7,
                    QuoteTcbStatus::UpToDate,
                    not_before,
                    not_after,
                ),
                7,
                now,
            ),
            sev_snp: SevSnpVerifier::with_verification_time(
                SevSnpCollateral::new(
                    amd_root.clone(),
                    vec![b"vcek-leaf-fixture".to_vec(), amd_root.clone()],
                    vec![b"vlek-leaf-fixture".to_vec(), amd_root],
                    7,
                    QuoteTcbStatus::UpToDate,
                    not_before,
                    not_after,
                ),
                7,
                [0x4C; 48],
                now,
            ),
            nitro: NitroVerifier::with_verification_time(
                NitroCollateral::new(
                    nitro_root.clone(),
                    vec![
                        b"nitro-leaf-fixture".to_vec(),
                        b"aws-nitro-intermediate-fixture".to_vec(),
                        nitro_root,
                    ],
                    QuoteTcbStatus::UpToDate,
                    not_before,
                    not_after,
                ),
                [0x77; 48],
                now,
            ),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((selector, quote)) = data.split_first() else {
        return;
    };
    let kernel = KeyId::from_bytes(KERNEL_KEY);
    let context = QuoteVerificationContext::new(&kernel, &RECEIPT_ROOT);
    let backends = backends();
    let _ = match selector % 3 {
        0 => backends.tdx.verify_quote(quote, &context),
        1 => backends.sev_snp.verify_quote(quote, &context),
        _ => backends.nitro.verify_quote(quote, &context),
    };
});
