//! C ABI for deterministic Chio SDK invariant helpers.
//!
//! The ABI intentionally stays narrow: UTF-8 strings and byte buffers in,
//! UTF-8 buffers out, explicit Rust-side deallocation, and no async/session
//! state crossing the boundary.

use std::ffi::CStr;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use chio_binding_helpers::{self as helpers, Error, ErrorCode};
use chio_core::crypto::{AuthorityRole, KeyId, PublicKey};

pub const CHIO_FFI_ABI_VERSION: u32 = 2;
pub const CHIO_FFI_NO_MAX_DELEGATION_DEPTH: u32 = u32::MAX;
// The exact length of an ML-DSA-87 seed buffer. A literal for cbindgen; it
// must equal the core seed length.
pub const CHIO_FFI_SEED_LEN: usize = 32;
const _: () = assert!(CHIO_FFI_SEED_LEN == chio_core::crypto::SEED_LEN);

pub const CHIO_FFI_STATUS_OK: i32 = 0;
pub const CHIO_FFI_STATUS_ERROR: i32 = 1;
pub const CHIO_FFI_STATUS_PANIC: i32 = 2;
pub const CHIO_FFI_STATUS_NULL_ARGUMENT: i32 = 3;

pub const CHIO_FFI_ERROR_NONE: i32 = 0;
pub const CHIO_FFI_ERROR_INVALID_PUBLIC_KEY: i32 = 1;
pub const CHIO_FFI_ERROR_INVALID_HEX: i32 = 2;
pub const CHIO_FFI_ERROR_INVALID_SIGNATURE: i32 = 3;
pub const CHIO_FFI_ERROR_JSON: i32 = 4;
pub const CHIO_FFI_ERROR_CANONICAL_JSON: i32 = 5;
pub const CHIO_FFI_ERROR_CAPABILITY_EXPIRED: i32 = 6;
pub const CHIO_FFI_ERROR_CAPABILITY_NOT_YET_VALID: i32 = 7;
pub const CHIO_FFI_ERROR_CAPABILITY_REVOKED: i32 = 8;
pub const CHIO_FFI_ERROR_DELEGATION_CHAIN_BROKEN: i32 = 9;
pub const CHIO_FFI_ERROR_ATTENUATION_VIOLATION: i32 = 10;
pub const CHIO_FFI_ERROR_SCOPE_MISMATCH: i32 = 11;
pub const CHIO_FFI_ERROR_SIGNATURE_VERIFICATION_FAILED: i32 = 12;
pub const CHIO_FFI_ERROR_DELEGATION_DEPTH_EXCEEDED: i32 = 13;
pub const CHIO_FFI_ERROR_INVALID_HASH_LENGTH: i32 = 14;
pub const CHIO_FFI_ERROR_MERKLE_PROOF_FAILED: i32 = 15;
pub const CHIO_FFI_ERROR_EMPTY_TREE: i32 = 16;
pub const CHIO_FFI_ERROR_INVALID_PROOF_INDEX: i32 = 17;
pub const CHIO_FFI_ERROR_EMPTY_MANIFEST: i32 = 18;
pub const CHIO_FFI_ERROR_DUPLICATE_TOOL_NAME: i32 = 19;
pub const CHIO_FFI_ERROR_UNSUPPORTED_SCHEMA: i32 = 20;
pub const CHIO_FFI_ERROR_MANIFEST_VERIFICATION_FAILED: i32 = 21;
pub const CHIO_FFI_ERROR_DUPLICATE_SERVER_TOOL: i32 = 22;
pub const CHIO_FFI_ERROR_INVALID_TOOL_NAME: i32 = 23;
pub const CHIO_FFI_ERROR_INVALID_INPUT_SCHEMA: i32 = 24;
pub const CHIO_FFI_ERROR_INVALID_OUTPUT_SCHEMA: i32 = 25;
pub const CHIO_FFI_ERROR_INVALID_MANIFEST_FIELD: i32 = 26;
pub const CHIO_FFI_ERROR_INVALID_REQUIRED_PERMISSION: i32 = 27;
pub const CHIO_FFI_ERROR_DUPLICATE_REQUIRED_PERMISSION: i32 = 28;
pub const CHIO_FFI_ERROR_UNTRUSTED_INPUT: i32 = 29;
pub const CHIO_FFI_ERROR_UNREGISTERED_SCHEMA_ID: i32 = 30;
pub const CHIO_FFI_ERROR_SIGNATURE_REJECTED: i32 = 32;
pub const CHIO_FFI_ERROR_SIGNER_KEY_MISMATCH: i32 = 33;
pub const CHIO_FFI_ERROR_ROLE_REFUSED_SCHEMA: i32 = 34;
pub const CHIO_FFI_ERROR_NOT_OWN_CUSTODY_SCHEMA: i32 = 35;
pub const CHIO_FFI_ERROR_SIGNING_FAILED: i32 = 36;
pub const CHIO_FFI_ERROR_ENTROPY_UNAVAILABLE: i32 = 37;
pub const CHIO_FFI_ERROR_INVALID_KEY_ID: i32 = 38;
pub const CHIO_FFI_ERROR_EXEMPT_FORMAT_REJECTED: i32 = 39;
pub const CHIO_FFI_ERROR_THRESHOLD_APPROVAL_REFUSED: i32 = 40;
pub const CHIO_FFI_ERROR_UNRESOLVED_SIGNER: i32 = 41;
// A seed input is not exactly CHIO_FFI_SEED_LEN bytes, or an output seed
// buffer is longer than that.
pub const CHIO_FFI_ERROR_INVALID_SEED: i32 = 42;
// An output seed buffer is shorter than CHIO_FFI_SEED_LEN.
pub const CHIO_FFI_ERROR_BUFFER_TOO_SMALL: i32 = 43;
pub const CHIO_FFI_ERROR_RECEIPT_PARAMETER_HASH_MISMATCH: i32 = 44;
pub const CHIO_FFI_ERROR_INTERNAL: i32 = 255;

#[repr(C)]
pub struct ChioFfiBuffer {
    pub ptr: *mut u8,
    pub len: usize,
}

#[repr(C)]
pub struct ChioFfiResult {
    pub status: i32,
    pub error_code: i32,
    pub data: ChioFfiBuffer,
}

impl ChioFfiBuffer {
    fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
        }
    }

    fn from_bytes(bytes: Vec<u8>) -> Self {
        if bytes.is_empty() {
            return Self::empty();
        }
        let boxed = bytes.into_boxed_slice();
        let len = boxed.len();
        let ptr = Box::into_raw(boxed).cast::<u8>();
        Self { ptr, len }
    }

    fn from_string(value: String) -> Self {
        Self::from_bytes(value.into_bytes())
    }
}

#[no_mangle]
pub extern "C" fn chio_buffer_free(buffer: ChioFfiBuffer) {
    if buffer.ptr.is_null() || buffer.len == 0 {
        return;
    }
    // SAFETY: callers return a live buffer from this crate exactly once. Its
    // pointer and length reconstruct the slice transferred by `Box::into_raw`.
    unsafe {
        drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
            buffer.ptr, buffer.len,
        )));
    }
}

fn ok_string(value: String) -> ChioFfiResult {
    ChioFfiResult {
        status: CHIO_FFI_STATUS_OK,
        error_code: CHIO_FFI_ERROR_NONE,
        data: ChioFfiBuffer::from_string(value),
    }
}

fn err_string(status: i32, error_code: i32, message: String) -> ChioFfiResult {
    ChioFfiResult {
        status,
        error_code,
        data: ChioFfiBuffer::from_string(message),
    }
}

fn helper_error_code(error: &Error) -> i32 {
    ffi_error_code_from_helper_code(error.code())
}

fn ffi_error_code_from_helper_code(code: ErrorCode) -> i32 {
    match code {
        ErrorCode::UntrustedInput => CHIO_FFI_ERROR_UNTRUSTED_INPUT,
        ErrorCode::InvalidPublicKey => CHIO_FFI_ERROR_INVALID_PUBLIC_KEY,
        ErrorCode::InvalidHex => CHIO_FFI_ERROR_INVALID_HEX,
        ErrorCode::InvalidSignature => CHIO_FFI_ERROR_INVALID_SIGNATURE,
        ErrorCode::Json => CHIO_FFI_ERROR_JSON,
        ErrorCode::CanonicalJson => CHIO_FFI_ERROR_CANONICAL_JSON,
        ErrorCode::CapabilityExpired => CHIO_FFI_ERROR_CAPABILITY_EXPIRED,
        ErrorCode::CapabilityNotYetValid => CHIO_FFI_ERROR_CAPABILITY_NOT_YET_VALID,
        ErrorCode::CapabilityRevoked => CHIO_FFI_ERROR_CAPABILITY_REVOKED,
        ErrorCode::DelegationChainBroken => CHIO_FFI_ERROR_DELEGATION_CHAIN_BROKEN,
        ErrorCode::AttenuationViolation => CHIO_FFI_ERROR_ATTENUATION_VIOLATION,
        ErrorCode::ScopeMismatch => CHIO_FFI_ERROR_SCOPE_MISMATCH,
        ErrorCode::SignatureVerificationFailed => CHIO_FFI_ERROR_SIGNATURE_VERIFICATION_FAILED,
        ErrorCode::DelegationDepthExceeded => CHIO_FFI_ERROR_DELEGATION_DEPTH_EXCEEDED,
        ErrorCode::InvalidHashLength => CHIO_FFI_ERROR_INVALID_HASH_LENGTH,
        ErrorCode::MerkleProofFailed => CHIO_FFI_ERROR_MERKLE_PROOF_FAILED,
        ErrorCode::EmptyTree => CHIO_FFI_ERROR_EMPTY_TREE,
        ErrorCode::InvalidProofIndex => CHIO_FFI_ERROR_INVALID_PROOF_INDEX,
        ErrorCode::UnregisteredSchemaId => CHIO_FFI_ERROR_UNREGISTERED_SCHEMA_ID,
        ErrorCode::SignatureRejected => CHIO_FFI_ERROR_SIGNATURE_REJECTED,
        ErrorCode::SignerKeyMismatch => CHIO_FFI_ERROR_SIGNER_KEY_MISMATCH,
        ErrorCode::RoleRefusedSchema => CHIO_FFI_ERROR_ROLE_REFUSED_SCHEMA,
        ErrorCode::NotOwnCustodySchema => CHIO_FFI_ERROR_NOT_OWN_CUSTODY_SCHEMA,
        ErrorCode::SigningFailed | ErrorCode::Transport | ErrorCode::ServiceRefused => {
            CHIO_FFI_ERROR_SIGNING_FAILED
        }
        ErrorCode::EntropyUnavailable => CHIO_FFI_ERROR_ENTROPY_UNAVAILABLE,
        ErrorCode::InvalidKeyId => CHIO_FFI_ERROR_INVALID_KEY_ID,
        ErrorCode::ExemptFormatRejected => CHIO_FFI_ERROR_EXEMPT_FORMAT_REJECTED,
        ErrorCode::ThresholdApprovalRefused => CHIO_FFI_ERROR_THRESHOLD_APPROVAL_REFUSED,
        ErrorCode::UnresolvedSigner => CHIO_FFI_ERROR_UNRESOLVED_SIGNER,
        ErrorCode::ReceiptParameterHashMismatch => CHIO_FFI_ERROR_RECEIPT_PARAMETER_HASH_MISMATCH,
        ErrorCode::EmptyManifest => CHIO_FFI_ERROR_EMPTY_MANIFEST,
        ErrorCode::DuplicateToolName => CHIO_FFI_ERROR_DUPLICATE_TOOL_NAME,
        ErrorCode::InvalidToolName => CHIO_FFI_ERROR_INVALID_TOOL_NAME,
        ErrorCode::InvalidInputSchema => CHIO_FFI_ERROR_INVALID_INPUT_SCHEMA,
        ErrorCode::InvalidOutputSchema => CHIO_FFI_ERROR_INVALID_OUTPUT_SCHEMA,
        ErrorCode::DuplicateServerTool => CHIO_FFI_ERROR_DUPLICATE_SERVER_TOOL,
        ErrorCode::InvalidManifestField => CHIO_FFI_ERROR_INVALID_MANIFEST_FIELD,
        ErrorCode::InvalidRequiredPermission => CHIO_FFI_ERROR_INVALID_REQUIRED_PERMISSION,
        ErrorCode::DuplicateRequiredPermission => CHIO_FFI_ERROR_DUPLICATE_REQUIRED_PERMISSION,
        ErrorCode::UnsupportedSchema => CHIO_FFI_ERROR_UNSUPPORTED_SCHEMA,
        ErrorCode::ManifestVerificationFailed => CHIO_FFI_ERROR_MANIFEST_VERIFICATION_FAILED,
    }
}

fn run_ffi<F>(f: F) -> ChioFfiResult
where
    F: FnOnce() -> Result<String, Error>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(value)) => ok_string(value),
        Ok(Err(error)) => err_string(
            CHIO_FFI_STATUS_ERROR,
            helper_error_code(&error),
            error.to_string(),
        ),
        Err(_) => err_string(
            CHIO_FFI_STATUS_PANIC,
            CHIO_FFI_ERROR_INTERNAL,
            "panic while executing Chio FFI helper".to_string(),
        ),
    }
}

fn read_c_str(ptr: *const c_char, name: &str) -> Result<&str, ChioFfiResult> {
    if ptr.is_null() {
        return Err(err_string(
            CHIO_FFI_STATUS_NULL_ARGUMENT,
            CHIO_FFI_ERROR_INTERNAL,
            format!("{name} must not be null"),
        ));
    }
    // SAFETY: caller promises a valid NUL-terminated C string.
    let raw = unsafe { CStr::from_ptr(ptr) };
    raw.to_str().map_err(|error| {
        err_string(
            CHIO_FFI_STATUS_ERROR,
            CHIO_FFI_ERROR_INTERNAL,
            format!("{name} must be valid UTF-8: {error}"),
        )
    })
}

fn read_bytes(ptr: *const u8, len: usize, name: &str) -> Result<Vec<u8>, ChioFfiResult> {
    if ptr.is_null() && len != 0 {
        return Err(err_string(
            CHIO_FFI_STATUS_NULL_ARGUMENT,
            CHIO_FFI_ERROR_INTERNAL,
            format!("{name} pointer must not be null when length is non-zero"),
        ));
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: caller promises `ptr` references `len` readable bytes.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec())
}

fn json<T: serde::Serialize>(value: &T) -> Result<String, Error> {
    serde_json::to_string(value).map_err(Into::into)
}

#[no_mangle]
pub extern "C" fn chio_ffi_abi_version() -> u32 {
    CHIO_FFI_ABI_VERSION
}

#[no_mangle]
pub extern "C" fn chio_ffi_build_info() -> ChioFfiResult {
    #[derive(serde::Serialize)]
    struct BuildInfo<'a> {
        crate_name: &'a str,
        crate_version: &'a str,
        abi_version: u32,
        target: String,
        features: Vec<&'a str>,
    }

    let info = BuildInfo {
        crate_name: env!("CARGO_PKG_NAME"),
        crate_version: env!("CARGO_PKG_VERSION"),
        abi_version: CHIO_FFI_ABI_VERSION,
        target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        features: Vec::new(),
    };
    run_ffi(|| json(&info))
}

#[no_mangle]
pub extern "C" fn chio_canonicalize_json(input_json: *const c_char) -> ChioFfiResult {
    let input = match read_c_str(input_json, "input_json") {
        Ok(value) => value,
        Err(result) => return result,
    };
    run_ffi(|| chio_binding_helpers::canonicalize_json_str(input))
}

#[no_mangle]
pub extern "C" fn chio_sha256_hex_utf8(input_utf8: *const c_char) -> ChioFfiResult {
    let input = match read_c_str(input_utf8, "input_utf8") {
        Ok(value) => value,
        Err(result) => return result,
    };
    ok_string(chio_binding_helpers::sha256_hex_utf8(input))
}

#[no_mangle]
pub extern "C" fn chio_sha256_hex_bytes(input: *const u8, input_len: usize) -> ChioFfiResult {
    let bytes = match read_bytes(input, input_len, "input") {
        Ok(value) => value,
        Err(result) => return result,
    };
    ok_string(chio_binding_helpers::sha256_hex_bytes(&bytes))
}

struct TrustInputs {
    keys: Vec<(KeyId, PublicKey)>,
    pins: Vec<(AuthorityRole, KeyId)>,
}

fn parse_role(role: &str) -> Result<AuthorityRole, Error> {
    use serde::Deserialize;
    AuthorityRole::deserialize(serde::de::value::StrDeserializer::<serde_json::Error>::new(
        role,
    ))
    .map_err(|_| chio_core::Error::InvalidKeyId("invalid pin role".into()).into())
}

fn pairs(input: &str) -> Result<Vec<(String, String)>, Error> {
    if input.len() > 1024 * 1024 {
        return Err(chio_core::Error::InvalidKeyId("trust input too large".into()).into());
    }
    Ok(serde_json::from_str(input)?)
}

impl TrustInputs {
    fn parse(keys_json: &str, pins_json: &str) -> Result<Self, Error> {
        let mut keys = Vec::new();
        for (id, key) in pairs(keys_json)? {
            keys.push((KeyId::from_hex(&id)?, PublicKey::from_text(&key)?));
        }
        let mut pins = Vec::new();
        for (role, id) in pairs(pins_json)? {
            pins.push((parse_role(&role)?, KeyId::from_hex(&id)?));
        }
        Ok(Self { keys, pins })
    }
}

macro_rules! read_strings {
    ($($arg:ident),+ ) => {
        $(let $arg = match read_c_str($arg, stringify!($arg)) {
            Ok(value) => value,
            Err(result) => return result,
        };)+
    };
}

#[no_mangle]
pub extern "C" fn chio_verify_json(
    schema_id: *const c_char,
    input_json: *const c_char,
    role: *const c_char,
    signer: *const c_char,
    keys_json: *const c_char,
    pins_json: *const c_char,
    signature: *const c_char,
) -> ChioFfiResult {
    read_strings!(schema_id, input_json, role, signer, keys_json, pins_json, signature);
    run_ffi(|| {
        let role = parse_role(role)?;
        let signer = KeyId::from_hex(signer)?;
        let trust = TrustInputs::parse(keys_json, pins_json)?;
        let resolver = helpers::trusted_keys(&trust.keys, &trust.pins)?;
        #[cfg(test)]
        let resolver = tests::Observed(resolver);
        helpers::verify_json(schema_id, input_json, role, &signer, &resolver, signature)?;
        Ok("true".into())
    })
}

#[no_mangle]
pub extern "C" fn chio_verify_capability_json(
    input_json: *const c_char,
    keys_json: *const c_char,
    pins_json: *const c_char,
    now: u64,
    max_depth: u32,
) -> ChioFfiResult {
    read_strings!(input_json, keys_json, pins_json);
    run_ffi(|| {
        let trust = TrustInputs::parse(keys_json, pins_json)?;
        json(&helpers::verify_capability_json(
            input_json,
            &trust.keys,
            &trust.pins,
            now,
            max_depth,
        )?)
    })
}

#[no_mangle]
pub extern "C" fn chio_verify_receipt_json(
    input_json: *const c_char,
    keys_json: *const c_char,
    pins_json: *const c_char,
) -> ChioFfiResult {
    read_strings!(input_json, keys_json, pins_json);
    run_ffi(|| {
        let trust = TrustInputs::parse(keys_json, pins_json)?;
        json(&helpers::verify_receipt_json(
            input_json,
            &trust.keys,
            &trust.pins,
        )?)
    })
}

#[no_mangle]
pub extern "C" fn chio_verify_signed_manifest_json(
    input_json: *const c_char,
    server_id: *const c_char,
    keys_json: *const c_char,
    pins_json: *const c_char,
) -> ChioFfiResult {
    read_strings!(input_json, server_id, keys_json, pins_json);
    run_ffi(|| {
        let trust = TrustInputs::parse(keys_json, pins_json)?;
        json(&helpers::verify_signed_manifest_json(
            input_json,
            server_id,
            &trust.keys,
            &trust.pins,
        )?)
    })
}

fn ffi_error(error_code: i32, message: &str) -> ChioFfiResult {
    err_string(CHIO_FFI_STATUS_ERROR, error_code, message.to_string())
}

// Borrow exactly CHIO_FFI_SEED_LEN caller bytes as a seed without copying
// them. The seed never enters a returned buffer.
fn read_seed<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8; CHIO_FFI_SEED_LEN], ChioFfiResult> {
    if ptr.is_null() {
        return Err(err_string(
            CHIO_FFI_STATUS_NULL_ARGUMENT,
            CHIO_FFI_ERROR_INTERNAL,
            "seed must not be null".to_string(),
        ));
    }
    if len != CHIO_FFI_SEED_LEN {
        return Err(ffi_error(
            CHIO_FFI_ERROR_INVALID_SEED,
            "seed must be exactly 32 bytes",
        ));
    }
    // SAFETY: caller promises `ptr` references `len` readable bytes, and
    // `len` is CHIO_FFI_SEED_LEN.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    <&[u8; CHIO_FFI_SEED_LEN]>::try_from(bytes)
        .map_err(|_| ffi_error(CHIO_FFI_ERROR_INVALID_SEED, "seed must be exactly 32 bytes"))
}

// Fill the caller-owned seed buffer. Every refusal, including a panic,
// leaves the whole buffer zeroed, except a length above isize::MAX, which
// is not a valid slice and is refused without touching the buffer. A failed
// operating-system random source ends the process (core generate_seed).
fn write_seed(ptr: *mut u8, len: usize) -> ChioFfiResult {
    if ptr.is_null() {
        return err_string(
            CHIO_FFI_STATUS_NULL_ARGUMENT,
            CHIO_FFI_ERROR_INTERNAL,
            "seed_out must not be null".to_string(),
        );
    }
    if isize::try_from(len).is_err() {
        return ffi_error(
            CHIO_FFI_ERROR_INVALID_SEED,
            "seed_out must be exactly 32 bytes",
        );
    }
    // SAFETY: caller promises `ptr` references `len` writable bytes that
    // nothing else accesses during this call, and `len` fits in isize.
    let out = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    out.fill(0);
    if len < CHIO_FFI_SEED_LEN {
        return ffi_error(
            CHIO_FFI_ERROR_BUFFER_TOO_SMALL,
            "seed_out must hold 32 bytes",
        );
    }
    if len > CHIO_FFI_SEED_LEN {
        return ffi_error(
            CHIO_FFI_ERROR_INVALID_SEED,
            "seed_out must be exactly 32 bytes",
        );
    }
    match catch_unwind(chio_core::crypto::generate_seed) {
        Ok(seed) => {
            out.copy_from_slice(seed.as_slice());
            ok_string(String::new())
        }
        Err(_) => {
            out.fill(0);
            err_string(
                CHIO_FFI_STATUS_PANIC,
                CHIO_FFI_ERROR_INTERNAL,
                "panic while generating a seed".to_string(),
            )
        }
    }
}

#[no_mangle]
pub extern "C" fn chio_generate_seed(seed_out: *mut u8, seed_out_len: usize) -> ChioFfiResult {
    write_seed(seed_out, seed_out_len)
}

#[no_mangle]
pub extern "C" fn chio_public_key_from_seed(seed: *const u8, seed_len: usize) -> ChioFfiResult {
    let seed = match read_seed(seed, seed_len) {
        Ok(value) => value,
        Err(result) => return result,
    };
    run_ffi(|| Ok(helpers::public_key_from_seed(seed)))
}

#[no_mangle]
pub extern "C" fn chio_key_id(public_key: *const c_char) -> ChioFfiResult {
    read_strings!(public_key);
    run_ffi(|| helpers::key_id(public_key))
}

#[no_mangle]
pub extern "C" fn chio_signing_input(
    schema_id: *const c_char,
    input_json: *const c_char,
) -> ChioFfiResult {
    read_strings!(schema_id, input_json);
    match catch_unwind(AssertUnwindSafe(|| {
        helpers::signing_input(schema_id, input_json)
    })) {
        Ok(Ok(wrapper)) => ChioFfiResult {
            status: CHIO_FFI_STATUS_OK,
            error_code: CHIO_FFI_ERROR_NONE,
            data: ChioFfiBuffer::from_bytes(wrapper.to_vec()),
        },
        Ok(Err(error)) => err_string(
            CHIO_FFI_STATUS_ERROR,
            helper_error_code(&error),
            error.to_string(),
        ),
        Err(_) => err_string(
            CHIO_FFI_STATUS_PANIC,
            CHIO_FFI_ERROR_INTERNAL,
            "panic while executing Chio FFI helper".to_string(),
        ),
    }
}

#[no_mangle]
pub extern "C" fn chio_sign_json(
    schema_id: *const c_char,
    input_json: *const c_char,
    role: *const c_char,
    seed: *const u8,
    seed_len: usize,
) -> ChioFfiResult {
    read_strings!(schema_id, input_json, role);
    let seed = match read_seed(seed, seed_len) {
        Ok(value) => value,
        Err(result) => return result,
    };
    run_ffi(|| {
        let role = parse_role(role)?;
        json(&helpers::sign_json_with_seed(
            schema_id, input_json, role, seed,
        )?)
    })
}

// Strict text checks: "true" or "false" for the exact canonical forms.
fn text_check(valid: bool) -> ChioFfiResult {
    ok_string(if valid { "true" } else { "false" }.to_string())
}

#[no_mangle]
pub extern "C" fn chio_is_valid_public_key(text: *const c_char) -> ChioFfiResult {
    read_strings!(text);
    text_check(helpers::is_valid_public_key(text))
}

#[no_mangle]
pub extern "C" fn chio_is_valid_signature(text: *const c_char) -> ChioFfiResult {
    read_strings!(text);
    text_check(helpers::is_valid_signature(text))
}

#[no_mangle]
pub extern "C" fn chio_is_valid_key_id(text: *const c_char) -> ChioFfiResult {
    read_strings!(text);
    text_check(helpers::is_valid_key_id(text))
}

#[cfg(test)]
mod tests;
