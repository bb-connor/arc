#include "chio/invariants.hpp"

#include <utility>

#include "chio/chio_ffi.h"

namespace chio::invariants {
namespace {

static_assert(CHIO_FFI_ABI_VERSION == 2);
static_assert(static_cast<int>(ErrorCode::None) == 0 && CHIO_FFI_ERROR_NONE == 0);
static_assert(static_cast<int>(ErrorCode::InvalidPublicKey) == 1 && CHIO_FFI_ERROR_INVALID_PUBLIC_KEY == 1);
static_assert(static_cast<int>(ErrorCode::InvalidHex) == 2 && CHIO_FFI_ERROR_INVALID_HEX == 2);
static_assert(static_cast<int>(ErrorCode::InvalidSignature) == 3 && CHIO_FFI_ERROR_INVALID_SIGNATURE == 3);
static_assert(static_cast<int>(ErrorCode::Json) == 4 && CHIO_FFI_ERROR_JSON == 4);
static_assert(static_cast<int>(ErrorCode::CanonicalJson) == 5 && CHIO_FFI_ERROR_CANONICAL_JSON == 5);
static_assert(static_cast<int>(ErrorCode::CapabilityExpired) == 6 && CHIO_FFI_ERROR_CAPABILITY_EXPIRED == 6);
static_assert(static_cast<int>(ErrorCode::CapabilityNotYetValid) == 7 && CHIO_FFI_ERROR_CAPABILITY_NOT_YET_VALID == 7);
static_assert(static_cast<int>(ErrorCode::CapabilityRevoked) == 8 && CHIO_FFI_ERROR_CAPABILITY_REVOKED == 8);
static_assert(static_cast<int>(ErrorCode::DelegationChainBroken) == 9 && CHIO_FFI_ERROR_DELEGATION_CHAIN_BROKEN == 9);
static_assert(static_cast<int>(ErrorCode::AttenuationViolation) == 10 && CHIO_FFI_ERROR_ATTENUATION_VIOLATION == 10);
static_assert(static_cast<int>(ErrorCode::ScopeMismatch) == 11 && CHIO_FFI_ERROR_SCOPE_MISMATCH == 11);
static_assert(static_cast<int>(ErrorCode::SignatureVerificationFailed) == 12 && CHIO_FFI_ERROR_SIGNATURE_VERIFICATION_FAILED == 12);
static_assert(static_cast<int>(ErrorCode::DelegationDepthExceeded) == 13 && CHIO_FFI_ERROR_DELEGATION_DEPTH_EXCEEDED == 13);
static_assert(static_cast<int>(ErrorCode::InvalidHashLength) == 14 && CHIO_FFI_ERROR_INVALID_HASH_LENGTH == 14);
static_assert(static_cast<int>(ErrorCode::MerkleProofFailed) == 15 && CHIO_FFI_ERROR_MERKLE_PROOF_FAILED == 15);
static_assert(static_cast<int>(ErrorCode::EmptyTree) == 16 && CHIO_FFI_ERROR_EMPTY_TREE == 16);
static_assert(static_cast<int>(ErrorCode::InvalidProofIndex) == 17 && CHIO_FFI_ERROR_INVALID_PROOF_INDEX == 17);
static_assert(static_cast<int>(ErrorCode::EmptyManifest) == 18 && CHIO_FFI_ERROR_EMPTY_MANIFEST == 18);
static_assert(static_cast<int>(ErrorCode::DuplicateToolName) == 19 && CHIO_FFI_ERROR_DUPLICATE_TOOL_NAME == 19);
static_assert(static_cast<int>(ErrorCode::UnsupportedSchema) == 20 && CHIO_FFI_ERROR_UNSUPPORTED_SCHEMA == 20);
static_assert(static_cast<int>(ErrorCode::ManifestVerificationFailed) == 21 && CHIO_FFI_ERROR_MANIFEST_VERIFICATION_FAILED == 21);
static_assert(static_cast<int>(ErrorCode::DuplicateServerTool) == 22 && CHIO_FFI_ERROR_DUPLICATE_SERVER_TOOL == 22);
static_assert(static_cast<int>(ErrorCode::InvalidToolName) == 23 && CHIO_FFI_ERROR_INVALID_TOOL_NAME == 23);
static_assert(static_cast<int>(ErrorCode::InvalidInputSchema) == 24 && CHIO_FFI_ERROR_INVALID_INPUT_SCHEMA == 24);
static_assert(static_cast<int>(ErrorCode::InvalidOutputSchema) == 25 && CHIO_FFI_ERROR_INVALID_OUTPUT_SCHEMA == 25);
static_assert(static_cast<int>(ErrorCode::InvalidManifestField) == 26 && CHIO_FFI_ERROR_INVALID_MANIFEST_FIELD == 26);
static_assert(static_cast<int>(ErrorCode::InvalidRequiredPermission) == 27 && CHIO_FFI_ERROR_INVALID_REQUIRED_PERMISSION == 27);
static_assert(static_cast<int>(ErrorCode::DuplicateRequiredPermission) == 28 && CHIO_FFI_ERROR_DUPLICATE_REQUIRED_PERMISSION == 28);
static_assert(static_cast<int>(ErrorCode::UntrustedInput) == 29 && CHIO_FFI_ERROR_UNTRUSTED_INPUT == 29);
static_assert(static_cast<int>(ErrorCode::UnregisteredSchemaId) == 30 && CHIO_FFI_ERROR_UNREGISTERED_SCHEMA_ID == 30);
static_assert(static_cast<int>(ErrorCode::SignatureRejected) == 32 && CHIO_FFI_ERROR_SIGNATURE_REJECTED == 32);
static_assert(static_cast<int>(ErrorCode::SignerKeyMismatch) == 33 && CHIO_FFI_ERROR_SIGNER_KEY_MISMATCH == 33);
static_assert(static_cast<int>(ErrorCode::RoleRefusedSchema) == 34 && CHIO_FFI_ERROR_ROLE_REFUSED_SCHEMA == 34);
static_assert(static_cast<int>(ErrorCode::NotOwnCustodySchema) == 35 && CHIO_FFI_ERROR_NOT_OWN_CUSTODY_SCHEMA == 35);
static_assert(static_cast<int>(ErrorCode::SigningFailed) == 36 && CHIO_FFI_ERROR_SIGNING_FAILED == 36);
static_assert(static_cast<int>(ErrorCode::EntropyUnavailable) == 37 && CHIO_FFI_ERROR_ENTROPY_UNAVAILABLE == 37);
static_assert(static_cast<int>(ErrorCode::InvalidKeyId) == 38 && CHIO_FFI_ERROR_INVALID_KEY_ID == 38);
static_assert(static_cast<int>(ErrorCode::ExemptFormatRejected) == 39 && CHIO_FFI_ERROR_EXEMPT_FORMAT_REJECTED == 39);
static_assert(static_cast<int>(ErrorCode::ThresholdApprovalRefused) == 40 && CHIO_FFI_ERROR_THRESHOLD_APPROVAL_REFUSED == 40);
static_assert(static_cast<int>(ErrorCode::UnresolvedSigner) == 41 && CHIO_FFI_ERROR_UNRESOLVED_SIGNER == 41);
static_assert(static_cast<int>(ErrorCode::ReceiptParameterHashMismatch) == 44 && CHIO_FFI_ERROR_RECEIPT_PARAMETER_HASH_MISMATCH == 44);
static_assert(static_cast<int>(ErrorCode::Internal) == 255 && CHIO_FFI_ERROR_INTERNAL == 255);

class FfiBuffer {
 public:
  explicit FfiBuffer(ChioFfiBuffer buffer) : buffer_(buffer) {}
  ~FfiBuffer() { chio_buffer_free(buffer_); }

  FfiBuffer(const FfiBuffer&) = delete;
  FfiBuffer& operator=(const FfiBuffer&) = delete;

  FfiBuffer(FfiBuffer&& other) noexcept : buffer_(other.buffer_) {
    other.buffer_ = ChioFfiBuffer{nullptr, 0};
  }
  FfiBuffer& operator=(FfiBuffer&& other) noexcept {
    if (this == &other) {
      return *this;
    }
    chio_buffer_free(buffer_);
    buffer_ = other.buffer_;
    other.buffer_ = ChioFfiBuffer{nullptr, 0};
    return *this;
  }

  std::string to_string() const {
    if (buffer_.ptr == nullptr || buffer_.len == 0) {
      return {};
    }
    return std::string(reinterpret_cast<const char*>(buffer_.ptr), buffer_.len);
  }

 private:
  ChioFfiBuffer buffer_{nullptr, 0};
};

Result<std::string> from_ffi(ChioFfiResult result, std::string operation) {
  FfiBuffer buffer(result.data);
  std::string payload;
  payload = buffer.to_string();
  if (result.status == CHIO_FFI_STATUS_OK) {
    return Result<std::string>::success(std::move(payload));
  }
  return Result<std::string>::failure(
      Error{static_cast<ErrorCode>(result.error_code),
            std::move(payload),
            std::move(operation),
            {},
            {},
            result.status,
            result.error_code,
            false});
}

Result<bool> bool_from_ffi(ChioFfiResult result, std::string operation) {
  auto text = from_ffi(result, std::move(operation));
  if (!text) {
    return Result<bool>::failure(text.error());
  }
  return Result<bool>::success(text.value() == "true");
}

std::string owned(std::string_view input) {
  return std::string(input.data(), input.size());
}

// Reject embedded terminators through the ABI's null argument path.
const char* checked(const std::string& text) {
  return text.find('\0') == std::string::npos ? text.c_str() : nullptr;
}

}  // namespace

std::uint32_t ffi_abi_version() {
  return chio_ffi_abi_version();
}

Result<std::string> ffi_build_info() {
  return from_ffi(chio_ffi_build_info(), "invariants::ffi_build_info");
}

Result<std::string> canonicalize_json(std::string_view input_json) {
  auto input = owned(input_json);
  return from_ffi(chio_canonicalize_json(checked(input)),
                  "invariants::canonicalize_json");
}

Result<std::string> sha256_hex_utf8(std::string_view input_utf8) {
  auto input = owned(input_utf8);
  return from_ffi(chio_sha256_hex_utf8(checked(input)),
                  "invariants::sha256_hex_utf8");
}

Result<std::string> sha256_hex_bytes(const std::vector<std::uint8_t>& input) {
  return from_ffi(chio_sha256_hex_bytes(input.data(), input.size()),
                  "invariants::sha256_hex_bytes");
}

Result<bool> verify_json(const std::string& schema_id, const std::string& input_json,
                         const std::string& role, const std::string& signer,
                         const TrustInputs& trust, const std::string& signature) {
  return bool_from_ffi(
      chio_verify_json(checked(schema_id), checked(input_json), checked(role),
                       checked(signer), checked(trust.keys_json),
                       checked(trust.pins_json), checked(signature)),
      "invariants::verify_json");
}

Result<std::string> verify_capability_json(const std::string& input_json,
                                           const TrustInputs& trust,
                                           std::uint64_t now, std::uint32_t max_depth) {
  return from_ffi(chio_verify_capability_json(checked(input_json), checked(trust.keys_json),
                                               checked(trust.pins_json), now, max_depth),
                  "invariants::verify_capability_json");
}

Result<std::string> verify_receipt_json(const std::string& input_json,
                                       const TrustInputs& trust) {
  return from_ffi(chio_verify_receipt_json(checked(input_json), checked(trust.keys_json),
                                           checked(trust.pins_json)),
                  "invariants::verify_receipt_json");
}

Result<std::string> verify_signed_manifest_json(const std::string& input_json,
                                               const std::string& server_id,
                                               const TrustInputs& trust) {
  return from_ffi(chio_verify_signed_manifest_json(checked(input_json), checked(server_id),
                                                   checked(trust.keys_json), checked(trust.pins_json)),
                  "invariants::verify_signed_manifest_json");
}

}  // namespace chio::invariants
