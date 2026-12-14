#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "chio/result.hpp"

namespace chio::invariants {

std::uint32_t ffi_abi_version();
Result<std::string> ffi_build_info();

Result<std::string> canonicalize_json(std::string_view input_json);
Result<std::string> sha256_hex_utf8(std::string_view input_utf8);
Result<std::string> sha256_hex_bytes(const std::vector<std::uint8_t>& input);

// Supply pins from independent operation policy, never from the artifact.
struct TrustInputs {
  std::string keys_json;
  std::string pins_json;
};

Result<bool> verify_json(const std::string& schema_id, const std::string& input_json,
                         const std::string& role, const std::string& signer,
                         const TrustInputs& trust, const std::string& signature);
Result<std::string> verify_capability_json(const std::string& input_json,
                                           const TrustInputs& trust,
                                           std::uint64_t now, std::uint32_t max_depth);
Result<std::string> verify_receipt_json(const std::string& input_json,
                                       const TrustInputs& trust);
Result<std::string> verify_signed_manifest_json(const std::string& input_json,
                                               const std::string& server_id,
                                               const TrustInputs& trust);

}  // namespace chio::invariants
