#pragma once

#include "chio/kernel.hpp"
#include "json_field.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace chio::kernel::detail {

inline constexpr std::size_t kMaxJsonBytes = 1024 * 1024;

inline bool valid_input(std::string_view input) {
  return input.size() <= kMaxJsonBytes && input.find('\0') == std::string_view::npos &&
         valid_utf8(input);
}

inline bool lowercase_hash(std::string_view text) {
  return text.size() == 64 && std::all_of(text.begin(), text.end(), [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
  });
}

// Pin the scope table at construction. Never derive an issuer or a root by
// inspecting the token presented for evaluation.
inline std::optional<std::string> encode_scope_roots(const KernelOptions& options) {
  if (options.capability_trust_roots.empty()) return std::nullopt;
  std::string roots = "{";
  for (const auto& [issuer, digest] : options.capability_trust_roots) {
    if (!lowercase_hash(issuer) || !lowercase_hash(digest)) return std::nullopt;
    if (roots.size() > 1) roots += ',';
    roots += "\"" + issuer + "\":\"" + digest + "\"";
    if (roots.size() >= kMaxJsonBytes) return std::nullopt;
  }
  roots += '}';
  return roots;
}

inline std::optional<std::string> build_kernel_request_json(
    const std::string& roots, const EvaluateRequest& request) {
  if (!valid_input(request.capability_json) || !valid_input(request.request_json) ||
      !valid_input(request.subject_key) || !valid_input(request.caller_proof) ||
      !is_json_object(request.capability_json) || !is_json_object(request.request_json)) {
    return std::nullopt;
  }
  std::string envelope = "{\"capability\":" + request.capability_json;
  envelope += ",\"request\":" + request.request_json;
  envelope += ",\"capability_trust_roots\":" + roots;
  if (!request.subject_key.empty()) {
    envelope += ",\"subject_key\":\"" + escape_json(request.subject_key) + "\"";
  }
  if (!request.caller_proof.empty()) {
    envelope += ",\"caller_proof\":\"" + escape_json(request.caller_proof) + "\"";
  }
  envelope += '}';
  if (envelope.size() > kMaxJsonBytes) return std::nullopt;
  return envelope;
}

}  // namespace chio::kernel::detail
