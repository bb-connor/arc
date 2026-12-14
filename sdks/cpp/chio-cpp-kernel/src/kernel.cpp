#include "chio/kernel.hpp"

#include <atomic>
#include <sstream>
#include <utility>

#include "json_field.hpp"
#include "kernel_request_json.hpp"

#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
#include "chio/chio_kernel_ffi.h"
#endif

namespace chio::kernel {
namespace {

#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
static_assert(CHIO_CPP_KERNEL_FFI_ABI_VERSION == 2, "requires the kernel ABI 2 header");

// These numbers belong only to the kernel ABI. Code 4 is retired.
const char* code_name(std::int32_t code) {
  switch (code) {
    case CHIO_KERNEL_FFI_ERROR_INVALID_JSON:
      return "invalid_json";
    case CHIO_KERNEL_FFI_ERROR_INVALID_HEX:
      return "invalid_hex";
    case CHIO_KERNEL_FFI_ERROR_INVALID_CAPABILITY:
      return "invalid_capability";
    case CHIO_KERNEL_FFI_ERROR_SIGNER_KEY_MISMATCH:
      return "signer_key_mismatch";
    case CHIO_KERNEL_FFI_ERROR_SIGNING_FAILED:
      return "signing_failed";
    case CHIO_KERNEL_FFI_ERROR_INVALID_KEY:
      return "invalid_key";
    case CHIO_KERNEL_FFI_ERROR_SUBJECT_PROOF_REFUSED:
      return "subject_proof_refused";
    case CHIO_KERNEL_FFI_ERROR_PROOF_STORE_UNAVAILABLE:
      return "proof_store_unavailable";
    case CHIO_KERNEL_FFI_ERROR_INVALID_CONFIG:
      return "invalid_config";
    case CHIO_KERNEL_FFI_ERROR_WEAK_ENTROPY:
      return "weak_entropy";
    case CHIO_KERNEL_FFI_ERROR_INVALID_SEED:
      return "invalid_seed";
    case CHIO_KERNEL_FFI_ERROR_INTERNAL:
      return "internal";
    default:
      return "unknown_kernel_error";
  }
}
#endif

std::string result_json(const EvaluateResult& result) {
  std::ostringstream out;
  out << "{";
  out << "\"ok\":" << (result.ok ? "true" : "false");
  out << ",\"verdict\":\"" << detail::escape_json(result.verdict) << "\"";
  out << ",\"reason\":\"" << detail::escape_json(result.reason) << "\"";
  out << ",\"error_code\":\"" << detail::escape_json(result.error_code) << "\"";
  out << ",\"error_message\":\"" << detail::escape_json(result.error_message) << "\"";
  if (result.matched_grant_index.has_value()) {
    out << ",\"matched_grant_index\":" << *result.matched_grant_index;
  }
  if (!result.raw_result_json.empty()) {
    out << ",\"raw_result_json\":\"" << detail::escape_json(result.raw_result_json) << "\"";
  }
  out << "}";
  return out.str();
}

EvaluateResult failure(std::string code, std::string message, std::string reason) {
  EvaluateResult result;
  result.ok = false;
  result.verdict = "deny";
  result.reason = std::move(reason);
  result.error_code = std::move(code);
  result.error_message = std::move(message);
  result.result_json = result_json(result);
  return result;
}

#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
class KernelFfiBuffer {
 public:
  explicit KernelFfiBuffer(ChioKernelFfiBuffer buffer) : buffer_(buffer) {}
  KernelFfiBuffer(const KernelFfiBuffer&) = delete;
  KernelFfiBuffer& operator=(const KernelFfiBuffer&) = delete;
  ~KernelFfiBuffer() { chio_kernel_buffer_free(buffer_); }

  std::optional<std::string> str() const {
    if (!buffer_.ptr) {
      if (buffer_.len == 0) return std::string{};
      return std::nullopt;
    }
    if (buffer_.len == 0 || buffer_.len > 2 * detail::kMaxJsonBytes) return std::nullopt;
    std::string text(reinterpret_cast<const char*>(buffer_.ptr), buffer_.len);
    if (!detail::valid_utf8(text) || text.find('\0') != std::string::npos) return std::nullopt;
    return text;
  }

 private:
  ChioKernelFfiBuffer buffer_;
};

EvaluateResult malformed_response() {
  return failure("invalid_ffi_result", "invalid kernel ABI response", "invalid kernel ABI response");
}

EvaluateResult ffi_failure(const ChioKernelFfiResult& result, const std::string& message) {
  switch (result.status) {
    case CHIO_KERNEL_FFI_STATUS_PANIC:
      return failure("kernel_panic", message, "kernel unavailable after panic");
    case CHIO_KERNEL_FFI_STATUS_NULL_ARGUMENT:
      return failure("null_argument", message, "kernel rejected a null argument");
    case CHIO_KERNEL_FFI_STATUS_ERROR:
      if (result.error_code == CHIO_KERNEL_FFI_ERROR_NONE) return malformed_response();
      if (result.error_code == CHIO_KERNEL_FFI_ERROR_INTERNAL && message == "kernel_unavailable") {
        return failure("kernel_unavailable", message, message);
      }
      return failure(code_name(result.error_code), message, message);
    default:
      return malformed_response();
  }
}

// Parse the closed ABI response once. Duplicate fields, unknown verdicts and
// an allow missing its grant index cannot authorize a call.
bool parse_verdict(std::string_view text, EvaluateResult& result) {
  std::size_t pos = 0;
  detail::skip_ws(text, pos);
  if (pos >= text.size() || text[pos++] != '{') return false;
  bool verdict = false;
  bool reason = false;
  while (pos < text.size()) {
    detail::skip_ws(text, pos);
    auto key = detail::parse_json_string(text, pos);
    if (!key) return false;
    detail::skip_ws(text, pos);
    if (pos >= text.size() || text[pos++] != ':') return false;
    detail::skip_ws(text, pos);
    if (*key == "verdict" && !verdict) {
      auto value = detail::parse_json_string(text, pos);
      if (!value || (*value != "allow" && *value != "deny")) return false;
      result.verdict = std::move(*value);
      verdict = true;
    } else if (*key == "reason" && !reason) {
      auto value = detail::parse_json_string(text, pos);
      if (!value) return false;
      result.reason = std::move(*value);
      reason = true;
    } else if (*key == "matched_grant_index" && !result.matched_grant_index) {
      result.matched_grant_index = detail::parse_json_uint(text, pos);
      if (!result.matched_grant_index) return false;
    } else {
      return false;
    }
    detail::skip_ws(text, pos);
    if (pos >= text.size()) return false;
    const char delimiter = text[pos++];
    if (delimiter == '}') {
      detail::skip_ws(text, pos);
      return pos == text.size() && verdict &&
             (result.verdict == "deny" || (!reason && result.matched_grant_index));
    }
    if (delimiter != ',') return false;
  }
  return false;
}

EvaluateResult from_ffi_result(ChioKernelFfiResult response) {
  KernelFfiBuffer data(response.data);
  auto body = data.str();
  if (!body) return malformed_response();
  if (response.status != CHIO_KERNEL_FFI_STATUS_OK) {
    return ffi_failure(response, *body);
  }
  EvaluateResult result;
  if (response.error_code != CHIO_KERNEL_FFI_ERROR_NONE || !parse_verdict(*body, result)) {
    return malformed_response();
  }
  result.ok = true;
  result.raw_result_json = std::move(*body);
  result.result_json = result_json(result);
  return result;
}
#endif

}  // namespace

struct Kernel::State {
  std::optional<EvaluateResult> initialization_failure;
#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
  std::unique_ptr<ChioKernel, decltype(&chio_kernel_free)> handle{nullptr, &chio_kernel_free};
  std::string scope_roots;
  std::atomic<bool> unavailable{false};
#endif
};

Kernel::Kernel(KernelOptions options)
    : options_(std::move(options)), state_(std::make_unique<State>()) {
  if (!options_.policy_json.empty()) {
    state_->initialization_failure = failure(
        "unsupported_policy", "KernelOptions.policy_json is unsupported",
        "refusing to ignore configured policy");
    return;
  }
#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
  if (chio_kernel_ffi_abi_version() != CHIO_CPP_KERNEL_FFI_ABI_VERSION) {
    state_->initialization_failure = failure(
        "abi_mismatch", "kernel ABI 2 required", "incompatible kernel backend");
    return;
  }
  auto roots = detail::encode_scope_roots(options_);
  if (!roots || !detail::valid_input(options_.config_json) ||
      !detail::is_json_object(options_.config_json)) {
    state_->initialization_failure = failure(
        "invalid_config", "invalid kernel configuration or scope roots", "missing trusted policy");
    return;
  }

  state_->scope_roots = std::move(*roots);
  ChioKernel* raw = nullptr;
  const auto response = chio_kernel_new(options_.config_json.c_str(), &raw);
  KernelFfiBuffer buffer(response.data);
  state_->handle.reset(raw);
  const auto body = buffer.str();
  if (!body) {
    state_->initialization_failure = malformed_response();
  } else if (response.status != CHIO_KERNEL_FFI_STATUS_OK) {
    state_->initialization_failure = ffi_failure(response, *body);
  } else if (!raw || response.error_code != CHIO_KERNEL_FFI_ERROR_NONE || !body->empty()) {
    state_->initialization_failure = malformed_response();
  }
  if (state_->initialization_failure) state_->handle.reset();
#else
  state_->initialization_failure = failure(
      "unsupported", "chio-cpp-kernel was built without chio-cpp-kernel-ffi",
      "kernel backend unavailable");
#endif
}

Kernel::~Kernel() = default;
Kernel::Kernel(Kernel&&) noexcept = default;
Kernel& Kernel::operator=(Kernel&&) noexcept = default;

const KernelOptions& Kernel::options() const { return options_; }

bool Kernel::ready() const noexcept {
#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
  return state_ && state_->handle && !state_->unavailable.load();
#else
  return false;
#endif
}

std::string Kernel::initialization_error() const {
  if (!state_) return "kernel_unavailable";
  if (state_->initialization_failure) return state_->initialization_failure->error_code;
  return {};
}

const char* Kernel::version() { return "0.1.0"; }

bool Kernel::ffi_enabled() {
#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
  return true;
#else
  return false;
#endif
}

EvaluateResult Kernel::evaluate(const EvaluateRequest& request) const {
  if (request.request_json.empty() || request.capability_json.empty()) {
    return failure("invalid_argument", "request and capability are required", "payload missing");
  }
  if (state_ && state_->initialization_failure) return *state_->initialization_failure;
#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
  if (ready()) {
    const auto envelope = detail::build_kernel_request_json(state_->scope_roots, request);
    if (!envelope) {
      return failure("invalid_argument", "invalid or oversized kernel input", "invalid request");
    }
    auto result = from_ffi_result(
        chio_kernel_evaluate_json(state_->handle.get(), envelope->c_str()));
    if (result.error_code == "kernel_panic" || result.error_code == "kernel_unavailable" ||
        result.error_code == "invalid_ffi_result") {
      state_->unavailable.store(true);
    }
    return result;
  }
#endif
  return failure("kernel_unavailable", "kernel handle unavailable", "kernel unavailable");
}

}  // namespace chio::kernel
