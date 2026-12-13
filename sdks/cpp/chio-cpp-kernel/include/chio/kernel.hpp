#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>

namespace chio {
namespace kernel {

struct KernelOptions {
  std::string kernel_id = "chio-cpp-kernel";
  std::string policy_json;
  // Host-authenticated configuration and scope hashes keyed by issuer KeyId.
  // Never fill these from an invocation or from the capability it presents.
  std::string config_json;
  std::map<std::string, std::string> capability_trust_roots;
};

struct EvaluateRequest {
  std::string request_json;
  std::string capability_json;
  std::string subject_key;
  std::string caller_proof;
};

struct EvaluateResult {
  // A completed evaluation can still deny. Dispatch only when allowed() is true.
  bool ok = false;
  bool allowed() const noexcept { return ok && verdict == "allow"; }
  std::string verdict = "deny";
  std::string reason;
  std::string error_code;
  std::string error_message;
  std::optional<std::uint64_t> matched_grant_index;
  std::string raw_result_json;
  std::string result_json;
};

class Kernel {
 public:
  // One owner per replay scope. Keep it alive across requests and join all
  // outstanding calls before destroying or moving it.
  explicit Kernel(KernelOptions options = {});
  ~Kernel();
  Kernel(const Kernel&) = delete;
  Kernel& operator=(const Kernel&) = delete;
  Kernel(Kernel&&) noexcept;
  Kernel& operator=(Kernel&&) noexcept;

  bool ready() const noexcept;
  std::string initialization_error() const;

  const KernelOptions& options() const;

  EvaluateResult evaluate(const EvaluateRequest& request) const;

  static const char* version();
  static bool ffi_enabled();

 private:
  struct State;
  KernelOptions options_;
  std::unique_ptr<State> state_;
};

}  // namespace kernel
}  // namespace chio
