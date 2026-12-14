#include "chio/kernel.hpp"
#include "../src/line_input.hpp"

#include <fstream>
#include <iostream>
#include <utility>

int main(int argc, char** argv) {
  using chio::kernel::detail::read_record;
  if (argc != 2) {
    std::cerr << "usage: offline_evaluate HOST_POLICY_FILE\n";
    return 2;
  }

  // Select the policy file through the host's trusted deployment configuration.
  // Its three lines are KernelConfigJson, issuer KeyId and approved scope hash.
  std::ifstream policy(argv[1], std::ios::binary);
  chio::kernel::KernelOptions options;
  std::string issuer, scope;
  if (!read_record(policy, options.config_json) || !read_record(policy, issuer) ||
      !read_record(policy, scope) || policy.peek() != std::char_traits<char>::eof() ||
      policy.bad()) {
    std::cerr << "invalid or unreadable policy\n";
    return 2;
  }
  options.capability_trust_roots.emplace(issuer, scope);
  chio::kernel::Kernel kernel(std::move(options));
  if (!kernel.ready()) {
    std::cerr << "kernel construction refused: " << kernel.initialization_error() << '\n';
    return 2;
  }

  std::cout << "READY\n" << std::flush;
  bool denied = false;
  bool received = false;
  while (std::cin.peek() != std::char_traits<char>::eof()) {
    chio::kernel::EvaluateRequest request;
    if (!read_record(std::cin, request.request_json) ||
        !read_record(std::cin, request.capability_json) ||
        !read_record(std::cin, request.subject_key) ||
        !read_record(std::cin, request.caller_proof)) {
      std::cerr << "incomplete or invalid invocation\n";
      return 2;
    }
    const auto result = kernel.evaluate(request);
    received = true;
    denied |= !result.allowed();
    std::cout << (result.allowed() ? "allow\n" : "deny\n") << std::flush;
    if (!result.ok) std::cerr << "evaluation refused: " << result.error_code << '\n';
    if (!kernel.ready()) return 2;
  }
  if (!received || std::cin.bad() || !std::cout) return 2;
  return denied ? 1 : 0;
}
