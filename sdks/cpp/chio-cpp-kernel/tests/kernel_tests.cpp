#include "chio/kernel.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <string>
#include <type_traits>
#include <utility>

#include "../src/json_field.hpp"
#include "../src/kernel_request_json.hpp"
#include "../src/line_input.hpp"

#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
#include "chio/chio_kernel_ffi.h"
#endif

namespace {

using chio::kernel::EvaluateRequest;
using chio::kernel::Kernel;
using chio::kernel::KernelOptions;
namespace detail = chio::kernel::detail;

// Keep these checks active in release builds. Never log request or seed data.
#define CHECK(expression)                                        \
  do {                                                           \
    if (!(expression)) {                                         \
      std::cerr << __func__ << " failed at " << __LINE__ << '\n'; \
      std::exit(1);                                              \
    }                                                            \
  } while (false)

static_assert(!std::is_copy_constructible_v<Kernel>);
static_assert(!std::is_copy_assignable_v<Kernel>);
static_assert(std::is_nothrow_move_constructible_v<Kernel>);
static_assert(std::is_nothrow_move_assignable_v<Kernel>);

void json_fields() {
  {
    auto escaped = chio::kernel::detail::json_string_field(
        "{\"reason\":\"line\\nslash\\\\tab\\tunicode\\u0041\"}", "reason");
    CHECK(escaped.has_value());
    CHECK(*escaped == "line\nslash\\tab\tunicodeA");
    auto unicode_line = chio::kernel::detail::json_string_field(
        "{\"reason\":\"line\\u000Abreak\"}", "reason");
    CHECK(unicode_line.has_value());
    CHECK(*unicode_line == "line\nbreak");
    auto surrogate_pair = chio::kernel::detail::json_string_field(
        "{\"reason\":\"face \\uD83D\\uDE00\"}", "reason");
    CHECK(surrogate_pair.has_value());
    CHECK(*surrogate_pair == std::string("face \xF0\x9F\x98\x80"));
    CHECK(!chio::kernel::detail::json_string_field("{\"reason\":\"\\uZZZZ\"}", "reason"));
    CHECK(!chio::kernel::detail::json_string_field("{\"reason\":\"\\uD83D\"}", "reason"));
    CHECK(!chio::kernel::detail::json_string_field("{\"reason\":\"\\uDE00\"}", "reason"));
    CHECK(!chio::kernel::detail::json_string_field("{\"reason\":\"\\q\"}", "reason"));
    CHECK(!chio::kernel::detail::json_string_field(
        std::string("{\"reason\":\"line\nbreak\"}"), "reason"));
    auto real = chio::kernel::detail::json_string_field(
        "{\"message\":\"\\\"reason\\\":\\\"fake\\\"\",\"reason\":\"real\"}", "reason");
    CHECK(real.has_value());
    CHECK(*real == "real");
    CHECK(!chio::kernel::detail::json_string_field(
        "{\"message\":\"\\\"reason\\\":\\\"fake\\\"\"}", "reason"));
    CHECK(!chio::kernel::detail::json_string_field(
        "{\"ignored\":tru e,\"reason\":\"wrong\"}", "reason"));
    CHECK(!chio::kernel::detail::json_string_field(
        "{\"ignored\":@#$,\"reason\":\"wrong\"}", "reason"));
    CHECK(!chio::kernel::detail::json_string_field(
        "{\"ignored\":{\"bad\":tru e},\"reason\":\"wrong\"}", "reason"));
    CHECK(!chio::kernel::detail::json_string_field(
        "{\"ignored\":[true false],\"reason\":\"wrong\"}", "reason"));
    auto after_non_string_match = chio::kernel::detail::json_string_field(
        "{\"verdict\":123,\"reason\":\"kept\"}", "reason");
    CHECK(after_non_string_match.has_value());
    CHECK(*after_non_string_match == "kept");
    auto duplicate_string_match = chio::kernel::detail::json_string_field(
        "{\"verdict\":123,\"verdict\":\"allow\"}", "verdict");
    CHECK(duplicate_string_match.has_value());
    CHECK(*duplicate_string_match == "allow");
    CHECK(!chio::kernel::detail::json_string_field(
        "{\"verdict\":tru e,\"reason\":\"wrong\"}", "verdict"));

    auto matched_grant_index = chio::kernel::detail::json_uint_field(
        "{\"verdict\":\"allow\",\"matched_grant_index\":0}", "matched_grant_index");
    CHECK(matched_grant_index.has_value());
    CHECK(*matched_grant_index == 0);
    auto later_uint_match = chio::kernel::detail::json_uint_field(
        "{\"matched_grant_index\":\"bad\",\"matched_grant_index\":42}", "matched_grant_index");
    CHECK(later_uint_match.has_value());
    CHECK(*later_uint_match == 42);
    CHECK(!chio::kernel::detail::json_uint_field(
        "{\"matched_grant_index\":-1}", "matched_grant_index"));
    CHECK(!chio::kernel::detail::json_uint_field(
        "{\"matched_grant_index\":1.0}", "matched_grant_index"));
    CHECK(!chio::kernel::detail::json_uint_field(
        "{\"matched_grant_index\":01}", "matched_grant_index"));
    CHECK(!chio::kernel::detail::json_uint_field(
        "{\"matched_grant_index\":18446744073709551616}", "matched_grant_index"));

    std::size_t number_pos = 0;
    CHECK(!chio::kernel::detail::skip_json_number("-", number_pos));
    CHECK(number_pos == 0);
    CHECK(!chio::kernel::detail::skip_json_number("-x", number_pos));
    CHECK(number_pos == 0);
    CHECK(!chio::kernel::detail::skip_json_number("1.", number_pos));
    CHECK(number_pos == 0);
    CHECK(!chio::kernel::detail::skip_json_number("1e", number_pos));
    CHECK(number_pos == 0);
    CHECK(!chio::kernel::detail::skip_json_number("01", number_pos));
    CHECK(number_pos == 0);
    CHECK(chio::kernel::detail::skip_json_number("-12.34e+5", number_pos));
    CHECK(number_pos == 9);
  }

}

void configuration_and_request_boundaries() {
  CHECK(std::string(Kernel::version()) == "0.1.0");
  Kernel empty;
  CHECK(!empty.ready());
  CHECK(empty.options().kernel_id == "chio-cpp-kernel");
  auto result = empty.evaluate({});
  CHECK(!result.ok && !result.allowed() && result.verdict == "deny");
  CHECK(result.error_code == "invalid_argument");
  CHECK(result.result_json.find("\"ok\":false") != std::string::npos);
  CHECK(result.result_json.find("\"verdict\":\"deny\"") != std::string::npos);

  EvaluateRequest request{R"({"request_id":"req-1","tool_name":"echo","server_id":"srv-a"})",
                          R"({"id":"cap-1"})", "subject", "proof"};
  result = empty.evaluate(request);
  CHECK(!result.ok && !result.allowed());
  CHECK(result.error_code == (Kernel::ffi_enabled() ? "invalid_config" : "unsupported"));
  CHECK(result.result_json == empty.evaluate(request).result_json);

  KernelOptions options;
  options.policy_json = R"({"guards":[]})";
  Kernel policy(options);
  result = policy.evaluate(request);
  CHECK(!result.ok && result.error_code == "unsupported_policy");
  CHECK(result.error_message.find("policy_json") != std::string::npos);

  CHECK(!detail::encode_scope_roots(options));
  options.capability_trust_roots.emplace(std::string(64, 'A'), std::string(64, '0'));
  CHECK(!detail::encode_scope_roots(options));
  options.capability_trust_roots.clear();
  options.capability_trust_roots.emplace(std::string(64, 'a'), std::string(64, 'b'));
  const auto roots = detail::encode_scope_roots(options);
  CHECK(roots);
  const auto text = detail::build_kernel_request_json(*roots, request);
  CHECK(text && detail::is_json_object(*text));
  CHECK(text->find(*roots) != std::string::npos);
  CHECK(text->find("now_secs") == std::string::npos);
  CHECK(text->find("trusted_issuers") == std::string::npos);
  CHECK(detail::json_string_field(*text, "subject_key") == "subject");
  CHECK(detail::json_string_field(*text, "caller_proof") == "proof");
  for (const std::string& invalid : {
           std::string(R"({},"capability_trust_roots":{})"), std::string("{}{}"),
           std::string("[]"), std::string("{}\0{}", 5), std::string("{\"\xff\":1}"),
           std::string("{\"v\":") + std::string(150, '[') + "1" + std::string(150, ']') + "}",
           std::string(detail::kMaxJsonBytes, ' ') + "{}"}) {
    auto changed = request;
    changed.request_json = invalid;
    CHECK(!detail::build_kernel_request_json(*roots, changed));
    changed = request;
    changed.capability_json = invalid;
    CHECK(!detail::build_kernel_request_json(*roots, changed));
  }
  request.subject_key = std::string("pk1.\0x", 6);
  CHECK(!detail::build_kernel_request_json(*roots, request));
  CHECK(detail::valid_utf8(u8"π🧭"));
  CHECK(!detail::valid_utf8("\xc0\x80"));
  CHECK(!detail::valid_utf8("\xed\xa0\x80"));
  CHECK(!detail::valid_utf8("\xf4\x90\x80\x80"));
  CHECK(!detail::valid_utf8("\xe2\x80"));
}

#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
static_assert(CHIO_CPP_KERNEL_FFI_ABI_VERSION == 2);
static_assert(CHIO_KERNEL_FFI_ERROR_INVALID_CAPABILITY == 3);
static_assert(CHIO_KERNEL_FFI_ERROR_SIGNER_KEY_MISMATCH == 5);
static_assert(CHIO_KERNEL_FFI_ERROR_SUBJECT_PROOF_REFUSED == 8);
static_assert(CHIO_KERNEL_FFI_ERROR_PROOF_STORE_UNAVAILABLE == 9);
static_assert(CHIO_KERNEL_FFI_ERROR_INVALID_SEED == 12);
static_assert(std::is_same_v<decltype(&chio_kernel_new),
                             ChioKernelFfiResult (*)(const char*, ChioKernel**)>);
static_assert(std::is_same_v<decltype(&chio_kernel_evaluate_json),
                             ChioKernelFfiResult (*)(const ChioKernel*, const char*)>);

void signing_seed_wiped_on_all_returns(const std::string* live_body = nullptr) {
  CHECK(chio_kernel_ffi_abi_version() == 2);
  for (const bool relay : {false, true}) {
    const auto check = [relay](const char* body, std::size_t length, std::uint8_t byte,
                               std::int32_t expected_status, std::int32_t expected_code) {
      std::array<std::uint8_t, 33> seed;
      seed.fill(byte);
      const auto result = relay
          ? chio_kernel_sign_receipt_relaying_trusted_body_json(body, seed.data(), length)
          : chio_kernel_sign_receipt_json(body, "7b7d", seed.data(), length);
      const bool has_output = result.data.ptr && result.data.len;
      chio_kernel_buffer_free(result.data);
      CHECK(result.status == expected_status);
      CHECK(result.error_code == expected_code);
      CHECK(has_output);
      for (std::size_t i = 0; i < seed.size(); ++i) CHECK(seed[i] == (i < length ? 0 : byte));
      seed.fill(0);
    };
    check("{}", 31, 0x5a, CHIO_KERNEL_FFI_STATUS_ERROR, CHIO_KERNEL_FFI_ERROR_INVALID_SEED);
    check("{}", 33, 0x5a, CHIO_KERNEL_FFI_STATUS_ERROR, CHIO_KERNEL_FFI_ERROR_INVALID_SEED);
    check("{}", 32, 0, CHIO_KERNEL_FFI_STATUS_ERROR, CHIO_KERNEL_FFI_ERROR_WEAK_ENTROPY);
    check("{", 32, 0x5a, CHIO_KERNEL_FFI_STATUS_ERROR, CHIO_KERNEL_FFI_ERROR_INVALID_JSON);
    check(nullptr, 32, 0x5a, CHIO_KERNEL_FFI_STATUS_NULL_ARGUMENT, CHIO_KERNEL_FFI_ERROR_INTERNAL);
    if (live_body) {
      check(live_body->c_str(), 32, 0x5b, CHIO_KERNEL_FFI_STATUS_ERROR,
            CHIO_KERNEL_FFI_ERROR_SIGNER_KEY_MISMATCH);
      check(live_body->c_str(), 32, 0x5a, CHIO_KERNEL_FFI_STATUS_OK, CHIO_KERNEL_FFI_ERROR_NONE);
    }
  }
}

void evaluate_without_subject_proof_is_refused(const Kernel& kernel,
                                               const EvaluateRequest& request) {
  auto missing = request;
  missing.caller_proof.clear();
  auto result = kernel.evaluate(missing);
  CHECK(!result.ok && !result.allowed() && result.error_code == "subject_proof_refused");
  CHECK(result.error_message == "subject_proof_required");
  missing = request;
  missing.subject_key.clear();
  result = kernel.evaluate(missing);
  CHECK(!result.ok && result.error_message == "subject_proof_required");
}

void abi_2_rejects_old_exports_and_wrong_role(const Kernel& kernel, EvaluateRequest request,
                                              const std::string& wrong_role) {
  CHECK(chio_kernel_ffi_abi_version() == 2);
  request.capability_json = wrong_role;
  const auto result = kernel.evaluate(request);
  CHECK(result.ok && !result.allowed() && result.verdict == "deny");
  CHECK(result.reason.find("not a trusted CA") != std::string::npos);
}

void second_use_of_nonce_is_denied(Kernel& kernel, const EvaluateRequest& request) {
  const auto first = kernel.evaluate(request);
  CHECK(first.allowed() && first.matched_grant_index == 0);
  Kernel moved(std::move(kernel));
  CHECK(!kernel.ready() && moved.ready());
  CHECK(!kernel.evaluate(request).allowed());
  const auto second = moved.evaluate(request);
  CHECK(!second.ok && !second.allowed() && second.verdict == "deny");
  CHECK(second.error_code == "subject_proof_refused");
  CHECK(second.error_message == "subject_proof_refused: Replayed");
}

void live_contract() {
  KernelOptions options;
  std::string issuer, receipt_only, scope;
  CHECK(detail::read_record(std::cin, options.config_json));
  CHECK(detail::read_record(std::cin, issuer));
  CHECK(detail::read_record(std::cin, receipt_only));
  CHECK(detail::read_record(std::cin, scope));
  CHECK(issuer != receipt_only);
  // Both keys have a scope hash. Only the Capability key may issue a token.
  options.capability_trust_roots = {{issuer, scope}, {receipt_only, scope}};
  Kernel kernel(options);
  CHECK(kernel.ready());
  Kernel duplicate(options);
  CHECK(!duplicate.ready() && duplicate.initialization_error() == "invalid_config");
  std::cout << "READY\n" << std::flush;
  EvaluateRequest request;
  std::string wrong_role, receipt_body;
  CHECK(detail::read_record(std::cin, request.request_json));
  CHECK(detail::read_record(std::cin, request.capability_json));
  CHECK(detail::read_record(std::cin, wrong_role));
  CHECK(detail::read_record(std::cin, request.subject_key));
  CHECK(detail::read_record(std::cin, request.caller_proof));
  CHECK(detail::read_record(std::cin, receipt_body));
  evaluate_without_subject_proof_is_refused(kernel, request);
  abi_2_rejects_old_exports_and_wrong_role(kernel, request, wrong_role);
  second_use_of_nonce_is_denied(kernel, request);
  signing_seed_wiped_on_all_returns(&receipt_body);
  std::cout << "PASS\n" << std::flush;
}
#endif

}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string(argv[1]) == "--live") {
#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
    live_contract();
    return 0;
#else
    std::cerr << "the live contract requires the kernel ABI 2 backend\n";
    return 2;
#endif
  }
  if (argc != 1) return 2;
  json_fields();
  configuration_and_request_boundaries();
#ifdef CHIO_CPP_KERNEL_ENABLE_FFI
  signing_seed_wiped_on_all_returns();
#endif
  return 0;
}
