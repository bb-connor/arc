// Isolated ownership and error-path instrumentation. This executable never
// links the Rust library and makes no signature or replay claims.
#include "chio/chio_kernel_ffi.h"
#include "chio/kernel.hpp"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <utility>

struct ChioKernel {};

namespace {

using chio::kernel::EvaluateRequest;
using chio::kernel::Kernel;
using chio::kernel::KernelOptions;

#define CHECK(expression)                                        \
  do {                                                           \
    if (!(expression)) {                                         \
      std::cerr << __func__ << " failed at " << __LINE__ << '\n'; \
      std::abort();                                              \
    }                                                            \
  } while (false)

std::uint32_t runtime_version = 2;
std::size_t creations = 0;
std::size_t destructions = 0;
std::size_t evaluations = 0;
std::size_t results = 0;
std::size_t releases = 0;
std::set<const ChioKernel*> handles;
std::map<std::uint8_t*, std::size_t> buffers;

struct Reply {
  std::int32_t status;
  std::int32_t code;
  std::string body;
};
Reply setup{0, 0, ""};
Reply verdict{0, 0, R"({"verdict":"allow","matched_grant_index":0})"};

ChioKernelFfiResult respond(const Reply& reply) {
  ++results;
  ChioKernelFfiBuffer buffer{};
  if (!reply.body.empty()) {
    buffer.len = reply.body.size();
    buffer.ptr = new std::uint8_t[buffer.len];
    std::memcpy(buffer.ptr, reply.body.data(), buffer.len);
    CHECK(buffers.emplace(buffer.ptr, buffer.len).second);
  }
  return {reply.status, reply.code, buffer};
}

KernelOptions policy() {
  KernelOptions options;
  options.config_json = R"({"host":"test-only"})";
  options.capability_trust_roots.emplace(std::string(64, 'a'), std::string(64, 'b'));
  return options;
}

EvaluateRequest input() {
  return {R"({"request_id":"req-1"})", R"({"id":"cap"})", "test-key", "test-proof"};
}

void released_once() {
  CHECK(buffers.empty());
  CHECK(releases == results);
  CHECK(handles.empty());
  CHECK(destructions == creations);
}

void old_abi_never_receives_the_new_call_shape() {
  runtime_version = 1;
  Kernel old(policy());
  CHECK(!old.ready() && old.initialization_error() == "abi_mismatch");
  CHECK(old.evaluate(input()).error_code == "abi_mismatch");
  CHECK(creations == 0 && evaluations == 0 && results == 0);
  runtime_version = 2;
}

void failed_construction_is_sticky() {
  setup = {1, 10, "replay_store_in_use"};
  Kernel failed(policy());
  CHECK(!failed.ready());
  const auto attempts = results;
  for (int i = 0; i < 2; ++i) {
    const auto refusal = failed.evaluate(input());
    CHECK(!refusal.ok && refusal.error_code == "invalid_config");
    CHECK(refusal.error_message == "replay_store_in_use");
  }
  CHECK(results == attempts);
  setup = {0, 0, ""};
}

void moving_the_owner_never_recreates_the_store() {
  Kernel first(policy());
  Kernel second(policy());
  CHECK(handles.size() == 2);
  const auto before = creations;
  second = std::move(first);
  CHECK(handles.size() == 1);
  CHECK(!first.ready() && second.ready());
  CHECK(!first.evaluate(input()).allowed());
  CHECK(second.evaluate(input()).allowed());
  CHECK(second.evaluate(input()).allowed());
  CHECK(creations == before);
  auto inject = input();
  inject.request_json = R"({},"capability_trust_roots":{})";
  const auto count = evaluations;
  CHECK(second.evaluate(inject).error_code == "invalid_argument");
  CHECK(evaluations == count);
}

void kernel_errors_are_separate_from_the_helper_abi() {
  Kernel kernel(policy());
  for (const auto& [number, label] : std::map<std::int32_t, std::string>{
           {1, "invalid_json"}, {2, "invalid_hex"}, {3, "invalid_capability"},
           {4, "unknown_kernel_error"}, {5, "signer_key_mismatch"}, {6, "signing_failed"},
           {7, "invalid_key"}, {8, "subject_proof_refused"}, {9, "proof_store_unavailable"},
           {10, "invalid_config"}, {11, "weak_entropy"}, {12, "invalid_seed"},
           {42, "unknown_kernel_error"}, {255, "internal"}}) {
    verdict = {1, number, "refused"};
    const auto result = kernel.evaluate(input());
    CHECK(!result.ok && !result.allowed());
    CHECK(result.error_code == label);
    CHECK(result.error_message == "refused");
    CHECK(buffers.empty() && results == releases);
  }
  verdict = {0, 0, R"({"reason":"out of scope","verdict":"deny"})"};
  const auto denial = kernel.evaluate(input());
  CHECK(denial.ok && !denial.allowed() && denial.reason == "out of scope");
}

void poisoned_or_invalid_response_blocks_further_calls() {
  for (const auto& reply : {
           Reply{2, 255, "panic"}, Reply{1, 255, "kernel_unavailable"},
           Reply{0, 8, R"({"verdict":"allow","matched_grant_index":0})"},
           Reply{0, 0, R"({"verdict":"allow"})"},
           Reply{0, 0, R"({"verdict":"deny","verdict":"allow","matched_grant_index":0})"},
           Reply{0, 0, R"({"verdict":"allow","matched_grant_index":-1})"},
           Reply{0, 0, R"({"verdict":"allow","matched_grant_index":0} trailing)"},
           Reply{0, 0, "\xff"}}) {
    Kernel kernel(policy());
    verdict = reply;
    const auto first = kernel.evaluate(input());
    CHECK(!first.ok && !first.allowed() && !kernel.ready());
    const auto before = evaluations;
    CHECK(kernel.evaluate(input()).error_code == "kernel_unavailable");
    CHECK(evaluations == before);
  }
}

}  // namespace

extern "C" std::uint32_t chio_kernel_ffi_abi_version() { return runtime_version; }

extern "C" ChioKernelFfiResult chio_kernel_new(const char* config, ChioKernel** out) {
  CHECK(runtime_version == 2 && config && out && !*out);
  if (setup.status == 0) {
    *out = new ChioKernel;
    ++creations;
    CHECK(handles.insert(*out).second);
  }
  return respond(setup);
}

extern "C" void chio_kernel_free(ChioKernel* handle) {
  CHECK(handles.erase(handle) == 1);
  ++destructions;
  delete handle;
}

extern "C" ChioKernelFfiResult chio_kernel_evaluate_json(const ChioKernel* handle,
                                                        const char* json) {
  CHECK(runtime_version == 2 && json);
  CHECK(handles.count(handle) == 1);
  ++evaluations;
  return respond(verdict);
}

extern "C" void chio_kernel_buffer_free(ChioKernelFfiBuffer buffer) {
  ++releases;
  CHECK(releases <= results);
  if (!buffer.ptr) {
    CHECK(buffer.len == 0);
    return;
  }
  const auto entry = buffers.find(buffer.ptr);
  CHECK(entry != buffers.end() && entry->second == buffer.len);
  buffers.erase(entry);
  delete[] buffer.ptr;
}

int main() {
  old_abi_never_receives_the_new_call_shape();
  released_once();
  failed_construction_is_sticky();
  released_once();
  moving_the_owner_never_recreates_the_store();
  released_once();
  kernel_errors_are_separate_from_the_helper_abi();
  released_once();
  poisoned_or_invalid_response_blocks_further_calls();
  released_once();
}
