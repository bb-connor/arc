#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "chio/result.hpp"

namespace chio {

struct DpopProof {
  std::string body_json;
  std::string signature;

  std::string to_json() const;
};

struct DpopSignParams {
  std::string capability_id;
  std::string tool_server;
  std::string tool_name;
  std::string action_args_json;
  std::string nonce;
  std::uint64_t issued_at = 0;
};

// Independently configured durable domain, not evidence of activation.
struct DpopReplayAuthority {
  std::string destination_store_uuid;
  std::string dpop_authority_id;
  std::string expectation_id;
  std::uint64_t proof_ttl_secs = 300;
  std::uint64_t max_clock_skew_secs = 30;
};

// Obtain the replay authority from authenticated configuration.
// ABI 2 refuses issuance until a typed Subject signer is available.
Result<DpopProof> sign_dpop_proof(const DpopSignParams& params,
                                const DpopReplayAuthority& authority);

}  // namespace chio
