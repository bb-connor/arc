#pragma once

#include <istream>
#include <string>

#include "kernel_request_json.hpp"

namespace chio::kernel::detail {

// A bounded line reader for the example and live integration test. Input
// records must be nonempty UTF-8 strings terminated by LF.
inline bool read_record(std::istream& input, std::string& value) {
  value.clear();
  char c;
  while (input.get(c)) {
    if (c == '\n') return !value.empty() && valid_utf8(value);
    if (c == '\r' || c == '\0' || value.size() == kMaxJsonBytes) return false;
    value.push_back(c);
  }
  return false;
}

}  // namespace chio::kernel::detail
