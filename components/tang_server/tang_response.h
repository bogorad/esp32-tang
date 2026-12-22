#pragma once

#include <cstdint>
#include <string>

struct TangResponse {
  int status = 500;
  std::string content_type = "text/plain";
  std::string body;
  // Seconds for a Retry-After header (429). 0 = no header.
  uint32_t retry_after_s = 0;
};
