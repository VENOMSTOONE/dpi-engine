#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

// Parses a DNS message payload (typically UDP port 53) and extracts the first
// question's domain name (QNAME). Handles DNS name compression pointers with
// strict bounds checks and loop protection.
bool parse_dns_query_name(const uint8_t* data, size_t len, std::string& out_domain, bool& out_is_response);

} // namespace dpi
