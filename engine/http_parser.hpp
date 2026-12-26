#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

// Extracts the Host header from an HTTP/1.x request payload (case-insensitive).
// Trims surrounding whitespace and strips any ":port" suffix.
// Returns true if a valid HTTP Host header was found.
bool parse_http_host(const uint8_t* data, size_t len, std::string& out_host);

} // namespace dpi
