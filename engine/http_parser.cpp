#include "engine/http_parser.hpp"

#include <cctype>
#include <cstring>

namespace dpi {

namespace {

bool starts_with_http_method(const uint8_t* data, size_t len) {
    static const char* const kMethods[] = {
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "
    };
    for (const char* m : kMethods) {
        const size_t mlen = std::strlen(m);
        if (len >= mlen && std::memcmp(data, m, mlen) == 0) {
            return true;
        }
    }
    return false;
}

bool equals_ascii_ci(const char* a, const char* b, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

} // namespace

bool parse_http_host(const uint8_t* data, size_t len, std::string& out_host) {
    out_host.clear();
    if (data == nullptr || len < 10) {
        return false;
    }

    if (!starts_with_http_method(data, len)) {
        return false;
    }

    const char* s = reinterpret_cast<const char*>(data);
    // Walk line by line (CRLF or LF), stopping at empty line (end of headers)
    size_t pos = 0;
    // Skip request line
    while (pos < len && s[pos] != '\n') {
        ++pos;
    }
    if (pos >= len) {
        return false;
    }
    ++pos; // skip '\n'

    while (pos < len) {
        size_t line_end = pos;
        while (line_end < len && s[line_end] != '\n') {
            ++line_end;
        }
        size_t trimmed_end = line_end;
        if (trimmed_end > pos && s[trimmed_end - 1] == '\r') {
            --trimmed_end;
        }
        // Empty line marks end of HTTP headers
        if (trimmed_end == pos) {
            break;
        }

        const size_t line_len = trimmed_end - pos;
        if (line_len >= 5 && equals_ascii_ci(s + pos, "host:", 5)) {
            size_t val_start = pos + 5;
            while (val_start < trimmed_end &&
                   (s[val_start] == ' ' || s[val_start] == '\t')) {
                ++val_start;
            }
            size_t val_end = trimmed_end;
            while (val_end > val_start &&
                   (s[val_end - 1] == ' ' || s[val_end - 1] == '\t')) {
                --val_end;
            }
            if (val_end == val_start) {
                return false;
            }

            std::string host;
            host.reserve(val_end - val_start);
            for (size_t i = val_start; i < val_end; ++i) {
                unsigned char c = static_cast<unsigned char>(s[i]);
                if (c <= 0x20 || c >= 0x7f) {
                    return false;
                }
                if (c == ':') {
                    break; // strip port suffix
                }
                host.push_back(static_cast<char>(std::tolower(c)));
            }
            while (!host.empty() && host.back() == '.') {
                host.pop_back();
            }
            if (host.empty()) {
                return false;
            }
            out_host = std::move(host);
            return true;
        }

        if (line_end >= len) {
            break;
        }
        pos = line_end + 1;
    }

    return false;
}

} // namespace dpi
