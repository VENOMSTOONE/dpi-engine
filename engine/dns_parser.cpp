#include "engine/dns_parser.hpp"

#include "engine/byte_reader.hpp"

#include <cctype>

namespace dpi {

bool parse_dns_query_name(const uint8_t* data, size_t len, std::string& out_domain, bool& out_is_response) {
    out_domain.clear();
    out_is_response = false;

    if (data == nullptr || len < 12) {
        return false;
    }

    ByteReader r(data, len);
    uint16_t tx_id = 0;
    uint16_t flags = 0;
    uint16_t qdcount = 0;
    uint16_t ancount = 0;
    uint16_t nscount = 0;
    uint16_t arcount = 0;

    if (!r.read_u16_be(tx_id) ||
        !r.read_u16_be(flags) ||
        !r.read_u16_be(qdcount) ||
        !r.read_u16_be(ancount) ||
        !r.read_u16_be(nscount) ||
        !r.read_u16_be(arcount)) {
        return false;
    }

    (void)tx_id;
    (void)ancount;
    (void)nscount;
    (void)arcount;

    out_is_response = (flags & 0x8000u) != 0;
    if (qdcount == 0) {
        return false;
    }

    // Parse first QNAME with compression pointer loop protection
    size_t pos = r.offset();
    int jumps = 0;
    constexpr int kMaxJumps = 16;
    constexpr size_t kMaxDomainLen = 253;

    std::string domain;
    while (pos < len) {
        const uint8_t label_len = data[pos];
        if (label_len == 0) {
            break;
        }

        // Compression pointer (top two bits = 11)
        if ((label_len & 0xC0u) == 0xC0u) {
            if (pos + 1 >= len) {
                return false;
            }
            if (++jumps > kMaxJumps) {
                return false; // loop protection
            }
            const size_t ptr_offset =
                (static_cast<size_t>(label_len & 0x3Fu) << 8) |
                static_cast<size_t>(data[pos + 1]);
            if (ptr_offset >= len) {
                return false;
            }
            pos = ptr_offset;
            continue;
        }

        // Reserved label type (top two bits 01 or 10)
        if ((label_len & 0xC0u) != 0) {
            return false;
        }

        ++pos;
        if (label_len > len - pos) {
            return false;
        }

        if (!domain.empty()) {
            domain.push_back('.');
        }
        if (domain.size() + label_len > kMaxDomainLen) {
            return false;
        }
        for (size_t i = 0; i < label_len; ++i) {
            unsigned char c = data[pos + i];
            if (c <= 0x20 || c >= 0x7f) {
                return false;
            }
            domain.push_back(static_cast<char>(std::tolower(c)));
        }
        pos += label_len;
    }

    if (domain.empty()) {
        return false;
    }

    out_domain = std::move(domain);
    return true;
}

} // namespace dpi
