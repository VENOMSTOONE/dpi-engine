#include "engine/tls_parser.hpp"

#include "engine/byte_reader.hpp"

#include <cctype>

namespace dpi {

namespace {

constexpr uint8_t kTlsContentTypeHandshake = 0x16;
constexpr uint8_t kTlsHandshakeClientHello = 0x01;
constexpr uint16_t kTlsExtServerName = 0x0000;
constexpr uint8_t kTlsSniHostNameType = 0x00;

std::string normalize_domain(const uint8_t* ptr, size_t len) {
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = ptr[i];
        // Reject control characters or whitespace in SNI
        if (c <= 0x20 || c >= 0x7f) {
            return {};
        }
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    while (!out.empty() && out.back() == '.') {
        out.pop_back();
    }
    return out;
}

} // namespace

TlsParseResult parse_tls_client_hello_sni(const uint8_t* data, size_t len, std::string& out_sni) {
    out_sni.clear();
    if (data == nullptr || len == 0) {
        return TlsParseResult::NeedMore;
    }

    // TLS record header is 5 bytes:
    //   content_type (1) = 0x16 (Handshake)
    //   legacy_record_version (2) = 0x03 0x00..0x04
    //   length (2) = record payload length (<= 16384 + overhead)
    ByteReader rec(data, len);
    uint8_t content_type = 0;
    if (!rec.read_u8(content_type)) {
        return TlsParseResult::NeedMore;
    }
    if (content_type != kTlsContentTypeHandshake) {
        return TlsParseResult::NotTls;
    }

    if (len < 3) {
        return TlsParseResult::NeedMore;
    }
    uint8_t ver_major = 0;
    uint8_t ver_minor = 0;
    rec.read_u8(ver_major);
    rec.read_u8(ver_minor);
    if (ver_major != 0x03 || ver_minor > 0x04) {
        return TlsParseResult::NotTls;
    }

    uint16_t record_len = 0;
    if (!rec.read_u16_be(record_len)) {
        return TlsParseResult::NeedMore;
    }
    if (record_len == 0 || record_len > 18432u) {
        return TlsParseResult::NotTls;
    }

    // Note: a ClientHello can also span multiple TLS records, so we allow parsing
    // as soon as the handshake header itself declares its full length. If the first
    // byte of the record payload isn't present yet, ask for more data.
    if (rec.remaining() < 4) {
        return TlsParseResult::NeedMore;
    }

    uint8_t hs_type = 0;
    uint32_t hs_len = 0;
    rec.read_u8(hs_type);
    rec.read_u24_be(hs_len);
    if (hs_type != kTlsHandshakeClientHello) {
        return TlsParseResult::NotTls;
    }

    // Wait until we have the full ClientHello body (across 1+ TCP segments).
    if (rec.remaining() < hs_len) {
        // Also ensure we don't wait forever on a malformed giant hs_len
        if (hs_len > 16384u) {
            return TlsParseResult::NotTls;
        }
        return TlsParseResult::NeedMore;
    }

    // Note: for multi-record TLS ClientHellos, strip subsequent 5-byte TLS record
    // headers if hs_len exceeds the first record payload. For standard single-record
    // ClientHellos split across multiple TCP segments, record_len >= 4 + hs_len.
    std::string reassembled_hs;
    ByteReader hs;
    if (static_cast<size_t>(4) + hs_len <= record_len) {
        if (!rec.slice(hs_len, hs)) {
            return TlsParseResult::NeedMore;
        }
    } else {
        // Multi-record handshake reassembly
        reassembled_hs.reserve(hs_len);
        const size_t first_chunk = static_cast<size_t>(record_len) > 4 ? (static_cast<size_t>(record_len) - 4) : 0;
        const uint8_t* p = nullptr;
        if (!rec.read_bytes(first_chunk, p)) {
            return TlsParseResult::NeedMore;
        }
        reassembled_hs.append(reinterpret_cast<const char*>(p), first_chunk);

        while (reassembled_hs.size() < hs_len) {
            uint8_t ct = 0;
            uint8_t vmaj = 0;
            uint8_t vmin = 0;
            uint16_t rlen = 0;
            if (!rec.read_u8(ct) || !rec.read_u8(vmaj) || !rec.read_u8(vmin) || !rec.read_u16_be(rlen)) {
                return TlsParseResult::NeedMore;
            }
            if (ct != kTlsContentTypeHandshake || vmaj != 0x03 || vmin > 0x04) {
                return TlsParseResult::NotTls;
            }
            if (rec.remaining() < rlen) {
                return TlsParseResult::NeedMore;
            }
            const size_t need = hs_len - reassembled_hs.size();
            const size_t take = rlen < need ? rlen : need;
            const uint8_t* chunk_ptr = nullptr;
            if (!rec.read_bytes(rlen, chunk_ptr)) {
                return TlsParseResult::NeedMore;
            }
            reassembled_hs.append(reinterpret_cast<const char*>(chunk_ptr), take);
        }
        hs = ByteReader(reinterpret_cast<const uint8_t*>(reassembled_hs.data()), reassembled_hs.size());
    }

    // ClientHello body:
    //   legacy_version (2)
    //   random (32)
    if (!hs.skip(2 + 32)) {
        return TlsParseResult::NotTls;
    }

    //   legacy_session_id: length (1) + bytes
    uint8_t session_id_len = 0;
    if (!hs.read_u8(session_id_len) || !hs.skip(session_id_len)) {
        return TlsParseResult::NotTls;
    }

    //   cipher_suites: length (2) + bytes (must be even and >= 2)
    uint16_t cipher_suites_len = 0;
    if (!hs.read_u16_be(cipher_suites_len) || !hs.skip(cipher_suites_len)) {
        return TlsParseResult::NotTls;
    }

    //   legacy_compression_methods: length (1) + bytes
    uint8_t comp_len = 0;
    if (!hs.read_u8(comp_len) || !hs.skip(comp_len)) {
        return TlsParseResult::NotTls;
    }

    // Extensions are optional in legacy TLS, present in all modern ClientHellos
    if (hs.at_end()) {
        return TlsParseResult::NoSni;
    }

    uint16_t extensions_len = 0;
    if (!hs.read_u16_be(extensions_len)) {
        return TlsParseResult::NotTls;
    }

    ByteReader exts;
    if (!hs.slice(extensions_len, exts)) {
        return TlsParseResult::NotTls;
    }

    while (!exts.at_end()) {
        uint16_t ext_type = 0;
        uint16_t ext_len = 0;
        if (!exts.read_u16_be(ext_type) || !exts.read_u16_be(ext_len)) {
            return TlsParseResult::NotTls;
        }
        ByteReader ext_body;
        if (!exts.slice(ext_len, ext_body)) {
            return TlsParseResult::NotTls;
        }

        if (ext_type == kTlsExtServerName) {
            uint16_t list_len = 0;
            if (!ext_body.read_u16_be(list_len)) {
                return TlsParseResult::NotTls;
            }
            ByteReader list_reader;
            if (!ext_body.slice(list_len, list_reader)) {
                return TlsParseResult::NotTls;
            }
            while (!list_reader.at_end()) {
                uint8_t name_type = 0;
                uint16_t name_len = 0;
                const uint8_t* name_ptr = nullptr;
                if (!list_reader.read_u8(name_type) ||
                    !list_reader.read_u16_be(name_len) ||
                    !list_reader.read_bytes(name_len, name_ptr)) {
                    return TlsParseResult::NotTls;
                }
                if (name_type == kTlsSniHostNameType && name_len > 0) {
                    std::string host = normalize_domain(name_ptr, name_len);
                    if (!host.empty()) {
                        out_sni = std::move(host);
                        return TlsParseResult::Found;
                    }
                }
            }
            return TlsParseResult::NoSni;
        }
    }

    return TlsParseResult::NoSni;
}

} // namespace dpi
