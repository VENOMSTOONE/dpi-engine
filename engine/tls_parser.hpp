#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

enum class TlsParseResult {
    Found,      // SNI extracted successfully
    NeedMore,   // Valid TLS record/ClientHello prefix, waiting for more TCP bytes
    NoSni,      // Complete ClientHello parsed, no SNI extension present
    NotTls      // Not a TLS handshake ClientHello
};

// Parses a TLS ClientHello (possibly starting mid-record if contiguous from byte 0)
// and extracts the Server Name Indication (SNI) host_name value (extension 0x0000).
// Every read is bounds-checked via ByteReader.
TlsParseResult parse_tls_client_hello_sni(const uint8_t* data, size_t len, std::string& out_sni);

} // namespace dpi
