#include "engine/analyzer.hpp"
#include "engine/dns_parser.hpp"
#include "engine/http_parser.hpp"
#include "engine/packet_parser.hpp"
#include "engine/pcap_reader.hpp"
#include "engine/rules.hpp"
#include "engine/tls_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <random>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // 1. Fuzz L2-L4 packet parser
    dpi::ParsedPacket pkt;
    (void)dpi::parse_packet(data, size, dpi::kLinkTypeEthernet, pkt);

    // 2. Fuzz L7 parsers directly
    std::string out;
    (void)dpi::parse_tls_client_hello_sni(data, size, out);
    (void)dpi::parse_http_host(data, size, out);
    bool is_resp = false;
    (void)dpi::parse_dns_query_name(data, size, out, is_resp);

    // 3. Fuzz full PCAP reader + analysis pipeline (cap size to keep fuzzing fast)
    if (size <= 65536) {
        dpi::RuleSet rules;
        (void)dpi::analyze_pcap_memory(data, size, rules, false);
    }

    return 0;
}

#ifndef DPI_LIBFUZZER
int main() {
    std::mt19937 rng(0xC0FFEE42u);
    std::uniform_int_distribution<int> len_dist(0, 512);
    std::uniform_int_distribution<int> byte_dist(0, 255);

    std::vector<uint8_t> buf;
    constexpr int kIterations = 25000;
    for (int i = 0; i < kIterations; ++i) {
        const size_t n = static_cast<size_t>(len_dist(rng));
        buf.resize(n);
        for (size_t j = 0; j < n; ++j) {
            buf[j] = static_cast<uint8_t>(byte_dist(rng));
        }
        // Bias some inputs with valid PCAP/TLS/DNS prefixes to reach deeper branches
        if (i % 5 == 0 && n >= 4) {
            buf[0] = 0xd4; buf[1] = 0xc3; buf[2] = 0xb2; buf[3] = 0xa1;
        } else if (i % 5 == 1 && n >= 3) {
            buf[0] = 0x16; buf[1] = 0x03; buf[2] = 0x01;
        } else if (i % 5 == 2 && n >= 4) {
            buf[0] = 'G'; buf[1] = 'E'; buf[2] = 'T'; buf[3] = ' ';
        }
        LLVMFuzzerTestOneInput(buf.data(), buf.size());
    }

    std::cout << "Fuzz stress completed: " << kIterations << " iterations, 0 crashes\n";
    return 0;
}
#endif
