#include "engine/dns_parser.hpp"
#include "engine/flow_key.hpp"
#include "engine/flow_table.hpp"
#include "engine/http_parser.hpp"
#include "engine/packet_parser.hpp"
#include "engine/pcap_reader.hpp"
#include "engine/tls_parser.hpp"
#include "tests/test_framework.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace {

void test_canonical_flow_key() {
    bool fwd1 = false;
    bool fwd2 = false;
    dpi::FlowKey k1 = dpi::FlowKey::make_canonical(0x0A000001, 50000, 0xC0000201, 443, dpi::kIpProtoTCP, fwd1);
    dpi::FlowKey k2 = dpi::FlowKey::make_canonical(0xC0000201, 443, 0x0A000001, 50000, dpi::kIpProtoTCP, fwd2);
    DPI_CHECK(k1 == k2);
    DPI_CHECK(fwd1 != fwd2);
    DPI_CHECK_EQ(dpi::flow_key_shard_hash(k1), dpi::flow_key_shard_hash(k2));
}

void test_http_parser() {
    const std::string req = "GET /path HTTP/1.1\r\nUser-Agent: x\r\nhOsT:  Example.COM:443 \r\n\r\n";
    std::string host;
    DPI_CHECK(dpi::parse_http_host(reinterpret_cast<const uint8_t*>(req.data()), req.size(), host));
    DPI_CHECK_EQ(host, std::string("example.com"));

    const std::string bad = "NOTHTTP / HTTP/1.1\r\nHost: bad.example\r\n\r\n";
    DPI_CHECK(!dpi::parse_http_host(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(), host));
}

void test_dns_compression_loop_protection() {
    // DNS header (12 bytes) + self-pointing compression pointer at offset 12 (0xC0 0x0C)
    const uint8_t loop_pkt[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C,
        0x00, 0x01, 0x00, 0x01
    };
    std::string domain;
    bool is_resp = false;
    DPI_CHECK(!dpi::parse_dns_query_name(loop_pkt, sizeof(loop_pkt), domain, is_resp));
}

void test_tls_partial_returns_need_more() {
    const uint8_t prefix[] = {0x16, 0x03, 0x01, 0x00, 0x50, 0x01, 0x00, 0x00, 0x4c};
    std::string sni;
    DPI_CHECK_EQ(dpi::parse_tls_client_hello_sni(prefix, sizeof(prefix), sni), dpi::TlsParseResult::NeedMore);

    const uint8_t http[] = {'G', 'E', 'T', ' ', '/'};
    DPI_CHECK_EQ(dpi::parse_tls_client_hello_sni(http, sizeof(http), sni), dpi::TlsParseResult::NotTls);
}

void test_golden_sample_dpi(const std::string& samples_dir) {
    dpi::PcapReader reader;
    DPI_CHECK_EQ(reader.open_file(samples_dir + "/sample_dpi.pcap"), dpi::PcapStatus::Ok);

    dpi::FlowTable table;
    dpi::PcapPacket pkt;
    while (reader.read_next(pkt) == dpi::PcapStatus::Ok) {
        dpi::ParsedPacket parsed;
        if (dpi::parse_packet(pkt.data.data(), pkt.data.size(), reader.global_header().network, parsed) == dpi::ParseStatus::Ok) {
            table.process_packet(parsed, pkt.orig_len, pkt.ts_sec, pkt.ts_subsec);
        }
    }

    DPI_CHECK_EQ(table.size(), static_cast<size_t>(6));

    bool found_video = false;
    bool found_split_api = false;
    bool found_http_docs = false;
    bool found_dns_ads = false;
    bool found_chat = false;
    bool found_unknown = false;

    for (const auto& kv : table.flows()) {
        const dpi::Flow& f = kv.second;
        if (f.domain == "video.example.com") {
            found_video = true;
            DPI_CHECK_EQ(f.domain_source, dpi::DomainSource::TlsSni);
            DPI_CHECK_EQ(f.packets_fwd, static_cast<uint64_t>(1));
            DPI_CHECK_EQ(f.packets_rev, static_cast<uint64_t>(1));
        } else if (f.domain == "api.github.example") {
            found_split_api = true;
            DPI_CHECK_EQ(f.domain_source, dpi::DomainSource::TlsSni);
            DPI_CHECK_EQ(f.packets_fwd, static_cast<uint64_t>(3));
        } else if (f.domain == "docs.example.org") {
            found_http_docs = true;
            DPI_CHECK_EQ(f.domain_source, dpi::DomainSource::HttpHost);
            DPI_CHECK_EQ(f.packets_fwd, static_cast<uint64_t>(1));
            DPI_CHECK_EQ(f.packets_rev, static_cast<uint64_t>(1));
        } else if (f.domain == "ads.tracker.example") {
            found_dns_ads = true;
            DPI_CHECK_EQ(f.domain_source, dpi::DomainSource::DnsQuery);
            DPI_CHECK_EQ(f.packets_fwd, static_cast<uint64_t>(1));
            DPI_CHECK_EQ(f.packets_rev, static_cast<uint64_t>(1));
        } else if (f.domain == "chat.example.net") {
            found_chat = true;
            DPI_CHECK_EQ(f.domain_source, dpi::DomainSource::TlsSni);
        } else if (f.domain.empty()) {
            found_unknown = true;
            DPI_CHECK_EQ(f.domain_source, dpi::DomainSource::None);
        }
    }

    DPI_CHECK(found_video);
    DPI_CHECK(found_split_api);
    DPI_CHECK(found_http_docs);
    DPI_CHECK(found_dns_ads);
    DPI_CHECK(found_chat);
    DPI_CHECK(found_unknown);
}

} // namespace

void run_phase2_tests(const std::string& samples_dir) {
    test_canonical_flow_key();
    test_http_parser();
    test_dns_compression_loop_protection();
    test_tls_partial_returns_need_more();
    test_golden_sample_dpi(samples_dir);
}
