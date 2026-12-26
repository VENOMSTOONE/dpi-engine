#include "engine/analyzer.hpp"
#include "engine/pcap_reader.hpp"
#include "engine/report.hpp"
#include "engine/rules.hpp"
#include "tests/test_framework.hpp"

#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> read_file_bytes(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

void test_domain_matching_and_rules_json() {
    DPI_CHECK(dpi::RuleSet::domain_matches("video.example.com", "video.example.com"));
    DPI_CHECK(dpi::RuleSet::domain_matches("SUB.EXAMPLE.COM", "*.example.com"));
    DPI_CHECK(dpi::RuleSet::domain_matches("example.com", "*.example.com"));
    DPI_CHECK(!dpi::RuleSet::domain_matches("notexample.com", "*.example.com"));

    dpi::RuleSet rules;
    std::string err;
    const std::string good_json = R"({
        "app_rules": [
            { "pattern": "*.video.example.com", "app": "Streaming" },
            { "pattern": "chat.example.net", "app": "Messaging" }
        ],
        "block_ips": ["203.0.113.99"],
        "block_domains": ["*.tracker.example"],
        "block_apps": ["Messaging"]
    })";
    DPI_CHECK(rules.load_json(good_json, err));
    DPI_CHECK_EQ(rules.classify_domain("cdn.video.example.com"), std::string("Streaming"));
    DPI_CHECK_EQ(rules.classify_domain("unknown.test"), std::string("Unknown"));

    // Invalid IP in block_ips must fail cleanly
    const std::string bad_ip = R"({"block_ips": ["999.1.1.1"]})";
    DPI_CHECK(!rules.load_json(bad_ip, err));

    // Malformed JSON must fail cleanly
    DPI_CHECK(!rules.load_json("{not valid", err));
}

void test_filter_and_report_golden(const std::string& samples_dir) {
    dpi::RuleSet rules;
    std::string err;
    DPI_CHECK(rules.load_file(samples_dir + "/rules.json", err));

    const std::vector<uint8_t> raw = read_file_bytes(samples_dir + "/sample_dpi.pcap");
    DPI_CHECK(!raw.empty());

    dpi::AnalysisResult res = dpi::analyze_pcap_memory(raw.data(), raw.size(), rules, true);
    DPI_CHECK(res.ok);
    DPI_CHECK_EQ(res.summary.total_flows, static_cast<uint64_t>(6));
    DPI_CHECK_EQ(res.summary.total_packets, static_cast<uint64_t>(11));
    // Blocked flows: 203.0.113.99 (1 pkt) + ads.tracker.example (2 pkts) = 2 flows, 3 pkts
    DPI_CHECK_EQ(res.summary.blocked_flows, static_cast<uint64_t>(2));
    DPI_CHECK_EQ(res.summary.blocked_packets, static_cast<uint64_t>(3));
    DPI_CHECK_EQ(res.summary.allowed_packets, static_cast<uint64_t>(8));

    // Re-read the filtered PCAP bytes and verify exact allowed packet count
    dpi::PcapReader filtered_reader;
    DPI_CHECK_EQ(filtered_reader.open_memory(res.filtered_pcap.data(), res.filtered_pcap.size()),
                 dpi::PcapStatus::Ok);
    dpi::PcapPacket pkt;
    uint64_t out_count = 0;
    while (filtered_reader.read_next(pkt) == dpi::PcapStatus::Ok) {
        ++out_count;
    }
    DPI_CHECK_EQ(out_count, static_cast<uint64_t>(8));

    // Verify JSON report contains expected fields and is deterministic
    const std::string json1 = dpi::build_json_report(res);
    const std::string json2 = dpi::build_json_report(res);
    DPI_CHECK_EQ(json1, json2);
    DPI_CHECK(json1.find("\"mode\": \"offline\"") != std::string::npos);
    DPI_CHECK(json1.find("\"api.github.example\"") != std::string::npos);
    DPI_CHECK(json1.find("blocked_ip:203.0.113.99") != std::string::npos);
    DPI_CHECK(json1.find("blocked_domain:*.tracker.example") != std::string::npos);
}

void test_block_by_app(const std::string& samples_dir) {
    dpi::RuleSet rules;
    std::string err;
    const std::string json = R"({
        "app_rules": [
            { "pattern": "video.example.com", "app": "Streaming" }
        ],
        "block_apps": ["Streaming"]
    })";
    DPI_CHECK(rules.load_json(json, err));

    const std::vector<uint8_t> raw = read_file_bytes(samples_dir + "/sample_dpi.pcap");
    dpi::AnalysisResult res = dpi::analyze_pcap_memory(raw.data(), raw.size(), rules, true);
    DPI_CHECK(res.ok);
    DPI_CHECK_EQ(res.summary.blocked_flows, static_cast<uint64_t>(1));
    DPI_CHECK_EQ(res.summary.blocked_packets, static_cast<uint64_t>(2));
}

} // namespace

void run_phase3_tests(const std::string& samples_dir) {
    test_domain_matching_and_rules_json();
    test_filter_and_report_golden(samples_dir);
    test_block_by_app(samples_dir);
}
