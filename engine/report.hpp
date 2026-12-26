#pragma once

#include "engine/flow_table.hpp"
#include "engine/pcap_reader.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dpi {

struct AppTrafficStat {
    std::string app;
    uint64_t flows = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t blocked_flows = 0;
};

struct AnalysisSummary {
    uint64_t total_packets = 0;
    uint64_t parsed_packets = 0;
    uint64_t malformed_packets = 0;
    uint64_t unsupported_packets = 0;
    uint64_t allowed_packets = 0;
    uint64_t blocked_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t allowed_bytes = 0;
    uint64_t blocked_bytes = 0;
    uint64_t total_flows = 0;
    uint64_t blocked_flows = 0;
    uint32_t threads = 1;
    bool truncated = false;
};

struct AnalysisResult {
    bool ok = false;
    std::string error;
    PcapGlobalHeader global_header{};
    AnalysisSummary summary{};
    std::vector<Flow> flows;            // sorted deterministically by canonical FlowKey
    std::vector<AppTrafficStat> apps;   // sorted by bytes desc, then app asc
    std::vector<uint8_t> filtered_pcap; // populated when memory filtering is requested
};

// Produces a deterministic JSON report string for an AnalysisResult.
std::string build_json_report(const AnalysisResult& result);

// Proper JSON string escaping helper.
std::string json_escape(const std::string& input);

} // namespace dpi
