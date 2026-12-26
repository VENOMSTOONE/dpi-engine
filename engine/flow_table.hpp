#pragma once

#include "engine/flow_key.hpp"
#include "engine/packet_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace dpi {

constexpr size_t kMaxTlsReassemblyBytes = 4096u;

enum class DomainSource {
    None,
    TlsSni,
    HttpHost,
    DnsQuery
};

const char* domain_source_to_string(DomainSource src);

// Bounded per-direction TCP stream reassembly buffer for inspecting ClientHellos
// split across multiple TCP segments (including out-of-order / overlapping segments).
struct StreamReassembler {
    bool initialized = false;
    bool finished = false;
    uint32_t base_seq = 0;
    std::vector<uint8_t> buffer;
    std::vector<uint8_t> received; // 1 if byte at index has been filled, 0 otherwise

    void add_segment(uint32_t seq, const uint8_t* data, size_t len);
    size_t contiguous_prefix_len() const;
    void clear_memory();
};

struct Flow {
    FlowKey key{};

    // First-seen orientation (usually client -> server) for readable display
    uint32_t client_ip = 0;
    uint16_t client_port = 0;
    uint32_t server_ip = 0;
    uint16_t server_port = 0;
    uint8_t protocol = 0;

    // Bidirectional counters (relative to first-seen client -> server)
    uint64_t packets_fwd = 0;
    uint64_t bytes_fwd = 0;
    uint64_t packets_rev = 0;
    uint64_t bytes_rev = 0;

    // Timestamps (seconds + subsec from PCAP record header)
    uint32_t first_ts_sec = 0;
    uint32_t first_ts_subsec = 0;
    uint32_t last_ts_sec = 0;
    uint32_t last_ts_subsec = 0;

    uint8_t tcp_flags_seen = 0;

    // Identified metadata
    std::string domain;
    DomainSource domain_source = DomainSource::None;
    std::string app = "Unknown";

    // Policy decision (Phase 3)
    bool blocked = false;
    std::string block_reason;

    // Internal reassembly state (cleared once identified or capped)
    StreamReassembler tls_reasm_fwd;
    StreamReassembler tls_reasm_rev;

    uint64_t total_packets() const { return packets_fwd + packets_rev; }
    uint64_t total_bytes() const { return bytes_fwd + bytes_rev; }
};

class FlowTable {
public:
    Flow& process_packet(const ParsedPacket& pkt,
                         uint32_t orig_packet_len,
                         uint32_t ts_sec,
                         uint32_t ts_subsec);

    const std::unordered_map<FlowKey, Flow, FlowKeyHash>& flows() const { return flows_; }
    std::unordered_map<FlowKey, Flow, FlowKeyHash>& flows_mut() { return flows_; }
    size_t size() const { return flows_.size(); }
    void clear() { flows_.clear(); }

private:
    void inspect_payload(Flow& flow, const ParsedPacket& pkt, bool is_client_to_server);

    std::unordered_map<FlowKey, Flow, FlowKeyHash> flows_;
};

} // namespace dpi
