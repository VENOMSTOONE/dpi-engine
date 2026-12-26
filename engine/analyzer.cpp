#include "engine/analyzer.hpp"

#include "engine/packet_parser.hpp"
#include "engine/pcap_reader.hpp"
#include "engine/pcap_writer.hpp"

#include <algorithm>
#include <map>

namespace dpi {

void finalize_analysis(AnalysisResult& result,
                       FlowTable& table,
                       const RuleSet& rules) {
    result.flows.clear();
    result.flows.reserve(table.size());

    std::map<std::string, AppTrafficStat> app_map;
    uint64_t blocked_flows = 0;

    for (auto& kv : table.flows_mut()) {
        Flow& f = kv.second;
        f.app = rules.classify_domain(f.domain);
        BlockDecision decision = rules.evaluate(f);
        f.blocked = decision.blocked;
        f.block_reason = decision.reason;
        if (f.blocked) {
            ++blocked_flows;
        }

        auto& st = app_map[f.app];
        st.app = f.app;
        ++st.flows;
        st.packets += f.total_packets();
        st.bytes += f.total_bytes();
        if (f.blocked) {
            ++st.blocked_flows;
        }

        result.flows.push_back(f);
    }

    // Deterministic flow ordering by canonical 5-tuple
    std::sort(result.flows.begin(), result.flows.end(),
              [](const Flow& a, const Flow& b) {
                  return a.key < b.key;
              });

    result.apps.clear();
    result.apps.reserve(app_map.size());
    for (const auto& kv : app_map) {
        result.apps.push_back(kv.second);
    }
    std::sort(result.apps.begin(), result.apps.end(),
              [](const AppTrafficStat& a, const AppTrafficStat& b) {
                  if (a.bytes != b.bytes) return a.bytes > b.bytes;
                  return a.app < b.app;
              });

    result.summary.total_flows = result.flows.size();
    result.summary.blocked_flows = blocked_flows;
}

namespace {

AnalysisResult run_single_threaded(PcapReader& reader,
                                   const RuleSet& rules,
                                   bool write_filtered_to_memory,
                                   const std::string& out_pcap_path) {
    AnalysisResult result;
    result.global_header = reader.global_header();
    result.summary.threads = 1;

    struct PacketRecordRef {
        bool has_flow = false;
        FlowKey key{};
        PcapPacket pkt;
    };

    const bool need_filtered = write_filtered_to_memory || !out_pcap_path.empty();
    std::vector<PacketRecordRef> saved_packets;

    FlowTable table;
    PcapPacket pkt;
    while (true) {
        PcapStatus st = reader.read_next(pkt);
        if (st == PcapStatus::Eof) {
            break;
        }
        if (st != PcapStatus::Ok) {
            result.summary.truncated = true;
            break;
        }

        ++result.summary.total_packets;
        result.summary.total_bytes += pkt.orig_len;

        ParsedPacket parsed;
        ParseStatus ps = parse_packet(pkt.data.data(), pkt.data.size(),
                                      reader.global_header().network, parsed);
        FlowKey flow_key{};
        bool has_flow = false;
        if (ps == ParseStatus::Ok) {
            ++result.summary.parsed_packets;
            Flow& flow = table.process_packet(parsed, pkt.orig_len, pkt.ts_sec, pkt.ts_subsec);
            flow_key = flow.key;
            has_flow = true;
        } else if (ps == ParseStatus::Truncated || ps == ParseStatus::Malformed) {
            ++result.summary.malformed_packets;
        } else {
            ++result.summary.unsupported_packets;
        }

        if (need_filtered) {
            PacketRecordRef ref;
            ref.has_flow = has_flow;
            ref.key = flow_key;
            ref.pkt = std::move(pkt);
            saved_packets.push_back(std::move(ref));
            pkt = PcapPacket{};
        }
    }

    finalize_analysis(result, table, rules);

    if (need_filtered) {
        PcapWriter writer;
        if (write_filtered_to_memory) {
            writer.open_memory(reader.global_header());
        } else {
            if (!writer.open_file(out_pcap_path, reader.global_header())) {
                result.ok = false;
                result.error = "failed to open output PCAP: " + out_pcap_path;
                return result;
            }
        }

        for (const auto& ref : saved_packets) {
            bool blocked = false;
            if (ref.has_flow) {
                auto it = table.flows().find(ref.key);
                if (it != table.flows().end() && it->second.blocked) {
                    blocked = true;
                }
            }
            if (blocked) {
                ++result.summary.blocked_packets;
                result.summary.blocked_bytes += ref.pkt.orig_len;
            } else {
                ++result.summary.allowed_packets;
                result.summary.allowed_bytes += ref.pkt.orig_len;
                writer.write_packet(ref.pkt);
            }
        }
        writer.close();
        if (write_filtered_to_memory) {
            result.filtered_pcap = writer.take_memory_buffer();
        }
    } else {
        for (const auto& f : result.flows) {
            if (f.blocked) {
                result.summary.blocked_packets += f.total_packets();
                result.summary.blocked_bytes += f.total_bytes();
            } else {
                result.summary.allowed_packets += f.total_packets();
                result.summary.allowed_bytes += f.total_bytes();
            }
        }
    }

    result.ok = true;
    return result;
}

} // namespace

AnalysisResult analyze_pcap_memory(const uint8_t* data,
                                   size_t size,
                                   const RuleSet& rules,
                                   bool write_filtered_pcap) {
    PcapReader reader;
    PcapStatus st = reader.open_memory(data, size);
    if (st != PcapStatus::Ok) {
        AnalysisResult res;
        res.ok = false;
        res.error = reader.last_error().empty() ? pcap_status_to_string(st) : reader.last_error();
        return res;
    }
    return run_single_threaded(reader, rules, write_filtered_pcap, "");
}

AnalysisResult analyze_pcap_file(const std::string& input_path,
                                 const RuleSet& rules,
                                 const std::string& out_pcap_path) {
    PcapReader reader;
    PcapStatus st = reader.open_file(input_path);
    if (st != PcapStatus::Ok) {
        AnalysisResult res;
        res.ok = false;
        res.error = reader.last_error().empty() ? pcap_status_to_string(st) : reader.last_error();
        return res;
    }
    return run_single_threaded(reader, rules, false, out_pcap_path);
}

} // namespace dpi
