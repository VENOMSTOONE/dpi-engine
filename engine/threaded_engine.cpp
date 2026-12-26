#include "engine/threaded_engine.hpp"

#include "engine/analyzer.hpp"
#include "engine/bounded_queue.hpp"
#include "engine/flow_key.hpp"
#include "engine/packet_parser.hpp"
#include "engine/pcap_reader.hpp"
#include "engine/pcap_writer.hpp"

#include <algorithm>
#include <memory>
#include <thread>
#include <vector>

namespace dpi {

namespace {

struct WorkItem {
    uint64_t seq_id = 0;
    uint32_t ts_sec = 0;
    uint32_t ts_subsec = 0;
    uint32_t orig_len = 0;
    ParsedPacket parsed{};
    std::vector<uint8_t> raw_data;
};

struct SavedPacket {
    bool has_flow = false;
    FlowKey key{};
    PcapPacket pkt;
};

AnalysisResult run_threaded(PcapReader& reader,
                            const RuleSet& rules,
                            bool write_filtered_to_memory,
                            const std::string& out_pcap_path,
                            uint32_t num_threads,
                            size_t queue_capacity) {
    if (num_threads <= 1) {
        // Defer directly to single-threaded path via caller wrappers
        num_threads = 1;
    }

    AnalysisResult result;
    result.global_header = reader.global_header();
    result.summary.threads = num_threads;

    const bool need_filtered = write_filtered_to_memory || !out_pcap_path.empty();
    const uint32_t link_type = reader.global_header().network;

    // Create N bounded queues and N disjoint worker FlowTable shards.
    std::vector<std::unique_ptr<BoundedQueue<WorkItem>>> queues;
    queues.reserve(num_threads);
    for (uint32_t i = 0; i < num_threads; ++i) {
        queues.push_back(std::make_unique<BoundedQueue<WorkItem>>(queue_capacity));
    }

    std::vector<FlowTable> shards(num_threads);
    std::vector<std::thread> workers;
    workers.reserve(num_threads);

    for (uint32_t w = 0; w < num_threads; ++w) {
        workers.emplace_back([&queues, &shards, w]() {
            WorkItem item;
            FlowTable& local_table = shards[w];
            while (queues[w]->pop(item)) {
                // Rebind payload pointer to this item's own buffer (safe after move)
                if (item.parsed.payload_len > 0 &&
                    item.parsed.payload_offset <= item.raw_data.size() &&
                    item.parsed.payload_len <= item.raw_data.size() - item.parsed.payload_offset) {
                    item.parsed.payload = item.raw_data.data() + item.parsed.payload_offset;
                } else {
                    item.parsed.payload = nullptr;
                    item.parsed.payload_len = 0;
                }
                local_table.process_packet(item.parsed, item.orig_len, item.ts_sec, item.ts_subsec);
            }
        });
    }

    // Reader loop (runs on calling thread to avoid an extra thread spawn + copy)
    std::vector<SavedPacket> saved_packets;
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
        ParseStatus ps = parse_packet(pkt.data.data(), pkt.data.size(), link_type, parsed);

        FlowKey flow_key{};

        if (ps == ParseStatus::Ok) {
            ++result.summary.parsed_packets;
            bool is_fwd = false;
            flow_key = FlowKey::make_canonical(
                parsed.src_ip, parsed.src_port,
                parsed.dst_ip, parsed.dst_port,
                parsed.ip_protocol, is_fwd);

            const size_t shard_idx = static_cast<size_t>(
                flow_key_shard_hash(flow_key) % static_cast<uint64_t>(num_threads));

            WorkItem item;
            item.seq_id = pkt.seq_id;
            item.ts_sec = pkt.ts_sec;
            item.ts_subsec = pkt.ts_subsec;
            item.orig_len = pkt.orig_len;
            item.parsed = parsed;
            item.parsed.payload = nullptr; // will be rebound inside worker

            if (need_filtered) {
                item.raw_data = pkt.data; // copy needed because we also retain pkt for filtered PCAP
                SavedPacket sp;
                sp.has_flow = true;
                sp.key = flow_key;
                sp.pkt = std::move(pkt);
                saved_packets.push_back(std::move(sp));
                pkt = PcapPacket{};
            } else {
                item.raw_data = std::move(pkt.data);
                pkt = PcapPacket{};
            }

            queues[shard_idx]->push(std::move(item));
        } else {
            if (ps == ParseStatus::Truncated || ps == ParseStatus::Malformed) {
                ++result.summary.malformed_packets;
            } else {
                ++result.summary.unsupported_packets;
            }
            if (need_filtered) {
                SavedPacket sp;
                sp.has_flow = false;
                sp.pkt = std::move(pkt);
                saved_packets.push_back(std::move(sp));
                pkt = PcapPacket{};
            }
        }
    }

    // Close all queues and wait for all workers to finish draining
    for (auto& q : queues) {
        q->close();
    }
    for (auto& t : workers) {
        t.join();
    }

    // Merge disjoint FlowTable shards (keys are guaranteed non-overlapping)
    FlowTable merged;
    for (auto& shard : shards) {
        for (auto& kv : shard.flows_mut()) {
            merged.flows_mut().emplace(kv.first, std::move(kv.second));
        }
    }

    finalize_analysis(result, merged, rules);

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

        // Packets are already in exact original seq_id order!
        for (const auto& sp : saved_packets) {
            bool blocked = false;
            if (sp.has_flow) {
                auto it = merged.flows().find(sp.key);
                if (it != merged.flows().end() && it->second.blocked) {
                    blocked = true;
                }
            }
            if (blocked) {
                ++result.summary.blocked_packets;
                result.summary.blocked_bytes += sp.pkt.orig_len;
            } else {
                ++result.summary.allowed_packets;
                result.summary.allowed_bytes += sp.pkt.orig_len;
                writer.write_packet(sp.pkt);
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

AnalysisResult analyze_pcap_file_threaded(const std::string& input_path,
                                          const RuleSet& rules,
                                          const std::string& out_pcap_path,
                                          uint32_t num_threads,
                                          size_t queue_capacity) {
    if (num_threads <= 1) {
        return analyze_pcap_file(input_path, rules, out_pcap_path);
    }
    PcapReader reader;
    PcapStatus st = reader.open_file(input_path);
    if (st != PcapStatus::Ok) {
        AnalysisResult res;
        res.ok = false;
        res.error = reader.last_error().empty() ? pcap_status_to_string(st) : reader.last_error();
        return res;
    }
    return run_threaded(reader, rules, false, out_pcap_path, num_threads, queue_capacity);
}

AnalysisResult analyze_pcap_memory_threaded(const uint8_t* data,
                                            size_t size,
                                            const RuleSet& rules,
                                            bool write_filtered_pcap,
                                            uint32_t num_threads,
                                            size_t queue_capacity) {
    if (num_threads <= 1) {
        return analyze_pcap_memory(data, size, rules, write_filtered_pcap);
    }
    PcapReader reader;
    PcapStatus st = reader.open_memory(data, size);
    if (st != PcapStatus::Ok) {
        AnalysisResult res;
        res.ok = false;
        res.error = reader.last_error().empty() ? pcap_status_to_string(st) : reader.last_error();
        return res;
    }
    return run_threaded(reader, rules, write_filtered_pcap, "", num_threads, queue_capacity);
}

} // namespace dpi
