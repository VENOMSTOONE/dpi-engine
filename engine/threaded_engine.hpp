#pragma once

#include "engine/report.hpp"
#include "engine/rules.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

constexpr size_t kDefaultQueueCapacity = 1024u;

// Multithreaded offline DPI pipeline:
//   1 reader thread (PCAP read + L2-L4 parse + canonical 5-tuple hash)
//   -> N bounded queues
//   -> N worker threads (each exclusively owns its FlowTable shard; zero flow locks)
//   -> deterministic merge sorted by canonical FlowKey (and seq_id for filtered PCAP)
//
// When num_threads <= 1, falls back to the single-threaded fast path.
AnalysisResult analyze_pcap_file_threaded(const std::string& input_path,
                                          const RuleSet& rules,
                                          const std::string& out_pcap_path,
                                          uint32_t num_threads,
                                          size_t queue_capacity = kDefaultQueueCapacity);

AnalysisResult analyze_pcap_memory_threaded(const uint8_t* data,
                                            size_t size,
                                            const RuleSet& rules,
                                            bool write_filtered_pcap,
                                            uint32_t num_threads,
                                            size_t queue_capacity = kDefaultQueueCapacity);

} // namespace dpi
