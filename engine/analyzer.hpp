#pragma once

#include "engine/report.hpp"
#include "engine/rules.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

// Single-threaded offline analysis (also used for WASM).
// Reads classic PCAP from memory or disk, classifies all flows, evaluates rules,
// and optionally produces a filtered PCAP containing only allowed packets.
AnalysisResult analyze_pcap_memory(const uint8_t* data,
                                   size_t size,
                                   const RuleSet& rules,
                                   bool write_filtered_pcap);

AnalysisResult analyze_pcap_file(const std::string& input_path,
                                 const RuleSet& rules,
                                 const std::string& out_pcap_path);

// Shared finalization helper: classifies flows, applies block rules, sorts flows
// and app traffic stats deterministically.
void finalize_analysis(AnalysisResult& result,
                       FlowTable& table,
                       const RuleSet& rules);

} // namespace dpi
