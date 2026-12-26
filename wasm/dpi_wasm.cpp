#include "engine/analyzer.hpp"
#include "engine/report.hpp"
#include "engine/rules.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#ifdef __EMSCRIPTEN__
#include <emscripten/emscripten.h>
#define DPI_EXPORT EMSCRIPTEN_KEEPALIVE
#else
#define DPI_EXPORT
#endif

namespace {

// Retained results from the most recent single-threaded WASM analysis call.
std::string g_last_report_json;
std::vector<uint8_t> g_last_filtered_pcap;

void set_error(const std::string& msg) {
    dpi::AnalysisResult err;
    err.ok = false;
    err.error = msg;
    g_last_report_json = dpi::build_json_report(err);
    g_last_filtered_pcap.clear();
}

} // namespace

extern "C" {

// Runs the offline DPI engine on an in-memory classic PCAP buffer and rules JSON.
// Returns 1 on success, 0 on error (details in dpi_get_report_ptr / len).
DPI_EXPORT int dpi_analyze(const uint8_t* pcap_ptr,
                           size_t pcap_len,
                           const char* rules_json_ptr,
                           size_t rules_json_len) {
    if (pcap_ptr == nullptr || pcap_len == 0) {
        set_error("Empty PCAP buffer.");
        return 0;
    }

    // Enforce 20 MiB client-side cap inside the engine too
    constexpr size_t kMaxBrowserPcapBytes = 20u * 1024u * 1024u;
    if (pcap_len > kMaxBrowserPcapBytes) {
        set_error("PCAP exceeds 20 MB browser limit.");
        return 0;
    }

    dpi::RuleSet rules;
    if (rules_json_ptr != nullptr && rules_json_len > 0) {
        std::string rules_text(rules_json_ptr, rules_json_len);
        std::string err;
        if (!rules.load_json(rules_text, err)) {
            set_error("Invalid rules JSON: " + err);
            return 0;
        }
    }

    dpi::AnalysisResult res = dpi::analyze_pcap_memory(pcap_ptr, pcap_len, rules, true);
    g_last_report_json = dpi::build_json_report(res);
    if (res.ok) {
        g_last_filtered_pcap = std::move(res.filtered_pcap);
        return 1;
    }
    g_last_filtered_pcap.clear();
    return 0;
}

DPI_EXPORT const char* dpi_get_report_ptr() {
    return g_last_report_json.c_str();
}

DPI_EXPORT size_t dpi_get_report_len() {
    return g_last_report_json.size();
}

DPI_EXPORT const uint8_t* dpi_get_filtered_pcap_ptr() {
    return g_last_filtered_pcap.empty() ? nullptr : g_last_filtered_pcap.data();
}

DPI_EXPORT size_t dpi_get_filtered_pcap_len() {
    return g_last_filtered_pcap.size();
}

DPI_EXPORT void dpi_clear_results() {
    std::string().swap(g_last_report_json);
    std::vector<uint8_t>().swap(g_last_filtered_pcap);
}

} // extern "C"
