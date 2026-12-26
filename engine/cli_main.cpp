#include "engine/analyzer.hpp"
#include "engine/report.hpp"
#include "engine/rules.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

namespace {

void print_usage(const char* prog) {
    std::cerr << "DPI Engine (offline classic PCAP analyzer and filter)\n"
              << "Usage:\n"
              << "  " << prog << " --input <file.pcap> [--rules <rules.json>] "
              << "[--out-pcap <filtered.pcap>] [--out-json <report.json>]\n";
}

} // namespace

int main(int argc, char** argv) {
    std::string input_path;
    std::string rules_path;
    std::string out_pcap_path;
    std::string out_json_path;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next = [&](std::string& dst) -> bool {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << arg << "\n";
                return false;
            }
            dst = argv[++i];
            return true;
        };

        if (arg == "--input" || arg == "-i") {
            if (!next(input_path)) return 1;
        } else if (arg == "--rules" || arg == "-r") {
            if (!next(rules_path)) return 1;
        } else if (arg == "--out-pcap") {
            if (!next(out_pcap_path)) return 1;
        } else if (arg == "--out-json") {
            if (!next(out_json_path)) return 1;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    if (input_path.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    dpi::RuleSet rules;
    if (!rules_path.empty()) {
        std::string err;
        if (!rules.load_file(rules_path, err)) {
            std::cerr << "Error loading rules: " << err << "\n";
            return 1;
        }
    }

    dpi::AnalysisResult res = dpi::analyze_pcap_file(input_path, rules, out_pcap_path);
    if (!res.ok) {
        std::cerr << "Error analyzing PCAP: " << res.error << "\n";
        return 1;
    }

    const std::string json = dpi::build_json_report(res);
    if (!out_json_path.empty()) {
        std::ofstream jf(out_json_path, std::ios::binary | std::ios::trunc);
        if (!jf.is_open()) {
            std::cerr << "Error opening JSON output: " << out_json_path << "\n";
            return 1;
        }
        jf << json;
    } else {
        std::cout << json;
    }

    return 0;
}
