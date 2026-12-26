#include "engine/bounded_queue.hpp"
#include "engine/report.hpp"
#include "engine/rules.hpp"
#include "engine/threaded_engine.hpp"
#include "tests/test_framework.hpp"

#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

namespace {

std::vector<uint8_t> read_file_bytes(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

std::string normalize_threads_field(std::string json, uint32_t threads) {
    const std::string needle = "\"threads\": " + std::to_string(threads);
    const std::string repl = "\"threads\": N";
    const size_t pos = json.find(needle);
    if (pos != std::string::npos) {
        json.replace(pos, needle.size(), repl);
    }
    return json;
}

void test_bounded_queue() {
    dpi::BoundedQueue<int> q(4);
    constexpr int kCount = 500;
    int sum = 0;

    std::thread consumer([&]() {
        int val = 0;
        while (q.pop(val)) {
            sum += val;
        }
    });

    std::thread producer([&]() {
        for (int i = 1; i <= kCount; ++i) {
            DPI_CHECK(q.push(i));
        }
        q.close();
    });

    producer.join();
    consumer.join();

    DPI_CHECK_EQ(sum, (kCount * (kCount + 1)) / 2);
}

void test_determinism_across_threads(const std::string& samples_dir) {
    dpi::RuleSet rules;
    std::string err;
    DPI_CHECK(rules.load_file(samples_dir + "/rules.json", err));

    const std::vector<uint8_t> raw = read_file_bytes(samples_dir + "/sample_dpi.pcap");
    DPI_CHECK(!raw.empty());

    const dpi::AnalysisResult base =
        dpi::analyze_pcap_memory_threaded(raw.data(), raw.size(), rules, true, 1);
    DPI_CHECK(base.ok);
    const std::string base_json = normalize_threads_field(dpi::build_json_report(base), 1);

    for (uint32_t n : {2u, 4u, 8u}) {
        const dpi::AnalysisResult r =
            dpi::analyze_pcap_memory_threaded(raw.data(), raw.size(), rules, true, n, 2);
        DPI_CHECK(r.ok);
        const std::string r_json = normalize_threads_field(dpi::build_json_report(r), n);
        DPI_CHECK_EQ(r_json, base_json);
        DPI_CHECK_EQ(r.filtered_pcap.size(), base.filtered_pcap.size());
        DPI_CHECK(r.filtered_pcap == base.filtered_pcap);
    }
}

} // namespace

void run_phase4_tests(const std::string& samples_dir) {
    test_bounded_queue();
    test_determinism_across_threads(samples_dir);
}
