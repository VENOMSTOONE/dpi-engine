#include "engine/report.hpp"

#include "engine/packet_parser.hpp"

#include <cstdio>
#include <sstream>

namespace dpi {

std::string json_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (char ch : input) {
        const auto c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string build_json_report(const AnalysisResult& result) {
    std::ostringstream os;
    const auto& s = result.summary;

    os << "{\n";
    os << "  \"mode\": \"offline\",\n";
    os << "  \"ok\": " << (result.ok ? "true" : "false") << ",\n";
    if (!result.error.empty()) {
        os << "  \"error\": \"" << json_escape(result.error) << "\",\n";
    }
    os << "  \"summary\": {\n";
    os << "    \"total_packets\": " << s.total_packets << ",\n";
    os << "    \"parsed_packets\": " << s.parsed_packets << ",\n";
    os << "    \"malformed_packets\": " << s.malformed_packets << ",\n";
    os << "    \"unsupported_packets\": " << s.unsupported_packets << ",\n";
    os << "    \"allowed_packets\": " << s.allowed_packets << ",\n";
    os << "    \"blocked_packets\": " << s.blocked_packets << ",\n";
    os << "    \"total_bytes\": " << s.total_bytes << ",\n";
    os << "    \"allowed_bytes\": " << s.allowed_bytes << ",\n";
    os << "    \"blocked_bytes\": " << s.blocked_bytes << ",\n";
    os << "    \"total_flows\": " << s.total_flows << ",\n";
    os << "    \"blocked_flows\": " << s.blocked_flows << ",\n";
    os << "    \"threads\": " << s.threads << ",\n";
    os << "    \"truncated\": " << (s.truncated ? "true" : "false") << "\n";
    os << "  },\n";

    os << "  \"apps\": [\n";
    for (size_t i = 0; i < result.apps.size(); ++i) {
        const auto& a = result.apps[i];
        os << "    {"
           << "\"app\": \"" << json_escape(a.app) << "\", "
           << "\"flows\": " << a.flows << ", "
           << "\"packets\": " << a.packets << ", "
           << "\"bytes\": " << a.bytes << ", "
           << "\"blocked_flows\": " << a.blocked_flows
           << "}" << (i + 1 < result.apps.size() ? "," : "") << "\n";
    }
    os << "  ],\n";

    os << "  \"flows\": [\n";
    for (size_t i = 0; i < result.flows.size(); ++i) {
        const auto& f = result.flows[i];
        os << "    {"
           << "\"client_ip\": \"" << ipv4_to_string(f.client_ip) << "\", "
           << "\"client_port\": " << f.client_port << ", "
           << "\"server_ip\": \"" << ipv4_to_string(f.server_ip) << "\", "
           << "\"server_port\": " << f.server_port << ", "
           << "\"protocol\": \"" << protocol_to_string(f.protocol) << "\", "
           << "\"domain\": \"" << json_escape(f.domain) << "\", "
           << "\"domain_source\": \"" << domain_source_to_string(f.domain_source) << "\", "
           << "\"app\": \"" << json_escape(f.app) << "\", "
           << "\"packets_fwd\": " << f.packets_fwd << ", "
           << "\"bytes_fwd\": " << f.bytes_fwd << ", "
           << "\"packets_rev\": " << f.packets_rev << ", "
           << "\"bytes_rev\": " << f.bytes_rev << ", "
           << "\"total_packets\": " << f.total_packets() << ", "
           << "\"total_bytes\": " << f.total_bytes() << ", "
           << "\"tcp_flags\": " << static_cast<unsigned>(f.tcp_flags_seen) << ", "
           << "\"first_ts_sec\": " << f.first_ts_sec << ", "
           << "\"first_ts_subsec\": " << f.first_ts_subsec << ", "
           << "\"last_ts_sec\": " << f.last_ts_sec << ", "
           << "\"last_ts_subsec\": " << f.last_ts_subsec << ", "
           << "\"blocked\": " << (f.blocked ? "true" : "false") << ", "
           << "\"block_reason\": \"" << json_escape(f.block_reason) << "\""
           << "}" << (i + 1 < result.flows.size() ? "," : "") << "\n";
    }
    os << "  ]\n";
    os << "}\n";

    return os.str();
}

} // namespace dpi
