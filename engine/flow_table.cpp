#include "engine/flow_table.hpp"

#include "engine/dns_parser.hpp"
#include "engine/http_parser.hpp"
#include "engine/tls_parser.hpp"

#include <algorithm>

namespace dpi {

const char* domain_source_to_string(DomainSource src) {
    switch (src) {
        case DomainSource::None: return "none";
        case DomainSource::TlsSni: return "tls_sni";
        case DomainSource::HttpHost: return "http_host";
        case DomainSource::DnsQuery: return "dns_query";
    }
    return "none";
}

void StreamReassembler::add_segment(uint32_t seq, const uint8_t* data, size_t len) {
    if (finished || data == nullptr || len == 0) {
        return;
    }

    if (!initialized) {
        initialized = true;
        base_seq = seq;
    }

    // Wrap-safe signed offset relative to the first payload byte seen
    const int32_t rel = static_cast<int32_t>(seq - base_seq);
    if (rel < 0) {
        const size_t skip = static_cast<size_t>(-static_cast<int64_t>(rel));
        if (skip >= len) {
            return;
        }
        data += skip;
        len -= skip;
    }

    const size_t start = (rel > 0) ? static_cast<size_t>(rel) : 0;
    if (start >= kMaxTlsReassemblyBytes) {
        return;
    }

    const size_t max_write = kMaxTlsReassemblyBytes - start;
    const size_t to_write = std::min(len, max_write);
    const size_t needed_size = start + to_write;

    if (needed_size > buffer.size()) {
        buffer.resize(needed_size, 0);
        received.resize(needed_size, 0);
    }

    for (size_t i = 0; i < to_write; ++i) {
        if (!received[start + i]) {
            buffer[start + i] = data[i];
            received[start + i] = 1;
        }
    }
}

size_t StreamReassembler::contiguous_prefix_len() const {
    size_t n = 0;
    while (n < received.size() && received[n]) {
        ++n;
    }
    return n;
}

void StreamReassembler::clear_memory() {
    finished = true;
    std::vector<uint8_t>().swap(buffer);
    std::vector<uint8_t>().swap(received);
}

Flow& FlowTable::process_packet(const ParsedPacket& pkt,
                                uint32_t orig_packet_len,
                                uint32_t ts_sec,
                                uint32_t ts_subsec) {
    bool is_canonical_fwd = false;
    FlowKey key = FlowKey::make_canonical(
        pkt.src_ip, pkt.src_port,
        pkt.dst_ip, pkt.dst_port,
        pkt.ip_protocol,
        is_canonical_fwd);

    auto it = flows_.find(key);
    bool is_new = (it == flows_.end());
    if (is_new) {
        Flow f;
        f.key = key;
        f.client_ip = pkt.src_ip;
        f.client_port = pkt.src_port;
        f.server_ip = pkt.dst_ip;
        f.server_port = pkt.dst_port;
        f.protocol = pkt.ip_protocol;
        f.first_ts_sec = ts_sec;
        f.first_ts_subsec = ts_subsec;
        f.last_ts_sec = ts_sec;
        f.last_ts_subsec = ts_subsec;
        it = flows_.emplace(key, std::move(f)).first;
    }

    Flow& flow = it->second;
    const bool is_client_to_server =
        (pkt.src_ip == flow.client_ip && pkt.src_port == flow.client_port);

    if (is_client_to_server) {
        ++flow.packets_fwd;
        flow.bytes_fwd += orig_packet_len;
    } else {
        ++flow.packets_rev;
        flow.bytes_rev += orig_packet_len;
    }

    flow.last_ts_sec = ts_sec;
    flow.last_ts_subsec = ts_subsec;

    if (pkt.ip_protocol == kIpProtoTCP) {
        flow.tcp_flags_seen = static_cast<uint8_t>(flow.tcp_flags_seen | pkt.tcp_flags);
    }

    if (flow.domain_source == DomainSource::None && pkt.payload_len > 0 && pkt.payload != nullptr) {
        inspect_payload(flow, pkt, is_client_to_server);
    }

    return flow;
}

void FlowTable::inspect_payload(Flow& flow, const ParsedPacket& pkt, bool is_client_to_server) {
    if (pkt.ip_protocol == kIpProtoUDP) {
        // Check DNS on standard port 53 (or fallback if looks like DNS query)
        if (pkt.dst_port == 53 || pkt.src_port == 53) {
            std::string domain;
            bool is_resp = false;
            if (parse_dns_query_name(pkt.payload, pkt.payload_len, domain, is_resp)) {
                flow.domain = std::move(domain);
                flow.domain_source = DomainSource::DnsQuery;
            }
        }
        return;
    }

    if (pkt.ip_protocol != kIpProtoTCP) {
        return;
    }

    // 1. Try TLS ClientHello SNI (with bounded stream reassembly across segments)
    StreamReassembler& reasm = is_client_to_server ? flow.tls_reasm_fwd : flow.tls_reasm_rev;
    if (!reasm.finished) {
        reasm.add_segment(pkt.tcp_seq, pkt.payload, pkt.payload_len);
        const size_t prefix_len = reasm.contiguous_prefix_len();
        if (prefix_len > 0) {
            std::string sni;
            TlsParseResult res = parse_tls_client_hello_sni(reasm.buffer.data(), prefix_len, sni);
            if (res == TlsParseResult::Found) {
                flow.domain = std::move(sni);
                flow.domain_source = DomainSource::TlsSni;
                flow.tls_reasm_fwd.clear_memory();
                flow.tls_reasm_rev.clear_memory();
                return;
            } else if (res == TlsParseResult::NoSni || res == TlsParseResult::NotTls) {
                reasm.clear_memory();
            } else if (prefix_len >= kMaxTlsReassemblyBytes) {
                reasm.clear_memory();
            }
        }
    }

    // 2. Try HTTP/1.x Host header
    std::string host;
    if (parse_http_host(pkt.payload, pkt.payload_len, host)) {
        flow.domain = std::move(host);
        flow.domain_source = DomainSource::HttpHost;
        flow.tls_reasm_fwd.clear_memory();
        flow.tls_reasm_rev.clear_memory();
    }
}

} // namespace dpi
