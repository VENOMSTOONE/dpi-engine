#include "engine/packet_parser.hpp"

#include "engine/byte_reader.hpp"
#include "engine/pcap_reader.hpp"

#include <cstdio>
#include <cstring>

namespace dpi {

const char* parse_status_to_string(ParseStatus status) {
    switch (status) {
        case ParseStatus::Ok: return "ok";
        case ParseStatus::Truncated: return "truncated";
        case ParseStatus::Malformed: return "malformed";
        case ParseStatus::UnsupportedLinkType: return "unsupported_link_type";
        case ParseStatus::UnsupportedEtherType: return "unsupported_ethertype";
        case ParseStatus::UnsupportedIpVersion: return "unsupported_ip_version";
        case ParseStatus::UnsupportedProtocol: return "unsupported_protocol";
    }
    return "unknown";
}

ParseStatus parse_packet(const uint8_t* data, size_t len, uint32_t link_type, ParsedPacket& out) {
    out = ParsedPacket{};

    if (link_type != kLinkTypeEthernet) {
        return ParseStatus::UnsupportedLinkType;
    }

    if (data == nullptr || len == 0) {
        return ParseStatus::Truncated;
    }

    ByteReader reader(data, len);

    // Ethernet II header (14 bytes)
    const uint8_t* dst_mac_ptr = nullptr;
    const uint8_t* src_mac_ptr = nullptr;
    uint16_t ethertype = 0;
    if (!reader.read_bytes(6, dst_mac_ptr) ||
        !reader.read_bytes(6, src_mac_ptr) ||
        !reader.read_u16_be(ethertype)) {
        return ParseStatus::Truncated;
    }
    std::memcpy(out.dst_mac.data(), dst_mac_ptr, 6);
    std::memcpy(out.src_mac.data(), src_mac_ptr, 6);

    // Handle up to 2 stacked VLAN tags (802.1Q / 802.1ad)
    for (int depth = 0; depth < 2 && (ethertype == kEtherTypeVLAN || ethertype == kEtherTypeQinQ); ++depth) {
        uint16_t tci = 0;
        if (!reader.read_u16_be(tci) || !reader.read_u16_be(ethertype)) {
            return ParseStatus::Truncated;
        }
        out.has_vlan = true;
        out.vlan_id = static_cast<uint16_t>(tci & 0x0FFFu);
    }
    out.ethertype = ethertype;

    if (ethertype != kEtherTypeIPv4) {
        return ParseStatus::UnsupportedEtherType;
    }

    // IPv4 header (minimum 20 bytes)
    const size_t ip_start = reader.offset();
    uint8_t ver_ihl = 0;
    uint8_t tos = 0;
    uint16_t total_len = 0;
    uint16_t id = 0;
    uint16_t flags_frag = 0;
    uint8_t ttl = 0;
    uint8_t proto = 0;
    uint16_t checksum = 0;
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;

    if (!reader.read_u8(ver_ihl) ||
        !reader.read_u8(tos) ||
        !reader.read_u16_be(total_len) ||
        !reader.read_u16_be(id) ||
        !reader.read_u16_be(flags_frag) ||
        !reader.read_u8(ttl) ||
        !reader.read_u8(proto) ||
        !reader.read_u16_be(checksum) ||
        !reader.read_u32_be(src_ip) ||
        !reader.read_u32_be(dst_ip)) {
        return ParseStatus::Truncated;
    }

    const uint8_t version = static_cast<uint8_t>((ver_ihl >> 4) & 0x0Fu);
    if (version != 4) {
        return ParseStatus::UnsupportedIpVersion;
    }

    const uint8_t ihl_bytes = static_cast<uint8_t>((ver_ihl & 0x0Fu) * 4u);
    if (ihl_bytes < 20) {
        return ParseStatus::Malformed;
    }

    if (total_len < ihl_bytes) {
        return ParseStatus::Malformed;
    }

    const size_t avail_from_ip = len - ip_start;
    if (total_len > avail_from_ip) {
        return ParseStatus::Truncated;
    }

    // Skip IPv4 options if IHL > 20 bytes
    if (ihl_bytes > 20) {
        if (!reader.skip(static_cast<size_t>(ihl_bytes - 20))) {
            return ParseStatus::Truncated;
        }
    }

    out.has_ipv4 = true;
    out.ip_header_len = ihl_bytes;
    out.ip_total_len = total_len;
    out.ip_ttl = ttl;
    out.ip_protocol = proto;
    out.src_ip = src_ip;
    out.dst_ip = dst_ip;

    // Slice to declared IPv4 payload length so Ethernet trailer padding is excluded.
    const size_t ip_payload_len = static_cast<size_t>(total_len - ihl_bytes);
    const size_t l4_start_in_packet = reader.offset();
    ByteReader l4_reader;
    if (!reader.slice(ip_payload_len, l4_reader)) {
        return ParseStatus::Truncated;
    }

    if (proto == kIpProtoTCP) {
        uint16_t src_port = 0;
        uint16_t dst_port = 0;
        uint32_t seq = 0;
        uint32_t ack = 0;
        uint8_t data_offset_reserved = 0;
        uint8_t flags = 0;
        uint16_t window = 0;
        uint16_t tcp_checksum = 0;
        uint16_t urgent = 0;

        if (!l4_reader.read_u16_be(src_port) ||
            !l4_reader.read_u16_be(dst_port) ||
            !l4_reader.read_u32_be(seq) ||
            !l4_reader.read_u32_be(ack) ||
            !l4_reader.read_u8(data_offset_reserved) ||
            !l4_reader.read_u8(flags) ||
            !l4_reader.read_u16_be(window) ||
            !l4_reader.read_u16_be(tcp_checksum) ||
            !l4_reader.read_u16_be(urgent)) {
            return ParseStatus::Truncated;
        }

        const uint8_t tcp_hdr_len = static_cast<uint8_t>(((data_offset_reserved >> 4) & 0x0Fu) * 4u);
        if (tcp_hdr_len < 20) {
            return ParseStatus::Malformed;
        }
        if (tcp_hdr_len > ip_payload_len) {
            return ParseStatus::Truncated;
        }
        if (tcp_hdr_len > 20) {
            if (!l4_reader.skip(static_cast<size_t>(tcp_hdr_len - 20))) {
                return ParseStatus::Truncated;
            }
        }

        out.has_l4 = true;
        out.src_port = src_port;
        out.dst_port = dst_port;
        out.tcp_seq = seq;
        out.tcp_ack = ack;
        out.tcp_header_len = tcp_hdr_len;
        out.tcp_flags = flags;
        out.payload_offset = l4_start_in_packet + l4_reader.offset();
        out.payload_len = l4_reader.remaining();
        out.payload = out.payload_len > 0 ? (data + out.payload_offset) : nullptr;
        return ParseStatus::Ok;
    }

    if (proto == kIpProtoUDP) {
        uint16_t src_port = 0;
        uint16_t dst_port = 0;
        uint16_t udp_len = 0;
        uint16_t udp_checksum = 0;

        if (!l4_reader.read_u16_be(src_port) ||
            !l4_reader.read_u16_be(dst_port) ||
            !l4_reader.read_u16_be(udp_len) ||
            !l4_reader.read_u16_be(udp_checksum)) {
            return ParseStatus::Truncated;
        }

        if (udp_len < 8) {
            return ParseStatus::Malformed;
        }
        if (udp_len > ip_payload_len) {
            return ParseStatus::Truncated;
        }

        out.has_l4 = true;
        out.src_port = src_port;
        out.dst_port = dst_port;
        out.udp_length = udp_len;
        out.payload_offset = l4_start_in_packet + l4_reader.offset();
        out.payload_len = static_cast<size_t>(udp_len - 8);
        out.payload = out.payload_len > 0 ? (data + out.payload_offset) : nullptr;
        return ParseStatus::Ok;
    }

    return ParseStatus::UnsupportedProtocol;
}

std::string ipv4_to_string(uint32_t ip_host_order) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip_host_order >> 24) & 0xFFu,
                  (ip_host_order >> 16) & 0xFFu,
                  (ip_host_order >> 8) & 0xFFu,
                  ip_host_order & 0xFFu);
    return std::string(buf);
}

bool parse_ipv4_string(const std::string& str, uint32_t& out_host_order) {
    uint32_t octets[4] = {0, 0, 0, 0};
    int part = 0;
    uint32_t value = 0;
    int digits = 0;

    for (size_t i = 0; i <= str.size(); ++i) {
        if (i == str.size() || str[i] == '.') {
            if (digits == 0 || value > 255 || part >= 4) {
                return false;
            }
            octets[part++] = value;
            value = 0;
            digits = 0;
        } else if (str[i] >= '0' && str[i] <= '9') {
            if (digits > 0 && value == 0) {
                return false; // reject leading zeros like "01"
            }
            value = value * 10 + static_cast<uint32_t>(str[i] - '0');
            ++digits;
            if (digits > 3 || value > 255) {
                return false;
            }
        } else {
            return false;
        }
    }

    if (part != 4) {
        return false;
    }
    out_host_order = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    return true;
}

std::string mac_to_string(const std::array<uint8_t, 6>& mac) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buf);
}

std::string protocol_to_string(uint8_t ip_proto) {
    switch (ip_proto) {
        case kIpProtoICMP: return "ICMP";
        case kIpProtoTCP:  return "TCP";
        case kIpProtoUDP:  return "UDP";
        default: return "IP/" + std::to_string(ip_proto);
    }
}

} // namespace dpi
