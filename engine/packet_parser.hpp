#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

constexpr uint16_t kEtherTypeIPv4 = 0x0800u;
constexpr uint16_t kEtherTypeARP  = 0x0806u;
constexpr uint16_t kEtherTypeVLAN = 0x8100u;
constexpr uint16_t kEtherTypeQinQ = 0x88a8u;
constexpr uint16_t kEtherTypeIPv6 = 0x86ddu;

constexpr uint8_t kIpProtoICMP = 1;
constexpr uint8_t kIpProtoTCP  = 6;
constexpr uint8_t kIpProtoUDP  = 17;

constexpr uint8_t kTcpFlagFIN = 0x01u;
constexpr uint8_t kTcpFlagSYN = 0x02u;
constexpr uint8_t kTcpFlagRST = 0x04u;
constexpr uint8_t kTcpFlagPSH = 0x08u;
constexpr uint8_t kTcpFlagACK = 0x10u;
constexpr uint8_t kTcpFlagURG = 0x20u;

enum class ParseStatus {
    Ok,
    Truncated,
    Malformed,
    UnsupportedLinkType,
    UnsupportedEtherType,
    UnsupportedIpVersion,
    UnsupportedProtocol
};

const char* parse_status_to_string(ParseStatus status);

struct ParsedPacket {
    // Link layer (Ethernet II + optional 802.1Q/802.1ad VLAN)
    std::array<uint8_t, 6> dst_mac{};
    std::array<uint8_t, 6> src_mac{};
    bool has_vlan = false;
    uint16_t vlan_id = 0;
    uint16_t ethertype = 0;

    // Network layer (IPv4 only)
    bool has_ipv4 = false;
    uint8_t ip_header_len = 0;
    uint16_t ip_total_len = 0;
    uint8_t ip_ttl = 0;
    uint8_t ip_protocol = 0;
    uint32_t src_ip = 0; // host byte order (e.g. 0x0A000001 == 10.0.0.1)
    uint32_t dst_ip = 0;

    // Transport layer (TCP or UDP)
    bool has_l4 = false;
    uint16_t src_port = 0; // host byte order
    uint16_t dst_port = 0;

    // TCP-specific
    uint32_t tcp_seq = 0;
    uint32_t tcp_ack = 0;
    uint8_t tcp_header_len = 0;
    uint8_t tcp_flags = 0;

    // UDP-specific
    uint16_t udp_length = 0;

    // Application payload slice (points into caller's raw packet buffer)
    const uint8_t* payload = nullptr;
    size_t payload_offset = 0;
    size_t payload_len = 0;
};

// Parses Ethernet II -> (optional VLAN) -> IPv4 -> TCP/UDP with strict bounds checks.
ParseStatus parse_packet(const uint8_t* data, size_t len, uint32_t link_type, ParsedPacket& out);

// Formatting helpers
std::string ipv4_to_string(uint32_t ip_host_order);
bool parse_ipv4_string(const std::string& str, uint32_t& out_host_order);
std::string mac_to_string(const std::array<uint8_t, 6>& mac);
std::string protocol_to_string(uint8_t ip_proto);

} // namespace dpi
