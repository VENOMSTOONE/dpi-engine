#include "engine/byte_reader.hpp"
#include "engine/packet_parser.hpp"
#include "engine/pcap_reader.hpp"
#include "tests/test_framework.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

void test_byte_reader() {
    const uint8_t buf[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    dpi::ByteReader r(buf, sizeof(buf));

    DPI_CHECK_EQ(r.remaining(), static_cast<size_t>(7));

    uint8_t u8 = 0;
    uint16_t u16 = 0;
    uint32_t u32 = 0;

    DPI_CHECK(r.read_u8(u8));
    DPI_CHECK_EQ(u8, static_cast<uint8_t>(0x01));

    DPI_CHECK(r.read_u16_be(u16));
    DPI_CHECK_EQ(u16, static_cast<uint16_t>(0x0203));

    DPI_CHECK(r.read_u32_le(u32));
    DPI_CHECK_EQ(u32, static_cast<uint32_t>(0x07060504));

    DPI_CHECK(r.at_end());
    DPI_CHECK(!r.read_u8(u8));
    DPI_CHECK(!r.read_u16_be(u16));
    DPI_CHECK(!r.read_u32_be(u32));
    DPI_CHECK(!r.skip(1));

    // Overflow-safe check: requesting huge length must fail cleanly
    DPI_CHECK(!r.can_read(static_cast<size_t>(-1)));
    DPI_CHECK(!r.skip(static_cast<size_t>(-1)));

    // Slice test
    dpi::ByteReader r2(buf, sizeof(buf));
    dpi::ByteReader sub;
    DPI_CHECK(r2.slice(3, sub));
    DPI_CHECK_EQ(sub.remaining(), static_cast<size_t>(3));
    DPI_CHECK_EQ(r2.remaining(), static_cast<size_t>(4));
    DPI_CHECK(sub.read_u24_be(u32));
    DPI_CHECK_EQ(u32, static_cast<uint32_t>(0x010203));
    DPI_CHECK(sub.at_end());
}

void test_ipv4_string_helpers() {
    uint32_t ip = 0;
    DPI_CHECK(dpi::parse_ipv4_string("10.0.0.1", ip));
    DPI_CHECK_EQ(ip, static_cast<uint32_t>(0x0A000001));
    DPI_CHECK_EQ(dpi::ipv4_to_string(ip), std::string("10.0.0.1"));

    DPI_CHECK(dpi::parse_ipv4_string("192.0.2.255", ip));
    DPI_CHECK_EQ(dpi::ipv4_to_string(ip), std::string("192.0.2.255"));

    DPI_CHECK(!dpi::parse_ipv4_string("256.0.0.1", ip));
    DPI_CHECK(!dpi::parse_ipv4_string("10.0.0", ip));
    DPI_CHECK(!dpi::parse_ipv4_string("10.0.0.01", ip));
    DPI_CHECK(!dpi::parse_ipv4_string("abc", ip));
}

void test_pcap_reader_and_samples(const std::string& samples_dir) {
    // 1. Classic little-endian sample
    dpi::PcapReader reader;
    DPI_CHECK_EQ(reader.open_file(samples_dir + "/sample_basic.pcap"), dpi::PcapStatus::Ok);
    DPI_CHECK(reader.global_header().little_endian);
    DPI_CHECK_EQ(reader.global_header().network, dpi::kLinkTypeEthernet);

    std::vector<dpi::PcapPacket> pkts;
    dpi::PcapPacket pkt;
    while (reader.read_next(pkt) == dpi::PcapStatus::Ok) {
        pkts.push_back(pkt);
    }
    DPI_CHECK_EQ(pkts.size(), static_cast<size_t>(7));

    // Packet 0: TCP 10.0.0.10:51234 -> 192.0.2.10:443 payload "hello-tcp"
    dpi::ParsedPacket p;
    DPI_CHECK_EQ(dpi::parse_packet(pkts[0].data.data(), pkts[0].data.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Ok);
    DPI_CHECK(p.has_ipv4 && p.has_l4);
    DPI_CHECK_EQ(dpi::ipv4_to_string(p.src_ip), std::string("10.0.0.10"));
    DPI_CHECK_EQ(dpi::ipv4_to_string(p.dst_ip), std::string("192.0.2.10"));
    DPI_CHECK_EQ(p.src_port, static_cast<uint16_t>(51234));
    DPI_CHECK_EQ(p.dst_port, static_cast<uint16_t>(443));
    DPI_CHECK_EQ(p.ip_protocol, dpi::kIpProtoTCP);
    DPI_CHECK_EQ(std::string(reinterpret_cast<const char*>(p.payload), p.payload_len), std::string("hello-tcp"));

    // Packet 1: UDP 10.0.0.10:53001 -> 198.51.100.53:53 payload "hello-udp"
    DPI_CHECK_EQ(dpi::parse_packet(pkts[1].data.data(), pkts[1].data.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Ok);
    DPI_CHECK_EQ(p.ip_protocol, dpi::kIpProtoUDP);
    DPI_CHECK_EQ(p.dst_port, static_cast<uint16_t>(53));
    DPI_CHECK_EQ(std::string(reinterpret_cast<const char*>(p.payload), p.payload_len), std::string("hello-udp"));

    // Packet 2: VLAN 100 tagged TCP
    DPI_CHECK_EQ(dpi::parse_packet(pkts[2].data.data(), pkts[2].data.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Ok);
    DPI_CHECK(p.has_vlan);
    DPI_CHECK_EQ(p.vlan_id, static_cast<uint16_t>(100));
    DPI_CHECK_EQ(std::string(reinterpret_cast<const char*>(p.payload), p.payload_len), std::string("GET /"));

    // Packet 3: IP options (24 bytes) + TCP options (24 bytes)
    DPI_CHECK_EQ(dpi::parse_packet(pkts[3].data.data(), pkts[3].data.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Ok);
    DPI_CHECK_EQ(p.ip_header_len, static_cast<uint8_t>(24));
    DPI_CHECK_EQ(p.tcp_header_len, static_cast<uint8_t>(24));
    DPI_CHECK_EQ(std::string(reinterpret_cast<const char*>(p.payload), p.payload_len), std::string("opt"));

    // Packet 4: Ethernet padding must be excluded from payload
    DPI_CHECK_EQ(dpi::parse_packet(pkts[4].data.data(), pkts[4].data.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Ok);
    DPI_CHECK_EQ(std::string(reinterpret_cast<const char*>(p.payload), p.payload_len), std::string("pad"));

    // Packet 5: ICMP -> UnsupportedProtocol (with IPv4 parsed)
    DPI_CHECK_EQ(dpi::parse_packet(pkts[5].data.data(), pkts[5].data.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::UnsupportedProtocol);
    DPI_CHECK(p.has_ipv4);
    DPI_CHECK_EQ(p.ip_protocol, dpi::kIpProtoICMP);

    // Packet 6: IPv6 -> UnsupportedEtherType
    DPI_CHECK_EQ(dpi::parse_packet(pkts[6].data.data(), pkts[6].data.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::UnsupportedEtherType);
    DPI_CHECK_EQ(p.ethertype, dpi::kEtherTypeIPv6);

    // 2. Big-endian classic sample
    dpi::PcapReader be_reader;
    DPI_CHECK_EQ(be_reader.open_file(samples_dir + "/sample_bigendian.pcap"), dpi::PcapStatus::Ok);
    DPI_CHECK(!be_reader.global_header().little_endian);
    DPI_CHECK_EQ(be_reader.read_next(pkt), dpi::PcapStatus::Ok);
    DPI_CHECK_EQ(be_reader.read_next(pkt), dpi::PcapStatus::Ok);
    DPI_CHECK_EQ(be_reader.read_next(pkt), dpi::PcapStatus::Eof);

    // 3. Truncated sample: first packet OK, second returns Truncated cleanly
    dpi::PcapReader tr_reader;
    DPI_CHECK_EQ(tr_reader.open_file(samples_dir + "/sample_truncated.pcap"), dpi::PcapStatus::Ok);
    DPI_CHECK_EQ(tr_reader.read_next(pkt), dpi::PcapStatus::Ok);
    DPI_CHECK_EQ(tr_reader.read_next(pkt), dpi::PcapStatus::Truncated);
}

void test_malformed_inputs() {
    dpi::PcapReader r;
    // Empty buffer
    DPI_CHECK_EQ(r.open_memory(nullptr, 0), dpi::PcapStatus::Malformed);
    // PCAPNG magic
    const uint8_t pcapng[24] = {0x0a, 0x0d, 0x0d, 0x0a};
    DPI_CHECK_EQ(r.open_memory(pcapng, sizeof(pcapng)), dpi::PcapStatus::UnsupportedFormat);
    // Random magic
    const uint8_t bad[24] = {0xde, 0xad, 0xbe, 0xef};
    DPI_CHECK_EQ(r.open_memory(bad, sizeof(bad)), dpi::PcapStatus::Malformed);

    // Truncated ethernet
    dpi::ParsedPacket p;
    const uint8_t tiny[5] = {1, 2, 3, 4, 5};
    DPI_CHECK_EQ(dpi::parse_packet(tiny, sizeof(tiny), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Truncated);

    // Bad IPv4 IHL (< 5)
    std::vector<uint8_t> bad_ihl(54, 0);
    bad_ihl[12] = 0x08;
    bad_ihl[13] = 0x00;
    bad_ihl[14] = 0x42; // version 4, IHL 2 (invalid)
    DPI_CHECK_EQ(dpi::parse_packet(bad_ihl.data(), bad_ihl.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Malformed);

    // Bad IPv4 version
    bad_ihl[14] = 0x65; // version 6 inside 0x0800 frame
    DPI_CHECK_EQ(dpi::parse_packet(bad_ihl.data(), bad_ihl.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::UnsupportedIpVersion);

    // Bad TCP data offset (< 5)
    std::vector<uint8_t> bad_tcp(54, 0);
    bad_tcp[12] = 0x08;
    bad_tcp[13] = 0x00;
    bad_tcp[14] = 0x45;
    bad_tcp[16] = 0x00;
    bad_tcp[17] = 40; // total_len = 40
    bad_tcp[23] = dpi::kIpProtoTCP;
    bad_tcp[46] = 0x20; // data offset = 2 words (8 bytes, invalid)
    DPI_CHECK_EQ(dpi::parse_packet(bad_tcp.data(), bad_tcp.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Malformed);

    // Bad UDP length (< 8)
    std::vector<uint8_t> bad_udp(42, 0);
    bad_udp[12] = 0x08;
    bad_udp[13] = 0x00;
    bad_udp[14] = 0x45;
    bad_udp[16] = 0x00;
    bad_udp[17] = 28; // total_len = 28
    bad_udp[23] = dpi::kIpProtoUDP;
    bad_udp[38] = 0x00;
    bad_udp[39] = 0x04; // UDP length = 4 (invalid)
    DPI_CHECK_EQ(dpi::parse_packet(bad_udp.data(), bad_udp.size(), dpi::kLinkTypeEthernet, p), dpi::ParseStatus::Malformed);
}

} // namespace

void run_phase1_tests(const std::string& samples_dir) {
    test_byte_reader();
    test_ipv4_string_helpers();
    test_pcap_reader_and_samples(samples_dir);
    test_malformed_inputs();
}
