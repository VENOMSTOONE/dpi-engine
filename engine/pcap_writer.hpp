#pragma once

#include "engine/pcap_reader.hpp"

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace dpi {

// Writes classic little-endian PCAP output either to a file or an in-memory buffer.
class PcapWriter {
public:
    bool open_file(const std::string& path, const PcapGlobalHeader& hdr);
    void open_memory(const PcapGlobalHeader& hdr);

    bool write_packet(const PcapPacket& pkt);
    void close();

    uint64_t packets_written() const { return packets_written_; }
    const std::vector<uint8_t>& memory_buffer() const { return mem_; }
    std::vector<uint8_t> take_memory_buffer() { return std::move(mem_); }

private:
    void write_bytes(const uint8_t* data, size_t len);
    void write_u16_le(uint16_t v);
    void write_u32_le(uint32_t v);
    void write_global_header(const PcapGlobalHeader& hdr);

    enum class Target { None, File, Memory };
    Target target_ = Target::None;
    std::ofstream file_;
    std::vector<uint8_t> mem_;
    uint64_t packets_written_ = 0;
};

} // namespace dpi
