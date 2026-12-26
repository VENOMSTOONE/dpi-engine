#pragma once

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace dpi {

constexpr uint32_t kPcapMagicUsecLE = 0xa1b2c3d4u;
constexpr uint32_t kPcapMagicUsecBE = 0xd4c3b2a1u;
constexpr uint32_t kPcapMagicNsecLE = 0xa1b23c4du;
constexpr uint32_t kPcapMagicNsecBE = 0x4d3cb2a1u;
constexpr uint32_t kPcapNgSectionMagic = 0x0a0d0d0au;

constexpr uint32_t kPcapGlobalHeaderSize = 24;
constexpr uint32_t kPcapPacketHeaderSize = 16;
constexpr uint32_t kMaxPacketCaptureLen = 262144u; // 256 KiB safety cap

constexpr uint32_t kLinkTypeEthernet = 1;

struct PcapGlobalHeader {
    uint32_t magic_number = 0;
    uint16_t version_major = 0;
    uint16_t version_minor = 0;
    int32_t thiszone = 0;
    uint32_t sigfigs = 0;
    uint32_t snaplen = 0;
    uint32_t network = 0;
    bool little_endian = true;
    bool nanoseconds = false;
};

struct PcapPacket {
    uint64_t seq_id = 0;
    uint32_t ts_sec = 0;
    uint32_t ts_subsec = 0; // microseconds (or nanoseconds if header.nanoseconds)
    uint32_t incl_len = 0;
    uint32_t orig_len = 0;
    std::vector<uint8_t> data;
};

enum class PcapStatus {
    Ok,
    Eof,
    Truncated,
    Malformed,
    UnsupportedFormat,
    IoError
};

const char* pcap_status_to_string(PcapStatus status);

// Reads classic PCAP files from either disk or an in-memory buffer.
// Supports both little-endian and big-endian byte order and micro/nanosecond timestamps.
// PCAPNG is detected and rejected cleanly as unsupported.
class PcapReader {
public:
    PcapReader() = default;

    PcapStatus open_file(const std::string& path);
    PcapStatus open_memory(const uint8_t* data, size_t size);
    void close();

    bool is_open() const { return open_; }
    const PcapGlobalHeader& global_header() const { return header_; }
    const std::string& last_error() const { return last_error_; }
    uint64_t packets_read() const { return next_seq_id_; }

    PcapStatus read_next(PcapPacket& out);

private:
    PcapStatus parse_global_header(const uint8_t* buf, size_t len);
    bool read_exact(uint8_t* dst, size_t n, size_t& bytes_got);

    enum class Source { None, File, Memory };

    Source source_ = Source::None;
    bool open_ = false;
    std::ifstream file_;
    const uint8_t* mem_data_ = nullptr;
    size_t mem_size_ = 0;
    size_t mem_offset_ = 0;

    PcapGlobalHeader header_{};
    uint64_t next_seq_id_ = 0;
    std::string last_error_;
};

} // namespace dpi
