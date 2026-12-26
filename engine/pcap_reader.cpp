#include "engine/pcap_reader.hpp"

#include "engine/byte_reader.hpp"

#include <cstring>

namespace dpi {

const char* pcap_status_to_string(PcapStatus status) {
    switch (status) {
        case PcapStatus::Ok: return "ok";
        case PcapStatus::Eof: return "eof";
        case PcapStatus::Truncated: return "truncated";
        case PcapStatus::Malformed: return "malformed";
        case PcapStatus::UnsupportedFormat: return "unsupported_format";
        case PcapStatus::IoError: return "io_error";
    }
    return "unknown";
}

void PcapReader::close() {
    if (file_.is_open()) {
        file_.close();
    }
    source_ = Source::None;
    open_ = false;
    mem_data_ = nullptr;
    mem_size_ = 0;
    mem_offset_ = 0;
    header_ = PcapGlobalHeader{};
    next_seq_id_ = 0;
    last_error_.clear();
}

PcapStatus PcapReader::open_file(const std::string& path) {
    close();
    file_.open(path, std::ios::binary);
    if (!file_.is_open()) {
        last_error_ = "failed to open PCAP file: " + path;
        return PcapStatus::IoError;
    }
    source_ = Source::File;

    uint8_t hdr_buf[kPcapGlobalHeaderSize];
    size_t got = 0;
    if (!read_exact(hdr_buf, kPcapGlobalHeaderSize, got)) {
        close();
        last_error_ = "truncated PCAP global header";
        return got == 0 ? PcapStatus::Malformed : PcapStatus::Truncated;
    }

    PcapStatus status = parse_global_header(hdr_buf, kPcapGlobalHeaderSize);
    if (status != PcapStatus::Ok) {
        std::string err = last_error_;
        close();
        last_error_ = err;
        return status;
    }
    open_ = true;
    return PcapStatus::Ok;
}

PcapStatus PcapReader::open_memory(const uint8_t* data, size_t size) {
    close();
    if (data == nullptr && size > 0) {
        last_error_ = "null buffer with non-zero size";
        return PcapStatus::Malformed;
    }
    source_ = Source::Memory;
    mem_data_ = data;
    mem_size_ = size;
    mem_offset_ = 0;

    if (size < kPcapGlobalHeaderSize) {
        last_error_ = "truncated PCAP global header";
        source_ = Source::None;
        return size == 0 ? PcapStatus::Malformed : PcapStatus::Truncated;
    }

    uint8_t hdr_buf[kPcapGlobalHeaderSize];
    size_t got = 0;
    read_exact(hdr_buf, kPcapGlobalHeaderSize, got);

    PcapStatus status = parse_global_header(hdr_buf, kPcapGlobalHeaderSize);
    if (status != PcapStatus::Ok) {
        std::string err = last_error_;
        close();
        last_error_ = err;
        return status;
    }
    open_ = true;
    return PcapStatus::Ok;
}

PcapStatus PcapReader::parse_global_header(const uint8_t* buf, size_t len) {
    ByteReader reader(buf, len);
    uint32_t magic_le = 0;
    if (!reader.read_u32_le(magic_le)) {
        last_error_ = "failed to read PCAP magic number";
        return PcapStatus::Truncated;
    }

    if (magic_le == kPcapNgSectionMagic) {
        last_error_ = "PCAPNG format is not supported; convert to classic PCAP";
        return PcapStatus::UnsupportedFormat;
    }

    bool little_endian = true;
    bool nanoseconds = false;
    if (magic_le == kPcapMagicUsecLE) {
        little_endian = true;
        nanoseconds = false;
    } else if (magic_le == kPcapMagicUsecBE) {
        little_endian = false;
        nanoseconds = false;
    } else if (magic_le == kPcapMagicNsecLE) {
        little_endian = true;
        nanoseconds = true;
    } else if (magic_le == kPcapMagicNsecBE) {
        little_endian = false;
        nanoseconds = true;
    } else {
        last_error_ = "invalid PCAP magic number";
        return PcapStatus::Malformed;
    }

    uint16_t major = 0;
    uint16_t minor = 0;
    uint32_t thiszone_u = 0;
    uint32_t sigfigs = 0;
    uint32_t snaplen = 0;
    uint32_t network = 0;

    if (!reader.read_u16(major, little_endian) ||
        !reader.read_u16(minor, little_endian) ||
        !reader.read_u32(thiszone_u, little_endian) ||
        !reader.read_u32(sigfigs, little_endian) ||
        !reader.read_u32(snaplen, little_endian) ||
        !reader.read_u32(network, little_endian)) {
        last_error_ = "truncated PCAP global header";
        return PcapStatus::Truncated;
    }

    if (major != 2) {
        last_error_ = "unsupported PCAP version (expected 2.x)";
        return PcapStatus::UnsupportedFormat;
    }

    header_.magic_number = magic_le;
    header_.version_major = major;
    header_.version_minor = minor;
    header_.thiszone = static_cast<int32_t>(thiszone_u);
    header_.sigfigs = sigfigs;
    header_.snaplen = snaplen;
    header_.network = network;
    header_.little_endian = little_endian;
    header_.nanoseconds = nanoseconds;
    return PcapStatus::Ok;
}

bool PcapReader::read_exact(uint8_t* dst, size_t n, size_t& bytes_got) {
    bytes_got = 0;
    if (n == 0) {
        return true;
    }
    if (source_ == Source::Memory) {
        size_t avail = mem_offset_ <= mem_size_ ? (mem_size_ - mem_offset_) : 0;
        size_t to_copy = n < avail ? n : avail;
        if (to_copy > 0 && dst != nullptr) {
            std::memcpy(dst, mem_data_ + mem_offset_, to_copy);
        }
        mem_offset_ += to_copy;
        bytes_got = to_copy;
        return bytes_got == n;
    }
    if (source_ == Source::File) {
        file_.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n));
        bytes_got = static_cast<size_t>(file_.gcount());
        return bytes_got == n;
    }
    return false;
}

PcapStatus PcapReader::read_next(PcapPacket& out) {
    if (!open_) {
        last_error_ = "PCAP reader is not open";
        return PcapStatus::IoError;
    }

    uint8_t hdr_buf[kPcapPacketHeaderSize];
    size_t got = 0;
    if (!read_exact(hdr_buf, kPcapPacketHeaderSize, got)) {
        if (got == 0) {
            return PcapStatus::Eof;
        }
        last_error_ = "truncated PCAP packet header";
        return PcapStatus::Truncated;
    }

    ByteReader reader(hdr_buf, kPcapPacketHeaderSize);
    uint32_t ts_sec = 0;
    uint32_t ts_subsec = 0;
    uint32_t incl_len = 0;
    uint32_t orig_len = 0;

    if (!reader.read_u32(ts_sec, header_.little_endian) ||
        !reader.read_u32(ts_subsec, header_.little_endian) ||
        !reader.read_u32(incl_len, header_.little_endian) ||
        !reader.read_u32(orig_len, header_.little_endian)) {
        last_error_ = "truncated PCAP packet header";
        return PcapStatus::Truncated;
    }

    if (incl_len > kMaxPacketCaptureLen) {
        last_error_ = "PCAP packet incl_len exceeds safety limit";
        return PcapStatus::Malformed;
    }

    out.seq_id = next_seq_id_;
    out.ts_sec = ts_sec;
    out.ts_subsec = ts_subsec;
    out.incl_len = incl_len;
    out.orig_len = orig_len;
    out.data.resize(incl_len);

    if (incl_len > 0) {
        size_t body_got = 0;
        if (!read_exact(out.data.data(), incl_len, body_got)) {
            out.data.clear();
            last_error_ = "truncated PCAP packet payload";
            return PcapStatus::Truncated;
        }
    }

    ++next_seq_id_;
    return PcapStatus::Ok;
}

} // namespace dpi
