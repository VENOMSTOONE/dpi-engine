#include "engine/pcap_writer.hpp"

namespace dpi {

bool PcapWriter::open_file(const std::string& path, const PcapGlobalHeader& hdr) {
    close();
    file_.open(path, std::ios::binary | std::ios::trunc);
    if (!file_.is_open()) {
        return false;
    }
    target_ = Target::File;
    write_global_header(hdr);
    return file_.good();
}

void PcapWriter::open_memory(const PcapGlobalHeader& hdr) {
    close();
    target_ = Target::Memory;
    write_global_header(hdr);
}

void PcapWriter::close() {
    if (file_.is_open()) {
        file_.close();
    }
    target_ = Target::None;
}

void PcapWriter::write_bytes(const uint8_t* data, size_t len) {
    if (len == 0) {
        return;
    }
    if (target_ == Target::Memory) {
        mem_.insert(mem_.end(), data, data + len);
    } else if (target_ == Target::File) {
        file_.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    }
}

void PcapWriter::write_u16_le(uint16_t v) {
    const uint8_t b[2] = {
        static_cast<uint8_t>(v & 0xFFu),
        static_cast<uint8_t>((v >> 8) & 0xFFu)
    };
    write_bytes(b, 2);
}

void PcapWriter::write_u32_le(uint32_t v) {
    const uint8_t b[4] = {
        static_cast<uint8_t>(v & 0xFFu),
        static_cast<uint8_t>((v >> 8) & 0xFFu),
        static_cast<uint8_t>((v >> 16) & 0xFFu),
        static_cast<uint8_t>((v >> 24) & 0xFFu)
    };
    write_bytes(b, 4);
}

void PcapWriter::write_global_header(const PcapGlobalHeader& hdr) {
    const uint32_t magic = hdr.nanoseconds ? kPcapMagicNsecLE : kPcapMagicUsecLE;
    write_u32_le(magic);
    write_u16_le(2);
    write_u16_le(4);
    write_u32_le(static_cast<uint32_t>(hdr.thiszone));
    write_u32_le(hdr.sigfigs);
    write_u32_le(hdr.snaplen > 0 ? hdr.snaplen : 65535u);
    write_u32_le(hdr.network > 0 ? hdr.network : kLinkTypeEthernet);
}

bool PcapWriter::write_packet(const PcapPacket& pkt) {
    if (target_ == Target::None) {
        return false;
    }
    const uint32_t incl_len = static_cast<uint32_t>(pkt.data.size());
    write_u32_le(pkt.ts_sec);
    write_u32_le(pkt.ts_subsec);
    write_u32_le(incl_len);
    write_u32_le(pkt.orig_len >= incl_len ? pkt.orig_len : incl_len);
    write_bytes(pkt.data.data(), pkt.data.size());
    ++packets_written_;
    return (target_ == Target::Memory) ? true : file_.good();
}

} // namespace dpi
