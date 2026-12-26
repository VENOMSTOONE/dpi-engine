#pragma once

#include <cstddef>
#include <cstdint>

namespace dpi {

// Safe, zero-copy cursor over a raw byte buffer.
// Every read performs an overflow-safe bounds check before touching memory.
// Never performs unaligned pointer casts (avoids UB under UBSan and strict alignment).
class ByteReader {
public:
    ByteReader() : data_(nullptr), size_(0), offset_(0) {}

    ByteReader(const uint8_t* data, size_t size)
        : data_(data), size_(data ? size : 0), offset_(0) {}

    const uint8_t* data() const { return data_; }
    size_t size() const { return size_; }
    size_t offset() const { return offset_; }
    size_t remaining() const { return offset_ <= size_ ? (size_ - offset_) : 0; }
    bool at_end() const { return offset_ >= size_; }

    const uint8_t* current() const { return data_ ? (data_ + offset_) : nullptr; }

    bool can_read(size_t n) const {
        return data_ != nullptr && n <= remaining();
    }

    bool seek(size_t pos) {
        if (pos > size_) {
            return false;
        }
        offset_ = pos;
        return true;
    }

    bool skip(size_t n) {
        if (!can_read(n)) {
            return false;
        }
        offset_ += n;
        return true;
    }

    bool peek_u8(uint8_t& out) const {
        if (!can_read(1)) {
            return false;
        }
        out = data_[offset_];
        return true;
    }

    bool peek_u16_be(uint16_t& out) const {
        if (!can_read(2)) {
            return false;
        }
        out = static_cast<uint16_t>(
            (static_cast<uint16_t>(data_[offset_]) << 8) |
            static_cast<uint16_t>(data_[offset_ + 1]));
        return true;
    }

    bool read_u8(uint8_t& out) {
        if (!peek_u8(out)) {
            return false;
        }
        offset_ += 1;
        return true;
    }

    bool read_u16_be(uint16_t& out) {
        if (!peek_u16_be(out)) {
            return false;
        }
        offset_ += 2;
        return true;
    }

    bool read_u16_le(uint16_t& out) {
        if (!can_read(2)) {
            return false;
        }
        out = static_cast<uint16_t>(
            static_cast<uint16_t>(data_[offset_]) |
            (static_cast<uint16_t>(data_[offset_ + 1]) << 8));
        offset_ += 2;
        return true;
    }

    bool read_u24_be(uint32_t& out) {
        if (!can_read(3)) {
            return false;
        }
        out = (static_cast<uint32_t>(data_[offset_]) << 16) |
              (static_cast<uint32_t>(data_[offset_ + 1]) << 8) |
              static_cast<uint32_t>(data_[offset_ + 2]);
        offset_ += 3;
        return true;
    }

    bool read_u32_be(uint32_t& out) {
        if (!can_read(4)) {
            return false;
        }
        out = (static_cast<uint32_t>(data_[offset_]) << 24) |
              (static_cast<uint32_t>(data_[offset_ + 1]) << 16) |
              (static_cast<uint32_t>(data_[offset_ + 2]) << 8) |
              static_cast<uint32_t>(data_[offset_ + 3]);
        offset_ += 4;
        return true;
    }

    bool read_u32_le(uint32_t& out) {
        if (!can_read(4)) {
            return false;
        }
        out = static_cast<uint32_t>(data_[offset_]) |
              (static_cast<uint32_t>(data_[offset_ + 1]) << 8) |
              (static_cast<uint32_t>(data_[offset_ + 2]) << 16) |
              (static_cast<uint32_t>(data_[offset_ + 3]) << 24);
        offset_ += 4;
        return true;
    }

    bool read_u16(uint16_t& out, bool little_endian) {
        return little_endian ? read_u16_le(out) : read_u16_be(out);
    }

    bool read_u32(uint32_t& out, bool little_endian) {
        return little_endian ? read_u32_le(out) : read_u32_be(out);
    }

    bool read_bytes(size_t n, const uint8_t*& out_ptr) {
        if (!can_read(n)) {
            return false;
        }
        out_ptr = data_ + offset_;
        offset_ += n;
        return true;
    }

    bool slice(size_t n, ByteReader& out) {
        const uint8_t* ptr = nullptr;
        if (!read_bytes(n, ptr)) {
            return false;
        }
        out = ByteReader(ptr, n);
        return true;
    }

private:
    const uint8_t* data_;
    size_t size_;
    size_t offset_;
};

} // namespace dpi
