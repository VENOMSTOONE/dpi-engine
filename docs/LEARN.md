# DPI Engine — Learning Notes & Interview Prep

Plain-English explanations of what was built in each phase, why the design choices matter, and likely interview questions with concise answers.

---

## Phase 1: PCAP Reader and Bounds-Checked Packet Parsers

### What we built
- **`engine/byte_reader.hpp`**: A zero-copy cursor over raw packet bytes. Every integer or slice read checks bounds using `n <= remaining()` (overflow-safe) and reconstructs multi-byte integers from individual bytes (big-endian or little-endian).
- **`engine/pcap_reader.{hpp,cpp}`**: Reads classic PCAP files from disk **or memory** (the memory path is reused later for WebAssembly and fuzzing). Detects byte order from the 4-byte magic number (`0xa1b2c3d4` / `0xd4c3b2a1`, plus nanosecond variants), rejects PCAPNG cleanly as out of scope, and stops safely on truncated records.
- **`engine/packet_parser.{hpp,cpp}`**: Parses `Ethernet II → optional 802.1Q/802.1ad VLAN (max depth 2) → IPv4 → TCP/UDP`. Uses the IPv4 `total_len` field (not the Ethernet frame size) so trailing Ethernet padding is never mistaken for application payload.
- **`tools/generate_samples.py`**: Generates synthetic classic PCAPs using RFC 1918 (`10.0.0.x`) and RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) addresses. No real captured traffic is committed.

### Key engineering details
1. **Why no `reinterpret_cast<const IpHeader*>(buf)`?**
   Casting raw network bytes to a C struct triggers Undefined Behavior (strict aliasing and unaligned memory access), depends on host endianness, and breaks when headers have options (IPv4 IHL > 20 bytes, TCP data offset > 20 bytes) or compiler padding. Reading field-by-field via `ByteReader` is portable, UB-free under UBSan, and handles variable-length headers naturally.
2. **Why `n <= remaining()` instead of `offset + n <= size`?**
   If a malformed packet supplies a huge length value, `offset + n` can overflow `size_t` and wrap around to a small number that passes the check. Subtracting first avoids wrap-around.
3. **Why slice by IPv4 `total_len`?**
   Ethernet requires a minimum 60-byte frame (excluding FCS). Short IP packets are padded with zeros at Layer 2. If you pass `len - headers` to a TCP/HTTP/DNS parser instead of bounding by `ip_total_len - ip_header_len`, those trailing zeros leak into the payload.

### Likely interview questions
- **Q: What is endianness, and how does it show up in PCAP vs. network headers?**
  - *A:* Network protocols (Ethernet, IPv4, TCP, UDP) are **big-endian** (network byte order). Classic PCAP file headers and per-packet headers use the **writer's** endianness, signaled by the magic number at byte 0 (`0xa1b2c3d4` vs byte-swapped `0xd4c3b2a1`).
- **Q: How do you handle variable-length IPv4 and TCP headers?**
  - *A:* Multiply the IPv4 IHL field (lower 4 bits of byte 0) by 4 to get header length (must be ≥ 20). For TCP, shift the data offset byte right by 4 and multiply by 4 (must be ≥ 20). Skip the extra option bytes before locating the payload.
- **Q: What happens if a PCAP file is truncated mid-packet or contains a bogus `incl_len`?**
  - *A:* We enforce a safety cap (`kMaxPacketCaptureLen = 256 KiB`) on `incl_len` before resizing any vector (preventing OOM from corrupted headers), and check `read_exact` byte count so truncated headers/payloads return `PcapStatus::Truncated` cleanly without crashing.
