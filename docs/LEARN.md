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

---

## Phase 2: Bidirectional Flows, TLS SNI, HTTP Host & DNS Identification

### What we built
- **`engine/flow_key.hpp`**: Canonical bidirectional 5-tuple (`ip_a, port_a, ip_b, port_b, protocol`) so packets from A→B and B→A produce the **exact same key** and deterministic FNV-1a hash.
- **`engine/flow_table.{hpp,cpp}`**: Tracks each flow's forward/reverse packet and byte counts (relative to the first-seen client→server orientation), timestamps, TCP flags, and detected domain/source. Includes a bounded `StreamReassembler` (`4 KiB` cap) per direction for TLS ClientHellos split across TCP segments, handling out-of-order and overlapping/retransmitted bytes.
- **`engine/tls_parser.{hpp,cpp}`**: Parses TLS record header → Handshake header → ClientHello → extensions → SNI (`0x0000`). Returns `NeedMore` when waiting for more TCP bytes, `Found` when SNI is extracted, or `NoSni` / `NotTls` so reassembly memory is freed immediately.
- **`engine/http_parser.{hpp,cpp}`**: Case-insensitively extracts the `Host:` header from HTTP/1.x requests, strips `:port`, and normalizes to lowercase.
- **`engine/dns_parser.{hpp,cpp}`**: Parses DNS query names (UDP port 53) including label length validation and compression-pointer loop protection (`kMaxJumps = 16`).

### Key engineering details
1. **Why canonicalize the 5-tuple?**
   Without canonicalization, client→server and server→client would hash to different flow entries (and later, different worker threads). Ordering the endpoints guarantees both directions share one flow record with zero cross-thread locking.
2. **Why cap TCP reassembly at 4 KiB and free it right away?**
   A DPI engine inspecting thousands of flows cannot buffer unbounded TCP streams in RAM. Once SNI is found (or the stream is proven not to be a TLS ClientHello), we call `swap()` to release the buffer immediately.
3. **Why protect DNS compression pointers against loops?**
   A crafted packet can point a DNS label (`0xC0 0x0C`) back to itself. Without a jump counter (`kMaxJumps = 16`), parsing enters an infinite loop (classic DoS bug).

### Likely interview questions
- **Q: Why can't you always read TLS SNI from a single packet?**
  - *A:* TCP is a byte stream, not a message stream. A ClientHello (especially with post-quantum key shares in modern TLS 1.3) often spans multiple TCP segments, and segments can arrive out of order or overlap on retransmission.
- **Q: How do you handle TCP sequence number wrap-around in reassembly?**
  - *A:* Compute relative offsets using signed 32-bit subtraction: `int32_t rel = static_cast<int32_t>(seq - base_seq);`. In two's-complement arithmetic, differences smaller than 2³¹ stay accurate across the `0xFFFFFFFF → 0x00000000` wrap.
- **Q: What about Encrypted Client Hello (ECH) and QUIC?**
  - *A:* In ECH, the real SNI is encrypted inside the ClientHello; in QUIC/HTTP3, TLS runs over UDP with packet protection. Both are explicitly out of scope and documented as limitations.
