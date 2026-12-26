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

---

## Phase 3: Rules, Offline Filtering, Reports, CLI & Fuzzing

### What we built
- **`engine/rules.{hpp,cpp}`**: Minimal self-contained JSON rules parser (no external dependencies, keeps WASM small). Supports `app_rules` (exact or `*.suffix` wildcard domain → app mapping), `block_ips`, `block_domains`, and `block_apps`.
- **`engine/pcap_writer.{hpp,cpp}`**: Writes classic little-endian PCAP files either to disk or to an in-memory buffer (for browser downloads in Phase 5).
- **`engine/report.{hpp,cpp}`**: Builds deterministic JSON reports with proper string escaping. Flows are sorted by canonical `FlowKey`, and `apps` are sorted by bytes descending then name ascending.
- **`engine/analyzer.{hpp,cpp}`**: Coordinates reading, parsing, flow classification, rule evaluation, and **offline flow-level filtering** (drops *all* packets belonging to blocked flows, including early packets before the SNI appeared).
- **`engine/cli_main.cpp`**: `dpi_engine` CLI (`--input`, `--rules`, `--out-pcap`, `--out-json`).
- **`tests/fuzz_parsers.cpp`**: libFuzzer-compatible `LLVMFuzzerTestOneInput` plus a deterministic 25,000-iteration local stress runner (`dpi_fuzz`).

### Key engineering details
1. **Why does `domain_matches("notexample.com", "*.example.com")` return `false`?**
   Naive `ends_with("example.com")` is a classic security bug. We require a dot boundary (`d[pos - 1] == '.'`) before the suffix so `notexample.com` never matches `*.example.com`.
2. **Offline filtering vs. live firewall**
   In an offline analyzer, we see the entire flow before writing the filtered PCAP. Even if the SNI only appears in packet 3 (or split across segments), packets 1 and 2 of that blocked flow are also dropped consistently. A live inline firewall cannot retroactively drop packets it already forwarded.
3. **Why keep a zero-dependency rules JSON parser?**
   Adding a large JSON library bloats the Emscripten WASM bundle. A focused 150-line recursive-descent parser gives strict error messages and zero external dependencies.

### Likely interview questions
- **Q: Why sort the JSON report's flows by canonical key?**
  - *A:* `std::unordered_map` iteration order is implementation-defined and can vary across runs or platforms. Sorting guarantees byte-identical output for golden tests and across different thread counts.
- **Q: What does fuzzing catch that unit tests miss?**
  - *A:* Unit tests check cases you thought of. Fuzzing throws unexpected lengths, integer edge values, malformed headers, and truncated sequences at the parser to catch OOB reads, infinite loops, and integer overflows.

---

## Phase 4: Multithreading, Bounded Queues & Honest Benchmarks

### What we built
- **`engine/bounded_queue.hpp`**: Thread-safe bounded FIFO queue using `std::mutex` and two `std::condition_variable`s (`not_full_`, `not_empty_`) for backpressure and clean shutdown.
- **`engine/threaded_engine.{hpp,cpp}`**: 1 reader thread parses L2–L4 headers and shards packets by `flow_key_shard_hash(key) % num_threads` into `N` bounded queues. Each worker exclusively owns its `FlowTable` shard (zero locks on flow state). When workers finish, disjoint shards are merged and sorted deterministically.
- **`tests/test_phase4.cpp`**: Verifies `BoundedQueue` producer/consumer correctness and proves **byte-identical** JSON reports and filtered PCAPs across `1, 2, 4, and 8` threads.
- **`tools/benchmark.py`** + **`docs/BENCHMARKS.md`**: Benchmarks a Release (`-O3`) build on 100,000 synthetic packets (14.7 MiB, 2,000 flows) at 1, 2, 4, and 8 threads (median of 3 runs).

### Key engineering insight (why 1 thread beat 2/4/8 threads!)
On our machine, **1 thread ran at ~1.86M pkt/s (273 MB/s)** while **2/4/8 threads dropped to ~500–536k pkt/s (73–79 MB/s)**.
Why?
- Our single-threaded DPI work per packet is already ~500 nanoseconds (`std::unordered_map` lookup + fast TLS/DNS check).
- Pushing **one packet at a time** through a `std::mutex` + `std::condition_variable` queue adds lock acquisition, wakeups, cache-line bouncing, and per-packet buffer allocation — **more expensive than the DPI work itself**!
- Production packet pipelines fix this with **batching** (e.g., 64 packets per queue push), **lock-free SPSC ring buffers**, and **NIC RSS** so packets arrive pre-sharded across cores without a single reader thread.

### Likely interview questions
- **Q: How do you guarantee deterministic output with multiple worker threads?**
  - *A:* Both directions of a flow always hash to the same worker shard (no cross-thread races). After workers join, flow tables are merged and sorted by canonical `FlowKey`, and filtered PCAP packets are written in original `seq_id` order.
- **Q: Why use a bounded queue instead of `std::queue`?**
  - *A:* If workers are slower than the reader, an unbounded queue grows until OOM. A bounded queue applies backpressure by blocking the reader when full.
- **Q: What would you change first to make the multithreaded path faster than 1 thread?**
  - *A:* Batch packets (e.g., 64–256 packets per queue operation), replace `std::mutex` + `std::condition_variable` with a lock-free SPSC ring buffer, and pool packet buffers to eliminate per-packet heap allocations.

---

## Phase 5: WebAssembly & Browser Demo (React + TypeScript + Vite)

### What we built
- **`wasm/dpi_wasm.cpp`** + **`wasm/build_wasm.{sh,ps1}`**: Exposes the exact same dependency-free C++17 `engine/` core as a single-threaded Emscripten module (`dpi_analyze`, `dpi_get_report_ptr/len`, `dpi_get_filtered_pcap_ptr/len`, `dpi_clear_results`) with `-s NO_FILESYSTEM=1` and a 20 MB buffer cap.
- **`web/src/dpi.worker.ts`**: Dedicated Web Worker that loads the WASM module, allocates heap memory via `_malloc`, passes the PCAP + rules bytes into C++, copies out the JSON report and filtered PCAP, frees everything in a `finally` block, and transfers the filtered PCAP `ArrayBuffer` zero-copy back to the main thread.
- **`web/src/App.tsx`** + **`web/src/styles.css`**: Single-workspace light-theme tool (`#FFFFFF`, `#F5F6F8`, `#E3E6EA`, `#111827`, `#2563EB`, `Inter` + monospace) with sample/upload (max 20 MB), flow filters, dense table, selected flow detail panel, live JSON rule editor, JSON/PCAP downloads, application bar chart, inline SVG architecture diagram, measured native benchmarks, and limitations. Responsive at `390px` and `1440px`.

### Key engineering details
1. **Why run WASM inside a Web Worker?**
   Parsing a 20 MB PCAP synchronously on the browser main thread would freeze scrolling, clicks, and rendering. A Web Worker keeps the UI responsive and isolates WASM memory.
2. **Why `HEAPU8.slice(...)` before `_dpi_clear_results()`?**
   `HEAPU8.subarray()` is a view into linear WASM memory. Clearing or growing WASM memory invalidates or overwrites that view. `slice()` copies the bytes into a standalone `ArrayBuffer` that can be safely transferred to the main thread.
3. **Why compile WASM single-threaded?**
   Multithreaded WASM requires `SharedArrayBuffer`, which forces strict `COOP`/`COEP` HTTP headers that GitHub Pages does not support by default. Single-threaded WASM works everywhere and was already faster than naive per-packet mutex queues natively.

### Likely interview questions
- **Q: How do you pass binary files between JavaScript and C++ in WebAssembly?**
  - *A:* Allocate memory inside the WASM heap with `_malloc`, copy bytes with `HEAPU8.set(uint8Array, ptr)`, call the exported C function, copy outputs back out with `HEAPU8.slice()`, and always `_free()` in a `finally` block to avoid leaking WASM linear memory.
- **Q: How does the app guarantee visitor privacy?**
  - *A:* Zero backend uploads. Uploaded PCAPs stay in browser memory (`File.arrayBuffer()`), are transferred to the local Web Worker, and never touch the network.

---

## Phase 6: CI, Sanitizers, Fuzzing, Deployment & README

### What we built
- **`.github/workflows/ci.yml`**: Five parallel jobs — GCC `-Werror` build & tests, Clang **ASan + UBSan** (with leak detection), Clang **TSan** (data-race check on threaded determinism tests), **libFuzzer** (15 s coverage-guided fuzzing of all parsers), and `web` TypeScript + Vite build.
- **`.github/workflows/pages.yml`**: Installs Emscripten (`emsdk`), compiles `wasm/build_wasm.sh`, builds `web/` with `VITE_BASE_PATH=/<repo>/`, and deploys to GitHub Pages.
- **`README.md`**: Summary, architecture diagram, build/usage steps, measured native benchmarks, testing/sanitizers, and explicit limitations.

### Key engineering details
1. **Why run ASan, UBSan, and TSan on Linux CI when developing on Windows?**
   MinGW GCC on Windows has incomplete sanitizer runtimes (especially TSan and LeakSanitizer). Running Clang on `ubuntu-latest` gives full, battle-tested memory, undefined-behavior, leak, and thread-race detection on every commit.
2. **Why `VITE_BASE_PATH: /${{ github.event.repository.name }}/`?**
   GitHub Pages serves project sites at `https://<user>.github.io/<repo>/`, not `/`. Passing the repo name as Vite's base path prevents 404s on JS, CSS, worker, and sample PCAP URLs.

### Likely interview questions
- **Q: What's the difference between ASan, UBSan, and TSan?**
  - *A:* **ASan** catches memory errors (buffer overflows, use-after-free, leaks). **UBSan** catches undefined behavior (signed overflow, misaligned access, shift errors). **TSan** detects data races between threads.
- **Q: Why pair coverage-guided fuzzing (`libFuzzer`) with unit tests?**
  - *A:* Random fuzzing rarely passes multi-byte header checks (like valid magic numbers or TLS prefixes). `libFuzzer` instruments branches and mutates inputs that reach deeper code paths, exposing parser bugs much faster than pure random bytes.
