# DPI Engine

Offline deep packet inspection (DPI) engine written in dependency-free C++17 (CMake), with a single-threaded WebAssembly + React/TypeScript/Vite browser demo.

> **Scope:** This is an **offline** classic PCAP analyzer and filter (PCAP in → filtered PCAP + JSON report out), not a live inline firewall.
>
> **Privacy (browser demo):** Uploaded PCAP files never leave your browser. All parsing runs locally inside a WebAssembly Web Worker.

Live demo (after enabling GitHub Pages): `https://OWNER.github.io/dpi-engine/` *(replace `OWNER` with your GitHub username)*.

---

## Architecture

```mermaid
flowchart LR
    PCAP["Classic PCAP"] --> Reader["Reader Thread\n(PCAP + L2-L4 Parser)"]
    Reader -->|"Hash(canonical 5-tuple) % N"| Q0["Bounded Queue 0"]
    Reader -->|"Hash(canonical 5-tuple) % N"| Q1["Bounded Queue 1"]
    Reader -->|"..."| QN["Bounded Queue N-1"]
    Q0 --> W0["Worker 0\n(FlowTable Shard)"]
    Q1 --> W1["Worker 1\n(FlowTable Shard)"]
    QN --> WN["Worker N-1\n(FlowTable Shard)"]
    W0 --> Merge["Deterministic Merge\n(sorted by FlowKey + seq_id)"]
    W1 --> Merge
    WN --> Merge
    Merge --> OutPCAP["Filtered PCAP"]
    Merge --> OutJSON["JSON Report"]
```

- **Bounds-checked parsers:** Custom zero-copy `ByteReader` for Ethernet II, 802.1Q/802.1ad VLAN, IPv4 (with options), TCP (with options), and UDP — no unaligned struct casts.
- **Bidirectional 5-tuple flows:** Canonicalized keys guarantee both directions share one flow record and hash to the same worker shard.
- **Application identification:** TLS ClientHello SNI (with bounded 4 KiB per-direction TCP stream reassembly for split/out-of-order segments), HTTP/1.x `Host` header, and DNS query names (with compression-pointer loop protection).
- **Editable rules:** Zero-dependency JSON rules file mapping exact or `*.suffix` domains to applications and blocking by IP, domain, or application.
- **Deterministic multithreading:** Identical JSON reports and filtered PCAPs for 1, 2, 4, and 8 threads.

---

## Repository Layout

```text
engine/     C++17 headers and sources (no external runtime dependencies)
tests/      Unit tests, golden tests, determinism tests, libFuzzer harness
wasm/       Emscripten single-threaded bindings & build scripts
web/        React + TypeScript + Vite browser demo
tools/      Synthetic PCAP generator & native benchmark script
samples/    Generated synthetic PCAPs + editable rules.json (no real traffic)
docs/       LEARN.md (plain-English notes & interview Q&A), BENCHMARKS.md
```

---

## Build & Usage (Native)

Requires CMake 3.16+ and a C++17 compiler (GCC, Clang, or MSVC).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DDPI_WARNINGS_AS_ERRORS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Analyze a classic PCAP and write a filtered PCAP + JSON report:

```bash
./build/dpi_engine \
  --input samples/sample_dpi.pcap \
  --rules samples/rules.json \
  --out-pcap filtered.pcap \
  --out-json report.json \
  --threads 1
```

Generate synthetic sample PCAPs (fake RFC 1918 / RFC 5737 addresses only):

```bash
python tools/generate_samples.py
```

---

## Build & Run (WebAssembly + Browser Demo)

With Emscripten (`emsdk`) activated:

```bash
# Linux / macOS
bash wasm/build_wasm.sh

# Windows PowerShell
.\wasm\build_wasm.ps1
```

Then run the Vite app:

```bash
cd web
npm install
npm run dev
```

*(In CI, `.github/workflows/pages.yml` builds WASM and deploys `web/dist` automatically to GitHub Pages.)*

---

## Measured Native Benchmarks

Measured on a Release (`-O3`) build (GCC 16.2.0, Windows 11, AMD Ryzen 5 5500U, 12 logical CPUs, 15.3 GB RAM) over **100,000 synthetic packets** (14.7 MiB, 2,000 flows), median of 3 runs. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Threads | Median Time (ms) | Packets / sec | MB / sec | Speedup vs 1T |
| --- | ---: | ---: | ---: | ---: |
| 1 | 53.7 | 1,861,590 | 273.3 | 1.00x |
| 2 | 199.9 | 500,332 | 73.4 | 0.27x |
| 4 | 186.5 | 536,333 | 78.7 | 0.29x |
| 8 | 186.9 | 535,109 | 78.6 | 0.29x |

**Honest takeaway:** 1 thread was ~3.5× faster than 2/4/8 threads on this workload. Because per-packet DPI takes only ~500 ns, pushing individual packets through mutex/condition-variable bounded queues (with per-packet heap allocation) costs more than the inspection work itself. Production engines solve this with packet batching, lock-free SPSC ring buffers, and buffer pools.

---

## Testing & Sanitizers

GitHub Actions (`.github/workflows/ci.yml`) runs:
- GCC Release build with `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` + unit, golden, determinism, and fuzz stress tests
- Clang **AddressSanitizer + UndefinedBehaviorSanitizer** (`detect_leaks=1`)
- Clang **ThreadSanitizer** on the multithreaded determinism test suite
- **libFuzzer** (15 s) over packet, TLS, HTTP, DNS, and full PCAP analysis entrypoints
- TypeScript type-check + Vite production build

---

## Limitations

- **IPv6** (`0x86DD`) is out of scope and skipped as unsupported.
- **PCAPNG** is out of scope and rejected cleanly; use classic PCAP.
- **QUIC / HTTP/3** encrypted UDP transport is not inspected.
- **Encrypted Client Hello (ECH)** encrypts the inner SNI and cannot be read passively.
- **Offline filtering only:** analyzes recorded PCAP files, not live network traffic.

---

## License

MIT — see [LICENSE](LICENSE).
