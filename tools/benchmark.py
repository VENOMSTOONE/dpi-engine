#!/usr/bin/env python3
"""Generate a large synthetic PCAP and benchmark DPI Engine at 1, 2, 4, and 8 threads.

Writes measured numbers and hardware info to docs/BENCHMARKS.md.
Never invents numbers; reports honestly if more threads do not help.
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import subprocess
import sys
from pathlib import Path

from generate_samples import (
    PCAP_MAGIC_USEC,
    LINKTYPE_ETHERNET,
    build_dns_query,
    build_tls_client_hello,
    make_tcp_packet,
    make_udp_packet,
)
import struct


def get_cpu_info() -> dict[str, str]:
    info = {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "logical_cpus": str(os.cpu_count() or "unknown"),
        "cpu_model": platform.processor() or "unknown",
        "ram_gb": "unknown",
    }
    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-CimInstance Win32_Processor | Select-Object -First 1).Name"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if out:
                info["cpu_model"] = out
            mem = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command",
                 "[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if mem:
                info["ram_gb"] = f"{mem} GB"
        except Exception:
            pass
    return info


def generate_bench_pcap(path: Path, num_flows: int = 2000, packets_per_flow: int = 50) -> tuple[int, int]:
    """Generate num_flows * packets_per_flow synthetic packets (default 100,000)."""
    domains = [
        "video.example.com",
        "api.github.example",
        "docs.example.org",
        "ads.tracker.example",
        "chat.example.net",
        "cdn.example.com",
    ]
    ch_cache = {d: build_tls_client_hello(d) for d in domains}
    dns_cache = {d: build_dns_query(d) for d in domains}
    padding_payload = b"A" * 120

    total_packets = 0
    total_bytes = 0
    base_ts = 1700000000

    with path.open("wb") as f:
        f.write(struct.pack("<IHHiIII", PCAP_MAGIC_USEC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for i in range(num_flows):
            domain = domains[i % len(domains)]
            src_ip = f"10.{(i >> 8) & 0xFF}.{i & 0xFF}.10"
            dst_ip = f"192.0.2.{(i % 200) + 1}"
            sport = 20000 + (i % 40000)

            if i % 5 == 0:
                # DNS flow
                q = dns_cache[domain]
                for p in range(packets_per_flow):
                    pkt = make_udp_packet(src_ip, "198.51.100.53", sport, 53, q)
                    f.write(struct.pack("<IIII", base_ts, (i * 10 + p) % 1000000, len(pkt), len(pkt)))
                    f.write(pkt)
                    total_packets += 1
                    total_bytes += len(pkt)
            else:
                # TLS flow with ClientHello + bidirectional data packets
                ch = ch_cache[domain]
                pkt0 = make_tcp_packet(src_ip, dst_ip, sport, 443, ch, seq=1, flags=0x18)
                f.write(struct.pack("<IIII", base_ts, 1, len(pkt0), len(pkt0)))
                f.write(pkt0)
                total_packets += 1
                total_bytes += len(pkt0)
                seq = 1 + len(ch)
                for p in range(1, packets_per_flow):
                    if p % 2 == 0:
                        pkt = make_tcp_packet(src_ip, dst_ip, sport, 443, padding_payload, seq=seq, flags=0x18)
                        seq += len(padding_payload)
                    else:
                        pkt = make_tcp_packet(dst_ip, src_ip, 443, sport, padding_payload, seq=p * 120, flags=0x18)
                    f.write(struct.pack("<IIII", base_ts, p, len(pkt), len(pkt)))
                    f.write(pkt)
                    total_packets += 1
                    total_bytes += len(pkt)

    return total_packets, total_bytes


def main() -> None:
    repo = Path(__file__).resolve().parent.parent
    exe = repo / "build-release" / ("dpi_engine.exe" if sys.platform == "win32" else "dpi_engine")
    if not exe.exists():
        print(f"Release binary not found: {exe}", file=sys.stderr)
        sys.exit(1)

    rules = repo / "samples" / "rules.json"
    bench_pcap = repo / "samples" / "bench_large.pcap"
    print(f"Generating synthetic benchmark PCAP at {bench_pcap}...")
    num_pkts, num_bytes = generate_bench_pcap(bench_pcap, num_flows=2000, packets_per_flow=50)
    print(f"Generated {num_pkts:,} packets ({num_bytes / (1024 * 1024):.1f} MiB)")

    thread_counts = [1, 2, 4, 8]
    runs_per_config = 3
    results = []

    for t in thread_counts:
        pps_runs = []
        mbps_runs = []
        ms_runs = []
        for _ in range(runs_per_config):
            out = subprocess.check_output(
                [str(exe), "--input", str(bench_pcap), "--rules", str(rules),
                 "--threads", str(t), "--benchmark"],
                text=True,
            ).strip()
            data = json.loads(out)
            pps_runs.append(data["packets_per_sec"])
            mbps_runs.append(data["mb_per_sec"])
            ms_runs.append(data["elapsed_ms"])
        med_pps = statistics.median(pps_runs)
        med_mbps = statistics.median(mbps_runs)
        med_ms = statistics.median(ms_runs)
        results.append((t, med_ms, med_pps, med_mbps))
        print(f"threads={t}: {med_ms:.1f} ms | {med_pps:,.0f} pkt/s | {med_mbps:.1f} MB/s")

    hw = get_cpu_info()
    base_pps = results[0][2]
    lines = [
        "# Measured Native Benchmarks",
        "",
        "All numbers below were measured on a **Release (`-O3`)** build using a synthetic classic PCAP generated by `tools/benchmark.py` (`bench_large.pcap`, gitignored). No real captured traffic was used.",
        "",
        "## Hardware & Environment",
        "",
        f"- **CPU:** {hw['cpu_model']}",
        f"- **Logical CPUs:** {hw['logical_cpus']}",
        f"- **RAM:** {hw['ram_gb']}",
        f"- **OS:** {hw['os']}",
        f"- **Dataset:** {num_pkts:,} packets ({num_bytes / (1024 * 1024):.1f} MiB), 2,000 flows (mix of TLS ClientHello + data & DNS)",
        f"- **Runs per thread count:** {runs_per_config} (median reported)",
        "",
        "## Results",
        "",
        "| Threads | Median Time (ms) | Packets / sec | MB / sec | Speedup vs 1T |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for t, ms, pps, mbps in results:
        speedup = pps / base_pps if base_pps > 0 else 1.0
        lines.append(f"| {t} | {ms:.1f} | {pps:,.0f} | {mbps:.1f} | {speedup:.2f}x |")

    best = max(results, key=lambda r: r[2])
    lines.extend([
        "",
        "## Honest Analysis",
        "",
    ])
    if best[0] == 1:
        lines.append(
            "Single-threaded execution was fastest on this workload. Because the classic PCAP reader, L2–L4 parser, queue push/pop synchronization, and per-packet `std::vector<uint8_t>` allocation happen on a single producer thread while each worker only performs a fast hash-map lookup and lightweight TLS/DNS check, thread synchronization overhead outweighs parallel compute gain."
        )
    else:
        lines.append(
            f"Best throughput occurred at **{best[0]} threads** ({best[2]:,.0f} pkt/s, {best[2] / base_pps:.2f}x vs 1 thread). Scaling beyond the reader/memory-bandwidth bottleneck yields diminishing or negative returns because a single reader thread reads and parses every packet and pushes it through mutex-protected bounded queues."
        )

    out_md = repo / "docs" / "BENCHMARKS.md"
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {out_md}")


if __name__ == "__main__":
    main()
