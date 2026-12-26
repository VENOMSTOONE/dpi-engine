#!/usr/bin/env python3
"""Generate synthetic classic PCAP files using fake RFC 1918 / RFC 5737 addresses.

No real captured traffic is ever included in this repository.
"""

from __future__ import annotations

import os
import socket
import struct
from pathlib import Path

PCAP_MAGIC_USEC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1


def write_pcap(path: Path, packets: list[tuple[int, int, bytes]], big_endian: bool = False) -> None:
    endian = ">" if big_endian else "<"
    with path.open("wb") as f:
        f.write(struct.pack(endian + "IHHiIII", PCAP_MAGIC_USEC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for ts_sec, ts_usec, data in packets:
            f.write(struct.pack(endian + "IIII", ts_sec, ts_usec, len(data), len(data)))
            f.write(data)


def eth_header(dst_mac: bytes, src_mac: bytes, ethertype: int, vlan_id: int | None = None) -> bytes:
    if vlan_id is not None:
        return dst_mac + src_mac + struct.pack("!HHH", 0x8100, vlan_id & 0x0FFF, ethertype)
    return dst_mac + src_mac + struct.pack("!H", ethertype)


def ipv4_header(src_ip: str, dst_ip: str, proto: int, payload_len: int, options: bytes = b"") -> bytes:
    assert len(options) % 4 == 0
    ihl_bytes = 20 + len(options)
    ihl_words = ihl_bytes // 4
    total_len = ihl_bytes + payload_len
    return (
        struct.pack(
            "!BBHHHBBH4s4s",
            (4 << 4) | ihl_words,
            0,
            total_len,
            0x1234,
            0,
            64,
            proto,
            0,
            socket.inet_aton(src_ip),
            socket.inet_aton(dst_ip),
        )
        + options
    )


def tcp_header(
    src_port: int,
    dst_port: int,
    seq: int = 1000,
    ack: int = 0,
    flags: int = 0x18,
    options: bytes = b"",
) -> bytes:
    assert len(options) % 4 == 0
    data_offset_words = (20 + len(options)) // 4
    return (
        struct.pack(
            "!HHLLBBHHH",
            src_port,
            dst_port,
            seq,
            ack,
            (data_offset_words << 4),
            flags,
            64240,
            0,
            0,
        )
        + options
    )


def udp_header(src_port: int, dst_port: int, payload_len: int) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + payload_len, 0)


def make_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes = b"",
    seq: int = 1000,
    ack: int = 0,
    flags: int = 0x18,
    vlan_id: int | None = None,
    ip_options: bytes = b"",
    tcp_options: bytes = b"",
    eth_padding: bytes = b"",
) -> bytes:
    tcp = tcp_header(src_port, dst_port, seq, ack, flags, tcp_options) + payload
    ip = ipv4_header(src_ip, dst_ip, 6, len(tcp), ip_options)
    eth = eth_header(b"\x02\x00\x00\x00\x00\x02", b"\x02\x00\x00\x00\x00\x01", 0x0800, vlan_id)
    return eth + ip + tcp + eth_padding


def make_udp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    vlan_id: int | None = None,
) -> bytes:
    udp = udp_header(src_port, dst_port, len(payload)) + payload
    ip = ipv4_header(src_ip, dst_ip, 17, len(udp))
    eth = eth_header(b"\x02\x00\x00\x00\x00\x02", b"\x02\x00\x00\x00\x00\x01", 0x0800, vlan_id)
    return eth + ip + udp


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)

    base_ts = 1700000000

    # 1. Basic valid synthetic PCAP (TCP, UDP, VLAN, IP options, TCP options, padding, ICMP, IPv6)
    basic_packets = [
        (base_ts, 1000, make_tcp_packet("10.0.0.10", "192.0.2.10", 51234, 443, b"hello-tcp", seq=1, flags=0x18)),
        (base_ts, 2000, make_udp_packet("10.0.0.10", "198.51.100.53", 53001, 53, b"hello-udp")),
        (base_ts, 3000, make_tcp_packet("10.0.0.11", "203.0.113.20", 40000, 80, b"GET /", vlan_id=100)),
        (base_ts, 4000, make_tcp_packet("10.0.0.12", "192.0.2.25", 40001, 443, b"opt", ip_options=b"\x01\x01\x01\x01", tcp_options=b"\x02\x04\x05\xb4")),
        (base_ts, 5000, make_tcp_packet("10.0.0.13", "192.0.2.30", 40002, 80, b"pad", eth_padding=b"\x00" * 10)),
        # ICMP packet (unsupported L4 protocol for DPI)
        (base_ts, 6000, eth_header(b"\x02\x00\x00\x00\x00\x02", b"\x02\x00\x00\x00\x00\x01", 0x0800) + ipv4_header("10.0.0.10", "192.0.2.1", 1, 8) + b"\x08\x00\x00\x00\x00\x01\x00\x01"),
        # IPv6 packet (explicitly out of scope)
        (base_ts, 7000, eth_header(b"\x02\x00\x00\x00\x00\x02", b"\x02\x00\x00\x00\x00\x01", 0x86DD) + b"\x60" + b"\x00" * 39),
    ]
    write_pcap(out_dir / "sample_basic.pcap", basic_packets, big_endian=False)

    # 2. Big-endian classic PCAP
    write_pcap(out_dir / "sample_bigendian.pcap", basic_packets[:2], big_endian=True)

    # 3. Truncated PCAP (1 valid packet + half-written packet record)
    good_pkt = make_udp_packet("10.0.0.10", "198.51.100.53", 53002, 53, b"dns")
    with (out_dir / "sample_truncated.pcap").open("wb") as f:
        f.write(struct.pack("<IHHiIII", PCAP_MAGIC_USEC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        f.write(struct.pack("<IIII", base_ts, 1000, len(good_pkt), len(good_pkt)))
        f.write(good_pkt)
        # Claim 100 bytes but write only 12
        f.write(struct.pack("<IIII", base_ts, 2000, 100, 100))
        f.write(b"\x00" * 12)

    print(f"Generated sample PCAPs in {out_dir}")


if __name__ == "__main__":
    main()
