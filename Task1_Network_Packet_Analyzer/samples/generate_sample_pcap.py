"""
Generate a realistic synthetic `.pcap` sample file (`samples/demo_traffic.pcap`)
for offline packet analysis demonstrations and automated unit testing.
"""

from __future__ import annotations

import socket
import struct
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))

from analyzer.pcap_io import write_pcap  # noqa: E402


def build_ethernet_frame(src_mac: bytes, dst_mac: bytes, ethertype: int, payload: bytes) -> bytes:
    return struct.pack("!6s6sH", dst_mac, src_mac, ethertype) + payload


def build_ipv4_packet(src_ip: str, dst_ip: str, proto_num: int, payload: bytes, ttl: int = 64) -> bytes:
    total_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # Version 4, IHL 5 (20 bytes)
        0,
        total_len,
        0x1234,
        0x4000,
        ttl,
        proto_num,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return header + payload


def build_tcp_segment(src_port: int, dst_port: int, flags: int, payload: bytes = b"") -> bytes:
    header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        1000,
        1,
        5 << 4,  # 20-byte header
        flags,
        65535,
        0,
        0,
    )
    return header + payload


def build_udp_datagram(src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload


def build_icmp_packet(icmp_type: int, icmp_code: int, payload: bytes) -> bytes:
    return struct.pack("!BBH", icmp_type, icmp_code, 0) + payload


def generate_demo_packets() -> list[tuple[float, bytes]]:
    mac_client = b"\x00\x11\x22\x33\x44\x55"
    mac_gateway = b"\xaa\xbb\xcc\xdd\xee\xff"
    base_ts = 1765860000.0

    raw_frames: list[tuple[float, bytes]] = []

    # 1. TCP SYN (Client -> Server HTTP)
    p1 = build_ipv4_packet("192.168.1.10", "203.0.113.20", 6, build_tcp_segment(51422, 80, 0x02))
    raw_frames.append((base_ts + 0.010, build_ethernet_frame(mac_client, mac_gateway, 0x0800, p1)))

    # 2. TCP SYN+ACK (Server -> Client HTTP)
    p2 = build_ipv4_packet("203.0.113.20", "192.168.1.10", 6, build_tcp_segment(80, 51422, 0x12))
    raw_frames.append((base_ts + 0.025, build_ethernet_frame(mac_gateway, mac_client, 0x0800, p2)))

    # 3. HTTP GET Request Payload
    http_req = b"GET /index.html HTTP/1.1\r\nHost: portal.example\r\n\r\n"
    p3 = build_ipv4_packet("192.168.1.10", "203.0.113.20", 6, build_tcp_segment(51422, 80, 0x18, http_req))
    raw_frames.append((base_ts + 0.040, build_ethernet_frame(mac_client, mac_gateway, 0x0800, p3)))

    # 4. UDP DNS Query
    dns_payload = b"\x1a\x2b\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00"
    p4 = build_ipv4_packet("192.168.1.10", "198.51.100.53", 17, build_udp_datagram(53100, 53, dns_payload))
    raw_frames.append((base_ts + 0.060, build_ethernet_frame(mac_client, mac_gateway, 0x0800, p4)))

    # 5. HTTPS Encrypted TCP Traffic
    tls_stub = b"\x16\x03\x01\x00\x20TLS_ENCRYPTED_APPLICATION_DATA"
    p5 = build_ipv4_packet("192.168.1.10", "203.0.113.44", 6, build_tcp_segment(51490, 443, 0x18, tls_stub))
    raw_frames.append((base_ts + 0.095, build_ethernet_frame(mac_client, mac_gateway, 0x0800, p5)))

    # 6. ICMP Echo Request
    p6 = build_ipv4_packet("192.168.1.10", "198.51.100.1", 1, build_icmp_packet(8, 0, b"PING_HEALTH_CHECK"))
    raw_frames.append((base_ts + 0.120, build_ethernet_frame(mac_client, mac_gateway, 0x0800, p6)))

    # 7. ICMP Echo Reply
    p7 = build_ipv4_packet("198.51.100.1", "192.168.1.10", 1, build_icmp_packet(0, 0, b"PING_HEALTH_CHECK"))
    raw_frames.append((base_ts + 0.135, build_ethernet_frame(mac_gateway, mac_client, 0x0800, p7)))

    return raw_frames


if __name__ == "__main__":
    out_file = ROOT_DIR / "samples" / "demo_traffic.pcap"
    frames = generate_demo_packets()
    write_pcap(out_file, frames)
    print(f"Generated {len(frames)} sample packets at {out_file}")
