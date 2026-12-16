"""
Binary Network Packet Dissector using Python `socket` and `struct`.

Parses Ethernet II frames, IPv4 headers, TCP segments, UDP datagrams,
and ICMP messages into structured `ParsedPacket` records for clear inspection.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from datetime import datetime, timezone

PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

WELL_KNOWN_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
}

ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    8: "Echo Request",
    11: "Time Exceeded",
}


@dataclass(frozen=True)
class ParsedPacket:
    """Structured representation of an inspected network packet."""

    timestamp_iso: str
    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    ttl: int | None
    length: int
    summary: str
    payload_ascii: str
    payload_hex: str


def format_mac(raw_mac: bytes) -> str:
    """Convert 6 raw bytes into standard colon-separated MAC string."""
    return ":".join(f"{b:02x}" for b in raw_mac)


def format_payload_preview(payload: bytes, max_bytes: int = 48) -> tuple[str, str]:
    """Return safe printable ASCII preview and hex snippet of packet payload."""
    if not payload:
        return ("", "")
    chunk = payload[:max_bytes]
    ascii_preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
    hex_preview = " ".join(f"{b:02x}" for b in chunk[:16])
    if len(payload) > max_bytes:
        ascii_preview += "..."
    if len(payload) > 16:
        hex_preview += " ..."
    return (ascii_preview, hex_preview)


def parse_tcp_flags(flags_byte: int) -> str:
    """Decode TCP control bits into readable flag names."""
    flag_defs = [
        (0x02, "SYN"),
        (0x10, "ACK"),
        (0x08, "PSH"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x20, "URG"),
    ]
    active = [name for mask, name in flag_defs if flags_byte & mask]
    return ",".join(active) if active else "NONE"


def parse_ethernet_frame(raw_bytes: bytes) -> tuple[str, str, int, bytes]:
    """Parse 14-byte Ethernet II header."""
    if len(raw_bytes) < 14:
        raise ValueError("Frame too short for Ethernet II header (<14 bytes).")
    dst_mac_raw, src_mac_raw, ethertype = struct.unpack("!6s6sH", raw_bytes[:14])
    return (
        format_mac(src_mac_raw),
        format_mac(dst_mac_raw),
        ethertype,
        raw_bytes[14:],
    )


def parse_ipv4_packet(ipv4_bytes: bytes) -> dict:
    """Parse IPv4 header and return protocol + source/destination IP + payload."""
    if len(ipv4_bytes) < 20:
        raise ValueError("Packet too short for IPv4 header (<20 bytes).")
    version_ihl, _tos, _total_len, _ident, _flags_frag, ttl, proto_num, _cksum, src_raw, dst_raw = (
        struct.unpack("!BBHHHBBH4s4s", ipv4_bytes[:20])
    )
    version = version_ihl >> 4
    ihl_bytes = (version_ihl & 0x0F) * 4
    if version != 4 or ihl_bytes < 20 or len(ipv4_bytes) < ihl_bytes:
        raise ValueError("Invalid IPv4 header.")

    return {
        "ttl": ttl,
        "protocol_num": proto_num,
        "protocol": PROTOCOL_MAP.get(proto_num, f"IP_PROTO_{proto_num}"),
        "src_ip": socket.inet_ntoa(src_raw),
        "dst_ip": socket.inet_ntoa(dst_raw),
        "payload": ipv4_bytes[ihl_bytes:],
    }


def parse_tcp_segment(tcp_bytes: bytes) -> dict:
    """Parse TCP header (minimum 20 bytes) and extract ports, flags, and payload."""
    if len(tcp_bytes) < 20:
        raise ValueError("Segment too short for TCP header (<20 bytes).")
    src_port, dst_port, _seq, _ack, offset_reserved, flags_byte = struct.unpack(
        "!HHIIBB", tcp_bytes[:14]
    )
    header_len = (offset_reserved >> 4) * 4
    if header_len < 20 or len(tcp_bytes) < header_len:
        raise ValueError("Invalid TCP header length.")
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "flags": parse_tcp_flags(flags_byte),
        "payload": tcp_bytes[header_len:],
    }


def parse_udp_datagram(udp_bytes: bytes) -> dict:
    """Parse 8-byte UDP header and extract ports and payload."""
    if len(udp_bytes) < 8:
        raise ValueError("Datagram too short for UDP header (<8 bytes).")
    src_port, dst_port, udp_len, _cksum = struct.unpack("!HHHH", udp_bytes[:8])
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "udp_length": udp_len,
        "payload": udp_bytes[8:],
    }


def parse_icmp_packet(icmp_bytes: bytes) -> dict:
    """Parse 4-byte ICMP header + payload."""
    if len(icmp_bytes) < 4:
        raise ValueError("Packet too short for ICMP header (<4 bytes).")
    icmp_type, icmp_code, _cksum = struct.unpack("!BBH", icmp_bytes[:4])
    label = ICMP_TYPES.get(icmp_type, f"Type {icmp_type}")
    return {
        "icmp_type": icmp_type,
        "icmp_code": icmp_code,
        "label": label,
        "payload": icmp_bytes[4:],
    }


def _service_hint(src_port: int | None, dst_port: int | None) -> str:
    for port in (dst_port, src_port):
        if port in WELL_KNOWN_PORTS:
            return WELL_KNOWN_PORTS[port]
    return ""


def dissect_packet(
    raw_bytes: bytes,
    link_layer: str = "ethernet",
    timestamp: float | None = None,
) -> ParsedPacket:
    """
    Dissect raw packet bytes into a structured `ParsedPacket`.

    Args:
        raw_bytes: Raw frame/packet bytes.
        link_layer: 'ethernet' (14-byte L2 header) or 'ipv4' (L3 raw IP socket).
        timestamp: Optional Unix epoch timestamp.
    """
    ts = timestamp if timestamp is not None else datetime.now(timezone.utc).timestamp()
    ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    src_mac = "N/A"
    dst_mac = "N/A"
    l3_bytes = raw_bytes

    if link_layer == "ethernet":
        src_mac, dst_mac, ethertype, l3_bytes = parse_ethernet_frame(raw_bytes)
        if ethertype == 0x0806:
            ascii_p, hex_p = format_payload_preview(l3_bytes)
            return ParsedPacket(
                timestamp_iso=ts_iso,
                src_mac=src_mac,
                dst_mac=dst_mac,
                src_ip="ARP",
                dst_ip="ARP",
                src_port=None,
                dst_port=None,
                protocol="ARP",
                ttl=None,
                length=len(raw_bytes),
                summary="ARP Address Resolution Frame",
                payload_ascii=ascii_p,
                payload_hex=hex_p,
            )
        if ethertype != 0x0800:
            ascii_p, hex_p = format_payload_preview(l3_bytes)
            return ParsedPacket(
                timestamp_iso=ts_iso,
                src_mac=src_mac,
                dst_mac=dst_mac,
                src_ip="N/A",
                dst_ip="N/A",
                src_port=None,
                dst_port=None,
                protocol=f"ETH_0x{ethertype:04x}",
                ttl=None,
                length=len(raw_bytes),
                summary=f"Non-IPv4 Ethernet frame (EtherType 0x{ethertype:04x})",
                payload_ascii=ascii_p,
                payload_hex=hex_p,
            )

    ip_info = parse_ipv4_packet(l3_bytes)
    proto = ip_info["protocol"]
    l4_bytes = ip_info["payload"]
    src_port = None
    dst_port = None
    app_payload = l4_bytes
    summary = proto

    if proto == "TCP" and len(l4_bytes) >= 20:
        tcp = parse_tcp_segment(l4_bytes)
        src_port = tcp["src_port"]
        dst_port = tcp["dst_port"]
        app_payload = tcp["payload"]
        svc = _service_hint(src_port, dst_port)
        svc_note = f" [{svc}]" if svc else ""
        summary = f"TCP{svc_note} Flags=[{tcp['flags']}]"
    elif proto == "UDP" and len(l4_bytes) >= 8:
        udp = parse_udp_datagram(l4_bytes)
        src_port = udp["src_port"]
        dst_port = udp["dst_port"]
        app_payload = udp["payload"]
        svc = _service_hint(src_port, dst_port)
        svc_note = f" [{svc}]" if svc else ""
        summary = f"UDP{svc_note} Len={udp['udp_length']}"
    elif proto == "ICMP" and len(l4_bytes) >= 4:
        icmp = parse_icmp_packet(l4_bytes)
        app_payload = icmp["payload"]
        summary = f"ICMP {icmp['label']} (code={icmp['icmp_code']})"

    ascii_p, hex_p = format_payload_preview(app_payload)
    return ParsedPacket(
        timestamp_iso=ts_iso,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=ip_info["src_ip"],
        dst_ip=ip_info["dst_ip"],
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        ttl=ip_info["ttl"],
        length=len(raw_bytes),
        summary=summary,
        payload_ascii=ascii_p,
        payload_hex=hex_p,
    )
