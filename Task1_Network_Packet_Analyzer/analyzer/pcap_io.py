"""
Pure-Python PCAP (libpcap) File Reader and Writer.

Supports standard little-endian and big-endian `.pcap` files (magic 0xa1b2c3d4 / 0xd4c3b2a1)
compatible with Wireshark and tcpdump, using zero external dependencies.
"""

from __future__ import annotations

import struct
from pathlib import Path

PCAP_GLOBAL_FMT_LE = "<IHHIIII"
PCAP_PKT_FMT_LE = "<IIII"
PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
LINKTYPE_ETHERNET = 1


def write_pcap(file_path: str | Path, packets: list[tuple[float, bytes]]) -> None:
    """Write a list of (timestamp, raw_ethernet_bytes) tuples to a standard .pcap file."""
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=1 (Ethernet)
        fh.write(struct.pack(PCAP_GLOBAL_FMT_LE, PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for ts, raw_bytes in packets:
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1_000_000)
            incl_len = len(raw_bytes)
            fh.write(struct.pack(PCAP_PKT_FMT_LE, ts_sec, ts_usec, incl_len, incl_len))
            fh.write(raw_bytes)


def read_pcap(file_path: str | Path) -> tuple[int, list[tuple[float, bytes]]]:
    """Read a standard .pcap file and return (linktype, [(timestamp, raw_bytes), ...])."""
    path = Path(file_path)
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("Invalid PCAP file: shorter than 24-byte global header.")

    magic_le = struct.unpack("<I", data[:4])[0]
    if magic_le == PCAP_MAGIC_LE:
        endian = "<"
    elif magic_le == PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise ValueError(f"Unsupported PCAP magic number: 0x{magic_le:08x}")

    _magic, _maj, _min, _tz, _sig, _snaplen, linktype = struct.unpack(f"{endian}IHHIIII", data[:24])

    offset = 24
    packets: list[tuple[float, bytes]] = []
    pkt_hdr_fmt = f"{endian}IIII"
    while offset + 16 <= len(data):
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(pkt_hdr_fmt, data[offset : offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            break
        raw_bytes = data[offset : offset + incl_len]
        offset += incl_len
        packets.append((ts_sec + ts_usec / 1_000_000.0, raw_bytes))

    return linktype, packets
