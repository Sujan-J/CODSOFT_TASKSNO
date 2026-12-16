"""
Network Packet Analyzer — CodSoft Cyber Security Internship (Task 1)

Supports:
1. Live packet capture using Scapy (if installed) or Python raw `socket`.
2. Offline `.pcap` file inspection (compatible with Wireshark/tcpdump).
3. Filtering by protocol (`TCP`, `UDP`, `ICMP`, `ARP`) and IP address.
4. Clear tabular output, traffic summary statistics, and CSV/JSON export.

Ethical Note: Only capture traffic on networks you own or have explicit permission to monitor.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import socket
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from analyzer.packet_dissector import ParsedPacket, dissect_packet  # noqa: E402
from analyzer.pcap_io import LINKTYPE_ETHERNET, read_pcap  # noqa: E402


def matches_filters(pkt: ParsedPacket, protocol_filter: str, ip_filter: str | None) -> bool:
    """Return True if packet matches CLI protocol and IP filters."""
    if protocol_filter != "ALL" and pkt.protocol.upper() != protocol_filter.upper():
        return False
    if ip_filter and ip_filter not in (pkt.src_ip, pkt.dst_ip):
        return False
    return True


def _format_endpoint(ip: str, port: int | None) -> str:
    return f"{ip}:{port}" if port is not None else ip


def print_packet_table(packets: list[ParsedPacket]) -> None:
    """Render captured/inspected packets clearly in a formatted table."""
    if not packets:
        print("No packets matched the selected filters.")
        return

    header = (
        f"{'#':<4} {'Timestamp (UTC)':<24} {'Source':<22} "
        f"{'Destination':<22} {'Proto':<7} {'Len':<6} {'Summary & Payload Preview'}"
    )
    print("\n" + header)
    print("-" * len(header))

    for idx, pkt in enumerate(packets, start=1):
        src = _format_endpoint(pkt.src_ip, pkt.src_port)
        dst = _format_endpoint(pkt.dst_ip, pkt.dst_port)
        payload_note = f" | Data: \"{pkt.payload_ascii}\"" if pkt.payload_ascii else ""
        print(
            f"{idx:<4} {pkt.timestamp_iso:<24} {src:<22} "
            f"{dst:<22} {pkt.protocol:<7} {pkt.length:<6} {pkt.summary}{payload_note}"
        )


def print_traffic_summary(packets: list[ParsedPacket]) -> None:
    """Print protocol breakdown and top observed IP addresses."""
    proto_counts = Counter(pkt.protocol for pkt in packets)
    ip_counts = Counter()
    for pkt in packets:
        if pkt.src_ip not in ("N/A", "ARP"):
            ip_counts[pkt.src_ip] += 1
        if pkt.dst_ip not in ("N/A", "ARP"):
            ip_counts[pkt.dst_ip] += 1

    print("\n=== Traffic Summary ===")
    print(f"Total Inspected Packets : {len(packets)}")
    if proto_counts:
        proto_str = ", ".join(f"{k}: {v}" for k, v in proto_counts.most_common())
        print(f"Protocol Distribution   : {proto_str}")
    if ip_counts:
        top_ips = ", ".join(f"{ip} ({cnt})" for ip, cnt in ip_counts.most_common(5))
        print(f"Top Active Endpoints    : {top_ips}")


def export_csv(packets: list[ParsedPacket], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(ParsedPacket.__dataclass_fields__.keys())
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for pkt in packets:
            writer.writerow(asdict(pkt))


def export_json(packets: list[ParsedPacket], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps([asdict(pkt) for pkt in packets], indent=2),
        encoding="utf-8",
    )


def analyze_pcap_file(
    pcap_path: Path,
    protocol_filter: str = "ALL",
    ip_filter: str | None = None,
    max_count: int | None = None,
) -> list[ParsedPacket]:
    """Read and dissect packets from a .pcap file."""
    linktype, raw_records = read_pcap(pcap_path)
    link_layer = "ethernet" if linktype == LINKTYPE_ETHERNET else "ipv4"

    parsed: list[ParsedPacket] = []
    for ts, raw_bytes in raw_records:
        try:
            pkt = dissect_packet(raw_bytes, link_layer=link_layer, timestamp=ts)
        except ValueError:
            continue
        if matches_filters(pkt, protocol_filter, ip_filter):
            parsed.append(pkt)
            if max_count and len(parsed) >= max_count:
                break
    return parsed


def capture_live_packets(
    count: int = 10,
    timeout_sec: int = 15,
    protocol_filter: str = "ALL",
    ip_filter: str | None = None,
    interface: str | None = None,
) -> list[ParsedPacket]:
    """
    Capture live packets using Scapy (if available) or Python raw sockets.
    Requires elevated privileges (Administrator on Windows / root on Linux).
    """
    # 1. Try Scapy first if installed
    try:
        from scapy.all import sniff  # type: ignore

        captured: list[ParsedPacket] = []

        def _on_scapy_packet(scapy_pkt) -> None:
            raw_bytes = bytes(scapy_pkt)
            try:
                pkt = dissect_packet(raw_bytes, link_layer="ethernet", timestamp=float(scapy_pkt.time))
            except ValueError:
                return
            if matches_filters(pkt, protocol_filter, ip_filter):
                captured.append(pkt)

        sniff(
            iface=interface,
            prn=_on_scapy_packet,
            timeout=timeout_sec,
            stop_filter=lambda _p: len(captured) >= count,
            store=False,
        )
        return captured[:count]
    except ImportError:
        pass

    # 2. Fallback to Python built-in raw socket
    system_name = platform.system()
    captured = []
    if system_name == "Windows":
        local_ip = socket.gethostbyname(socket.gethostname())
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sock.bind((local_ip, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        sock.settimeout(timeout_sec)
        try:
            while len(captured) < count:
                raw_data, _addr = sock.recvfrom(65535)
                try:
                    pkt = dissect_packet(raw_data, link_layer="ipv4")
                except ValueError:
                    continue
                if matches_filters(pkt, protocol_filter, ip_filter):
                    captured.append(pkt)
        except TimeoutError:
            pass
        finally:
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            sock.close()
        return captured

    # Linux / POSIX AF_PACKET
    if hasattr(socket, "AF_PACKET"):
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        if interface:
            sock.bind((interface, 0))
        sock.settimeout(timeout_sec)
        try:
            while len(captured) < count:
                raw_data, _addr = sock.recvfrom(65535)
                try:
                    pkt = dissect_packet(raw_data, link_layer="ethernet")
                except ValueError:
                    continue
                if matches_filters(pkt, protocol_filter, ip_filter):
                    captured.append(pkt)
        except TimeoutError:
            pass
        finally:
            sock.close()
        return captured

    raise RuntimeError(f"Raw socket packet capture is not supported natively on {system_name} without Scapy.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CodSoft Task 1 – Network Packet Analyzer (Live Socket/Scapy & Offline PCAP)"
    )
    parser.add_argument(
        "--mode",
        choices=("pcap", "live"),
        default="pcap",
        help="Analysis mode: 'pcap' (offline file, default) or 'live' (requires Admin/root)",
    )
    parser.add_argument(
        "--file",
        default=str(BASE_DIR / "samples" / "demo_traffic.pcap"),
        help="Path to .pcap file for --mode pcap",
    )
    parser.add_argument("--count", type=int, default=20, help="Maximum packets to inspect")
    parser.add_argument("--timeout", type=int, default=15, help="Live capture timeout in seconds")
    parser.add_argument(
        "--protocol",
        choices=("ALL", "TCP", "UDP", "ICMP", "ARP"),
        default="ALL",
        help="Filter by protocol type",
    )
    parser.add_argument("--ip", help="Filter packets matching source or destination IP")
    parser.add_argument("--iface", help="Optional network interface for live Scapy/Linux capture")
    parser.add_argument("--csv-out", help="Export dissected packets to CSV")
    parser.add_argument("--json-out", help="Export dissected packets to JSON")

    args = parser.parse_args()

    if args.mode == "pcap":
        pcap_path = Path(args.file)
        if not pcap_path.exists():
            print(f"Error: PCAP file not found: {pcap_path}")
            return 2
        print(f"Inspecting PCAP capture: {pcap_path}")
        packets = analyze_pcap_file(
            pcap_path,
            protocol_filter=args.protocol,
            ip_filter=args.ip,
            max_count=args.count,
        )
    else:
        print(f"Starting live capture (max {args.count} packets, timeout {args.timeout}s)...")
        try:
            packets = capture_live_packets(
                count=args.count,
                timeout_sec=args.timeout,
                protocol_filter=args.protocol,
                ip_filter=args.ip,
                interface=args.iface,
            )
        except PermissionError:
            print(
                "Permission denied: Live raw socket capture requires Administrator (Windows) "
                "or root/sudo (Linux) privileges.\n"
                "Tip: Run an elevated terminal or test offline with: python packet_analyzer.py --mode pcap"
            )
            return 1
        except OSError as exc:
            print(f"Live capture unavailable ({exc}). Use --mode pcap for offline capture analysis.")
            return 1

    print_packet_table(packets)
    print_traffic_summary(packets)

    if args.csv_out:
        export_csv(packets, Path(args.csv_out))
        print(f"Exported CSV report to {args.csv_out}")
    if args.json_out:
        export_json(packets, Path(args.json_out))
        print(f"Exported JSON report to {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
