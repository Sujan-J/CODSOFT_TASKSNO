"""Automated unit tests for Task 1 – Network Packet Analyzer."""

from __future__ import annotations

import csv
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TASK1_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TASK1_DIR))

from analyzer.packet_dissector import dissect_packet  # noqa: E402
from analyzer.pcap_io import read_pcap, write_pcap  # noqa: E402
from packet_analyzer import analyze_pcap_file, export_csv, export_json  # noqa: E402
from samples.generate_sample_pcap import (  # noqa: E402
    build_ethernet_frame,
    build_ipv4_packet,
    build_tcp_segment,
    generate_demo_packets,
)


class TestPacketDissectorAndPcap(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="task1_pcap_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_dissect_demo_pcap_all_protocols(self) -> None:
        pcap_path = TASK1_DIR / "samples" / "demo_traffic.pcap"
        packets = analyze_pcap_file(pcap_path)
        self.assertEqual(len(packets), 7)

        http_pkt = packets[2]
        self.assertEqual(http_pkt.src_ip, "192.168.1.10")
        self.assertEqual(http_pkt.dst_ip, "203.0.113.20")
        self.assertEqual(http_pkt.protocol, "TCP")
        self.assertEqual(http_pkt.dst_port, 80)
        self.assertIn("GET /index.html", http_pkt.payload_ascii)

        dns_pkt = packets[3]
        self.assertEqual(dns_pkt.protocol, "UDP")
        self.assertEqual(dns_pkt.dst_port, 53)

        icmp_pkt = packets[5]
        self.assertEqual(icmp_pkt.protocol, "ICMP")
        self.assertIn("Echo Request", icmp_pkt.summary)

    def test_dissect_raw_ipv4_layer_for_windows_socket_mode(self) -> None:
        tcp_seg = build_tcp_segment(50000, 443, 0x18, b"HELLO_RAW_IP")
        ip_pkt = build_ipv4_packet("10.0.0.5", "198.51.100.9", 6, tcp_seg)
        parsed = dissect_packet(ip_pkt, link_layer="ipv4")

        self.assertEqual(parsed.src_mac, "N/A")
        self.assertEqual(parsed.src_ip, "10.0.0.5")
        self.assertEqual(parsed.dst_ip, "198.51.100.9")
        self.assertEqual(parsed.dst_port, 443)
        self.assertIn("HTTPS", parsed.summary)
        self.assertIn("HELLO_RAW_IP", parsed.payload_ascii)

    def test_protocol_and_ip_filters(self) -> None:
        pcap_path = TASK1_DIR / "samples" / "demo_traffic.pcap"
        udp_only = analyze_pcap_file(pcap_path, protocol_filter="UDP")
        self.assertEqual(len(udp_only), 1)
        self.assertEqual(udp_only[0].protocol, "UDP")

        ip_filtered = analyze_pcap_file(pcap_path, ip_filter="198.51.100.1")
        self.assertEqual(len(ip_filtered), 2)
        self.assertTrue(all(p.protocol == "ICMP" for p in ip_filtered))

    def test_pcap_roundtrip_and_csv_json_exports(self) -> None:
        frames = generate_demo_packets()
        test_pcap = self.tmp_dir / "roundtrip.pcap"
        write_pcap(test_pcap, frames)

        linktype, read_back = read_pcap(test_pcap)
        self.assertEqual(linktype, 1)
        self.assertEqual(len(read_back), len(frames))

        parsed = analyze_pcap_file(test_pcap)
        csv_out = self.tmp_dir / "out.csv"
        json_out = self.tmp_dir / "out.json"
        export_csv(parsed, csv_out)
        export_json(parsed, json_out)

        with csv_out.open(encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 7)
        self.assertEqual(rows[0]["protocol"], "TCP")

        json_data = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(len(json_data), 7)
        self.assertEqual(json_data[5]["protocol"], "ICMP")

    def test_arp_and_truncated_frame_handling(self) -> None:
        arp_frame = build_ethernet_frame(b"\x01" * 6, b"\xff" * 6, 0x0806, b"\x00\x01" * 14)
        parsed_arp = dissect_packet(arp_frame, link_layer="ethernet")
        self.assertEqual(parsed_arp.protocol, "ARP")

        with self.assertRaises(ValueError):
            dissect_packet(b"\x00\x01\x02", link_layer="ethernet")


if __name__ == "__main__":
    unittest.main(verbosity=2)
