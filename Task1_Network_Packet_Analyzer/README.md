# Network Packet Analyzer

**CodSoft Cyber Security Internship — Task 1**  
**Intern:** J Sujan (DEC BATCH C42)

---

## 1. Project Overview
This Python application captures and dissects network packets to inspect communication flows and protocol behavior. It extracts **source IP, destination IP, ports, protocol type (`TCP`, `UDP`, `ICMP`, `ARP`), TCP flags, TTL, length, and safe payload previews** using pure Python `socket` and `struct` (plus optional `scapy` support when installed).

To work seamlessly in both elevated live-capture environments and standard non-admin terminals, the analyzer supports:
- **Live Capture Mode (`--mode live`):** Uses `scapy` if installed or falls back to Python raw sockets (`SIO_RCVALL` on Windows, `AF_PACKET` on Linux).
- **Offline PCAP Mode (`--mode pcap`):** Reads standard Wireshark/tcpdump `.pcap` files, including an included synthetic demo capture (`samples/demo_traffic.pcap`).

---

## 2. Folder Structure

```text
Task1_Network_Packet_Analyzer/
|-- packet_analyzer.py             # CLI entry point (live & PCAP modes, filtering, exports)
|-- analyzer/
|   |-- __init__.py
|   |-- packet_dissector.py        # Binary Ethernet II, IPv4, TCP, UDP, ICMP parser
|   |-- pcap_io.py                 # Pure-Python .pcap file reader and writer
|-- samples/
|   |-- generate_sample_pcap.py    # Synthetic traffic generator (HTTP, DNS, HTTPS, ICMP)
|   |-- demo_traffic.pcap          # Ready-to-run sample capture file
|-- tests/
|   |-- test_packet_analyzer.py    # 5 automated unit tests
|-- README.md
```

---

## 3. How to Run

### Offline PCAP Inspection (Works Without Admin Privileges)
```powershell
cd Task1_Network_Packet_Analyzer
python packet_analyzer.py --mode pcap
```

### Filter by Protocol or IP & Export Reports
```powershell
python packet_analyzer.py --mode pcap --protocol TCP --csv-out tcp_report.csv --json-out tcp_report.json
python packet_analyzer.py --mode pcap --ip 198.51.100.1
```

### Live Network Capture (Requires Administrator / `sudo`)
```powershell
# Run in an elevated PowerShell (Administrator) or sudo terminal on Linux
python packet_analyzer.py --mode live --count 15 --timeout 10
```

---

## 4. Automated Testing

```powershell
python -m unittest discover -s Task1_Network_Packet_Analyzer/tests -v
```

### Verified Results
- **Unit Test Suite:** **5 / 5 tests passed** (`test_dissect_demo_pcap_all_protocols`, `test_dissect_raw_ipv4_layer_for_windows_socket_mode`, `test_protocol_and_ip_filters`, `test_pcap_roundtrip_and_csv_json_exports`, and `test_arp_and_truncated_frame_handling`).
- **Demo PCAP Run:** Dissected all 7 packets in `samples/demo_traffic.pcap` (`TCP: 4, ICMP: 2, UDP: 1`) cleanly.

---

## 5. Ethical & Legal Notice
Use live packet capture **only on networks you own or have explicit written authorization to monitor**. Unauthorized packet sniffing on shared or third-party networks violates privacy and cybersecurity policies.
