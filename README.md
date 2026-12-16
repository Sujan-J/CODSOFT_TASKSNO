# CODSOFT_TASKSNO — CodSoft Cyber Security Internship Portfolio

**Intern:** J Sujan (2027 B.E./B.Tech CSE)  
**Domain:** Cyber Security  
**Organization:** CodSoft  
**Batch:** DEC BATCH C42  
**Internship Period:** 15 December 2026 – 15 January 2027  

---

## Repository Overview

This repository organizes all selected projects completed during the **CodSoft Cyber Security Internship** under a four-task roadmap (targeting four out of the five official tasks; Task 4 – Network Intrusion Detection System is intentionally omitted in this plan).

| Execution Order | Folder | Project Title | Tech Stack | Status |
| :---: | :--- | :--- | :--- | :--- |
| 1 | [`Task2_Phishing_Awareness/`](./Task2_Phishing_Awareness/) | **CyberShield** – Phishing Awareness and Education Platform | HTML5, CSS3, Vanilla JS, Local SVGs | Completed & QA Verified |
| 2 | [`Task3_Secure_Code_Assessment/`](./Task3_Secure_Code_Assessment/) | **Secure Code Assessment & AST SAST Scanner** | Python 3, AST, Flask, SQLite, Unittest | Completed & QA Verified |
| 3 | [`Task5_Secure_File_Sharing/`](./Task5_Secure_File_Sharing/) | **SecureVault** – Encrypted File Sharing System (RBAC & Expiring Links) | Node.js v24, Crypto (AES-256-GCM), SQLite, HTML/CSS/JS | Completed & QA Verified |
| 4 | [`Task1_Network_Packet_Analyzer/`](./Task1_Network_Packet_Analyzer/) | **Network Packet Analyzer** (Socket/Scapy & PCAP Dissector) | Python 3, `socket`, `struct`, PCAP, Unittest | Completed & QA Verified |

---

## Completed Projects

### 1. Task 2 – CyberShield (`Task2_Phishing_Awareness/`)
**CyberShield** is a defensive cybersecurity training web application designed to teach students and everyday internet users how phishing works, how to spot malicious emails and deceptive domains, and how to defend against social engineering.
- **Documentation & Setup:** [`Task2_Phishing_Awareness/README.md`](./Task2_Phishing_Awareness/README.md)

### 2. Task 3 – Secure Code Assessment (`Task3_Secure_Code_Assessment/`)
A complete static and dynamic security assessment suite featuring a Python AST-based SAST scanner (`secure_audit_scanner.py`), a deliberately vulnerable Student Note Vault baseline, an automated OWASP Top 10 / CWE vulnerability report, a remediated secure Flask application, and an 8-test exploit-vs-patch `unittest` suite.
- **Documentation & Setup:** [`Task3_Secure_Code_Assessment/README.md`](./Task3_Secure_Code_Assessment/README.md)
- **Generated Audit Report:** [`Task3_Secure_Code_Assessment/reports/SECURITY_AUDIT_REPORT.md`](./Task3_Secure_Code_Assessment/reports/SECURITY_AUDIT_REPORT.md)

### 3. Task 5 – SecureVault (`Task5_Secure_File_Sharing/`)
A zero-dependency Node.js v24 full-stack encrypted file-sharing platform featuring `scrypt` authentication, **AES-256-GCM** encryption at rest, **SHA-256** integrity verification, **Role-Based Access Control (`admin`, `uploader`, `viewer`)**, security audit logs, and **HMAC-SHA256 signed expiring/revocable download links**.
- **Documentation & Setup:** [`Task5_Secure_File_Sharing/README.md`](./Task5_Secure_File_Sharing/README.md)

### 4. Task 1 – Network Packet Analyzer (`Task1_Network_Packet_Analyzer/`)
A Python CLI packet analyzer and binary protocol dissector (`socket`, `struct`, and optional `scapy`) supporting live capture, Wireshark-compatible `.pcap` inspection, protocol/IP filtering, CSV/JSON export, and traffic summaries.
- **Documentation & Setup:** [`Task1_Network_Packet_Analyzer/README.md`](./Task1_Network_Packet_Analyzer/README.md)

---

## Repository Structure

```text
CODSOFT_TASKSNO/
|-- .gitignore
|-- README.md
|-- Task1_Network_Packet_Analyzer/      # Completed: Python Socket/PCAP Packet Analyzer
|   |-- packet_analyzer.py
|   |-- analyzer/
|   |-- samples/
|   |-- tests/test_packet_analyzer.py
|   |-- README.md
|-- Task2_Phishing_Awareness/           # Completed: CyberShield Web Platform
|   |-- index.html
|   |-- style.css
|   |-- script.js
|   |-- images/
|   |-- README.md
|-- Task3_Secure_Code_Assessment/       # Completed: SAST Scanner + Vulnerable/Secure Flask Apps
|   |-- scanner/secure_audit_scanner.py
|   |-- target_app_vulnerable/app.py
|   |-- target_app_secure/app.py
|   |-- tests/test_security_assessment.py
|   |-- reports/
|   |-- README.md
|-- Task5_Secure_File_Sharing/          # Completed: SecureVault Encrypted File Sharing
|   |-- server.js
|   |-- package.json
|   |-- src/
|   |-- public/
|   |-- tests/security.test.js
|   |-- README.md
```
