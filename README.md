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
| 2 | [`Task3_Secure_Code_Assessment/`](./Task3_Secure_Code_Assessment/) | Secure Code Assessment | Planned | Planned |
| 3 | [`Task5_Secure_File_Sharing/`](./Task5_Secure_File_Sharing/) | Secure File Sharing System | Planned | Planned |
| 4 | [`Task1_Network_Packet_Analyzer/`](./Task1_Network_Packet_Analyzer/) | Network Packet Analyzer | Planned | Planned |

---

## Completed Project: Task 2 – CyberShield

**CyberShield** is a defensive cybersecurity training web application designed to teach students and everyday internet users how phishing works, how to spot malicious emails and deceptive domains, and how to defend against social engineering.

### Key Features
- **10 Modular Sections**: Home Dashboard, Phishing Basics & 5-Stage Lifecycle, Phishing Types Filter, Interactive Email Lab (3 fictional simulations), Fake Website Awareness & Local-Only URL Inspector, Social Engineering Tactics, Documented Case Studies, 8 Cybersecurity Safety Tips, 12-Question Interactive Quiz, and Personal Cyber Hygiene Checklist.
- **100% Safe & Offline**: Zero credential capture, zero external API calls, XSS-safe DOM updates via `textContent`, and local-only URL parsing that never visits entered addresses.

### Quick Setup & Local Run
1. Clone this repository:
   ```bash
   git clone <your-CODSOFT_TASKSNO-repo-url>
   cd CODSOFT_TASKSNO/Task2_Phishing_Awareness
   ```
2. Open [`Task2_Phishing_Awareness/index.html`](./Task2_Phishing_Awareness/index.html) directly in a browser, **or** start a local HTTP server:
   ```bash
   python -m http.server 8000
   ```
   Then visit `http://localhost:8000`.

For full documentation, screenshots, and QA details, read [`Task2_Phishing_Awareness/README.md`](./Task2_Phishing_Awareness/README.md).

---

## Repository Structure

```text
CODSOFT_TASKSNO/
|-- .gitignore
|-- README.md
|-- Task1_Network_Packet_Analyzer/      # Planned (empty placeholder)
|-- Task2_Phishing_Awareness/           # Completed: CyberShield Web Platform
|   |-- index.html
|   |-- style.css
|   |-- script.js
|   |-- images/
|   |   |-- favicon.svg
|   |   |-- hero-shield.svg
|   |   |-- lifecycle-flow.svg
|   |   |-- url-anatomy.svg
|   |   |-- screenshot-hero.png
|   |   |-- screenshot-email-lab.png
|   |   |-- screenshot-url-inspector.png
|   |   |-- screenshot-quiz.png
|   |-- README.md
|-- Task3_Secure_Code_Assessment/       # Planned (empty placeholder)
|-- Task5_Secure_File_Sharing/          # Planned (empty placeholder)
```
