# 🔐 CyberPent Pro

> Automated Internal Penetration Testing Tool — PFA Project 2024/2025

---

## 📌 Description

CyberPent Pro is a CLI-based automated pentesting tool designed for simulated internal network campaigns.  
It combines **network scanning**, **CVE matching**, **automated exploitation**, **local AI analysis**, and **professional PDF reporting** — all in a single command, fully offline.

---

## 🚀 Features

| Feature              | Description					 |
|----------------------|-------------------------------------------------|
| 🔍 Network Scan      | Port scanning using Nmap			 |
| 🛡️ CVE Lookup         | Auto-match with NVD vulnerability database 	 |
| 💥 Exploit Module    | Automated exploitation with proof (root access) |
| 🤖 Local AI Analysis | Offline AI generating exact remediation commands|
| 📄 PDF Report        | Professional report generated in one click	 |

---

## 🛠️ Tech Stack

- **Language:** Python 3
- **Tools:** Nmap, Metasploit, Nessus
- **Libraries:** python-nmap, requests, reportlab, scapy
- **OS:** Kali Linux / Ubuntu
- **Methodology:** PTES (Penetration Testing Execution Standard)

---

## ⚙️ Installation

```bash
git clone https://github.com/ayanas1234/CyberPent-Pro.git
cd CyberPent-Pro
pip install -r requirements.txt
```

---

## 💻 Usage

```bash
sudo python3 cyberpent.py <target_ip>
```

Example:
```bash
sudo python3 cyberpent.py 192.168.1.0/24
```

---

## 📊 Workflow
User Input (Target IP)
↓
scanner.py  →  Port Scan (Nmap)
↓
cve_lookup.py →  CVE Matching (NVD API)
↓
exploit.py  →  Automated Exploitation
↓
ai_analysis.py →  Local AI Analysis
↓
pdf_report.py →  PDF + CSV Report

---

## ⚠️ Disclaimer

> This tool is developed for **educational purposes only** as part of a final year project (PFA).  
> Only use it on networks you own or have **explicit written permission** to test.

---

## 👨‍💻 Author

**Aya NASR**  
Cybersecurity Student — EPI Digital School  — 2025/2026
