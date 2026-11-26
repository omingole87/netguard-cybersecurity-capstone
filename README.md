# NetGuard Audit — Automated Reconnaissance, Risk Scoring & Tunnel Defense Tool

**Capstone Project | Honeywell Future Skills Edge Program (Cybersecurity Track)**  
**Author:** Om V Ingole  
**Department:** Information Technology, Shri Sant Gajanan Maharaj College of Engineering (SSGMCE), Shegaon, Maharashtra  
**Implementation Partner:** BharatCares (CSR Initiative)  
**LMS Portal:** [futureskillsedge.in](https://futureskillsedge.in)

---

## 📌 Project Overview
NetGuard Audit is a lightweight, dependency-free Python security auditing prototype built to demonstrate end-to-end defensive and offensive security workflows covered across the 6 modules of the Honeywell Future Skills Edge Cybersecurity curriculum:
- **Module 1 (Foundations):** Scoping, authorized boundary checks, least-privilege exposure.
- **Module 2 (Cyber Intelligence & Reconnaissance):** TCP port enumeration and service banner grabbing.
- **Modules 3 & 4 (Attack Vectors & Modern Threats):** Mapping vulnerable services to CVSS v3.1 severity scores and regex-based authentication log parsing to detect SSH brute-force campaigns.
- **Module 5 (Root Access to Risk Reports):** Automated aggregation of findings into structured CVSS v3.1 risk matrices and JSON audit reports.
- **Module 6 (Tunnel Defense):** Cryptographic verification of TLS protocols and cipher suites to prevent Man-in-the-Middle (MitM) and wireless eavesdropping.

---

## 🚀 Quick Start

### 1. Requirements
- Python 3.8+ (Uses standard library: `socket`, `ssl`, `re`, `json`, `datetime`)
- Operating System: Windows 10/11 or Linux

### 2. Execution
```bash
# Clone the repository
git clone https://github.com/omingole87/netguard-cybersecurity-capstone.git
cd netguard-cybersecurity-capstone

# Run the audit script
python netguard_audit.py
```

### 3. Generated Output
The script automatically generates `capstone_risk_report.json` containing:
- Port scan findings and service banners
- Intrusion log alerts with targeted user accounts and attacker IP
- TLS tunnel encryption status and cipher suite details

---

## 🛡️ Vulnerability & Risk Assessment Matrix (CVSS v3.1)

| Vulnerability ID | Port / Service | Identified Exposure | CVSS v3.1 Score | Severity | Recommended Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VULN-01** | `23/TCP` (Telnet) | Cleartext administrative shell | **9.8** | **CRITICAL** | Decommission Telnet; enforce SSHv2 with Ed25519 key pairs. |
| **VULN-02** | `445/TCP` (SMB) | Exposed SMB file sharing | **8.1** | **HIGH** | Block WAN/untrusted port 445 access; disable legacy SMBv1. |
| **VULN-03** | `21/TCP` (FTP) | Plaintext credentials & data | **7.5** | **HIGH** | Decommission FTP; migrate to SFTP (over SSH port 22). |
| **VULN-04** | `22/TCP` (SSH) | Password brute-force attempts | **7.5** | **HIGH** | Set `PasswordAuthentication no`; deploy Fail2Ban rate limiting. |
| **VULN-05** | `80/TCP` (HTTP) | Unencrypted web traffic | **5.3** | **MEDIUM** | Redirect to HTTPS (Port 443) with TLS 1.3 and HSTS headers. |

---

## 🔒 Security Disclaimer
This tool was designed and evaluated strictly inside an authorized, isolated local laboratory environment (`127.0.0.1` and virtual lab subnets) for educational and defensive assessment under the Honeywell Future Skills Edge Program. Unauthorized scanning or penetration testing of external networks without prior written permission is illegal.
