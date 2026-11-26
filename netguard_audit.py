#!/usr/bin/env python3
"""
NetGuard Audit & Tunnel Defense Validator
Honeywell Future Skills Edge Program - Cybersecurity Track Capstone
Author: Om V Ingole
Institution: Shri Sant Gajanan Maharaj College of Engineering (SSGMCE)
Purpose: Authorized local/lab network reconnaissance, vulnerability risk scoring,
         log anomaly detection, and TLS/encrypted tunnel verification.
"""

import socket
import ssl
import re
import json
from datetime import datetime, timezone

# Risk knowledge base mapped to common ports and CVSS v3.1 severity ratings
VULNERABILITY_DB = {
    21: {
        "service": "FTP",
        "risk": "Cleartext File Transfer Protocol Exposed",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "impact": "Credentials and transferred files can be intercepted via packet sniffing (MitM).",
        "remediation": "Disable FTP (Port 21) and migrate to SFTP (SSH File Transfer Protocol over Port 22)."
    },
    23: {
        "service": "Telnet",
        "risk": "Unencrypted Remote Shell (Telnet) Active",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "impact": "Remote administrative sessions transmit usernames and passwords in plaintext.",
        "remediation": "Immediately disable Telnet daemon and enforce key-based SSHv2 authentication."
    },
    80: {
        "service": "HTTP",
        "risk": "Unencrypted Web Traffic (Missing TLS/HTTPS)",
        "cvss_score": 5.3,
        "severity": "MEDIUM",
        "impact": "Session cookies and form submissions are vulnerable to interception on untrusted networks.",
        "remediation": "Redirect all HTTP traffic to HTTPS (Port 443) using TLS 1.2/1.3 and enable HSTS."
    },
    445: {
        "service": "SMB",
        "risk": "Exposed SMB File Sharing Service",
        "cvss_score": 8.1,
        "severity": "HIGH",
        "impact": "Susceptible to lateral movement, credential relay attacks, and wormable exploits if unpatched.",
        "remediation": "Block Port 445 at the host firewall for external interfaces and disable SMBv1."
    },
    3389: {
        "service": "RDP",
        "risk": "Remote Desktop Protocol Exposed to Network",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "impact": "High target for automated credential stuffing and brute-force attacks.",
        "remediation": "Restrict RDP behind an encrypted VPN tunnel and enable Network Level Authentication (NLA)."
    }
}

SAMPLE_AUTH_LOGS = [
    "Nov 25 10:12:01 lab-server sshd[1021]: Failed password for invalid user admin from 192.168.56.105 port 51234 ssh2",
    "Nov 25 10:12:03 lab-server sshd[1021]: Failed password for invalid user admin from 192.168.56.105 port 51235 ssh2",
    "Nov 25 10:12:05 lab-server sshd[1021]: Failed password for root from 192.168.56.105 port 51236 ssh2",
    "Nov 25 10:12:07 lab-server sshd[1021]: Failed password for root from 192.168.56.105 port 51237 ssh2",
    "Nov 25 10:12:09 lab-server sshd[1021]: Failed password for root from 192.168.56.105 port 51238 ssh2",
    "Nov 25 10:14:22 lab-server sshd[1045]: Accepted publickey for om_admin from 192.168.56.1 port 52011 ssh2"
]

def grab_banner(ip: str, port: int, timeout: float = 1.0) -> str:
    """Attempts to read a service banner from an open TCP port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            if port in (80, 8080):
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(128).decode("utf-8", errors="ignore").strip()
            return banner.splitlines()[0] if banner else "Open (No banner returned)"
    except Exception:
        return "Open (Banner timeout)"

def scan_target(target_ip: str, ports: list[int]) -> list[dict]:
    """Scans specified ports on an authorized local/lab host and maps risk ratings."""
    findings = []
    print(f"\n[+] Starting Reconnaissance & Port Scan on {target_ip}...")
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            result = sock.connect_ex((target_ip, port))
            if result == 0:
                banner = grab_banner(target_ip, port)
                vuln_info = VULNERABILITY_DB.get(port, {
                    "service": "Unknown/Custom",
                    "risk": "Unclassified Open Port",
                    "cvss_score": 3.1,
                    "severity": "LOW",
                    "impact": "Increases overall network attack surface.",
                    "remediation": "Verify business necessity and restrict via firewall rules."
                })
                finding = {
                    "port": port,
                    "state": "OPEN",
                    "banner": banner,
                    **vuln_info
                }
                findings.append(finding)
                print(f"  [!] Port {port}/TCP OPEN | Service: {finding['service']} | Severity: {finding['severity']} (CVSS {finding['cvss_score']})")
    if not findings:
        print("  [*] No exposed target ports detected on this host (All tested ports closed/filtered).")
    return findings

def analyze_auth_logs(log_lines: list[str], threshold: int = 3) -> list[dict]:
    """Detects brute-force SSH login attempts from authentication logs."""
    print("\n[+] Running Threat & Intrusion Log Analysis...")
    failed_attempts = {}
    pattern = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")

    for line in log_lines:
        match = pattern.search(line)
        if match:
            user, src_ip = match.groups()
            failed_attempts.setdefault(src_ip, {"count": 0, "users": set()})
            failed_attempts[src_ip]["count"] += 1
            failed_attempts[src_ip]["users"].add(user)

    alerts = []
    for ip, data in failed_attempts.items():
        if data["count"] >= threshold:
            alert = {
                "attacker_ip": ip,
                "failed_attempts": data["count"],
                "targeted_accounts": sorted(list(data["users"])),
                "threat_type": "SSH Brute-Force / Credential Stuffing",
                "recommended_action": f"Block {ip} via ufw/iptables and enforce Fail2Ban + SSH key-only login."
            }
            alerts.append(alert)
            print(f"  [ALERT] Brute-force detected from {ip} ({data['count']} failed attempts targeting {alert['targeted_accounts']})")
    return alerts

def verify_tls_tunnel(hostname: str, port: int = 443) -> dict:
    """Verifies encrypted TLS tunnel posture (Module 6: Tunnel Defense)."""
    print(f"\n[+] Verifying Encrypted Tunnel Posture for {hostname}:{port}...")
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=3.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cipher = ssock.cipher()
                version = ssock.version()
                print(f"  [OK] Encrypted Tunnel Verified | Protocol: {version} | Cipher: {cipher[0]}")
                return {"host": hostname, "status": "SECURE", "tls_version": version, "cipher": cipher[0]}
    except Exception as e:
        print(f"  [WARN] TLS Tunnel Verification Failed: {e}")
        return {"host": hostname, "status": "UNVERIFIED", "error": str(e)}

def main():
    target_host = "127.0.0.1"  # Strictly authorized localhost / isolated lab target
    ports_to_check = [21, 22, 23, 80, 443, 445, 3389, 8080]

    print("=" * 68)
    print(" NETGUARD AUDIT - AUTOMATED RECON, RISK & TUNNEL DEFENSE TOOL")
    print(" Honeywell Future Skills Edge Program | Cybersecurity Capstone")
    print("=" * 68)

    scan_results = scan_target(target_host, ports_to_check)
    log_alerts = analyze_auth_logs(SAMPLE_AUTH_LOGS)
    tunnel_status = verify_tls_tunnel("www.honeywell.com", 443)

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target_scope": target_host,
        "open_port_findings": scan_results,
        "intrusion_log_alerts": log_alerts,
        "tunnel_defense_check": tunnel_status
    }

    with open("capstone_risk_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)

    print("\n[+] Audit Complete. Structured JSON output saved to 'capstone_risk_report.json'.")

if __name__ == "__main__":
    main()
