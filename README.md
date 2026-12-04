# SOC & Cybersecurity Analyst Practical Portfolio

An 8-week (~80-hour) hands-on investigation portfolio documenting practical Security Operations Center (SOC) workflows, log analysis, packet inspection, SIEM querying, intrusion detection, automation, incident triage, and vulnerability assessment.

> **Note:** All log snippets, hostnames, accounts, and network captures in this repository come from controlled lab environments or sanitized/synthetic datasets. No private or production organizational data is included.

---

## Portfolio Roadmap & Index

| Folder | Focus Area | Core Tools | Status |
| :--- | :--- | :--- | :--- |
| [`01-linux-windows-logs/`](./01-linux-windows-logs/) | Linux & Windows Security Log Investigation | Kali Linux (`grep`, `journalctl`), Windows Event Viewer | In Progress |
| [`02-network-traffic-analysis/`](./02-network-traffic-analysis/) | Network Traffic & PCAP Analysis | Wireshark, `tcpdump` | Upcoming |
| [`03-siem-investigations/`](./03-siem-investigations/) | SIEM Event Investigation & Detection Queries | Splunk, Google SecOps | Upcoming |
| [`04-suricata-detection/`](./04-suricata-detection/) | Network Intrusion Detection & Rule Analysis | Suricata, Wireshark | Upcoming |
| [`05-sql-python-investigations/`](./05-sql-python-investigations/) | SQL Security Queries & Python Log Automation | SQLite, Python, VS Code | Upcoming |
| [`06-incident-response/`](./06-incident-response/) | Alert Triage & Incident Response Reporting | SIEM, Event Viewer, Wireshark | Upcoming |
| [`07-vulnerability-management/`](./07-vulnerability-management/) | Vulnerability Assessment & Remediation | Nmap, Vulnerability Scanner | Upcoming |
| [`08-final-soc-investigation/`](./08-final-soc-investigation/) | End-to-End SOC Capstone Investigation | Full Analyst Toolkit | Upcoming |

---

## Standard Investigation Methodology
Every report in this repository follows a consistent SOC triage structure:
1. **Objective**
2. **Tools Used**
3. **Investigation Steps**
4. **Commands, Queries, or Filters Used**
5. **Evidence & Screenshots**
6. **Findings & Interpretation**
7. **Recommendations & Lessons Learned**
