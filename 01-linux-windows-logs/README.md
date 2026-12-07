# Week 1 Investigation Report: Linux & Windows Security Log Analysis

## 1. Objective
Conduct end-to-end host log investigations across Linux (`systemd` journal / authentication logs) and Windows (Security Event Logs) to detect SSH brute-force attacks, privilege escalation, unauthorized account persistence, lateral movement, and audit log clearing.

## 2. Tools Used
* **Linux:** Kali Linux (`journalctl`, `grep`, `awk`, `sort`, `uniq`, `crontab`)
* **Windows:** Windows Event Viewer (`eventvwr.msc`), PowerShell (`Get-WinEvent`), Command Prompt

## 3. Investigation Scope & Methodology
1. **Linux Authentication & Brute-Force Triage (Day 1):** Filtered SSH authentication logs to separate low-priority invalid-user scanning from targeted brute-force attacks followed by successful logins.
2. **Linux Privilege Escalation & Persistence (Day 2):** Audited `sudo` execution trails, unauthorized user/group modifications (`useradd`, `usermod`), and hidden scheduled tasks (`/etc/crontab`, `/var/spool/cron`).
3. **Windows Logon & Brute-Force Analysis (Day 3):** Baselined normal `4624` Logon Types (`Logon Type 5` Service vs. `Logon Type 2` Interactive and `Logon Type 10` RDP) and analyzed `4625` Sub Status hex codes (`0xC0000064` vs. `0xC000006a`).
4. **Windows Account Persistence & Defense Evasion (Day 4):** Tracked local account creation (`4720`), `Administrators` group elevation (`4732`), special privilege assignments (`4672`), and Security log clearing (`1102`) using `Logon ID` correlation.
5. **Cross-Platform Incident Reconstruction (Day 5):** Correlated timestamps, compromised credentials (`rchen`), internal pivot IPs (`10.0.10.5`), and Windows `LogonID` (`0x4A91F`) across a compromised Linux jump host and a Windows workstation.

## 4. Key Commands & Event Filters Used
* **Linux log hunting:**
  * `journalctl -u ssh --no-pager`
  * `grep -E "Accepted|sudo:|useradd|usermod" linux_jump.log`
  * `grep "Failed password" auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr`
* **Windows Event Viewer / PowerShell filters:**
  * Logon triage: Event IDs `4624, 4625` (checking `Logon Type`, `Source Network Address`, `Sub Status`, and `Caller Process Name`)
  * Account & privilege triage: Event IDs `4720, 4732, 4726, 4672, 1102`

## 5. Key Evidence & Cross-Platform Attack Timeline
* **02:11:04 – 02:11:07 (`jump-01`):** External IP `192.0.2.99` generated failed SSH attempts against non-existent accounts (`root`, `admin`) — triaged as background scanning noise.
* **02:14:20 – 02:14:29 (`jump-01`):** External IP `198.51.100.42` failed twice against valid user `rchen` and then achieved `Accepted password`.
* **02:15:10 – 02:16:15 (`jump-01`):** `rchen` executed `sudo /usr/bin/cat /etc/shadow`, created backdoor user `svc_monitor`, and added `svc_monitor` to the `sudo` group.
* **02:18:05 – 02:18:20 (Windows Workstation):** Internal IP `10.0.10.5` (Linux jump host) initiated an RDP (`LogonType: 10`) logon as `rchen` — failing once with `SubStatus: 0xC000006a` (`STATUS_WRONG_PASSWORD`) before succeeding (`4624`, `LogonID: 0x4A91F`) with special privileges (`4672`).
* **02:19:02 – 02:21:00 (Windows Workstation):** Under `LogonID: 0x4A91F`, `rchen` created local account `win_support` (`4720`), added it to `Administrators` (`4732`), and cleared the local Security log (`1102`).

## 6. Findings & Interpretation
* Establishing a baseline of routine activity (such as `Logon Type 5` Windows services and unauthenticated SSH sprays) prevents alert fatigue and keeps focus on high-risk anomalies.
* Correlating session identifiers (`LogonID: 0x4A91F`) and timestamps across Linux and Windows logs exposes lateral movement even when an attacker switches operating systems and clears local Windows event logs (`1102`).

## 7. Recommendations & Lessons Learned
* Enforce SSH key-based authentication, disable password logins on internet-facing jump hosts, and restrict RDP (`TCP 3389`) to authorized administrative subnets.
* Forward Windows Security and Linux authentication logs to a centralized SIEM in real time so local `1102` log-clearing events cannot erase forensic history.
* Configure high-priority SIEM correlation rules for `4625` bursts followed by `4624` (`Logon Type 10`), `4720` + `4732` (`Administrators`), and any `1102` event.
