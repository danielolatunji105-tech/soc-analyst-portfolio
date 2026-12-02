
# Week 1, Day 1: Linux Authentication Log Investigation

## 1. Objective
Investigate Linux authentication and privilege escalation records to separate unsuccessful scanning noise from account compromise and post-exploitation persistence.

## 2. Tools Used
* Kali Linux
* Command-line text utilities (`grep`, `sort`, `uniq`, `ls`, `tail`)
* `systemd` journal inspection (`journalctl`)

## 3. Investigation Steps
1. Checked local host logging on Kali (`ls -la /var/log/auth.log*` and `journalctl`) to establish baseline system and `sudo` activity.
2. Counted failed and accepted SSH authentication lines in `sample_auth.log`.
3. Extracted and ranked source IPv4 addresses associated with failed password attempts.
4. Compared accepted SSH logins against failed attempts and reviewed `sudo` commands around suspicious timestamps.

## 4. Commands Used
* `ls -la /var/log/auth.log*`
* `sudo journalctl _COMM=sudo -n 10 --no-pager`
* `grep -c "Failed password" sample_auth.log`
* `grep "Failed password" sample_auth.log | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort | uniq -c | sort -nr`
* `grep "Accepted" sample_auth.log`
* `grep "sudo:" sample_auth.log`

## 5. Evidence
* **Local Kali baseline:** Confirmed no `/var/log/auth.log` file existed on the host; `journalctl` recorded normal `CRON`, `systemd`, and `sudo` session events (`kali` running administrative commands as `root`).
* **Invalid-user scan (`185.220.101.44`):** Five failed SSH attempts at `08:14:02` to `08:14:14` targeting `admin`, `root`, `test`, `ubuntu`, and `oracle`.
* **Account compromise (`45.33.32.156`):** Four failed SSH attempts against `jdoe` between `09:12:44` and `09:12:55`, followed by `Accepted password for jdoe from 45.33.32.156` at `09:13:02`.
* **Persistence commands:** At `09:13:40` and `09:13:55`, `jdoe` executed `sudo /usr/sbin/useradd -m -s /bin/bash backup_svc` and `sudo /usr/sbin/usermod -aG sudo backup_svc`.

## 6. Findings & Interpretation
* `185.220.101.44` generated failed logins against invalid usernames without gaining access.
* `10.0.15.4` (key-based `deploy` logins) and `10.0.15.22` (`jdoe` login and `apt update` at `08:30` to `08:31`) align with normal internal administrative activity.
* `45.33.32.156` represents a likely compromise of `jdoe`, immediately followed by creating a `sudo`-enabled `backup_svc` account for persistence and privilege escalation.

## 7. Recommendations & Lessons Learned
* Lock or remove the unauthorized `backup_svc` account and force a password reset and session review for `jdoe`.
* Restrict SSH access to key-based authentication (`PasswordAuthentication no` in `/etc/ssh/sshd_config`), limit SSH exposure via firewall rules, and deploy rate limiting or intrusion prevention (such as Fail2Ban).
* Lesson learned: always verify which system stores authentication logs (`auth.log` vs. `journald`) and check whether failed attempts transition into a successful login followed by account or group changes.
