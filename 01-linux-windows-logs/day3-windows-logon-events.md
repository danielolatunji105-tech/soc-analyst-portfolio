# Week 1, Day 3: Windows Security Event Basics (4624 and 4625)

## 1. Objective
Inspect Windows Security Event Logs to separate routine background logon activity from failed authentications, interpret Logon Types, and use Sub Status codes during triage.

## 2. Tools Used
* Windows Event Viewer (`eventvwr.msc`)
* Command Prompt (`runas` test trigger)

## 3. Investigation Steps
1. Opened Windows Event Viewer and navigated to **Windows Logs > Security**.
2. Filtered for Event ID `4624` (successful logons) to observe baseline Logon Types.
3. Triggered a test failed logon (`4625`) using a non-existent test account via `runas` and inspected the event details.
4. Compared `4624` and `4625` fields to distinguish normal service operations from suspicious remote or brute-force patterns.

## 4. Commands and Filters Used
* Event Viewer **Filter Current Log...**: Event ID `4624` and `4625`
* Test trigger: `runas /user:[TEST_USER] cmd`

## 5. Evidence
* **Baseline `4624` activity:** Frequent `Logon Type 5` (Service) entries from system accounts alongside interactive user sessions.
* **Test `4625` event:** Recorded Failure Reason as `Unknown user name or bad password`, Sub Status `0xC0000064`, and Caller Process Name `C:\Windows\System32\svchost.exe`.

## 6. Findings & Interpretation
* `Logon Type 5` represents normal Windows service startup and is a common source of false positives if not baselined.
* Sub Status `0xC0000064` narrows the generic failure message to a non-existent account (`STATUS_NO_SUCH_USER`), whereas `0xC000006a` indicates a wrong password for an existing account.
* `svchost.exe` in `C:\Windows\System32\` is a legitimate service host process, though analysts must watch for fake `svchost.exe` binaries running from temporary or user-writable directories.
* RDP brute-force attempts show up as repeated `4625` failures with `Logon Type 10` (`RemoteInteractive`) from a source IP, warranting extra scrutiny if a `4624` Type `10` follows.

## 7. Recommendations & Lessons Learned
* Baseline normal `4624` Logon Types (`2`, `3`, `5`, `10`, `11`) before tuning alerts for unusual logons.
* Always check Sub Status codes on `4625` events and verify full executable paths rather than relying on process names alone.
* Restrict RDP (`TCP 3389`) behind VPN or trusted IP allowlists and enforce account lockout and strong MFA.
