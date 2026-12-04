# Week 1, Day 4: Windows Account Management, Privilege Assignment, and Log Clearing

## 1. Objective
Investigate Windows Security Event Logs for unauthorized user creation, local administrator group additions, special privilege logons, and audit log clearing.

## 2. Tools Used
* Windows Event Viewer (`eventvwr.msc`)
* Windows Command Prompt (Administrator)

## 3. Investigation Steps
1. Created a temporary local test account (`audit_temp`), added it to the local `Administrators` group, and removed it to observe lifecycle audit trails.
2. Filtered the Security log for Event IDs `4720`, `4732`, and `4726` to distinguish the acting account from the target account.
3. Filtered for Event ID `4672` to review normal administrative privilege assignments during logon.
4. Checked for Event ID `1102` (audit log cleared) and mapped out how `Logon ID` supports incident correlation.

## 4. Commands and Filters Used
* Test lifecycle commands:
  * `net user audit_temp [REDACTED_PASS] /add`
  * `net localgroup Administrators audit_temp /add`
  * `net user audit_temp /delete`
* Event Viewer **Filter Current Log...**: `4720, 4732, 4726`, `4672`, and `1102`

## 5. Evidence
* **`4720` / `4732` / `4726` lifecycle:** Recorded the elevated operator under **Subject** (`Security ID`, `Account Name`, `Logon ID`) and the created/elevated test account under **New Account** (`4720`) and **Member** (`4732`).
* **`4672` special privileges:** Listed high-privilege rights (`SeDebugPrivilege`, `SeBackupPrivilege`, `SeTakeOwnershipPrivilege`) assigned during elevated logons.
* **`1102` check:** Confirmed zero `1102` log-clearing events on the workstation.

## 6. Findings & Interpretation
* Windows separates the actor (**Subject**) from the target (**New Account** in `4720`, **Member** in `4732`), allowing analysts to identify which session created or elevated an account.
* Event ID `4672` generates high baseline volume from routine Windows services, so it is best triaged alongside `4624` after `4625` brute-force waves or alongside `4720` account creations.
* Even when an attacker clears the Security log, Event ID `1102` preserves the acting `Account Name` and `Logon ID`, enabling correlation back to `4624` logon records in centralized SIEM storage.

## 7. Recommendations & Lessons Learned
* Forward Windows Security logs to a central SIEM in real time so local `1102` log clears cannot erase prior `4624` source IP evidence.
* Alert on `4720` followed closely by `4732` into `Administrators`, correlating via `Security ID` (SID) and `Logon ID`.
* Treat any unexpected `1102` event as a high-priority defense-evasion investigation lead.
