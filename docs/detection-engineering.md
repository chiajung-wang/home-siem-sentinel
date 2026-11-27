# Detection Engineering

This document describes the 8 detection rules, their settings, and how I tested and fixed them. The rule queries are in [`rules/`](../rules/).

## 1. Rules

Each rule is a scheduled query rule in Sentinel. The files in [`rules/`](../rules/) have the query, and a header with the severity, the ATT&CK mapping, the alert name, and the entity mapping.

| # | Rule | Looks for | Source | Severity | ATT&CK |
|---|---|---|---|---|---|
| 1 | [Encoded PowerShell command](../rules/01-encoded-powershell-command.kql) | `powershell.exe` with `-e`, `-enc`, or `-EncodedCommand` | Sysmon 1 | Medium | T1059.001, T1027 |
| 2 | [PowerShell download cradle](../rules/02-powershell-download-cradle.kql) | A script block with a download method and `IEX` | PowerShell 4104 | High | T1059.001, T1105 |
| 3 | [LSASS memory dump](../rules/03-lsass-memory-dump.kql) | `rundll32.exe` with `comsvcs` and `MiniDump`, or access to LSASS memory | Sysmon 1, 10 | High | T1003.001 |
| 4 | [Memory dump file written](../rules/04-memory-dump-file-written.kql) | A `.dmp` file not written by Windows Error Reporting | Sysmon 11 | High | T1003.001 |
| 5 | [New local account created](../rules/05-new-local-account-created.kql) | A new local user, with an allow-list for service accounts | Security 4720 | Medium | T1136.001 |
| 6 | [User added to local Administrators](../rules/06-user-added-to-local-administrators.kql) | A member added to the group with SID S-1-5-32-544 | Security 4732 | Medium | T1098 |
| 7 | [Scheduled task created](../rules/07-scheduled-task-created.kql) | A new task outside `\Microsoft\` | Security 4698 | Low | T1053.005 |
| 8 | [Logging agent stopped or removed](../rules/08-logging-agent-stopped-or-removed.kql) | Commands that stop Sysmon or AMA | Sysmon 1, Security 4688 | High | T1562.001 |

**Settings for all rules:**

| Setting | Value | Reason |
|---|---|---|
| Run every | 5 minutes | The shortest schedule |
| Look back | 10 minutes | The overlap catches events that arrive late |
| Event grouping | One alert for each result | Each attack step gets its own alert and entities |
| Alert grouping | On. Group if all entities match, within 5 hours | Two runs that catch the same event make 1 incident, not 2 |

## 2. How I tested and fixed the rules

Before the full chain, I tested each technique alone. Those tests found 3 detection gaps and 4 rule defects. I fixed all of them before the full chain.

| Problem | What happened | Fix |
|---|---|---|
| Wrong schedule unit | The rules ran every 5 **hours**, not 5 minutes. An alert came 4 hours after the attack. | Set the schedule to 5 minutes. Read the settings back to confirm. |
| Task rule parsing bug | The scheduled task rule read the task name from the wrong place in the event XML. The empty name passed the `\Microsoft\` filter, and a normal Windows task made a false alert. | Read the name from `EventData`. Skip events with an empty name. |
| Duplicate incidents | One LSASS dump made 4 incidents. Alert grouping was off in 4 rules. The rule also matched the parent `powershell.exe` as a second row. | Turned on alert grouping. Matched only `rundll32.exe`. |
| Empty name in the alert title | Windows writes `-` in `MemberName` for a local account, so the Administrators alert title showed `-`. | Use the SID when the name is `-`. |
| Gap: download cradle | No rule looked for code downloaded and run in memory. | Added rule 2. |
| Gap: LSASS access not logged | The Sysmon configuration does not log event 10, so the LSASS access signal of rule 3 never fires. A dump tool that does not use `comsvcs` makes no alert. | Added rule 4. Every dump writes a file, whatever tool makes it. |
| Gap: new account | No rule watched for a new local account, the earliest step of a backdoor. | Added rule 5. |

Before I saved each new rule, I ran its query on the logs from the earlier tests. Each query found the earlier attack events.
