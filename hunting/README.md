# Hunting and Investigation Queries

These are the KQL queries that I used to check the data and to investigate the attack chain. Run them in **Advanced hunting** in the Defender portal, or in **Logs** in the Log Analytics workspace.

Most queries start with `let` lines for the time window and the host. Change these lines to match your own attack window. The values in the files are from my run on 2026-11-27. The queries that read Sysmon fields need the [SysmonEvent parser](../parser/SysmonEvent.kql).

| File | Question it answers |
|---|---|
| [01-data-check.kql](01-data-check.kql) | Does each log source send data? |
| [02-timeline.kql](02-timeline.kql) | What happened on the host, in time order? |
| [03-process-tree.kql](03-process-tree.kql) | Which process started which, in the attack window? |
| [04-process-children.kql](04-process-children.kql) | Which processes did one suspect process start? |
| [05-encoded-powershell.kql](05-encoded-powershell.kql) | Which encoded commands ran, and what was the decoded code? |
| [06-download-network.kql](06-download-network.kql) | Which domains did PowerShell look up, and where did it connect? |
| [07-lsass-dump-evidence.kql](07-lsass-dump-evidence.kql) | Did a process dump LSASS memory, and did it write a dump file? |
| [08-persistence-events.kql](08-persistence-events.kql) | Did someone make an account, add it to a group, or make a task? |
| [09-task-overwritten.kql](09-task-overwritten.kql) | Did someone change an existing scheduled task? |
| [10-cleanup-check.kql](10-cleanup-check.kql) | Were the backdoor task and account removed? |
| [11-data-volume.kql](11-data-volume.kql) | Which log sources make the most data? |

[Attack Chain and Investigation](../docs/attack-chain-investigation.md) shows how I used these queries, step by step.
