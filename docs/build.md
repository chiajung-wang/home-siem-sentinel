# Build

This document describes how I built the lab: the Azure resources, the Windows logging, Sysmon, the log collection, and the Sysmon parser. The [README](../README.md) has the overview.

## Components

```mermaid
flowchart LR
    subgraph vm["Azure VM: vm-victim01"]
        art["Atomic Red Team<br/>and lab commands"]
        sec["Windows Security log"]
        sys["Sysmon 15.22"]
        ps["PowerShell log<br/>4103 / 4104"]
        ama["Azure Monitor Agent"]
        art -. makes events .-> sec
        art -. makes events .-> sys
        art -. makes events .-> ps
        sec --> ama
        sys --> ama
        ps --> ama
    end
    subgraph az["Azure"]
        dcr1["DCR<br/>dcr-security-events"]
        dcr2["DCR<br/>dcr-sysmon-powershell"]
        subgraph law["Log Analytics workspace: law-siem-lab"]
            t1[("SecurityEvent")]
            t2[("Event")]
            parser["SysmonEvent parser"]
            rules["8 scheduled rules"]
        end
    end
    portal["Defender portal<br/>incidents and hunting"]
    ama -- HTTPS --> dcr1 --> t1
    ama -- HTTPS --> dcr2 --> t2
    t2 --> parser
    t1 --> rules
    t2 --> rules
    parser --> rules
    rules --> portal
```

| Part | Purpose |
|---|---|
| Log Analytics workspace | Stores the logs. East Asia region, pay-as-you-go, daily cap 1 GB, retention 30 days. |
| Microsoft Sentinel | Runs the analytics rules, makes incidents, and gives the hunting tools. I use it in the Microsoft Defender portal. |
| Windows victim VM | Windows Server 2022 Datacenter Azure Edition, size `Standard_D2s_v6`, not in a domain. RDP is open only to my own IP address. |
| Sysmon | Records process, network, file, registry, and DNS activity in detail. SwiftOnSecurity configuration. |
| Azure Monitor Agent (AMA) | Reads the Windows event logs and sends them to the workspace. |
| Data collection rules (DCRs) | Tell AMA which logs to collect and where to send them. |
| `SysmonEvent` parser | A KQL function that turns the Sysmon XML into named columns. |
| Atomic Red Team | Runs small, documented attack techniques mapped to MITRE ATT&CK. |

## 1. Workspace and Sentinel

1. I made one resource group, `rg-siem-lab`, for all lab resources. Then I can delete everything in one action.
2. I set a budget alert on the subscription before I made any resource.
3. I made the Log Analytics workspace `law-siem-lab` and set a **daily cap of 1 GB**.
4. I turned on Microsoft Sentinel on the workspace and connected it to the Defender portal.

## 2. Victim VM

[`scripts/create-victim-vm.sh`](../scripts/create-victim-vm.sh) makes the VM. It:

- asks for the admin password and does not store it,
- tries a second VM size if the first size has no capacity in the region,
- allows RDP only from my public IP address, with a network security group rule,
- sets a daily auto-shutdown, so that the VM does not run all night.

[`scripts/snapshot.sh`](../scripts/snapshot.sh) takes, lists, and restores OS disk snapshots. The project uses 3 snapshots: `clean-base` after the build, `logging-ready` after the log setup, and `pre-attack` before each attack session.

## 3. Windows logging

[`scripts/enable-windows-logging.ps1`](../scripts/enable-windows-logging.ps1) turns on the audit policy and PowerShell logging. It also shows OK or FAIL for each setting. I can run it in the VM, or from my computer with `az vm run-command`.

| Event | Log | Meaning | Use in this project |
|---|---|---|---|
| 4688 | Security | A process started, with the full command line | Backup for Sysmon event 1 |
| 4624, 4625 | Security | A logon worked or failed | Who was on the host |
| 4720, 4722, 4724, 4726 | Security | A user account was made, enabled, reset, or deleted | Backdoor account |
| 4732 | Security | A member was added to a local group | Backdoor admin |
| 4698, 4702 | Security | A scheduled task was made or changed | Persistence |
| 4103 | PowerShell | Module logging: each command with its parameters | Hunting |
| 4104 | PowerShell | Script block logging: the code after PowerShell decodes it | Encoded commands, download cradles |

Event 4104 is the most useful PowerShell event. An attacker can hide code with `-EncodedCommand`, but PowerShell must decode the code before it runs. Event 4104 records the decoded text.

## 4. Sysmon

[`scripts/install-sysmon.ps1`](../scripts/install-sysmon.ps1) downloads Sysmon from Microsoft Sysinternals, checks its digital signature, and installs it with a community configuration. I used the **SwiftOnSecurity** configuration. It makes less noise and costs less than a full ATT&CK-mapped configuration. But it does not log access to LSASS memory (event 10). This choice affects one rule (see [Detection Engineering](detection-engineering.md)).

## 5. Log collection

[`scripts/create-dcrs.sh`](../scripts/create-dcrs.sh) gives the VM a managed identity, installs AMA, and makes 2 DCRs:

| DCR | XPath filter | Table |
|---|---|---|
| `dcr-security-events` | `Security!*` | `SecurityEvent` |
| `dcr-sysmon-powershell` | `Microsoft-Windows-Sysmon/Operational!*`, PowerShell Operational events 4103 and 4104, `Microsoft-Windows-Windows Defender/Operational!*` | `Event` |

To confirm the data, I ran this query ([`hunting/01-data-check.kql`](../hunting/01-data-check.kql)):

```kql
union SecurityEvent, Event
| where TimeGenerated > ago(15m)
| summarize count() by Type, Source, EventID
```

## 6. Sysmon parser

The `Event` table stores Sysmon fields as one XML string in `EventData`. [`parser/SysmonEvent.kql`](../parser/SysmonEvent.kql) turns the XML into columns such as `Image`, `CommandLine`, `ParentProcessGuid`, and `TargetFilename`. I saved it as a workspace function named `SysmonEvent`. All rules and hunting queries use it.

The parser names each column one by one. My first version used `evaluate bag_unpack()`. That version worked in a query, but the analytics rule wizard rejected it. The wizard checks the columns before the query runs, and `bag_unpack` makes its columns only at run time.

## 7. Build problems that I solved

| Problem | Cause | Fix |
|---|---|---|
| The Defender portal did not accept a personal Microsoft account. | The portal needs a work account in Entra ID. | Made a work account in the tenant. |
| The admin could not see the resource group. | Entra roles and Azure roles are separate. | Gave the account an Azure role on the subscription. |
| The VM size `Standard_B2s` was not available. | No capacity in the region. | The script tries other sizes. The VM got `Standard_D2s_v6`. |
| The audit policy check showed a false failure. | The check read the wrong line of `auditpol` output. | Read the CSV output (`/r`). |
| The Sysmon install script stopped with no error. | Sysmon writes to stderr, and PowerShell 5.1 stops on it. | Run Sysmon with `Continue` and check the exit code. |
| The Security events connector was missing. | The Sentinel solution did not add it. | Made the DCRs with a script. |
| The rule wizard said that columns did not exist. | The parser made its columns only at run time. | Named each column in the parser. |
| The rule wizard said "Invalid Identifiers". | A domain name cannot be the only identifier of an account entity. | Put the user name and the domain in 1 account entity. |
