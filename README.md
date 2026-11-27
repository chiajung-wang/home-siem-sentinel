# Home SIEM with Microsoft Sentinel

I built a small SIEM lab in Azure with Microsoft Sentinel. I collected Windows, Sysmon, and PowerShell logs from a Windows Server victim and wrote 8 detection rules in KQL. Then I ran a 4-phase attack chain and investigated it as an analyst would, from the first incident to a full attack story.

> **WARNING:** This project runs real attack techniques: an LSASS credential dump, a backdoor admin account, and in-memory code from the internet. Run them only on an isolated lab VM that you own.

## Architecture

```mermaid
flowchart LR
    subgraph vm["Azure VM: Windows Server 2022"]
        art["Atomic Red Team<br/>and lab commands"]
        logs["Security log<br/>Sysmon<br/>PowerShell log"]
        ama["Azure Monitor Agent"]
        art -. makes events .-> logs --> ama
    end
    subgraph law["Log Analytics workspace + Microsoft Sentinel"]
        tables[("SecurityEvent<br/>Event")]
        parser["SysmonEvent parser"]
        rules["8 scheduled rules"]
        tables --> parser --> rules
        tables --> rules
    end
    portal["Defender portal<br/>incidents and hunting"]
    ama -- "2 data collection rules" --> tables
    rules --> portal
```

## Detection rules

I wrote 8 scheduled rules in KQL. Each rule runs every 5 minutes, maps its alerts to host and account entities, and maps to MITRE ATT&CK.

I chose the rules to follow one common intrusion path: run code, steal credentials, and stay on the host. Each rule watches a step that attackers use often and normal users do rarely.

| Rule | What it detects | Why | Source |
|---|---|---|---|
| Encoded PowerShell command | PowerShell started with `-EncodedCommand` or a short form | Attackers encode commands to hide them from people and from text searches. | Sysmon 1 |
| PowerShell download cradle | Code downloaded from the internet and run in memory, such as `IEX (…).DownloadString(…)` | No file touches the disk, so file-based antivirus can miss it. | PowerShell 4104 |
| LSASS memory dump | A `comsvcs.dll` MiniDump command, or a process that reads LSASS memory | LSASS holds the password hashes of every account that signed in. A dump lets the attacker move to other hosts. | Sysmon 1, 10 |
| Memory dump file written | A `.dmp` file from any tool | Every dump writes a file, whatever tool the attacker uses. This backs up the LSASS rule. | Sysmon 11 |
| New local account created | A new local user | A backdoor account is often the first step of persistence. An alert here comes before the account gets admin rights. | Security 4720 |
| User added to local Administrators | A member added to the local Administrators group | Admin rights give the attacker full control of the host. | Security 4732 |
| Scheduled task created | A new scheduled task outside the Windows `\Microsoft\` folder | A task runs the attacker's code again after a reboot or a logon. | Security 4698 |
| Logging agent stopped or removed | A command that stops Sysmon or the Azure Monitor Agent | An attacker who stops the logs can act without being seen. | Sysmon 1, Security 4688 |

The rule queries are in [`rules/`](rules/). The hunting and investigation queries are in [`hunting/`](hunting/). [Detection Engineering](docs/detection-engineering.md) describes the rule settings and how I tested and fixed each rule.

## The attack chain

| Phase | Technique | Detected by |
|---|---|---|
| 1. Foothold: encoded PowerShell command | T1059.001, T1027 | Encoded PowerShell command |
| 2. Discovery: SharpHound downloaded and run in memory | T1059.001, T1105 | PowerShell download cradle |
| 3. Credential theft: LSASS dump with `comsvcs.dll` | T1003.001 | LSASS memory dump, Memory dump file written |
| 4a. Persistence: backdoor local account | T1136.001 | New local account created |
| 4b. Persistence: account added to Administrators | T1098 | User added to local Administrators |
| 4c. Persistence: logon scheduled task | T1053.005 | Scheduled task created |

[Attack Simulation](docs/attack-simulation.md) describes how to prepare the VM, run each phase, and clean up. [Attack Chain and Investigation](docs/attack-chain-investigation.md) has the detection results, the timeline, and the 8 investigation steps.

## Results

| Result | Value |
|---|---|
| Attack steps detected | 6 of 6 |
| Time from attack to incident | 6 min 46 s to 7 min 51 s |
| Custom detection rules | 8, all mapped to MITRE ATT&CK |
| Detection gaps found and recorded | 4 |
| Data volume for one run of the chain | about 40 MB |

![The incidents from the attack chain in the Defender portal](img/01-incidents.png)

## Key findings

1. **The scheduled task rule misses an overwritten task.** When a task already exists, Windows logs event 4702 (task updated), not 4698 (task created). I found this when a leftover backdoor hid the persistence phase of my first run.
2. **One attack made 9 separate incidents.** Sentinel groups alerts only inside one rule. I linked the incidents by hand with a process tree, which showed that one PowerShell window started all phases.
3. **Two rules make 2 incidents for 1 event.** Alert grouping worked for 5 rules but not for the 2 rules that map a Process entity.
4. **81% of the data volume is a log that no rule uses.** PowerShell module logging (event 4103) made 32 MB of the 40 MB.

## What I learned

- A rule that saves without errors can still be wrong. Earlier tests found a wrong schedule unit, a parsing bug, and alert grouping turned off. None of these showed until an attack ran.
- A rule is only as good as its logs. My Sysmon configuration does not log LSASS access, so I added a rule that detects the dump file, whatever tool writes it.
- Incidents are not the story. The process tree and the timeline are.

## Documents

| Document | Contents |
|---|---|
| [Build](docs/build.md) | The Azure workspace, the victim VM, the Windows logging, Sysmon, the log collection, the parser, and the build problems that I solved |
| [Detection Engineering](docs/detection-engineering.md) | The 8 rules, their settings, and how I tested and fixed them |
| [Attack Simulation](docs/attack-simulation.md) | The safety rules, the Atomic Red Team setup, the full commands for each phase, and the cleanup |
| [Attack Chain and Investigation](docs/attack-chain-investigation.md) | The attack chain, the detection, 8 investigation steps with KQL, the process tree, the timeline, the indicators, the findings, the response plan, and the cost |

## Repository layout

```text
.
├── README.md
├── docs/                 Build, detection, attack simulation, and investigation documents
├── rules/                The 8 detection rules (KQL with a metadata header)
├── hunting/              The hunting and investigation queries
├── parser/               The SysmonEvent parser function
├── scripts/              Azure CLI and PowerShell scripts that build the lab
├── img/                  Screenshots from the Defender portal
├── data/timeline.csv     Timeline export of the attack chain
└── LICENSE               MIT
```

The scripts use these names: resource group `rg-siem-lab`, workspace `law-siem-lab`, VM `vm-victim01`, region `eastasia`. To use other names, change the variables at the top of each script.

## Tools

Microsoft Sentinel, Microsoft Defender portal, Log Analytics (KQL), Azure Monitor Agent, data collection rules, Sysmon, Atomic Red Team, Azure CLI, PowerShell.

## License

[MIT](LICENSE). The attack techniques come from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), which has its own license.
