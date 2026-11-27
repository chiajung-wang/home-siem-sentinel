# Attack Simulation

This document describes how I prepared the victim VM for attacks, how I ran the attack chain, and how I cleaned up after it. [Attack Chain and Investigation](attack-chain-investigation.md) describes what the SIEM detected and how I investigated it.

I used [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) for Phases 1–3 and built-in Windows commands for Phase 4. Atomic Red Team gives each ATT&CK technique as a small, documented test with a cleanup command. So I can run the same attack again after I change a rule, and compare the results.

---

## 1. Safety rules

> **WARNING:** These techniques are real. They dump credentials, download code from the internet, and make an admin account. Obey these rules.

1. Run the attacks only in the victim VM. Do not run them on your own computer or on a work machine.
2. Do not put real passwords or personal data in the VM. The LSASS dump exposes every password hash on the host.
3. Turn off Defender only in the VM.
4. Before each attack session, restore or take the `pre-attack` snapshot.
5. After each session, run the cleanup in section 5. If the cleanup fails, restore the snapshot.
6. Do not open RDP to the internet. Allow it only from your own IP address.

---

## 2. Prepare the VM (one time)

1. On your computer, take the `pre-attack` snapshot:

   ```bash
   ./scripts/snapshot.sh take pre-attack
   ```

2. In the VM, open **Windows Security → Virus & threat protection → Manage settings**.
3. Turn off **Tamper Protection** and **Real-time protection**. If they are on, Defender blocks most of the tests. The goal is to test the SIEM, not the antivirus.
4. Add an exclusion for `C:\AtomicRedTeam`.
5. Open an elevated PowerShell window. Install the Invoke-AtomicRedTeam module and the test files:

   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process -Force
   IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
   Install-AtomicRedTeam -getAtomics
   ```

6. Import the module, and list the tests for one technique:

   ```powershell
   Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
   Invoke-AtomicTest T1059.001 -ShowDetailsBrief
   ```

The command prints a numbered list of tests. Test numbers can change when Atomic Red Team updates. If a number in this document does not match, find the test by its name.

> **NOTE:** The installer uses a download cradle (`IEX … DownloadString`). The download cradle rule alerts on it. This alert is a benign true positive: the code has the form of an attack, but I ran it on purpose. I closed it as benign and did not add an exclusion, because an attacker can copy any excluded text.

---

## 3. How to run one Atomic test

For each test, use this order:

1. Read what the test does.
2. Get the files that the test needs.
3. Write down the UTC time.
4. Run the test.
5. Run its cleanup.

```powershell
Invoke-AtomicTest <Technique> -TestNumbers <N> -ShowDetails
Invoke-AtomicTest <Technique> -TestNumbers <N> -GetPrereqs
(Get-Date).ToUniversalTime().ToString("o")
Invoke-AtomicTest <Technique> -TestNumbers <N>
Invoke-AtomicTest <Technique> -TestNumbers <N> -Cleanup
```

The UTC time lets you match each action to its log events later. Run the tests in an interactive RDP session. Atomic Red Team needs an interactive PowerShell window, so `az vm run-command` is not a good fit.

---

## 4. Run the attack chain

### 4.1 Start the session

1. On your computer, start the VM, and confirm that the `pre-attack` snapshot exists:

   ```bash
   az vm start -g rg-siem-lab -n vm-victim01
   ./scripts/snapshot.sh list
   ```

2. Confirm that all 8 detection rules are on: **Microsoft Sentinel → Analytics → Active rules**.
3. Connect to the VM with RDP, and open an elevated PowerShell window.
4. Load Atomic Red Team, and confirm that Defender real-time protection is still off:

   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process -Force
   Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
   Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled
   ```

   The result must be `False`. Windows can turn real-time protection on again after a restart.

5. Confirm that no backdoor from an earlier session is on the host. Both commands must report that the item does not exist:

   ```powershell
   net user svc-helpdesk; schtasks /query /tn "WindowsHealthCheck"
   ```

   If the account or the task exists, run the cleanup in section 5 first. My first run failed because I skipped this check (see [Finding 1](attack-chain-investigation.md#finding-1-the-task-rule-misses-an-overwritten-task)).

6. Write down the chain start time:

   ```powershell
   (Get-Date).ToUniversalTime().ToString("o")
   ```

### 4.2 Run the 4 phases

Run the phases in order, in the same window, with no long pause. This makes one short time window for the investigation. At the start of each phase, write down the UTC time with the command above.

**Phase 1 — Foothold (T1059.001, T1027).** `cmd.exe` starts PowerShell with a Base64-encoded command. The decoded code hides its commands in string pieces, such as `"Wr"+"it"+"e-H"`.

```powershell
Invoke-AtomicTest T1059.001 -TestNumbers 17
```

**Phase 2 — Discovery (T1059.001, T1105).** The attacker downloads SharpHound, an Active Directory recon tool, and runs it in memory. No file touches the disk.

```powershell
Invoke-AtomicTest T1059.001 -TestNumbers 3
Invoke-AtomicTest T1059.001 -TestNumbers 3 -Cleanup
```

SharpHound stops with an error, because the VM is not in a domain. The download and the in-memory run still happen.

**Phase 3 — Credential theft (T1003.001).** The attacker calls the built-in `comsvcs.dll` through `rundll32.exe`. Its `MiniDump` function writes the memory of `lsass.exe` to a file. The cleanup deletes the file.

```powershell
Invoke-AtomicTest T1003.001 -TestNumbers 2 -GetPrereqs
Invoke-AtomicTest T1003.001 -TestNumbers 2
Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
```

**Phase 4 — Persistence (T1136.001, T1098, T1053.005).** The attacker makes a backdoor account with a name that looks like a service account. Then the attacker gives it admin rights and adds a hidden PowerShell task that runs at each logon. Type a password 2 times when the first command asks.

```powershell
net user svc-helpdesk * /add
net localgroup Administrators svc-helpdesk /add
schtasks /create /tn "WindowsHealthCheck" /tr "powershell.exe -NoProfile -WindowStyle Hidden -Command Write-Output hi" /sc onlogon /f
```

The task action only prints `hi`. It does no harm, but it has the same form as real persistence.

### 4.3 Wait for the incidents

Wait 15 minutes. The rules run every 5 minutes, and log data arrives 1–3 minutes after the event. Then open **Investigation & response → Incidents & alerts → Incidents** in the Defender portal. In my run, the first incidents came about 7 minutes after the attack.

---

## 5. Clean up (required)

Phases 1–3 clean up with their `-Cleanup` commands. Phase 4 makes a real admin account and a real task, so remove them by hand in the elevated PowerShell window:

1. Delete the scheduled task:

   ```powershell
   schtasks /delete /tn "WindowsHealthCheck" /f
   ```

2. Remove the account from the Administrators group:

   ```powershell
   net localgroup Administrators svc-helpdesk /delete
   ```

3. Delete the account:

   ```powershell
   net user svc-helpdesk /delete
   ```

4. Confirm that the account and the task are gone. Both commands must report that the item does not exist:

   ```powershell
   net user svc-helpdesk; schtasks /query /tn "WindowsHealthCheck"
   ```

5. Confirm that the dump file is gone. The result must be `False`:

   ```powershell
   Test-Path "$env:TEMP\lsass-comsvcs.dmp"
   ```

6. Close the incidents of the session in the Defender portal. Use the classification **Benign positive** and add a comment that names the test.

7. On your computer, deallocate the VM. A stopped VM that is not deallocated still costs money.

   ```bash
   az vm deallocate -g rg-siem-lab -n vm-victim01
   ```

The cleanup makes its own events: 4699 (task deleted), 4733 (member removed from a group), and 4726 (account deleted). In the SIEM, these events prove that the cleanup worked. None of the rules alerts on them.

If any step fails, restore the snapshot:

```bash
./scripts/snapshot.sh restore pre-attack
```

The restore brings back the VM from before Atomic Red Team was installed. So after a restore, repeat section 2, steps 2–6.
