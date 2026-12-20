# Worked example 01: Blind purple-team run on WIN-LAB

> **AI-assisted worked example, for learning.** Claude analysed this run and wrote this file. It is not Praveen's own
> investigation and should not be presented as one. Praveen's own case is `case-02-blind-purple-team.md`, from a separate run.

**Analyst:** Claude (AI) | **Date:** 2026-12-20 | **Data source:** WIN-LAB, exported from Splunk (`index=sysmon`, `index=wineventlog`)
**Window:** 17:03:00 to 17:13:00 UTC | **Evidence:** `cases/evidence/example-01-20261220-171300` (local only, hashes in `manifest.json`)

**How blind was it?** I knew this was a simulation with three actions, and the artefact names contain "detectforge_sim". I did not
open the answer file or Splunk's triggered alerts. The findings below have not been compared with the answer file.

"Row" means the data row in `02_processes.csv`, where the first row after the header is 1.

## 1. Trigger (the "alert")
No alert was given. The task was to review ten minutes of logs from one Windows 11 host and find three unknown actions.

## 2. Initial hypotheses
- H1: One script or shell started all the suspicious activity. Plausible because hands-on attacks usually share a parent process.
- H2: The activity is normal Windows or software-update noise. Plausible because the VM had just been started.
- H3: Microsoft Defender was attacked. Plausible because its service terminated unexpectedly at 17:06:30.

## 3. Investigation log
| Step | Query / tool | Finding | Hypothesis |
|---|---|---|---|
| 1 | Process events by user | 124 events: 60 Splunk forwarder, 50 SYSTEM, 12 Praveen, 2 service accounts. The user's 12 are the quickest place to start | Narrows the search |
| 2 | Read the user's 12 rows | Row 17: PowerShell ran `C:\Users\Public\simulations.ps1` with `-ExecutionPolicy Bypass` | Supports H1 |
| 3 | Match `ParentProcessGuid` to row 17 | Exactly four children: rows 18, 34, 71, 72 | Supports H1 |
| 4 | Who started `notepad.exe` (row 40)? | Parent is `WmiPrvSE.exe`, not PowerShell. It started seconds after row 34 asked WMI to create it | Supports H1 |
| 5 | Registry events for the Run key | Event 13 (value set) and event 12 (value deleted), both at 17:07:01 | Supports H1 |
| 6 | Proof that the file copy worked | None found: no file-create event for the target and no matching logon event | Open gap, see section 11 |
| 7 | The 60 Splunk processes | `splunkd.exe` restarts the same helper programs every minute | Dead end, benign |
| 8 | Group enumeration at 17:08:21 (4798, 4799) | Done by SYSTEM through `CompatTelRunner.exe`, Windows' compatibility telemetry | Dead end, likely benign |
| 9 | Defender service failure | Update and crash handling began before it, and nothing links it to the script (section 8) | H3 not supported |

## 4. Timeline (UTC)
| Time | Event | Source |
|---|---|---|
| 17:04:42 | `simulations.ps1` written to `C:\Users\Public` by PowerShell | Sysmon 11 |
| 17:04:43 | PowerShell connects to 192.168.56.1:8000, the lab host that serves the script | Sysmon 3 |
| 17:04:43 | Script started, execution policy bypassed, High integrity | Sysmon 1, row 17 |
| **17:04:44** | **Action 1:** `cmd.exe` copies `win.ini` to `\\127.0.0.1\C$\Windows\Temp\detectforge_sim.ini` | Sysmon 1, row 18; Security 4688 |
| **17:05:57** | **Action 2:** PowerShell calls `Invoke-CimMethod` on `Win32_Process` to create `notepad.exe` | Sysmon 1, row 34; PowerShell 4104 |
| 17:06:03 | `WmiPrvSE.exe` starts `notepad.exe` | Sysmon 1, row 40 |
| **17:07:01** | **Action 3:** `reg.exe` adds Run value `DetectForgeSim` pointing to `C:\Users\Public\detectforge_sim.exe` | Sysmon 1, row 71; Sysmon 13 |
| 17:07:01 | `reg.exe` deletes the same value | Sysmon 1, row 72; Sysmon 12 |

## 5. ATT&CK mapping
| Tactic | Technique | Evidence | Confidence |
|---|---|---|---|
| Lateral Movement | T1021.002 SMB/Windows Admin Shares | Copy to `\\127.0.0.1\C$` (row 18) | High for the attempt; success not proven |
| Execution | T1047 Windows Management Instrumentation | `Invoke-CimMethod ... Create`, then `WmiPrvSE.exe` starting `notepad.exe` (rows 34, 40) | High |
| Persistence | T1547.001 Registry Run Keys | `reg add` to the Run key and Sysmon 13 (row 71) | High |

Supporting behaviour, not counted as one of the three: T1059.001 PowerShell, which ran the script.

## 6. Indicators of compromise
| Type | Value | Note |
|---|---|---|
| File | `C:\Users\Public\simulations.ps1` | Parent script |
| File | `C:\Windows\Temp\detectforge_sim.ini` | Copy target; may still be on disk |
| File | `C:\Users\Public\detectforge_sim.exe` | Named in the Run key; no event shows it being created or run |
| Registry | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DetectForgeSim` | Added, then removed |

`cmd.exe`, `powershell.exe`, `reg.exe` and `notepad.exe` ran from their normal Windows paths. Their hashes are not useful indicators,
because blocking them would block Windows itself.

## 7. Scope & impact (hosts, accounts, data)
- **Host:** WIN-LAB only. The "remote" copy used 127.0.0.1, so it targeted the same machine.
- **Account:** the local user Praveen, already running with administrator rights.
- **Data:** no evidence of theft. `win.ini` is a standard Windows file.
- **Persistence:** none left by the Run key, because it was deleted in the same second.

## 8. Verdict & severity (with confidence)
**True positive: authorised simulation.** High confidence that one script ran three attacker techniques.
**Severity:** informational in the lab. If this were unauthorised on a company PC, I would rate it **High**, because an administrator
account combined lateral movement tooling, WMI execution and a persistence attempt within about two and a half minutes.

**The Defender failure is most likely unrelated (moderate confidence).**
- A Defender platform update had already failed at 17:03:40, before the script ran.
- Windows was handling a crash of process 3292 from 17:05:29, before actions 2 and 3.
- Defender then restarted on a newer platform version (4.18.26100.4 to 4.18.26110.10).
- None of the script's child processes touched Defender.

This is correlation, not proof. Defender's own operational log was not collected, so the cause is not confirmed.

## 9. Recommended actions (contain / eradicate / recover)
If this were a real incident:
1. **Contain:** isolate the host and disable or reset the account that ran the script.
2. **Investigate:** find how `simulations.ps1` arrived, and search other hosts for the same file names and Run value.
3. **Eradicate:** remove the script and the copied file, and confirm the Run value is gone.
4. **Recover:** confirm Defender is running and up to date before reconnecting the host.
5. **Prevent:** restrict local administrator rights and limit access to admin shares between workstations.

In the lab, only the leftover files need deleting.

## 10. Escalation note (who is told what, and when)
Example message to a Tier 2 analyst, written as if the activity were unauthorised:

> At 17:04 UTC on 20 Dec, user Praveen on WIN-LAB ran a PowerShell script from C:\Users\Public with the execution policy bypassed.
> It attempted a copy to the C$ admin share, launched a process through WMI, then added and removed a Run key, all by 17:07.
> The activity was under an administrator account. I found no sign of other hosts being touched. Defender also restarted at 17:06, which looks
> update-related but is not confirmed. I recommend isolating the host and resetting the account while you review.

## 11. What I missed / would do differently
- **The copy is not proven.** The command ran, but no log shows the file arriving. On your own run, check with
  `Test-Path C:\Windows\Temp\detectforge_sim.ini`, and consider enabling "Detailed File Share" auditing (event 5145).
- **Defender's log was not collected,** so the crash cause stays open.
- **The export repeated each Sysmon value twice** and five simulation-source events were left out on purpose. Neither changes the findings.

## 12. Detection engineering follow-up
By their logic, existing DetectForge rules match all three actions. I checked this against the exported process rows, not against live alerts.

| Action | Rule | Matching row |
|---|---|---|
| 1 | `proc_admin_share_access.yml` | 18 |
| 2 | `proc_wmic_process_create.yml` (its PowerShell branch) | 34 |
| 3 | `proc_reg_run_key.yml` | 71 |

**Possible improvement:** the WMI rule reads the command line, so it could miss WMI called from inside a script or a custom program.
A new rule, `proc_wmi_spawns_shell.yml`, looks for the result instead: `WmiPrvSE.exe` starting a shell or script host. It would
not alert on row 40, because Notepad is left out to limit noise, so it adds cover for other WMI attacks, not this one.

---

## How to spot these yourself
1. **Start with the user, not the attack.** Filtering by account cut 124 events to 12.
2. **Follow the parent.** Four of the five key rows share one parent GUID. Process IDs get reused, as 1032 was here at 17:12:03, so use GUIDs.
3. **Notice a parent that makes no sense.** People open Notepad from the desktop. `WmiPrvSE.exe` opening it means WMI was used.
4. **Separate "tried" from "worked".** A command line shows intent. Look for a second event that shows the result.
5. **Don't blame everything on the attacker.** The Defender crash looked dramatic, but the order of events pointed elsewhere.

## Questions an interviewer might ask
- Why is `notepad.exe` suspicious here when it is a normal Windows program?
- Why does copying to `\\127.0.0.1\C$` count as lateral movement behaviour if it never left the machine?
- Which of the three actions can you prove succeeded, and with which event?
- How would you tell a real Run key entry from a software installer's?
- Why did you decide the Defender crash was probably unrelated, and what would change your mind?
