# Case 02: Finding three hidden attacks in my own lab

**Analyst:** Praveen Kumar Bayya | **Date:** 2026-12-22 | **Time spent:** about 40 minutes
**Logs:** WIN-LAB, my Windows 11 lab machine, exported from Splunk (`index=sysmon`, `index=wineventlog`)
**Time window:** 12:41:30 to 12:45:30 UTC | **Evidence folder:** `cases/evidence/case-02-20261222-124530` (kept on my PC)

## 1. What I was given
There was no alert. I only knew that a script had run three attacks on WIN-LAB. I didn't know which ones or when, so I had to
find them in the logs.

## 2. My first ideas
Before opening the files, I wasn't really sure what I would find. I expected some suspicious activity but didn't know what to look for.

## 3. What I did
1. **Found the starting point.** I looked through the process list for the script. PowerShell started
   `C:\Users\Public\simulations.ps1` at 12:41:37, with `-ExecutionPolicy Bypass` in the command.
2. **Followed the script.** I filtered `ParentProcessGuid` to the script's `ProcessGuid`. That left the 14 programs it started itself.
3. **Grouped them.** The 14 rows were really three activities: `wevtutil.exe` once, `net.exe` 12 times and `certutil.exe` once.
4. **Checked the file log.** I looked for anything that backed this up. I only found a PowerShell test file and some Windows Update
   files, which looked normal to me.
5. **Checked the Windows event log.** Event 104 at 12:41:39 says the BITS Client log was cleared. I also found 12 events with ID 4625,
   which means a failed login. There were two for each account, from `dfspray1` to `dfspray6`. All of them came from 127.0.0.1, the
   local machine, and were network logons using NTLM.
   All 12 showed error code `0xC0000064`, which means the usernames didn't exist on the PC. If it was just a wrong password, the
   error code would have been different.
6. **Checked the download.** I looked for `detectforge_sim.txt` on WIN-LAB, but it wasn't there. The Splunk web log
   did show the `certutil` request at 12:44:03.

## 4. What happened (UTC)
| Time | What I saw |
|---|---|
| 12:41:37 | The script starts |
| **12:41:39** | **Attack 1:** `wevtutil.exe cl Microsoft-Windows-Bits-Client/Operational` |
| **12:42:01 to 12:42:55** | **Attack 2:** `net.exe` tries to connect to `\\127.0.0.1\IPC$` 12 times |
| **12:44:01** | **Attack 3:** `certutil.exe` is told to download `http://192.168.56.1:8000/robots.txt` |
| 12:44:03 | The Splunk web log shows a request for `robots.txt` from "CertUtil URL Agent", answered with code 200 |
| 12:45:05 to 12:45:14 | Windows Update writes some DLL files. I think this is normal |

## 5. What I think each one is
**Attack 1: clearing a log.** The command clears the BITS Client event log. This is suspicious because deleting a log can remove
evidence of what someone did. The script successfully cleared the log.
ATT&CK technique: **T1070.001**, Clear Windows Event Logs

**Attack 2: guessing passwords.** The commands try six usernames, `dfspray1` to `dfspray6`, with the same two passwords for each.
It looks automated, because several accounts were tried one after another. I think it is password spraying or login testing against
the local machine. All 12 attempts failed, and I don't see a successful login in these events.
ATT&CK technique: **T1110.003**, Password Spraying. It tried a small number of passwords across multiple accounts. Even though the
usernames didn't exist, the activity most closely matches password spraying.

**Attack 3: downloading a file.** Certutil is a normal Windows tool for certificates, but it can also download files. Here it was told
to save `robots.txt` as `C:\Users\Public\detectforge_sim.txt`. The address is internal, but I would still check it.
ATT&CK technique: **T1105**, Ingress Tool Transfer, because CertUtil was used to download a file from another system.

## 6. Things to search for on other machines
| Type | Value |
|---|---|
| Script | `C:\Users\Public\simulations.ps1` |
| Downloaded file | `C:\Users\Public\detectforge_sim.txt` (I haven't confirmed that it was created) |
| Web address | `http://192.168.56.1:8000/robots.txt` |
| Usernames tried | `dfspray1` to `dfspray6` |

## 7. What was affected
Only WIN-LAB, through the local user `Praveen`, which was running with administrator rights. I didn't see clear evidence that another
computer was attacked or that data was stolen.

## 8. My conclusion
One script did three different things: it cleared a log, tried a lot of logins and tried to download a file. Looking at
the order and the commands, all three together look suspicious.

**In my lab:** this was a planned test, so there is no real incident.

**If this were a real company laptop: High.** An unauthorised script cleared an event log, attempted multiple logins and probably
downloaded a file. That suggests someone was doing suspicious activity on an administrator's laptop.

## 9. What I would do next
If this were real, I would isolate the laptop from the network first, to prevent any further activity or possible spread. I would
keep the evidence safe before investigating the script and the user account.

## 10. What I would tell a senior analyst
> At around 12:41 UTC, an unauthorised PowerShell script ran on an administrator's laptop. It cleared a Windows event log, attempted
> 12 logins using six invalid usernames and probably downloaded a file at 12:44. I'm not sure whether the downloaded file actually
> reached the laptop, so I need help investigating that and checking for any further compromise.

## 11. What I'm not sure about
- A command only shows what the script tried to do. For attacks 1 and 2 the Windows events show what happened. For the download, I
  think it probably worked, because the server returned code 200, which means the request was successful. I can't prove that the
  file actually reached WIN-LAB, because Docker hides the real sender's IP address and the file is no longer there.
- **Compared with the hidden answer:** I opened it after writing my findings. It listed T1070.001, T1110.003 and T1105, so all three
  matched mine.
- **What I would do differently next time:** check the event logs first.

## 12. Detection rules
All three attacks set off a DetectForge alert in the lab Splunk at 12:50 UTC. This was checked in Splunk's scheduler log after the
findings were written.

| Attack | Alert that fired |
|---|---|
| 1 | Windows Event Logs Cleared via wevtutil |
| 2 | Windows Brute Force or Password Spray (Failed Logon Burst) |
| 3 | Certutil Used to Download or Decode Payloads |

The alerts were late because WIN-LAB's log sender was stopped during the test. The logs arrived after it was started again at 12:47.

---
*I used Claude (AI) for guidance. It helped me run the test, and whenever I got stuck, it helped me get past the problem and understand what the issue was.*
