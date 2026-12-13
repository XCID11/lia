> [!NOTE]
> **Sample investigation with Qwen4-35B-A3B (UD-IQ4_XS).** LIA indexed 62,031 records from a CSV export of the [JPCERT/CC LogonTracer sample](https://github.com/JPCERTCC/LogonTracer/tree/638c1a4e6095cbf530ada057e7403ff8636f601c/sample). The report below the divider reproduces the model's original output.

**Investigation prompt**

> Investigate these logs and save a Markdown report. Summarize what happened, cite the supporting records, and explain any gaps or unresolved questions.

> [!WARNING]
> **Reviewer's note.** LIA verified 25 records against the source. The model still made errors in interpreting them. For example, the first row in the file is the log clear, yet 23 records have earlier timestamps. The report's own timeline shows five of them.

<details>
<summary>What else did a check against the source show?</summary>

- The CSV spans `2016-10-06 01:47:07.1663024` through `2016-10-07 09:38:24.7494104` on the source clock. The model's stated end time excludes 11,188 records.
- In [E14], [E18] and [E22], `0xB74` is the parent process ID. The timeline reverses the parent and child roles.
- [E48045] identifies the group as `Domain Admins`. The member SID matches the account created in [E48010].
- [E48292] records a network logon. Section 4 calls it interactive.
- [Q1] counts 3,648 logons in total, including [E48292]. The count alone says nothing about whether the other logons were routine.
- The saved Finding [F4] misspells `chiyoda.tokyo`. Records [E2626], [E2632] and [E2635] show the same IP address but leave the workstation name blank. They cannot establish that the same device was used.

</details>

The [evidence JSON](report.evidence.json) includes the saved Findings, queries and field checks. The 25 source paths use an example directory. The original logs are excluded.

<details>
<summary>How to verify the report body</summary>

Use the raw Markdown file with LF line endings. Hash the UTF-8 bytes from the first `# Incident investigation report` heading through the final period of the evidence index, excluding the following newlines. Compare the SHA-256 digest with `published_body_sha256` in the JSON. The review above and the machine-generated footer fall outside that range.

</details>

---

# Incident investigation report: Security log from WIN-WFBHIBE5GXZ (2016-10-06 to 2016-10-07)

Status: complete (draft for review)
Case: b102c42748f9748d8354c35d44218801d03dbd939c5559ccc1a2976c55446009
Sources examined: `logs/Security.csv` (indexed source S1)

## 1. Executive summary

The retained Security log on **WIN-WFBHIBE5GXZ.example.co.jp** begins with an **anti-forensic log clear**: Event 1102 records that EXAMPLE\Administrator cleared the Security log at 2016-10-06 01:47:07.5095046 (source-local time), and this event is the first record in the file [E1]. All pre-clear activity, including initial access, is therefore absent.

Within the retained window an actor operating under the account **EXAMPLE.CO.JP\chiyoda.tokyo** (SID …-1103):

1. **Created and configured a backdoor account** `machida.kanagawa`: account creation (4720), enablement (4722), password reset (4724), and attribute change (4738) within ~50 ms at 2016-10-07 02:02:16 [E48010][E48014][E48015][E48016], followed by group membership changes (4728/4737 at 02:03:19, 4780 at 02:03:38) [E48045][E48046][E48060]. The account was then used: a successful NTLM authentication (4776, status 0x0) at 02:04:23 from workstation **WIN7_64JP_01** [E48290], special privileges assigned (4672) [E48291], and a type-3 logon (4624) [E48292]. A later NTLM authentication for target `administrator` also lists WIN7_64JP_01 as the source workstation (02:30:07, status 0x0) [E48976].
2. **Created a scheduled task `\At1`** (4698) at 2016-10-07 02:07:27 whose action runs `cmd /c "C:\Windows\Temp\mz.exe privilege::debug sekurlsa::logonpasswords exit > C:\Windows\Temp\o.txt"` — a mimikatz-style credential-dump invocation [E48396]. Process events at 02:10:00 show `cmd.exe` (PID 0x854) spawning `C:\Windows\Temp\mz.exe` (PID 0xBAC) under the SYSTEM context; mz.exe exited with status 0x0 [E48424][E48425][E48427].

**Assessment:** the log records credential-theft tooling executed with SYSTEM privileges on this host, an attacker-configured backdoor account with privileges assigned, and log clearing consistent with an attempted cover-up. Whether credentials were successfully captured (contents of `o.txt`) and whether the backdoor account was used for further movement are **not established** by this log.

## 2. Scope, sources, and limitations

- **Source:** `Security.csv`, indexed (revision verified: false at sample time), 62,031 records spanning 36 distinct EventIds, covering 2016-10-06 01:47:07.5095046 through 2016-10-07 03:40:41.1593673 in source-local time (saved count Q1/Q2 context).
- **Timezone is unknown.** The index reports all timestamps with `timezone_unknown`; no offset was configured or operator-declared. All times below are source-local and cannot be converted to UTC with confidence. A matching time difference alone cannot establish a clock offset.
- **Single host, single log.** Only the Security channel of WIN-WFBHIBE5GXZ.example.co.jp was examined. No System, Sysmon, PowerShell, or network logs were available; process-creation evidence is limited to Event 4688/4689 records.
- **The log begins with the clear.** No pre-clear events exist in the file, so the intrusion vector, the origin of the Administrator and chiyoda.tokyo activity, and any earlier persistence are out of scope of this log.
- Routine activity dominates the record count (3,648 type-4624 logons per saved count [Q1]); only the records cited here were read in full.

## 3. Timeline (source-local times; all records from Security.csv)

| Time | Event | Detail | Evidence |
|---|---|---|---|
| 2016-10-06 01:47:07.1663024 | 4689 process exit | EXAMPLE\Administrator; `C:\Windows\System32\bcdedit.exe`, PID 0x8B4 | [E4] |
| 2016-10-06 01:47:07.3847038 | 4688 process creation | EXAMPLE\Administrator; PID 0xB74 created by parent 0xA90 | [E14] |
| 2016-10-06 01:47:07.4003039 | 4689 process exit | EXAMPLE\Administrator; `C:\Windows\System32\wevtutil.exe`, PID 0xA90 | [E15] |
| 2016-10-06 01:47:07.4159040 | 4688 process creation | EXAMPLE\Administrator; PID 0xB74 created by parent 0x2B0 | [E18] |
| 2016-10-06 01:47:07.4471042 | 4688 process creation | EXAMPLE\Administrator; PID 0xB74 created by parent 0x990 | [E22] |
| 2016-10-06 01:47:07.5095046 | **1102 log cleared** | Security log cleared by EXAMPLE\Administrator (SID …-500), logon ID 0x32CFB; first record in file | [E1] |
| 2016-10-07 02:02:16.3395730 | 4720 account created | `machida.kanagawa` created by EXAMPLE.CO.JP\chiyoda.tokyo | [E48010] |
| 2016-10-07 02:02:16.3707732 | 4722 account enabled | Subject chiyoda.tokyo | [E48014] |
| 2016-10-07 02:02:16.3707732 | 4724 password reset | Subject chiyoda.tokyo | [E48015] |
| 2016-10-07 02:02:16.3863733 | 4738 account changed | Target explicitly `EXAMPLE\machida.kanagawa` | [E48016] |
| 2016-10-07 02:03:19.1767758 | 4728 member added to security-enabled global group | Subject chiyoda.tokyo | [E48045] |
| 2016-10-07 02:03:38.9577026 | 4780 recorded | Protected-account password-reset event class | [E48060] |
| 2016-10-07 02:04:23.1995862 | 4776 NTLM auth success | Target `machida.kanagawa`, workstation WIN7_64JP_01, status 0x0 | [E48290] |
| 2016-10-07 02:04:23.1995862 | 4672 special privileges | Assigned to `EXAMPLE\machida.kanagawa`; same logon batch as the 4776 above | [E48291] |
| 2016-10-07 02:04:23.1995862 | 4624 type-3 logon | For `machida.kanagawa`; same logon batch | [E48292] |
| 2016-10-07 02:07:27.2339659 | **4698 scheduled task created** | `\At1` by chiyoda.tokyo; StartBoundary 2016-10-07T11:10:00; principal `@AtServiceAccount`; action `cmd /c "C:\Windows\Temp\mz.exe privilege::debug sekurlsa::logonpasswords exit > C:\Windows\Temp\o.txt"` | [E48396] |
| 2016-10-07 02:10:00.0057452 | 4688 process creation (x2) | `cmd.exe` PID 0x854 (creator 0x7A0); `C:\Windows\Temp\mz.exe` PID 0xBAC (parent 0x854); both SYSTEM (S-1-5-18, WIN-WFBHIBE5GXZ$, logon 0x3E7) | [E48424] [E48425] |
| 2016-10-07 02:10:00.0525455 | 4689 process exit | `mz.exe` PID 0xBAC terminated, status 0x0 | [E48427] |
| 2016-10-07 02:30:07.1102830 | 4776 NTLM auth | Target `administrator`, workstation WIN7_64JP_01, status 0x0 | [E48976] |

## 4. What happened (interpretation)

1. **Anti-forensics first.** The log opens with a Security-log clear by the built-in Administrator [E1]. The preceding same-second process events (bcdedit.exe exit, wevtutil.exe exit, creations under PID 0xB74) [E4][E14][E15][E18][E22] are consistent with tooling activity in the Administrator session immediately before the clear, but the retained records do not identify what PID 0xB74 ran. Because the clear removes all prior history, initial access and any earlier activity are unknown.
2. **Backdoor account.** On 2016-10-07 ~02:02, chiyoda.tokyo created `machida.kanagawa`, enabled it, reset its password, and changed its attributes in a single burst [E48010][E48014][E48015][E48016]; within ~2 minutes added it to a security-enabled global group [E48045][E48046]. The account then authenticated successfully via NTLM from WIN7_64JP_01 [E48290], received special privileges [E48291], and logged on interactively (type 3) [E48292]. The same source workstation also shows a successful NTLM authentication for `administrator` 26 minutes later [E48976]. The repeated appearance of WIN7_64JP_01 is an observed association, not proof that it is the attacker's machine.
3. **Credential-dumping tooling.** Task `\At1` was registered to run `mz.exe` with `privilege::debug sekurlsa::logonpasswords`, redirecting output to `C:\Windows\Temp\o.txt` [E48396]. At 02:10:00, `cmd.exe` (creator 0x7A0) launched `mz.exe`, which exited cleanly [E48424][E48425][E48427]. Execution under SYSTEM is confirmed; **successful credential capture is not** — the dump output is not in this log.

## 5. Gaps and unresolved questions

- **Initial access vector** — unknown; the log starts at the clear [E1].
- **What PID 0xB74 executed** before the clear (bcdedit/wevtutil context) — not established by retained records [E14][E18][E22].
- **Creator process 0x7A0** of the cmd.exe that ran the dump — identity not present in the checked records; consistent with a scheduler/service context but unconfirmed [E48424].
- **Task `\At1` execution discrepancy** — the task's recorded StartBoundary is 2016-10-07T11:10:00, yet process events for `mz.exe` occur at 02:10:00 [E48396][E48424][E48425]. The trigger for the observed execution is not established (possible manual run, different timezone basis, or another mechanism); the records do not resolve it.
- **Principal `@AtServiceAccount`** in the task definition is an unusual/placeholder-looking account name; its real identity is not established [E48396].
- **Whether credentials were dumped** — contents of `C:\Windows\Temp\o.txt` are outside this log; no 4672/4624 records were examined beyond the cited ones for that purpose.
- **Scope of privileges granted to `machida.kanagawa`** — the 4672 record [E48291] was read only at summary level; the specific privilege list was not transcribed.
- **Other 3,648 type-4624 logons** [Q1] were not individually reviewed; they are treated as routine unless cited.

## 6. Recommended follow-up

- Pull System/Sysmon and PowerShell logs for WIN-WFBHIBE5GXZ around 2016-10-06 01:47 and 2016-10-07 02:02–02:30 to identify PID 0xB74/0x7A0 and the task registration context.
- Check host forensics for `C:\Windows\Temp\mz.exe` and `o.txt`, and for hash/usage of `machida.kanagawa` across the estate.
- Investigate WIN7_64JP_01 (192.168.16.101) as the recurring source workstation for both accounts' authentications.
- Rotate credentials for chiyoda.tokyo, machida.kanagawa, and administrator; audit the group whose membership changed at 02:03:19.

## 7. Evidence index

- [E1] Event 1102, Security log cleared by EXAMPLE\Administrator (first retained record).
- [E4], [E14], [E15], [E18], [E22] Process exit/creation events in the second preceding the clear.
- [E48010] 4720 account created (`machida.kanagawa`), subject chiyoda.tokyo.
- [E48014] 4722 account enabled. [E48015] 4724 password reset. [E48016] 4738 account changed (target EXAMPLE\machida.kanagawa).
- [E48045] 4728 member added to security-enabled global group. [E48046] 4737 group changed. [E48060] 4780 recorded.
- [E48290] 4776 NTLM success, target machida.kanagawa, workstation WIN7_64JP_01. [E48291] 4672 privileges assigned. [E48292] 4624 type-3 logon.
- [E48396] 4698 scheduled task `\At1` created (sekurlsa::logonpasswords command).
- [E48424] 4688 cmd.exe PID 0x854 created (creator 0x7A0), SYSTEM. [E48425] 4688 mz.exe PID 0xBAC created (parent 0x854). [E48427] 4689 mz.exe exited 0x0.
- [E48976] 4776 NTLM success, target administrator, workstation WIN7_64JP_01.
- Saved findings: [F1] (log clear), [F2] (backdoor account), [F3] (scheduled task/execution), [F4] (WIN7_64JP_01 association).
- Saved queries: [Q1] (count of EventId=4624), [Q2] (EventId grouping).

## LIA case and evidence references

```json
{"citations":{"evidence":[1,4,14,15,18,22,48010,48014,48015,48016,48045,48046,48060,48290,48291,48292,48396,48424,48425,48427,48976],"findings":[1,2,3,4],"queries":[1,2]},"evidence_file":"report.evidence.json","verification_scope":{"cited_records":25,"matched_field_checks":8,"matched_selectors":["/Payload/EventData/Data/0/#text","/Payload/EventData/Data/1/#text","/Payload/EventData/Data/2/#text","/Payload/EventData/Data/3/#text","/Payload/EventData/Data/4/#text","/Payload/EventData/Data/7/#text"],"narrative_assessed_by_core":false,"originals_verified":25,"records_with_field_matches":5,"selectors_omitted":0},"version":4}
```
