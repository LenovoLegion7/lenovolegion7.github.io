---
title: "TryHackMe: NemesIIS - CVE-2026-142748"
date: 2026-12-23 01:00:00 +0100
categories: [TryHackMe]
tags: [windows, iis, asp-net, dotnet-framework, splunk, incident-response, cve-2026-142748]
description: >-
  A normal IIS response and a PowerShell child process told different parts
  of the NemesIIS story. The lab traces execution to the application pool
  and separates live evidence from a saved Splunk dataset.
author: lenovolegion7
media_subpath: /images/tryhackme_nemesiis
image:
  path: room_image.webp
  alt: "Split gray server with a red fault line and orange asterisks from TryHackMe NemesIIS"
toc: true
comments: false
---

NemesIIS is a Windows walkthrough covering CVE-2026-142748 in ASP.NET on .NET Framework. Two HTTP requests returned 200. One was an ordinary check of the default page. The other coincided with an IIS worker starting PowerShell. The status code alone could not distinguish them.

The most useful evidence came from three places. The HTTP headers identified the web stack, the Windows session established the execution identity, and the live process record linked that session to IIS.

> Passwords, hashes, target addresses, and TryHackMe flags are redacted.
{: .prompt-warning }

[![TryHackMe NemesIIS room card](room_card.webp){: w="304" h="192" .shadow }](https://tryhackme.com/room/nemesiiscve2026142748){: .center }

## Executive Summary

The target exposed the following relevant services:

```text
22/tcp     SSH
80/tcp     HTTP     Microsoft IIS 10.0
443/tcp    HTTP     Splunkd
3389/tcp   RDP
```

The validated attack path was:

1. Establish that the IIS page used classic ASP.NET.
2. Confirm unauthenticated execution during the room's controlled test.
3. Identify the resulting Windows account and its access to application files.
4. Compare the installed .NET Framework release with the available update evidence.
5. Correlate the live IIS worker and its child process, then review the room's historical detection data separately.

**Result:** Code ran as `IIS APPPOOL\DefaultAppPool`. Both room proofs were verified. The assessment stopped at the application pool identity.

## Scope and Safety Context

This assessment was performed only against the authorized TryHackMe NemesIIS lab on December 23, 2026. The tested surface was the IIS application. Splunk was used for log analysis. Testing excluded SSH, RDP, attacks against Splunk, privilege escalation, lateral movement, and persistence.

The transient session was closed and the local staging service was stopped. The assessment recorded temporary ASP.NET compilation artifacts and log entries. It reported no changes to the web root, accounts, services, or scheduled tasks.

The terminal excerpts below come from the assessment unless marked as a local replay. The exploit request, private configuration, and proof values are omitted. The saved Splunk exercise and the live run have separate evidence histories.

## Initial Enumeration

The assessment kept the room's files in a dedicated workspace.

```console
$ mkdir -p ~/thm/nemesiis/{notes,evidence,scans,screenshots,loot,reports}
$ cd ~/thm/nemesiis
```

ICMP probes received no reply. TCP results still established that the host was reachable. The service identification excerpt showed two HTTP listeners:

```text
80/tcp  open http  Microsoft IIS httpd 10.0
443/tcp open http  Splunkd httpd
```

The broader port inventory used conventional service names:

```text
22/tcp   open ssh
80/tcp   open http
443/tcp  open https
3389/tcp open ms-wbt-server
```

The difference on TCP/443 mattered. The port inventory labeled it HTTPS, while the service check identified Splunkd speaking plain HTTP in this lab. The assessment used the observed protocol when interpreting the evidence.

## IIS and ASP.NET Response Headers

The baseline request used HEAD. The address is replaced with `TARGET`.

```console
$ curl -sI http://TARGET/default.aspx
HTTP/1.1 200 OK
Content-Length: 137
Server: Microsoft-IIS/10.0
X-AspNet-Version: 4.0.30319
X-Powered-By: ASP.NET
```

The response identified IIS 10.0 and ASP.NET. The `Content-Length` header described the size of the representation. A HEAD response did not transfer the 137-byte page body.

Three version values appeared during the assessment. They answer different questions:

| Value | Source | What it establishes |
|---|---|---|
| 10.0 | Server header | IIS version advertised by the server |
| 4.0.30319 | ASP.NET response header | Runtime family reported by the web application |
| 528049 / 4.8.03761 | Windows registry | Installed .NET Framework release and version recorded on the host |

The header did not establish whether the December security update had been applied. That required host evidence.

## Runtime Compilation and Execution Evidence

Classic ASP.NET can compile a page when it is first requested. In this lab, the vulnerable request-processing path allowed untrusted input to influence code compiled by the server. The room-supplied test established execution without an application login.

The live request returned HTTP 200. The live Splunk record also showed the following process relationship, summarized from the report:

```text
Parent image   w3wp.exe
Child image    powershell.exe
```

An IIS worker creating a PowerShell process warrants investigation. Here the corresponding session also returned a Windows identity:

```console
PS> whoami
iis apppool\defaultapppool
```

The process relationship explained where the session came from. The command output established whose permissions applied. Neither observation established Administrator or SYSTEM access.

## Application Configuration and Proof Verification

The assessment confirmed two separate reads under the application pool identity. The first returned a room proof file. The second returned a comment in the application's configuration.

| Evidence | Confirmed result | Limit |
|---|---|---|
| Room proof file | The worker identity could read the designated file. | No write permission was demonstrated. |
| Application configuration | A second proof appeared in a comment beside the machine-key settings. | The displayed key value was a lab placeholder. |
| Windows identity | The session ran as the default application pool. | No higher-privilege session was established. |

The second proof was the comment. The key-shaped value next to it was not the answer. This distinction also limits the security claim. The exercise demonstrated configuration access without establishing that a production key had been recovered or reused.

## .NET Framework and Update Verification

The host was recorded as Windows Server 2019. PowerShell returned the installed framework details:

```console
PS> Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" | Select Release, Version

Release Version
------- -------
 528049 4.8.03761
```

This identified .NET Framework 4.8 on the lab server. Microsoft lists [KB5137289](https://support.microsoft.com/en-us/servicing/dotnetframework/windows-10/1809/2026/12/december-8-2026-5137289) as the December 8, 2026 update addressing CVE-2026-142748 for this configuration.

The assessment checked the matching hotfix records:

```console
PS> Get-HotFix | ? { $_.HotFixID -like "KB513*" }
PS>
```

The prompt returned without any matching rows. The command inventory also recorded a sorted view of the same selection:

```powershell
Get-HotFix | ? { $_.HotFixID -like "KB513*" } | Sort InstalledOn -Desc | Select -First 5
```

Sorting an empty selection adds no independent evidence. The report classified the host as unpatched based on the lab configuration, the update check, and the successful test. For a production decision, compare servicing records with the applicable update or a superseding package before closing the finding.

## Splunk Evidence Review

### Saved exercise data

The first search counted records by source type in the room's saved index.

```text
index=nemesiis | stats count by sourcetype
```

The assessment recorded the following results. Columns are aligned for readability.

```text
sourcetype            count
iis                    1323
ms:iis:httperr           48
windows:event:json      557
```

These are event counts from a shared training dataset. One request can generate multiple records across different sources. Adding the counts cannot tell us how many attacks occurred.

### Local replay of the source counts

The following Bash commands are an additional offline check prepared for this write-up. They use only the three published counts above. They were run locally and are separate from the original lab transcript.

```console
$ printf '%s\n' 'iis 1323' 'ms:iis:httperr 48' 'windows:event:json 557' > source-counts.txt
$ sort -k2,2nr source-counts.txt
iis 1323
windows:event:json 557
ms:iis:httperr 48
```

The first check reconciles the total number of records.

```console
$ awk '{total += $2} END {print total}' source-counts.txt
1928
```

The next check groups the two web log sources separately from Windows events.

```console
$ awk '$1 == "iis" || $1 == "ms:iis:httperr" {web += $2} END {print web}' source-counts.txt
1371
$ awk '$1 == "windows:event:json" {print $2}' source-counts.txt
557
```

The two subtotals reconcile to 1,928 records. The smaller Windows dataset supplied the process and security context that a status-only review would miss.

### Defender and application events

The assessment also reviewed Defender records related to PowerShell command lines in the saved index.

```text
index=nemesiis sourcetype=windows:event:json (EventCode=1116 OR EventCode=1117) Path="CmdLine:*powershell*"
```

The report summarized the observed sequence as a detection followed by a removal action. The following table separates the evidence sources.

| Source | Recorded observation | Interpretation |
|---|---|---|
| IIS | HTTP 200, 404, and 500 among the selected records | A status filter limited to failures would miss part of the activity. |
| ASP.NET | 1310 / 3007 and 1309 / 3005 | Compilation and exception records provided application context. |
| Defender | 1116 followed by 1117 | The saved data recorded a detection and subsequent action. |
| Process data | Compiler children of the IIS worker | Compilation activity needed context from surrounding events. |

### Live lab data

The live index was `nemesiis_live`. It recorded `w3wp.exe` starting `powershell.exe` during this assessment. The saved index supplied the historical event counts and Defender examples. The report does not establish that Defender removed this particular live session.

The report also notes that the scan header used UTC+1 while the event timeline used UTC. Normalizing those timestamps avoids placing the request and its process activity an hour apart.

## Findings

The following CVSS 3.1 scores are the assessment's ratings for the three lab findings. They are separate from Microsoft's rating of the CVE.

### F-01 - Unauthenticated Code Execution in ASP.NET

- **Severity:** Critical (CVSS 3.1 score 9.8)
- **Affected component:** Classic ASP.NET on IIS
- **Impact:** Execution under the application's Windows identity without an application login.

The live process record and the identity returned by the session confirmed execution. The test also demonstrated access to files available to that application pool.

**Remediation:**

- install the applicable .NET Framework security update or a superseding update on every affected node;
- complete any required restart and verify the active installation;
- investigate prior worker activity and limit each pool to the resources its application needs.

### F-02 - Application Configuration Accessible to the Compromised Worker

- **Severity:** High (CVSS 3.1 score 7.5)
- **Affected component:** ASP.NET application configuration and machine-key material
- **Impact:** A compromised worker could expose application secrets that remain usable after the runtime is patched.

Applications often need to read their own configuration. The concern is what an intruder can obtain once code runs under that identity. The lab demonstrated the read. Subsequent use of an exposed production key was outside the assessment.

**Remediation:**

- inventory the applications and nodes that share keys;
- rotate potentially exposed keys across the affected application after containment;
- invalidate affected sessions and test sign-in and legitimate postbacks across nodes;
- separate unrelated applications into distinct identities and restrict cross-application access.

### F-03 - Missing Security Update and Legacy Runtime Configuration

- **Severity:** Medium (CVSS 3.1 score 6.1)
- **Affected component:** Windows Server 2019 and .NET Framework 4.8
- **Impact:** The deployed runtime remained susceptible to the tested failure.

The initial HTTP fingerprint identified the technology. The host check and the observed execution established the need for remediation.

**Remediation:**

- reconcile installed updates with the supported baseline for each operating system and framework combination;
- review legacy application settings and test compatibility before making changes;
- collect evidence of the running version after maintenance and report exceptions centrally.

## Additional Observation

### O-01 - HTTP Status Alone Did Not Establish the Outcome

The normal HEAD request and the successful live test both returned HTTP 200. The saved exercise also included errors. A useful investigation starts with the request time and checks the application events and worker process tree around it.

This observation explains how to interpret the evidence and carries no separate risk score.

## Security Impact

The confirmed boundary was the default application pool. The session could read the two designated proof locations. In a production deployment, the corresponding review should cover connection strings, service credentials, application keys, and shared directories accessible to that identity.

Patching addresses the vulnerable runtime. It cannot invalidate secrets already copied during a compromise. Microsoft's [incident response guidance for ASP.NET and IIS](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-Microsoft-defender-guidance/) covers investigation and key rotation.

## Detection Opportunities

Useful monitoring controls include:

- retain IIS and HTTP error records with a consistent time reference;
- correlate ASP.NET compilation errors with worker process activity;
- review unusual PowerShell children of IIS workers using process creation telemetry;
- collect Windows Security event 4688 or equivalent Sysmon process events and PowerShell event 4104 where enabled;
- correlate Defender detections with the affected host, process, and recorded action.

A compiler process can be part of normal application startup. Establish a baseline during deployment and compare unexpected activity with that baseline before escalating an alert.

## Remediation Priorities

1. Contain affected servers and preserve relevant web, application, and endpoint evidence.
2. Patch every affected runtime and verify the restart state.
3. Identify exposed secrets, coordinate key rotation, and invalidate affected sessions.
4. Reduce application pool permissions and separate unrelated workloads.
5. Verify that process and PowerShell events reach the monitoring platform.

## Retest Plan

1. Verify the applicable security update or a superseding package in servicing inventory.
2. Confirm that normal page requests, application startup, and postbacks still work.
3. In an isolated regression environment, confirm that the prior test no longer produces unintended execution.
4. Verify that credentials protected by retired keys are rejected while newly issued sessions work across nodes.
5. Confirm that the pool can read required application files but cannot access unrelated applications' secrets.
6. Check that test process events arrive in the live index with the correct host, parent process, and timestamps.

## Lessons Learned

The most convincing evidence was the agreement between two independent observations. The live process record identified the parent of PowerShell, and the Windows session identified the account behind it.

The same discipline applied to the limits of the assessment. A header could identify ASP.NET without identifying its patch level. A readable comment established file access without proving key reuse. A Defender action in saved training data explained the detection workflow without establishing what happened to the live session.
