---
title: "TryHackMe: Rubber Stamp"
date: 2026-12-20 12:00:00 +0100
categories: [TryHackMe]
tags: [windows, active-directory, iis, asp-net, viewstate, ad-cs, esc1, privilege-escalation]
description: >-
  Rubber Stamp demonstrates how exposed ASP.NET machine keys and an AD CS
  enrollment misconfiguration led to Domain Admin access from a public web application.
author: lenovolegion7
media_subpath: /images/tryhackme_rubber_stamp
image:
  path: room_image.webp
  alt: "A silver key breaking through a code window in the Rubber Stamp room artwork"
toc: true
comments: false
---

Rubber Stamp is a Windows and Active Directory challenge focused on ASP.NET ViewState integrity and certificate enrollment. A legacy approval page exposed application keys, and a certificate template allowed the IIS service account to authenticate as a domain administrator.

> Passwords, hashes, target addresses, and TryHackMe flags are redacted.
{: .prompt-warning }

[![TryHackMe Rubber Stamp room card](room_card.webp){: w="291" h="195" .shadow }](https://tryhackme.com/room/rubberstamp){: .center }

## Executive Summary

The target exposed the following relevant services:

```text
53/tcp,udp  DNS
80/tcp      HTTP (IIS and ASP.NET)
88/tcp      Kerberos
389/tcp     LDAP
445/tcp     SMB
3268/tcp    Global Catalog
3389/tcp    RDP
5985/tcp    WinRM
9389/tcp    Active Directory Web Services
47001/tcp   WinRM HTTP listener
```

The validated attack path was:

1. Identify the legacy approval page linked from the public MVC site.
2. Trace an IIS short name to a publicly accessible source backup.
3. Confirm that the legacy error handler disclosed ASP.NET application keys.
4. Verify code execution under the IIS application pool identity.
5. Identify a certificate template that allowed the requester to choose another identity.
6. Confirm administrator access and verify privileged group membership.

**Result:** Both TryHackMe objectives were completed. The final Windows session confirmed Domain Admin access.

## Scope and Safety Context

This assessment was performed only against the authorized TryHackMe Rubber Stamp laboratory target.

Testing covered the web application, its Windows service identity, and the lab certificate authority on December 20, 2026. Persistence, denial-of-service testing, and activity outside the assigned environment were excluded.

The interactive session was closed. Two temporary test binaries remained on the disposable host, and the lab certificate had not been revoked when the instance was released.

## Initial Enumeration

The web application, domain controller, and enterprise certificate authority shared a host. The service list above summarizes the assessment notes. The original Nmap transcript was not retained.

Selected observations:

```text
HTTP     Microsoft-IIS/10.0
         X-Powered-By: ASP.NET
         X-AspNetMvc-Version: 5.2
LDAP     Anonymous bind refused
SMB      Signing required, anonymous share listing only
MS-RPC   TCP/135 filtered
```

The public site used ASP.NET MVC. The **Approval status** link in the footer opened a Web Forms page. Its hidden form fields showed that the page used ViewState.

## IIS Short Names and Backup Disclosure

Changing the request ID returned identical records. Invalid numeric input triggered a parsing exception. Neither result established unauthorized access to another user's records.

IIS also exposed abbreviated Windows 8.3 file names. One alias corresponded to a backup of the application's startup code. The server returned the complete file.

Selected HTTP results:

```text
Application source backup       200 OK
Legacy page processing error    500 Internal Server Error
Expected output file            404 Not Found
```

The backup explained how the application handled exceptions. A diagnostic branch returned detailed errors and ASP.NET machine keys for legacy requests.

## ASP.NET ViewState and User Access

Web Forms uses a message authentication code to check the integrity of page state returned by the browser. Disclosure of the validation key undermined that check.

The first test produced an `InvalidCastException`. The application failed while processing the result, after code had already executed. A separate attempt to retrieve an output file returned HTTP 404 because the application account could not write to the web root.

The interactive session provided direct evidence of the execution identity:

```console
PS> whoami
rubberstamp\svc-iisweb
```

The session also confirmed the user objective. The following privilege check helped explain the account's local permissions:

```console
PS> whoami /priv
SeMachineAccountPrivilege       Add workstations to domain      Disabled
SeChangeNotifyPrivilege         Bypass traverse checking        Enabled
SeIncreaseWorkingSetPrivilege   Increase a process working set  Disabled
```

`SeImpersonatePrivilege` was absent. The only enabled privilege shown was `SeChangeNotifyPrivilege`. The account's certificate enrollment rights were governed separately by Active Directory.

## AD CS and Administrator Access

The service account belonged to the built-in Certificate Service DCOM Access group. That membership was a clue. The certificate template provided the evidence of excessive permissions.

The `PrivClientAuth` template combined three conditions associated with ESC1:

- ordinary domain users could enroll;
- the requester could supply the subject identity;
- the certificate supported client authentication.

The certificate authority issued a certificate for the administrator identity. The subsequent Windows session established which identity the domain actually accepted.

```console
PS> whoami
rubberstamp\administrator
```

Selected group membership from the final session, with identifiers and attributes omitted:

```console
PS> whoami /groups | findstr /i "Domain Admins Enterprise Admins"
RUBBERSTAMP\Domain Admins
RUBBERSTAMP\Enterprise Admins
RUBBERSTAMP\Schema Admins
```

The session confirmed membership in all three privileged groups. The administrator objective was verified separately.

## Findings

### F-01 - ASP.NET Machine Key Disclosure and Remote Code Execution

- **Severity:** Critical (CVSS 3.1 score 9.8)
- **Affected service:** IIS and ASP.NET Web Forms on TCP/80
- **Impact:** Unauthenticated code execution as the application pool account

The legacy error handler disclosed the keys used to protect application state. The resulting Windows session confirmed execution as `rubberstamp\svc-iisweb`.

**Remediation:**

- remove the diagnostic branch and keep detailed exceptions in restricted server logs;
- rotate the exposed keys across affected application instances;
- keep ViewState integrity checks enabled and retire the legacy page where possible.

### F-02 - AD CS Certificate Template Allows Administrator Impersonation

- **Severity:** High (CVSS 3.1 score 8.8)
- **Affected component:** `PrivClientAuth` certificate template
- **Impact:** Domain administrator access from a low-privilege service account

The certificate authority accepted an identity supplied by the requester. The issued certificate authenticated successfully under that identity.

**Remediation:**

- suspend the affected template while reviewing its enrollment permissions;
- derive certificate identities from the directory and restrict enrollment to approved groups;
- review previously issued certificates and revoke unauthorized credentials.

### F-03 - IIS Short-Name Disclosure Exposes Backup File Names

- **Severity:** Medium (CVSS 3.1 score 5.3)
- **Affected service:** IIS on TCP/80
- **Impact:** Discovery of source and backup files in the web root

The short name revealed a file name. The deployment also left the full backup accessible to anonymous visitors. Removing the alias alone would leave the file downloadable.

**Remediation:**

- exclude source and backup files from release packages;
- deny requests for backup extensions and test the deployed site for leftover files;
- review legacy application dependencies before changing 8.3 naming support.

### F-04 - Legacy Web Application and Management Services on a Domain Controller

- **Severity:** Medium (CVSS 3.1 score 5.3)
- **Affected services:** IIS, RDP, and WinRM
- **Impact:** Increased exposure of critical identity infrastructure
- **Status:** Observed

The domain controller also served public application traffic and exposed management listeners. The assessment did not establish an independent vulnerability in RDP or WinRM.

**Remediation:**

- move the application to a dedicated web server and isolate the certificate authority;
- restrict management services to approved administrative networks;
- remove unnecessary version headers.

## Additional Observation

### O-01 - HTTP Errors During Successful Code Execution

The HTTP 500 response recorded a processing error. The HTTP 404 response established that the expected file was unavailable. Neither response established whether the earlier operation had executed. The Windows session resolved that question.

This observation explains the evidence for F-01 and carries no separate risk score.

## Security Impact

The application account had limited local privileges and could not write to its own web root. Its domain permissions still allowed it to obtain a certificate for a privileged identity.

An attacker with equivalent access could:

- act under the application's domain identity;
- authenticate as a privileged directory account;
- modify directory permissions or security policies;
- retain access through a valid certificate until it expires or is effectively revoked.

The lab confirmed administrator access. No directory policy changes or persistence were attempted.

## Detection Opportunities

Useful monitoring controls include:

- correlate IIS short-name probes with successful downloads of backup files;
- compare Web Forms exception timestamps with unexpected child processes of the IIS worker;
- review certificate request and issuance events 4886 and 4887 for differences between requester and issued identity;
- correlate unusual enrollment with subsequent privileged certificate-based logons;
- alert on changes to enrollment permissions and certificate template settings.

## Remediation Priorities

1. Remove public backups and disable the diagnostic response.
2. Rotate the disclosed application keys.
3. Suspend the affected template and review outstanding certificates.
4. Revoke unauthorized certificates and verify that revocation is enforced.
5. Separate the web, directory, and certificate authority roles.
6. Add release checks and certificate enrollment monitoring.

## Retest Plan

1. Confirm anonymous requests cannot retrieve application backups or source files.
2. Verify that invalid legacy requests return generic errors without application keys.
3. Confirm that old test state fails validation while legitimate new submissions succeed.
4. Verify that an ordinary account cannot obtain a certificate for another identity.
5. Confirm that authorized enrollment still works and revoked test certificates fail authentication.
6. Verify that the domain controller no longer serves the application and that management access is restricted.
7. Confirm that test events reach the monitoring system and trigger the expected alerts.

## Lessons Learned

Rubber Stamp demonstrates how a web application failure can become a domain-wide identity failure. The first decisive piece of evidence was the account running the web code. The second was the identity Windows accepted after certificate enrollment.

A review limited to local privileges would have missed the certificate template. Reviewing both the service account's local token and its directory permissions explains why a process that could not write to the web root could still obtain administrator access.
