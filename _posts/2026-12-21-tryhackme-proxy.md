---
title: "TryHackMe: Proxy"
date: 2026-12-21 00:00:00 +0100
categories: [TryHackMe]
tags: [windows, active-directory, smb, ntlm, kerberos, constrained-delegation, privilege-escalation]
description: >-
  Proxy demonstrates how a guest-writable SMB share, a weak scanner password,
  and excessive Kerberos delegation led to SYSTEM access on a domain controller.
author: lenovolegion7
media_subpath: /images/tryhackme_proxy
image:
  path: room_image.webp
  alt: "Fractured blue Windows logo from the TryHackMe Proxy room artwork"
toc: true
comments: false
---

Proxy is a Windows Active Directory challenge focused on the permissions of an automated file scanner. The most useful document on the guest-accessible share was an onboarding checklist. It explained who processed new files and why a guest upload could cause a domain account to act on its contents.

> Passwords, hashes, target addresses, and TryHackMe flags are redacted.
{: .prompt-warning }

[![TryHackMe Proxy room card](room_card.webp){: w="302" h="201" .shadow }](https://tryhackme.com/room/proxychallenge){: .center }

## Executive Summary

The target exposed the following relevant services:

```text
53/tcp,udp  DNS
88/tcp      Kerberos
135/tcp     Microsoft RPC
139/tcp     NetBIOS Session Service
389/tcp     LDAP
445/tcp     SMB
464/tcp     Kerberos password change
593/tcp     RPC over HTTP
636/tcp     LDAPS (tcpwrapped)
3268/tcp    Global Catalog
3269/tcp    Global Catalog over TLS (tcpwrapped)
3389/tcp    RDP
7680/tcp    Windows Delivery Optimization
```

The validated attack path was:

1. Confirm that a guest session could read and write files on the IT share.
2. Identify the service responsible for processing uploaded files.
3. Observe an unexpected outbound authentication from the scanner account.
4. Confirm that the account used a weak password.
5. Establish that its Kerberos delegation rights allowed administrator impersonation.
6. Verify the execution identity on the domain controller.

**Result:** The final session ran as `NT AUTHORITY\SYSTEM`. The Administrator flag was verified, completing the room's single objective.

## Scope and Safety Context

This assessment was performed only against the authorized TryHackMe Proxy laboratory target on December 21, 2026.

Testing covered two disposable instances of the room. The initial file-processing tests and the successful authentication event occurred on different instances. The excerpts below preserve that distinction. Credentials, authentication material, and payloads are omitted.

The session and listener were closed after evidence collection. The write-test file was removed, but other test files remained on both instances when they were released. The service password was not changed.

## Initial Enumeration

The service scan identified a Windows Server 2019 domain controller. The full TCP scan added Delivery Optimization and four dynamic RPC ports. Neither scan identified a WinRM listener.

Selected observations from the scan and SMB assessment:

```text
Operating system    Windows Server 2019, build 17763
Server role         Active Directory domain controller
SMB signing         Required
SMBv1               Disabled
Guest share access  Read and write confirmed
```

SMB signing and share permissions answered different questions. The server required signed messages, but the share still allowed guest writes. A small test file was created and removed successfully. That established write access independently of the permission listing.

## Guest Access to IT-Shared

Three files on the share described different parts of the environment.

| File | What the evidence established |
|---|---|
| Archived credential backup | Two historical accounts were disabled. Neither provided the access used in this assessment. |
| Onboarding checklist | An automated service inspected files submitted to the share. |
| IT portal export | A static dashboard associated the scanner identity with the IT environment. |

The first step in reviewing the local copies was to read the onboarding checklist.

```console
$ cat IT-Onboarding-Checklist.txt
IT Department Onboarding Checklist
====================================
Welcome to the team!

1. Get VPN access from sysadmin
2. Request AD account
3. Install tools (see software list on intranet)
4. Review security policies
```

The opening instructions described the normal account request process. The section further down the document explained what happened to files already on the share.

```console
$ sed -n '/Automated Services/,/Questions/p' IT-Onboarding-Checklist.txt
  File Scanner (svc.scanner)
    Runs every 2 minutes. Enumerates IT-Shared for new files to process.
    Uses Shell enumeration to inspect file metadata and icons.
    Contact sysadmin if files are not being processed.
```

This excerpt identified the account, the expected scan interval, and the part of the file the service inspected. The next question was whether another artifact supported the same account name.

## IT Portal and Scanner Identity

The portal was a saved HTML file. Stripping the markup from the local copy made its dashboard text easier to compare with the checklist.

```console
$ sed 's/<[^>]*>//g' IT-Portal.html | grep -vE '^\s*$' | head -n 24
CTF Corp - IT Portal
Logged in as: svc.scanner
Dashboard   Assets   Tickets   Users   Reports
Managed Hosts: 14 (3 pending updates) | Open Tickets: 7 (2 high priority)
Last Scan: Today 08:42
```

Both documents named `svc.scanner`. The dashboard's “Logged in as” line was static text. It provided no evidence of a live session, and its “Last Scan” timestamp could not establish when the service had actually run.

## Automated File Processing and NTLM Authentication

The first instance produced no observable authentication during the icon-related tests. The checklist described expected behavior, but the test supplied no evidence that the scanner had contacted another host.

On the replacement instance, the assessment recorded outbound NTLM authentication under the scanner identity while the service processed a test file. The distinction between the two observations matters:

| Evidence | Interpretation |
|---|---|
| Guest write succeeded | An untrusted user could supply input to the scanner. |
| First instance produced no callback | The initial test did not establish outbound authentication. |
| Second instance produced a NetNTLMv2 response | The service authenticated outside its expected workflow. |
| Password recovery and account validation succeeded | The weak service password made the exposure consequential. |

The report records a recovery time of nine seconds for this particular test. That timing describes the tested password and setup. It is not a general estimate for other accounts.

## Kerberos Delegation and Domain Controller Access

The scanner account had constrained delegation with protocol transition enabled. Its allowed destination included the file service on the domain controller. A process responsible for inspecting files could therefore act on behalf of other users at a sensitive destination.

The assessment confirmed administrator impersonation for that service. A separate identity check established the security context of the process that ran on the domain controller.

```console
C:\Windows\system32>whoami
nt authority\system
```

These are two distinct pieces of evidence. The delegated identity explained access to the remote service. The command output identified the local process as SYSTEM. It did not establish that the scanner account itself belonged to Domain Admins.

The Administrator flag was verified in that session. Its value is omitted.

## Findings

### F-01 - Guest-Writable Share Exposes the Scanner's NTLM Authentication

- **Severity:** Critical (CVSS 3.1 score 9.8)
- **Affected component:** IT-Shared and the automated file scanner
- **Impact:** Guest-controlled content caused the service to authenticate to an unintended destination.

The guest had permission to submit a file. The scanner then processed it under a domain identity with network access. The outbound authentication originated from the scanner account.

**Remediation:**

- remove guest write access and review both share and NTFS permissions;
- process untrusted files in isolation and prevent external resource resolution;
- restrict outbound SMB from the scanner to approved destinations.

### F-02 - Excessive Kerberos Constrained Delegation

- **Severity:** High (CVSS 3.1 score 8.8)
- **Affected component:** Scanner account delegation policy
- **Impact:** The service account could impersonate an administrator to a domain controller service.

The delegation policy limited the destination, but that destination was a critical service on the domain controller. The scanner's documented task was to inspect incoming files.

**Remediation:**

- remove delegation to the domain controller's file service;
- disable protocol transition unless a documented dependency requires it;
- review each remaining delegation relationship against the service's business purpose.

### F-03 - Weak Scanner Service Account Password

- **Severity:** Medium (CVSS 3.1 score 5.3)
- **Affected account:** `svc.scanner`
- **Impact:** Exposure of a challenge-response exchange led to recovery of a valid password.

The recovered password was validated against the live service account. The archived passwords found on the share were unrelated to this result.

**Remediation:**

- rotate the exposed password and verify that the old value is rejected;
- migrate the scanner to a group Managed Service Account where supported;
- use a unique, randomly generated secret with managed rotation if migration is unavailable.

### F-04 - Guest Read Access Discloses Internal IT Records

- **Severity:** Medium (CVSS 3.1 score 5.3)
- **Affected component:** Documents stored on IT-Shared
- **Impact:** Guests could read historical credentials, service details, and internal operational records.

The archived accounts were disabled. The checklist and dashboard still disclosed how the scanner operated and which identity it used.

**Remediation:**

- restrict operational documents to staff who need them;
- remove credential archives from file shares and review historical password reuse;
- keep credentials in a managed secrets store and apply a retention policy to exports.

## Additional Observation

### O-01 - Required SMB Signing Coexisted with Guest Write Access

SMB signing was required throughout the assessment. The confirmed path involved a permitted guest write and a separate outbound authentication by the scanner. Keep signing enabled and test share authorization and scanner egress independently.

## Security Impact

Three controls determined how far the incident progressed. Share permissions governed who could submit content. The scanner's network access determined where it could authenticate. Delegation policy determined whose authority the account could exercise.

The assessment confirmed SYSTEM execution on the domain controller. In a production domain, equivalent access could allow changes to identity policy, privileged accounts, and access to directory data. Those changes were outside the proof collected in this lab.

## Detection Opportunities

Useful monitoring controls include:

- correlate guest file creation with scanner activity and outbound SMB connections;
- flag NTLM authentication by a service account to a previously unseen destination;
- review Kerberos service ticket events (4769) for unexpected delegated access to domain controller services;
- alert on changes to delegation settings for accounts assigned to file processing;
- compare the scanner's normal activity with unexpected privileged execution on a domain controller.

The strongest correlation combines the upload time, the scanner identity, and the destination. An isolated file creation event cannot establish that the scanner authenticated elsewhere.

## Remediation Priorities

1. Remove guest access to the share and restrict scanner network access.
2. Remove unnecessary delegation and protocol transition rights.
3. Rotate the scanner credential and review recent authentication activity.
4. Isolate file processing and migrate to a managed service identity.
5. Remove exposed records and monitor changes to share and delegation permissions.

## Retest Plan

1. Verify that guests cannot list, read, or create files on the IT share.
2. Confirm that authorized staff can still submit approved files for scanning.
3. Verify that processing a controlled test document generates no authentication to unapproved destinations.
4. Confirm that the previous scanner password is rejected and scheduled scans still complete.
5. Verify that the scanner cannot act for another user at the domain controller's file service.
6. Confirm that archived credentials and internal dashboard exports are inaccessible to guests.
7. Check that monitoring records denied connections and unexpected delegation changes.

## Lessons Learned

The archived passwords attracted attention first, but the onboarding checklist explained the system's behavior. It connected a guest-writable directory to an automated process running under a domain account.

The most useful review question was what the scanner could do on behalf of someone else. Removing the weak password would address one finding. Removing unnecessary delegation would also limit the consequences of a future compromise of the scanner.
