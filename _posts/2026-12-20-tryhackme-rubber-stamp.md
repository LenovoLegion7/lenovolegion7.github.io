---
title: "TryHackMe: Rubber Stamp"
date: 2026-12-20 12:00:00 +0100
categories: [TryHackMe]
tags: [windows, active-directory, iis, asp-net, viewstate, ad-cs, esc1, privilege-escalation]
description: >-
  A legacy approval page exposed the keys used to validate ASP.NET ViewState.
  An AD CS certificate template then let the IIS service account impersonate a domain administrator.
author: lenovolegion7
media_subpath: /images/tryhackme_rubber_stamp
image:
  path: room_image.webp
  alt: "A silver key breaking through a code window in the Rubber Stamp room artwork"
toc: true
comments: false
---

The most useful link on Rubber Stamp was in the footer. **Approval status** opened an older ASP.NET Web Forms page that the team had kept alongside its MVC application. That page returned an HTTP 500 error during the test, even though code had already run on the server.

> This write-up covers an authorised TryHackMe lab. Target addresses, keys, credentials, payloads and both flags are omitted.
{: .prompt-warning }

[![TryHackMe Rubber Stamp room card](room_card.webp){: w="291" h="195" .shadow }](https://tryhackme.com/room/rubberstamp){: .center }

## Executive Summary

Rubber Stamp is a **Hard** Windows room with a 60-minute estimate. I confirmed two separate failures in how the application and the domain established identity.

The application accepted modified page state because its own error handler disclosed the keys it used to verify that state. The domain then accepted an administrator identity on a certificate requested by a much less privileged account. Together, these failures took the assessment from an anonymous web session to **Domain Admin** access.

## Scope and Safety Context

The assessment covered the assigned lab host, its approval application and the associated Active Directory domain on 20 December 2026. Both room objectives were completed. Testing excluded persistence, denial of service and systems outside the assigned environment.

## Initial Enumeration

The web server also provided directory and certificate services. The original scan transcript was unavailable, so the table summarises the services documented during testing.

| Service | Evidence | Relevance |
|---|---|---|
| HTTP | IIS 10.0, ASP.NET MVC 5.2 and Web Forms | Two application frameworks shared one site |
| DNS, Kerberos and LDAP | Domain services on the same host | Identified the host as a domain controller |
| SMB | Signing required, limited anonymous access | No usable credentials recovered |
| WinRM and RDP | Remote management interfaces reachable | An administrative session later confirmed the final identity |

Changing the request ID returned identical records. Invalid numeric input produced a parsing exception. Neither observation established SQL injection or access to another user's records. The exception handling proved more useful than the parameter itself.

## IIS Short Names and a Backup File

IIS exposed abbreviated file names through Windows 8.3 aliases. One alias suggested a backup in the web root. The server returned the complete file with HTTP 200.

The distinction mattered for remediation. Hiding the alias would make the backup harder to discover, but anyone who already knew its name could still download it. The deployment needed to exclude backup files altogether.

## ASP.NET ViewState and the User Objective

The backup contained application startup code. Its error handler had a diagnostic branch for legacy requests that returned exception details and the ASP.NET `machineKey` values to the browser.

Web Forms stores part of a page's state in the browser. The server checks a message authentication code before trusting that state. With the validation key exposed, the server could accept state created outside the application.

The lab confirmed code execution under the IIS application pool account. Two observations initially made the result easy to misread.

| Observation | What the evidence showed |
|---|---|
| HTTP 500 with an `InvalidCastException` | Processing failed after the code had already run. |
| HTTP 404 for an expected output file | The application account lacked write access to the web root. |

The interactive session established which account had executed the code and confirmed the user objective.

```console
PS> whoami
rubberstamp\svc-iisweb
```

## AD CS and the Administrator Objective

The service account was still a low-privilege domain identity. The next question was whether the certificate authority would issue a certificate for an identity other than the requester.

The **PrivClientAuth** template combined three settings associated with ESC1.

- Ordinary domain users could enrol.
- The requester could supply the subject identity.
- The resulting certificate supported client authentication.

The lab CA issued a certificate for the administrator identity. Authentication succeeded, and the resulting Windows session confirmed membership in Domain Admins. This established the impact independently of the certificate issuance record.

```console
PS> whoami
rubberstamp\administrator
```

Both the user and administrator flags were verified in the lab. Their values remain private.

## Findings

The ratings below follow the assessment's CVSS v3.1 scoring. The overall risk was **Critical**.

| ID | Finding | Severity | Score | Evidence |
|---|---|---|---:|---|
| F-01 | Exposed ASP.NET keys allowed unauthenticated ViewState code execution | Critical | 9.8 | Confirmed |
| F-02 | AD CS template allowed administrator impersonation | High | 8.8 | Confirmed |
| F-03 | IIS disclosed short names for source and backup files | Medium | 5.3 | Confirmed |
| F-04 | Domain controller hosted the legacy site and exposed management services | Medium | 5.3 | Observed |

## Security Impact

The application pool could not write to its own web root, yet its domain identity could request a certificate that the domain accepted for an administrator. File permissions limited one action while certificate enrolment policy determined the wider impact.

The same host ran IIS, the domain controller and the enterprise CA. Moving the site would reduce exposure of the domain controller. The template would still need correction wherever the application ran.

## Detection Opportunities

| Data source | What to look for |
|---|---|
| IIS access logs | Requests for backup extensions returning HTTP 200 near bursts of short-name probes |
| Application and endpoint logs | Web Forms exceptions close in time to unexpected child processes of the IIS worker |
| CA audit logs | Certificate requests and issuances, events 4886 and 4887, where the requester and issued identity differ |
| Domain authentication logs | Certificate-based logons for privileged accounts soon after unexpected enrolment |

A single HTTP 500 is weak evidence. Correlating the timestamp with worker-process activity helps distinguish a routine application error from execution followed by an exception.

## Remediation Priorities

1. **Contain the web exposure.** Remove public backups and the diagnostic branch. Rotate the disclosed keys across all affected application instances and keep ViewState integrity checks enabled.
2. **Close the certificate issue.** Suspend the affected template, restrict enrolment and derive identities from the directory. Review issued certificates and revoke any unauthorised ones.
3. **Separate server roles.** Move IIS off the domain controller, isolate the CA and restrict remote management to approved administrative networks.
4. **Prevent recurrence.** Check release packages for source files and backups. Test compatibility before changing short-name support on existing volumes.

## Retest Plan

| Control | Expected result |
|---|---|
| Deployment and error handling | Backup files are inaccessible, and invalid legacy requests reveal no keys or stack traces. |
| Key rotation | Previously signed test state is rejected while new, legitimate submissions still work. |
| Certificate enrolment | An ordinary test user cannot obtain a client certificate for another identity. Legitimate enrolment still works. |
| Revocation | The previously issued test certificate no longer authenticates. |
| Role separation | The domain controller no longer serves the application, and management access is restricted. |

## Assessment Limitations

The interactive session was closed. Two temporary test binaries remained on the disposable host, and the lab certificate was still issued when the instance was released. No persistence was established. Certificate revocation and the other retest items remain recommendations.

## Lessons Learned

Two records gave the clearest answers in this room. The Windows session established what happened before the web request failed. The certificate record showed who requested the credential, and the subsequent logon showed whose privileges it carried. Checking both sides of each event changed how I interpreted the result.
