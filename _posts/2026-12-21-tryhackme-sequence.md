---
title: "TryHackMe: Sequence"
date: 2026-12-21 12:00:00 +0100
categories: [TryHackMe]
tags: [linux, web, php, xss, csrf, file-upload, docker, privilege-escalation]
description: >-
  Sequence follows a public shop review through two privileged browser sessions,
  a finance upload, and a Docker configuration that exposed the host.
author: lenovolegion7
media_subpath: /images/tryhackme_sequence
image:
  path: room_image.webp
  alt: "A chain wrapped around the red, white and green binary cube from TryHackMe Sequence"
toc: true
comments: false
---

Sequence is a Linux web application challenge set in a PHP storefront called Review Shop. A customer could leave feedback without signing in. When staff opened that feedback, the browser treated part of the message as executable content. The same stored message affected two different staff roles.

> Passwords, hashes, target addresses, and TryHackMe flags are redacted.
{: .prompt-warning }

[![TryHackMe Sequence room card](room_card.webp){: w="297" h="192" .shadow }](https://tryhackme.com/room/sequence){: .center }

## Executive Summary

The target exposed the following relevant services:

```text
22/tcp   SSH    OpenSSH 8.2p1
80/tcp   HTTP   Apache 2.4.41 (Ubuntu), PHP
```

The validated attack path was:

1. Identify the public feedback form and the pages that required a staff session.
2. Confirm that stored feedback executed in the moderator's browser.
3. Verify that an administrator viewing the same content was also affected.
4. Establish that the finance panel accepted an upload the dashboard could execute.
5. Identify the process as root inside the application container.
6. Confirm access to a protected host file through the exposed Docker service.

**Result:** All three room objectives were verified. The moderator and administrator dashboards supplied the first two proofs. The third came from the host filesystem.

## Scope and Safety Context

This assessment was performed only against the authorized TryHackMe Sequence laboratory on December 21, 2026. The report covers two lab instances. Service observations below refer to the instance on which the final proof was obtained. SSH was outside the tested path.

The terminal excerpts come from the assessment log. Commands that read saved files were run in the local assessment workspace. Some excerpts show only the relevant lines. Where the report records a result without the original output, the result is described in prose.

Test feedback, chat messages, and an uploaded test file remained on the disposable instance. The temporary helper container removed itself. The assessment did not verify that every application change had been reversed.

## Initial Enumeration

The complete TCP scan identified only SSH and HTTP. The HTTP service presented Review Shop and issued a `PHPSESSID` cookie without the `HttpOnly` attribute. That cookie setting became significant when the feedback page was tested.

The first two commands reviewed the saved home page in sections:

```console
$ head -50 scans/index.html
$ sed -n '50,200p' scans/index.html
```

The page linked to the login and contact forms. The navigation also referenced a dashboard. A narrower search made it easier to distinguish links from form submissions:

```console
$ grep -nE 'href=|action=|method=|name=' scans/index.html
```

The home page showed what a visitor could see. The HTTP responses established which pages a visitor could actually open.

## Review Shop and Publicly Accessible Files

The saved content discovery results included response status, byte count, and URL. The following command sorted those records by URL. The host has been replaced with `TARGET`.

```console
$ jq -r '.results[] | "\(.status) \(.length) \(.url)"' scans/ffuf.json | sort -k3
200 2246 http://TARGET/contact.php
200 0 http://TARGET/db.php
200 1400 http://TARGET/header.php
200 1694 http://TARGET/index.php
```

The empty response from `db.php` did not establish a database disclosure. The directory listings were more consequential. One exposed a saved internal email describing the finance panel. The message contained a static password. Its contents are omitted.

| Resource | Anonymous response | Interpretation |
|---|---|---|
| Contact page | HTTP 200 | Public feedback was accepted. |
| Dashboard, chat, and settings | HTTP 302 to login | Direct anonymous requests reached the login redirect. |
| Database include | HTTP 200, zero bytes | No configuration data appeared in the response. |
| Mail archive | HTTP 200, 701 bytes | A visitor could read an internal message. |
| phpMyAdmin | Login interface reachable | No authenticated database access was established. |

The email explained why the finance application was worth reviewing later. The next question was how staff handled information submitted by a customer.

## Authentication and Input Validation

The login form returned the same message for the tested known and unknown account names:

```text
HTTP 200
Response length: 2002 bytes
Invalid credentials.
```

The assessment also recorded the response times of the login and contact forms.

| Test | Observed result |
|---|---|
| Login inputs | 0.0095–0.0157 seconds |
| Contact form inputs | 0.017–0.019 seconds |
| Array-valued login parameters | No PHP warning in the response |

The tests produced no timing evidence of SQL injection and no useful difference between the tested account names. They did not establish how stored messages would be handled when opened by a different user.

## Stored XSS and Moderator Access

The first feedback tests produced no request in the local listener log. A packet capture on the VPN interface told a different story. The same inbound TCP connection attempt appeared repeatedly, with no completed handshake.

The local firewall check was decisive:

```console
$ sudo ufw status
Status: active
```

An active firewall alone would not explain the missing requests. The recorded inbound policy, the absence of a matching allow rule, and the repeated SYN packets together explained why the browser's request had not reached the listener.

Once the local connectivity issue was resolved, the test confirmed stored cross-site scripting in the staff review page. The session cookie was accessible to page scripts. The moderator dashboard returned HTTP 200 with a 3,790-byte response and the first proof.

The saved moderator dashboard provided a short inventory of the available staff pages:

```console
$ grep -oE 'admin_view\.php|settings\.php|chat\.php' /tmp/moddash.html | sort -u
admin_view.php
chat.php
settings.php
```

The staff review page explained where public feedback was displayed. The chat page explained how another staff member could encounter that same stored content.

## Moderator Chat and Administrator Access

The assessment compared form field names across the saved settings and chat pages. Looking only at names kept submitted values out of the comparison.

```console
$ grep -ohE 'name="[a-zA-Z_]+"' evidence/mod-settings.html evidence/mod-chat.html | sort | uniq -c
```

The chat form accepted a message. An automated administrator opened links received through that channel. When the administrator viewed the affected review page, the same stored content executed in a second browser session.

The two dashboards supplied independent evidence of the roles involved:

| Session | Dashboard response | Evidence |
|---|---|---|
| Moderator | HTTP 200, 3,790 bytes | Moderator navigation and first proof |
| Administrator | HTTP 200, 3,289 bytes | Administrator controls and second proof |

Response length helped distinguish the saved pages. The role-specific controls and proofs established the identities. A difference in length alone would have been inconclusive.

## CSRF Validation and the Role Change

A separate test examined whether the application protected changes to account settings and privileges. The anti-CSRF value was predictable from account information. A password update returned a success message, but the subsequent login did not reflect the requested change.

The role-change request was also delivered to the administrator bot. The report did not independently verify a persistent promotion. The already confirmed administrator session provided access to the finance panel.

This distinction matters when reviewing F-02. The assessment established weak request protection. The successful administrator session was independently explained by stored XSS.

## Finance Panel and File Upload

The administrator dashboard contained a feature selector. The saved HTML was inspected for forms, fields, and options:

```console
$ grep -oE '<form[^>]*>|<input[^>]*>|<option[^>]*>[^<]*' evidence/adm-dashboard.html | head -30
```

The finance view returned 9,011 bytes. It displayed a password overlay, but the browser had already received the upload form. The first inspection included the surrounding form and selection controls:

```console
$ grep -oE '<form[^>]*>|<input[^>]*>|<select[^>]*>' evidence/adm-finance.html | head -25
```

A second inspection isolated the input element:

```console
$ grep -oE '<input[^>]*>' evidence/adm-finance.html
<input type="file" name="investor_file" required style="margin-bottom: 10px;">
```

The markup established that a file field existed behind the overlay. The server's handling of an uploaded test file established the more serious finding. It accepted executable content, and the dashboard could load that content as application code.

The client-side password check and the server-side upload failure are separate findings. Repairing the overlay alone would leave the upload and file-selection controls exposed.

## Container Identity and Host Access

The assessment recorded two identity checks. The commands below show the underlying commands with the transport wrapper omitted.

```console
$ id
uid=0(root) gid=0(root) groups=0(root)
```

The process ran as root. The next check identified its execution environment:

```console
$ hostname
[container ID redacted]
```

The hostname matched the container identifier recorded in its local host configuration. At this point the evidence supported root access inside the application container. Host access still required separate proof.

The report recorded the following socket permissions:

```text
srw-rw---- 1 root 121 0 Dec 21 13:42 /run/docker.sock
```

The mounted socket gave the application process access to the Docker daemon. The assessment then verified access to a protected file on the host. That separate read supplied the third proof and established the impact beyond the application container.

## Findings

### F-01 - Stored Cross-Site Scripting Exposes Staff Sessions

- **Severity:** High (CVSS 3.1 score 8.9)
- **Affected component:** Public feedback form and staff review page
- **Impact:** Moderator and administrator sessions were compromised.

The application stored customer input and rendered it as active content for staff. The missing `HttpOnly` attribute exposed the session identifier to page scripts.

**Remediation:**

- encode feedback for its output context and sanitize any intentionally supported markup;
- set appropriate `HttpOnly`, `Secure`, and `SameSite` cookie attributes and enforce HTTPS;
- invalidate exposed sessions and review stored submissions for active content.

### F-02 - Predictable CSRF Protection on Privileged Actions

- **Severity:** High (CVSS 3.1 score 8.1)
- **Affected component:** Account settings, role management, and automated administrator browsing
- **Impact:** Privileged actions lacked a reliable check of user intent.

The report confirmed predictable protection values and an automated browser that followed submitted links. Persistent role elevation through this route remained unverified.

**Remediation:**

- generate unpredictable, session-bound CSRF tokens and validate them on the server;
- reject state changes over GET and require fresh authorization for role changes;
- isolate automated link review from privileged administrator sessions.

### F-03 - Unrestricted File Upload and Unsafe Dashboard File Selection

- **Severity:** Critical (CVSS 3.1 score 9.2)
- **Affected component:** Finance upload handler and dashboard
- **Impact:** Uploaded content executed as root inside the application container.

The upload handler accepted executable content. The dashboard then allowed an uploaded file to be treated as application code.

**Remediation:**

- map dashboard options to a fixed list of approved application views;
- validate uploads server-side and store them outside executable application directories;
- run the application under a dedicated unprivileged account.

### F-04 - Docker Socket Exposure Allows Host Access

- **Severity:** High (CVSS 3.1 score 7.6)
- **Affected component:** Application container and Docker daemon
- **Impact:** A compromised application process could access protected host data.

The daemon socket was available inside the application container. Host-file access was verified separately from the container identity check.

**Remediation:**

- remove the daemon socket from the web application container;
- review deployment manifests for equivalent management interfaces and privileged mounts;
- restrict daemon access and monitor unexpected container creation.

### F-05 - Public Mail Archive and Exposed Administrative Interfaces

- **Severity:** Medium (CVSS 3.1 score 5.3)
- **Affected component:** Web document root, directory listings, and phpMyAdmin
- **Impact:** Anonymous visitors could read internal information and a finance credential.

The mail archive disclosed a password. The phpMyAdmin login interface was reachable, but the assessment did not establish database access.

**Remediation:**

- remove internal mail and backup artifacts from deployed web content;
- disable unnecessary directory listings and restrict administrative interfaces;
- rotate exposed credentials and check release packages for sensitive records.

### F-06 - Finance Access Check Enforced in the Browser

- **Severity:** Medium (CVSS 3.1 score 4.3)
- **Affected component:** Finance panel password overlay
- **Impact:** A static client-side check provided no independent server authorization.

The browser received the protected interface and the logic used to evaluate the password. The same credential appeared in the exposed email.

**Remediation:**

- authorize every finance operation on the server before returning sensitive content;
- replace the shared password with role-based access tied to the signed-in user;
- remove embedded credentials from scripts and invalidate the disclosed value.

## Additional Observation

### O-01 - A Missing Callback Was a Local Connectivity Issue

The listener had no request to display because the TCP handshake had not completed. The packet capture and local firewall state explained the discrepancy. This was a limitation of the test setup and carries no target risk score.

## Security Impact

A public customer submission reached two privileged browsers. The administrator session then exposed a file-processing flaw in the finance application. Finally, the container's access to the Docker daemon extended the impact to the host.

The assessment verified access to both staff dashboards and a protected host file. It did not establish a permanent administrator role change, a database compromise, or access to other hosts.

## Detection Opportunities

Useful monitoring controls include:

- correlate unusual feedback submissions with subsequent staff review activity;
- investigate staff sessions used from unexpected clients soon after a review;
- compare account-change responses with audited changes to stored account state;
- correlate finance uploads with unexpected dashboard file access and new child processes;
- alert on Docker daemon activity originating from web workloads and unexpected host mounts.

## Remediation Priorities

1. Isolate the affected application and remove its access to the Docker daemon.
2. Disable unsafe file inclusion and executable uploads.
3. Invalidate affected sessions, remove stored active content, and rotate exposed credentials.
4. Correct output encoding and enforce server-side finance authorization.
5. Replace predictable CSRF protection and isolate automated browsing.
6. Remove public archives and restrict access to administrative services.

## Retest Plan

1. Submit harmless formatting markers and verify that both staff views display them as text.
2. Confirm cookie protections and verify that previously exposed sessions are rejected.
3. Check that requests with missing, stale, or cross-session tokens leave account state unchanged.
4. Verify that a legitimate role change is authorized, persisted, and recorded in the audit log.
5. Confirm that unauthorized finance requests fail even when browser scripts are disabled.
6. Verify that approved documents remain downloadable while executable uploads and unknown dashboard views are rejected.
7. Confirm that the application runs without root privileges or Docker daemon access.
8. Check that internal archives and directory listings are unavailable to anonymous visitors.

## Lessons Learned

Three observations changed how the evidence was interpreted. A quiet listener concealed an incomplete TCP handshake. A success message failed to establish a lasting account change. A root identity described a process inside a container.

Each question needed a second observation from the right place. The packet capture explained the listener, a fresh login tested the account change, and a protected host file established the final scope of access.
