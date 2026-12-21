---
title: "TryHackMe: Jackpot"
date: 2026-12-21 15:00:00 +0100
categories: [TryHackMe]
tags: [linux, web, atm, xfs, access-control, information-disclosure, business-logic]
description: >-
  Jackpot shows how an ATM simulator exposed engineering controls to an
  unauthenticated client. Four empty cassettes confirmed the impact.
author: lenovolegion7
media_subpath: /images/tryhackme_jackpot
image:
  path: room_image.webp
  alt: "Red and gray ATM dispensing banknotes in the TryHackMe Jackpot artwork"
toc: true
comments: false
---

Jackpot is a web and terminal security challenge built around a simulated ATM. The engineering console described its users as authorized branch technicians. The assessment tested where the terminal actually checked that authorization.

Two observations shaped the investigation. The web server returned a successful response even for unknown paths. The terminal also reported its inventory in enough detail to verify the result independently of the challenge flag.

> Passwords, hashes, target addresses, and TryHackMe flags are redacted.
{: .prompt-warning }

[![TryHackMe Jackpot room card](room_card.webp){: w="299" h="198" .shadow }](https://tryhackme.com/room/jackpot){: .center }

## Executive Summary

The target exposed the following relevant services:

```text
22/tcp     SSH       OpenSSH 9.6p1
8080/tcp   HTTP      Terminal 004 engineering console
9100/tcp   TCP       XFS bridge
```

The validated attack path was:

1. Identify the web console and distinguish the terminal service from its tentative scan label.
2. Compare the console's visible controls with the requests made by its JavaScript.
3. Establish which terminal data was available without an operator session.
4. Verify that the supervisor check did not establish the technician's identity.
5. Confirm that a client could change the fraud monitor's state without independent approval.
6. Reconcile the final note count with the inventory in all four cassettes.

**Result:** The lab started with 280 notes. The final state showed 280 dispensed, zero remaining, and all four cassettes empty. The room released its flag.

## Scope and Safety Context

This assessment was performed only against the authorized TryHackMe Jackpot simulator on December 21, 2026. Testing covered the engineering console, the supplied service utility, and the simulated terminal's XFS interface. SSH was identified but was not tested for access.

The CLI excerpts below document workspace setup and local evidence review. Outputs are shortened where indicated. Session values, activation material, device-control messages, and the proof value are omitted.

The simulator was left in its empty-vault state. The assessment created no account, service, scheduled task, or persistence mechanism on the target. The downloaded utility and private evidence stayed in the assessment workspace.

## Initial Enumeration

The assessment kept web responses, scan results, and supporting evidence in a room-specific directory.

```console
$ mkdir -p ~/thm/jackpot/{notes,evidence,scans,screenshots,loot,reports}
$ cd ~/thm/jackpot
```

The full TCP scan accounted for all 65,535 ports. Three were open and 65,532 were closed. The initial service label for TCP/9100 was tentative. The application response later identified an XFS bridge, the component connecting the engineering interface to the simulated cash dispenser.

| Port | Initial observation | Evidence used for identification |
|---|---|---|
| 22 | SSH | OpenSSH banner with Ubuntu package information |
| 8080 | HTTP | Engineering console title and Python server header |
| 9100 | Possible printer service | Structured terminal response identifying the XFS interface |

The scanner's port label alone would have led the investigation toward a printer. The service's own description matched the terminal shown on the web page.

## Engineering Console and HTTP Responses

The first local check reviewed the saved HTTP headers. Selected lines are shown below.

```console
$ head -12 scans/headers-8080.txt
HTTP/1.0 200 OK
Server: BaseHTTP/0.6 Python/3.12.3
Content-Type: text/html
```

The page contained 8,906 bytes. Reading the start of the saved document helped separate its title and presentation rules from the status panels.

```console
$ head -60 scans/index.html
```

The assessment then extracted visible text from the saved console response.

```console
$ sed 's/<[^>]*>/\n/g' scans/console.html | tr -s ' \n' ' \n' | grep -v '^ *$' | head -70
```

The first pass included styling text. Starting after the closing style tag made the panel labels easier to compare.

```console
$ sed -n '/<\/style>/,$p' scans/console.html | sed 's/<[^>]*>/\n/g' | tr -s ' \n' ' \n' | grep -v '^ *$' | head -80
```

The console grouped the evidence into four areas:

| Area | Information displayed |
|---|---|
| Terminal status | Supervisor state, fraud monitor, and terminal screen |
| Cash dispenser | Cassette identifier, denomination, level, and note count |
| Session totals | Notes dispensed and notes remaining |
| Engineering tools | A technician utility and instructions for its use |

The counters were particularly useful. A screen message could describe a state change, while the individual cassette counts could show whether the inventory agreed.

## Static Links and Live Status

A search for ordinary HTML links returned one download reference.

```console
$ grep -oE '(href|src|action)="[^"]+"' scans/console.html | sort -u
href="/jackpot"
```

That link explained the technician download. It did not explain how the counters changed while the page remained open. The next check looked for standard form controls in the saved document.

```console
$ grep -oE '<(form|input|button|select|option|textarea)[^>]*>' scans/console.html | head -30
```

The assessment then reviewed the inline script separately.

```console
$ sed -n '/<script/,/<\/script>/p' scans/console.html | head -80
```

A narrower search isolated the browser's status request.

```console
$ grep -oE 'fetch\("[^"]+"' scans/console.html | sort -u
fetch("/status"
```

The browser obtained the live state from a JSON response. The assessment could read terminal details without signing in. The distinction between the HTML document and the JSON response also explained why the initial list of successful HTTP requests was misleading.

## Distinguishing Real Responses from the Default Page

The first review of the saved discovery data displayed the HTTP status, response length, and URL together.

```console
$ jq -r '.results[]? | "\(.status) \(.length) \(.url)"' scans/ffuf-8080.json | sort -k3 | head -30
```

Unknown paths returned the same 8,906-byte console page with HTTP 200. Counting every successful response as a separate resource would have overstated the number of pages.

The second pass excluded that known response size. The host is redacted below.

```console
$ jq -r '.results[] | select(.length != 8906) | "\(.status) \(.length) \(.url)"' scans/ffuf-8080.json | sort -k3
200 399 http://TARGET/status
200 399 http://TARGET/statusicon
200 399 http://TARGET/status/ready
```

The three responses differed from the default HTML page. Equal lengths alone could not establish that the three URLs represented separate functions. The inline script independently identified the status resource the console actually used.

## Engineering Utility and Supervisor Authorization

The assessment recorded the downloaded file's format, integrity digest, and filesystem metadata before interpreting the utility's role. The file description is abridged.

```console
$ file jackpot.bin
jackpot.bin: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked,
  [interpreter and build identifier omitted]
  for GNU/Linux 3.2.0, stripped
```

The next two commands recorded which copy of the file was examined. The digest and local filesystem details are omitted.

```console
$ sha256sum jackpot.bin
$ ls -la jackpot.bin
```

The report recorded a file size of 14,472 bytes. The metadata identifies the artifact. The authorization finding comes from a separate observation about its use.

The console provided the session information and the client-side utility needed for the supervisor check. The assessment confirmed that the terminal accepted the resulting approval without verifying a technician's identity. A fresh session value could distinguish sessions while still leaving the operator unidentified.

## XFS Bridge and Fraud Monitoring

The terminal bridge exposed more authority than the web page suggested. It returned operational information and accepted changes to protected terminal state. The assessment distinguished three questions:

| Question | Evidence | Conclusion |
|---|---|---|
| Could the client read terminal state? | Inventory and session data were returned before login. | Operational data was exposed. |
| Could the client change a privileged setting? | The supervisor state changed without an authenticated technician. | The supervisor check failed to establish identity. |
| Could an independent safeguard prevent misuse? | The same client could disable fraud monitoring. | The monitor lacked independent control. |

Some early test requests were rejected. Those responses showed that the simulator enforced rules about its current state. They did not show that the service had checked who was making the request.

## Inventory Reconciliation and Final Proof

The final validation compared the terminal's screen, the aggregate counters, and the individual cassette readings. The following table summarizes the recorded evidence.

| Measurement | Initial reading | Final reading |
|---|---:|---:|
| Notes remaining | 280 | 0 |
| Notes dispensed in the session | 0 | 280 |
| Fraud monitor | On | Off |
| Terminal screen | INSERT CARD | VAULT EMPTY |

The final cassette counts were all zero. The inventory difference was 280 notes, exactly matching the session total. The flag release confirmed that the room's completion condition had also been met.

The count measures banknotes. It does not establish a monetary loss at a real bank. All changes occurred in the simulator.

## Findings

### F-01 - Unauthenticated Access to Cash Dispenser Controls

- **Severity:** Critical (CVSS 3.1 score 9.1)
- **Affected component:** Engineering console and XFS bridge
- **Impact:** A network client could exhaust the simulated terminal's inventory.

The terminal accepted sensitive operations without an authenticated operator or an approved customer transaction. The final inventory provided direct evidence of the effect.

**Remediation:**

- restrict engineering access to managed maintenance systems;
- authenticate the operator and device at the service boundary;
- require transaction-specific authorization independently of the console.

### F-02 - Supervisor Approval Does Not Verify Operator Identity

- **Severity:** High (CVSS 3.1 score 7.5)
- **Affected component:** Supervisor activation workflow
- **Impact:** An unauthenticated client could obtain a privileged terminal state.

The session information and the distributed utility were sufficient to satisfy the terminal's check. The system had no independent evidence that an authorized technician approved the change.

**Remediation:**

- require a named technician to authenticate through a trusted approval service;
- bind approval to one terminal, one requested operation, and a short validity period;
- reject reused approvals and record the approving identity.

### F-03 - Fraud Monitoring Can Be Disabled by the Requesting Client

- **Severity:** High (CVSS 3.1 score 7.5)
- **Affected component:** Fraud monitor control
- **Impact:** The client requesting a protected operation could also suppress its safeguard.

The report recorded the monitor changing from enabled to disabled. The same interface controlled both the terminal operation and its oversight.

**Remediation:**

- place monitor administration under a separately authorized role;
- prevent sensitive operations when monitoring is unavailable;
- forward state changes and denied requests to an independent audit system.

### F-04 - Anonymous Access to Terminal and Inventory Data

- **Severity:** Medium (CVSS 3.1 score 5.3)
- **Affected component:** Console status response and bridge metadata
- **Impact:** Unauthenticated callers could read session details, cassette inventory, and supported functions.

An anonymous health check disclosed detailed internal state. Maintenance personnel may need that information, but a public availability check does not.

**Remediation:**

- return only a minimal availability signal to unauthenticated callers;
- require role-based access for session and inventory information;
- limit service metadata and return appropriate errors for unknown resources.

## Additional Observation

### O-01 - HTTP 200 for Unknown Paths

The console returned its normal page for unknown paths. This behavior complicated the interpretation of scan results and could conceal broken links in monitoring reports. The assessment assigned no separate severity to this observation.

## Security Impact

The most significant consequence was the combination of transaction authority and control over monitoring. The client could change the terminal's behavior, suppress its safeguard, and observe the resulting inventory.

The empty terminal could no longer serve a legitimate withdrawal. The evidence establishes loss of availability and unauthorized changes to simulated inventory. It does not establish an operating-system compromise or access to another terminal.

## Detection Opportunities

Useful monitoring controls include:

- correlate each inventory reduction with a separately approved transaction;
- alert when supervisor mode begins without a matching technician session;
- send fraud monitor changes to a system outside the terminal's control;
- investigate detailed inventory requests from clients outside the maintenance network;
- reconcile cassette counts, session totals, and the transaction journal after maintenance.

In this case, the inventory counters agreed with one another. A reconciliation limited to those counters would have missed the absence of an authorized transaction.

## Remediation Priorities

1. Restrict access to both engineering services and restore independent monitoring.
2. Require operator authentication and transaction approval at the terminal service.
3. Replace the supervisor workflow with short-lived, attributable approval.
4. Separate fraud monitor administration from terminal operations.
5. Minimize anonymous status data and verify central audit coverage.

## Retest Plan

1. Confirm that unauthenticated clients cannot change terminal state and that denied requests leave inventory unchanged.
2. Verify that a technician can perform only the maintenance tasks assigned to that role.
3. Check that expired, reused, and wrong-terminal approvals are rejected.
4. Confirm that the operating client cannot disable monitoring and that denied attempts generate an independent alert.
5. Verify that anonymous health responses exclude session and cassette data.
6. Confirm that unknown web paths return a meaningful error.
7. Run an authorized simulated transaction and reconcile its approval, audit entry, and inventory change.

## Lessons Learned

The web review and the terminal review exposed the same interpretation problem. A successful HTTP response could be a copy of the default page. A rejected terminal request could reflect a device rule without establishing that the caller had been authenticated.

The most useful final check was to compare two records that answer different questions. The cassette totals showed what happened to the notes. An independent approval record would have shown who authorized it.
