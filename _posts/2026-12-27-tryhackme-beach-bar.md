---
title: "TryHackMe: Beach Bar"
date: 2026-12-27 12:00:00 +0100
categories: [TryHackMe]
tags: [linux, python, flask, gunicorn, yaml, deserialization, credential-reuse, systemd]
description: >-
  A playlist import returned a Linux user ID. The Beach Bar assessment
  traces that response to a Flask worker and shows how a jukebox service
  exposed a credential that also worked for root.
author: lenovolegion7
media_subpath: /images/tryhackme_beach_bar
image:
  path: room_image.webp
  alt: "Pink Beach Bar ghost wearing sunglasses and holding a phone"
toc: true
comments: false
---

Beach Bar is a Linux challenge built around a DJ dashboard. The most useful feature on the dashboard was the playlist export. It gave me a valid file to import unchanged, so I could see exactly what a successful response looked like.

The application displayed the data it had just parsed. During a later test, the same spot on the page showed a Linux user ID where I expected a playlist name.

> Passwords, hashes, target addresses, and TryHackMe flags are redacted.
{: .prompt-warning }

[![TryHackMe Beach Bar room card](room_card.webp){: w="299" h="199" .shadow }](https://tryhackme.com/room/hh-beachbar-d849f7f7){: .center }

## Executive Summary

The target exposed the following relevant services:

```text
22/tcp open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.18 (Ubuntu Linux; protocol 2.0)
80/tcp open  http    Gunicorn
```

The validated attack path was:

1. A staff note in the public login page disclosed a working demo account.
2. The DJ dashboard accepted YAML playlists and passed them to an unsafe loader.
3. The import response confirmed command execution as `bartender`.
4. A separate jukebox service exposed a credential in its process arguments.
5. The same credential worked for the local root account.

**Result:** Both user and root proofs were verified. Source review also identified a hard-coded Flask signing key. The demonstrated path did not depend on that key.

## Scope and Safety Context

I tested the authorized [TryHackMe Beach Bar](https://tryhackme.com/room/hh-beachbar-d849f7f7) instance on 27 December 2026. SSH testing stopped at service identification. I made no persistent account or service changes. A temporary probe file and the test shell were left for the disposable instance to discard at expiry.

The excerpts below come from the assessment transcript. I normalized spacing and shortened long outputs and error messages, omitted exploit payloads and removed the transport wrappers around local commands. Where the notes preserve only a summary, I describe the result in prose.

## Initial Enumeration

Both TCP scans agreed on ports 22 and 80. The web root returned a redirect, which pointed me to the page a visitor could see before signing in.

```http
HTTP/1.1 302 FOUND
Server: gunicorn
Location: /login
```

I saved the login headers and HTML separately. The response identified the web server, while the HTML contained the clue that mattered for access.

```console
$ curl -s -D scans/login-headers.txt http://$TARGET/login -o scans/login.html
```

```http
HTTP/1.1 200 OK
Server: gunicorn
Content-Type: text/html; charset=utf-8
Content-Length: 3522
```

## Login Page and DJ Dashboard

Much of the saved page was inline CSS. I skipped that section to review the form and the surrounding comments.

```console
$ awk '/<\/style>/{f=1} f' scans/login.html
<form method="post">
<input type="text" id="username" name="username" autocomplete="off" autofocus>
```

A staff comment associated with ticket `BAR-7` included the demo login. An invalid login had returned the sign-in form with an error. The demo account produced a different redirect.

```http
HTTP/1.1 302 FOUND
Location: /dashboard
```

The destination mattered here. Earlier, a redirect had sent me to the login screen. This one led to an authenticated dashboard showing 42 tracks in the queue and **Sunset Session** as the active set.

## Playlist Export and Import

The dashboard exported a 242-byte file called `playlist.yml`. Its first lines gave me a reference for the structure the importer expected.

```yaml
playlist:
  name: Sunset Session
  vibe: golden hour
```

The import form accepted pasted text and a file upload. The file picker advertised two extensions.

```html
<input type="file" id="playlist_file" name="playlist_file" accept=".yml,.yaml">
```

I imported the unchanged export first. The page printed the parsed playlist, including the name and vibe. A second test requested a three-second delay during parsing. These are the timings recorded by the test harness.

```text
baseline_ms=31
HTTP/1.1 200 OK

probe_ms=3022
HTTP/1.1 200 OK
```

The difference was 2,991 ms. Both requests succeeded from the browser's perspective. Two measurements alone could still reflect server load, so I looked for direct evidence of which process handled the import.

## Execution Context

The next response contained the output of `id`. Extracted from the page, the command and its result read as follows.

```console
$ id
uid=1001(bartender) gid=1001(bartender) groups=1001(bartender)
```

The original response preserved the output as a Python byte string. That placed the result inside the application's playlist confirmation.

```text
Loaded playlist b'uid=1001(bartender) gid=1001(bartender) groups=1001(bartender)\n' Queued for tonight's set.
```

I checked the host and kernel from the same account.

```console
$ hostname
tryhackme-2404
$ uname -a
Linux tryhackme-2404 7.0.0-1009-aws #9~24.04.1-Ubuntu SMP PREEMPT Mon Jul 13 22:43:41 UTC 2026 x86_64
```

The account had one group and could read its own user proof. I verified that proof before investigating the separate root access question.

## Application Source and Service Configuration

I checked the application directory to locate the web code and its dependencies.

```bash
ls -laR /opt/beach-bar/webapp | head -80
```

The directory contained `app.py`, `requirements.txt` and the login, dashboard and import templates. The environment included Flask 3.0.3, Gunicorn 22.0.0 and PyYAML 6.0.2.

The import handler used `yaml.load` with `yaml.Loader`. That choice allowed the parser to construct Python objects. The handler then displayed the result, explaining why command output appeared in the confirmation. I also found a literal session signing key in the application source.

I compared the service definition with the identity returned by the importer.

```console
$ cat /etc/systemd/system/beachbar.service
[Unit]
Description=Beach Bar jukebox web app
After=network.target jukeboxd.service
Wants=jukeboxd.service

[Service]
WorkingDirectory=/opt/beach-bar/webapp
ExecStart=/opt/beach-bar/venv/bin/gunicorn -w 2 -b [REDACTED]:80 --user bartender --group bartender app:app
Restart=always
RestartSec=5
```

Gunicorn had a root-owned master and two workers running as `bartender`. The worker setting explained UID 1001. The `Wants` entry also gave me a concrete link between the web application and a second service.

## Identifying the UDP Listener

The first socket listing showed an unexpected UDP port alongside the web listener.

```console
$ ss -ltnup 2>/dev/null | grep -E '47737|:80|python'
udp   UNCONN 0  0     *:47737          *:*
tcp   LISTEN 0  2048  [REDACTED]:80    [REDACTED]:*
```

I initially associated the UDP socket with the jukebox. The listing above had no process attribution. The extended socket information resolved that uncertainty.

```console
$ ss -lunpe | head -20
UNCONN 0 0 *:47737 *:* ino:8890 sk:4 cgroup:/system.slice/badr.service v6only:0
```

The control group identified `badr.service`. I dropped the UDP lead and returned to the jukebox service itself.

## Jukebox Service and Root Verification

Reading the jukebox unit as the web worker failed.

```console
$ cat /etc/systemd/system/jukeboxd.service 2>&1
Permission denied
```

The unit file was mode `0640` and owned by root. The process started by that unit still exposed a stream credential through its runtime arguments. Reviewing the daemon source showed that the program simply cycled through a list of songs. It had no need for a privileged account.

A local authentication check confirmed that the exposed value was also the root password. I verified the identity again in the new session.

```console
# id
uid=0(root) gid=0(root) groups=0(root)
```

I verified the root proof in this session. The two `id` results establish exactly where the privilege change occurred. The playlist importer had run as UID 1001. The separate authentication step produced UID 0.

## Findings

### F-01 - Unsafe YAML Deserialization in the Playlist Importer

- **Severity:** High (CVSS 3.1 score 8.8)
- **Affected component:** Flask playlist import handler at `/import`
- **Impact:** An authenticated DJ could execute code with the web worker's permissions.

The delayed response, reflected identity and loader selection independently supported the finding. The application needed only a mapping containing playlist metadata and a list of tracks.

**Remediation:**

- Use `yaml.safe_load` and validate the resulting data against a strict playlist schema.
- Limit document size and track count. Reject unexpected types and fields before updating the queue.
- Return a playlist name and track count instead of rendering arbitrary parsed objects.

### F-02 - Exposed Service Credential Reused by Root

- **Severity:** High (CVSS 3.1 score 7.8)
- **Affected component:** `jukeboxd.service` and local account management
- **Impact:** A low-privileged local account could obtain a credential accepted by root.

Restricting the unit file left a second copy of the value visible in the running process. Reuse made that exposure sufficient for full administrative access.

**Remediation:**

- Rotate the root password and the service credential independently.
- Remove the unused credential from the launch arguments. Deliver any required secrets through a protected credential file.
- Retire the stub or run it under a dedicated unprivileged account.

### F-03 - Active Demo Account Disclosed in Public HTML

- **Severity:** Medium (CVSS 3.1 score 6.5)
- **Affected component:** Login template and demo account
- **Impact:** An anonymous visitor could obtain an authenticated DJ session.

The staff comment was visible in the downloaded HTML. The dashboard response confirmed that the account was still active.

**Remediation:**

- Disable the demo account, invalidate its sessions and remove the staff note.
- Check rendered pages and deployment fixtures for test credentials before release.

### F-04 - Hard-Coded Flask Session Signing Key

- **Severity:** Medium (CVSS 3.1 score 5.3)
- **Affected component:** Flask session configuration in `app.py`
- **Impact:** Disclosure of the key could allow someone to sign modified session data.

Source review confirmed the embedded key. I did not test session forgery or use it to access the dashboard.

**Remediation:**

- Generate a separate signing key for each environment and inject it at deployment.
- Replace the exposed key and verify that sessions signed with the old key are rejected.

## Additional Observation

### O-01 - Service Dependencies and Socket Ownership

The web unit requested the jukebox at startup. That relationship explained why both services were running. The socket's control group answered a different question about ownership. Recording both observations prevented an unrelated UDP listener from appearing in the final attack path.

## Security Impact

Each boundary changed what the account could do. The demo login granted playlist management. The YAML loader extended that access to files and processes available to the worker. Password reuse then extended it to the entire host. Disabling the demo account alone would still leave every legitimate DJ exposed to the unsafe importer.

## Detection Opportunities

- **Web access logs:** Correlate demo-account sign-ins with imports. Record request duration and response size alongside the status code. Both observed imports returned 200.
- **Process telemetry:** Investigate unexpected shell or utility processes started by Gunicorn workers. Match worker PIDs to import timestamps.
- **Authentication logs:** Review local transitions from service accounts to root and correlate them with activity in the web application.
- **Configuration review:** Flag credentials in service arguments. Mask the values before forwarding process records to a central log store.

## Remediation Priorities

1. Disable the demo account and suspend imports until the parser is fixed.
2. Remove the exposed argument, rotate affected credentials and invalidate existing sessions.
3. Restore imports with a safe loader and schema checks. Reduce the jukebox service's privileges.
4. Add release checks for demo accounts, embedded secrets and unsafe loader choices.

## Retest Plan

| Check | Expected result |
| --- | --- |
| Reimport the original Sunset Session export | The playlist name and tracks survive the round trip. |
| Submit an invalid document through both input methods | Both reject it without changing the queue or starting child processes. |
| Inspect the rendered login page and test the retired account | No staff credentials appear and the account cannot sign in. |
| Review the restarted jukebox process as an ordinary user | No secret appears in the arguments and the service runs without root privileges or has been retired. |
| Present a session issued before key rotation | The dashboard requires a fresh login. |

## Lessons Learned

Keeping the original playlist gave me a baseline for the investigation and a regression test for the fix. The same file that established normal behavior can now show whether a safer importer still works for a DJ.

The most useful correction came from the UDP socket. My first notes linked it to the jukebox because the service name fit the story. One control-group field changed that conclusion.
