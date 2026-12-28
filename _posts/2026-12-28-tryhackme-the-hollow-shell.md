---
title: "TryHackMe: The Hollow Shell"
date: 2026-12-28 00:00:00 +0100
categories: [TryHackMe]
tags: [linux, python, flask, gunicorn, zip-slip, file-upload, jinja]
description: >-
  Two seven-byte stylesheets showed where a theme importer wrote files
  and which files it checked. A Flask template and a background worker
  then exposed the impact of the same extraction flaw.
author: lenovolegion7
media_subpath: /images/tryhackme_the_hollow_shell
image:
  path: room_image.webp
  alt: "The Hollow Shell mascot in a red hood and white glasses"
toc: true
comments: false
---

In The Hollow Shell, a “shell” is a ZIP file that changes the look of a hotel display. The staff portal rejected an archive with a missing manifest and complained when an asset had the wrong type. It seemed to be checking what it installed.

Two small CSS files changed my understanding of those checks. One appeared outside its assigned directory. The other appeared there even though the manifest never mentioned it.

[![TryHackMe The Hollow Shell room card](room_card.webp){: w="299" h="203" .shadow }](https://tryhackme.com/room/hh-thehollowshell-ddb582ac){: .center }

## Executive Summary

The target exposed the following relevant services:

```text
22/tcp   open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.18 (Ubuntu Linux; protocol 2.0)
5000/tcp open  http    Gunicorn
```

The validated attack path was:

1. The public login page disclosed an active staff account.
2. The staff dashboard accepted theme archives with a minimal manifest.
3. The extractor wrote files outside the assigned theme directory and processed entries missing from the manifest.
4. The web application and a separate theme worker both processed files written by the importer.

**Result:** Both paths confirmed code execution as `roomservice` (UID 996). I verified the room proof through the web application. The assessment did not establish root access.

## Scope and Safety Context

I assessed the authorized TryHackMe instance on 28 December 2026, from 00:39 to 01:30 CET. The work focused on the Byte Lotus staff portal and its theme processing. SSH testing stopped at service identification.

The terminal excerpts below show selected commands from the assessment. I shortened long responses and used `$TARGET` for the lab host. The local cache experiments and the live application results are identified separately.

## Initial Enumeration

I kept the original responses separate from my notes. The first saved page later became the reference for restoring the portal.

```bash
mkdir -p ~/thm/hollow-shell/{notes,evidence,scans,screenshots,loot,reports} && cd ~/thm/hollow-shell
```

A full TCP scan labelled port 5000 as `upnp`. The service scan identified Gunicorn, and the HTTP response settled the question.

```bash
curl -skD scans/login.headers http://$TARGET:5000/login -o scans/login.html
```

```http
HTTP/1.1 200 OK
Server: gunicorn
Content-Type: text/html; charset=utf-8
Content-Length: 1832
```

I kept the 1,832-byte body intact. A screenshot would have preserved the visible form but missed the clue in its source.

## Staff Login and Shoreline Display

```console
$ cat scans/login.html
<title>Byte Lotus — Room Service</title>
```

A comment in the HTML contained starter credentials for a staff account. The portal accepted them and redirected the session to the dashboard.

```http
HTTP/1.1 302 FOUND
Server: gunicorn
Location: /dashboard
```

The next response identified the authenticated view.

```html
<title>Shoreline Display — Byte Lotus</title>
```

The panel called **Bring a shell ashore** accepted a ZIP upload. I wanted to establish the smallest valid archive before interpreting any error messages.

## Establishing a Valid Shell

I created two control archives locally in my existing `shells/` working directory. The first contained only a text file.

```bash
python3 -c "import zipfile; z=zipfile.ZipFile('shells/nomanifest.zip','w'); z.writestr('readme.txt','hi'); z.close()"
```

The second contained a name and an empty asset list.

```bash
python3 -c "import zipfile; z=zipfile.ZipFile('shells/shell_test.zip','w'); z.writestr('shell.json','{\"name\":\"calm\",\"assets\":[]}'); z.close()"
```

Both uploads redirected to the dashboard. Only the messages on the destination page distinguished rejection from acceptance.

```text
Shell is missing shell.json.
Shell 'calm' brought ashore. Stored at shells/151a49f620b1/ ...
```

I checked the saved dashboard for the name and storage ID.

```console
$ grep -E 'class="(name|id)"' scans/dashboard3.html
<span class="name">calm</span> <span class="id">shells/151a49f620b1/</span>
```

The directory URL returned 404. The manifest inside it returned 200 with a 27-byte JSON body.

```json
{"name":"calm","assets":[]}
```

That distinction mattered in later tests. A failed directory request told me very little about whether an individual file existed.

## Manifest Validation

I varied one field at a time and extracted the flash messages from the saved responses. This was the filtering command inside the comparison loop.

```bash
grep -o 'class="flash">[^<]*' scans/up_$f.html | sed 's/.*flash">//'
```

The application gave specific reasons for three rejections.

```text
Shell rejected: shell.json is missing a 'name'
Shell rejected: 'assets' must be a list
shell.json could not be parsed.
```

| Archive content | Observed result |
| --- | --- |
| Valid name and empty asset list | Accepted |
| Unknown extra manifest field | Accepted |
| Declared CSS file missing from the ZIP | Accepted |
| Declared text file | Rejected |

The missing CSS file was the most revealing result. The importer accepted a declaration without verifying that the corresponding file existed. I then checked the opposite case, where a file existed without a declaration.

## Comparing Declared and Extracted Files

I kept a copy of the portal's normal stylesheet as a control.

```bash
curl -sk http://$TARGET:5000/static/style.css -o scans/style.css
cat scans/style.css
```

A normal theme stylesheet was available under its assigned directory. The response contained the exact 16 bytes I had supplied.

```css
body{color:#f00}
```

Attempts to read outside theme storage through the download route returned 404. I tested the write behavior separately. The following responses are excerpts from the marker checks.

```text
GET /static/zz1.css -> 404
GET /static/zz2.css -> 200, 7 bytes: /*zz2*/
GET /static/zz3.css -> 404
```

The seven bytes in the second response matched my marker. The server had placed a theme file in the application's shared static directory. One other upload returned 500, but that error established no additional write access.

I compared the rejection of a declared text file with the retrieval of a second, undeclared marker.

```text
Shell rejected: asset type not allowed: x.txt
GET /static/zz4.css -> 200, 7 bytes: /*zz4*/
```

The two CSS markers established different facts. The first proved that extraction could escape the theme directory. The second proved that extraction included entries the manifest checks had never examined.

## Template Cache and Execution Context

The login page initially looked unchanged after the template on disk had changed. A local Flask and Jinja control reproduced the discrepancy. With automatic reloading disabled, a worker that had already rendered the original template continued to serve its cached copy.

On the live instance, the response changed after the web workers restarted. The identity command returned the following output through the rendered page.

```console
$ id
uid=996(roomservice) gid=996(roomservice) groups=996(roomservice)
```

I verified the room proof in that context. The live UID is important here because the local control ran under a different account. Only the live result establishes privileges on the target.

## Theme Worker Verification

The application source explained a second way the same write flaw could affect the service. A background worker checked for automation jobs every 20 seconds and removed each pending file before processing it.

The worker's proof file contained the results of two commands, shown here with the corresponding command names.

```console
$ id
uid=996(roomservice) gid=996(roomservice) groups=996(roomservice)
$ hostname
tryhackme-2404
```

I checked the two directories involved in that test.

```bash
ls -la hooks
ls -la static
```

The pending directory was empty. The static directory contained the 81-byte worker proof, the original 4,442-byte stylesheet and both seven-byte markers. The worker's removal behavior explained why an empty queue and a completed job could coexist.

The worker and the web process ran under the same account. This second observation confirmed another execution path without increasing the demonstrated privilege level.

## Cleanup and Verification

I removed the temporary markers and proof file, cleared the test themes and restored the login template from the initial capture. After the workers reloaded, I checked the portal again.

```text
zz2.css       -> 404
zz4.css       -> 404
hookproof.txt -> 404
style.css     -> 200
```

The original stylesheet still loaded. This ruled out a general failure of static file serving as the explanation for all three 404 responses.

```text
Unauthenticated GET /dashboard -> 302
Unauthenticated POST /upload   -> 302
```

The original login page was visible again and no longer displayed command output. One entry remained on the dashboard.

```html
<span class="name">restore</span>
<span class="id">shells/0e2074de58f9/</span>
```

The restoration upload created its own directory. The application offered no delete action, so that directory remained on the disposable instance. Restoring the original page also restored its staff comment. Cleanup returned the portal to its original behavior while leaving the underlying findings open.

## Findings

### F-01 - Zip Slip in Theme Extraction

- **Severity:** High (CVSS 3.1 score 8.8)
- **Affected component:** Flask archive extractor
- **Impact:** A staff user could overwrite application files writable by the service and achieve code execution as `roomservice`.

The extractor joined the storage directory and archive member name without ensuring that the final path stayed inside the assigned directory. The static marker demonstrated the write. Both execution results established its impact.

**Remediation:**

- Validate every destination before writing any member. Reject absolute paths, traversal components and links.
- Extract into a new isolated staging directory and publish only after the entire archive passes validation.
- Keep application templates and worker code read-only to the upload service.

### F-02 - Active Staff Credentials in the Login Page

- **Severity:** Medium (CVSS 3.1 score 6.5)
- **Affected component:** Login template and seeded staff account
- **Impact:** Visitors could obtain an authenticated session with upload access.

The credentials were present in the public HTML and the application source. The dashboard confirmed that the account was active.

**Remediation:**

- Disable the seeded account, rotate the credential and invalidate existing sessions.
- Remove starter credentials from templates and deployment fixtures. Check rendered HTML before release.

### F-03 - Hard-Coded Flask Session Signing Key

- **Severity:** Medium (CVSS 3.1 score 5.3)
- **Affected component:** Flask session configuration
- **Impact:** Anyone who obtained the signing key could potentially sign modified session data.

I confirmed the embedded key through source review. The assessment did not test session forgery.

**Remediation:**

- Provide a unique signing key to each deployment through protected configuration.
- Replace the exposed key and verify that older session cookies fail validation.

### F-04 - Asset Checks Limited to Manifest Entries

- **Severity:** Medium (CVSS 3.1 score 4.3)
- **Affected component:** Theme manifest validator
- **Impact:** The extractor wrote undeclared files without applying the advertised file-type restrictions.

The validator checked the declared list while the extractor processed the archive directory. A valid declaration could therefore accompany additional unchecked content.

**Remediation:**

- Require an exact match between declared assets and actual files, apart from the manifest itself.
- Reject missing, duplicate and unexpected entries. Apply the same type checks to every accepted asset.
- Pass the validated list directly to the extraction routine.

## Additional Observation

### O-01 - Cached Responses Can Hide File Changes

A normal-looking login page initially concealed a changed template. Conversely, an empty job directory followed a successful worker run. In both cases, inspecting a single snapshot would have missed the event.

## Security Impact

A public HTML comment gave visitors the privileges of a staff member. The upload service could then change files trusted by two consumers, the web renderer and the theme worker. Fixing only one consumer would leave the other exposed to the same unsafe writes.

## Detection Opportunities

- **Authentication:** Correlate use of seeded accounts with subsequent theme uploads.
- **Archive processing:** Record the upload ID, declared asset count, member count and rejection reason. Alert on mismatches.
- **File integrity:** Monitor template and worker directories for changes made by the web service account.
- **Runtime:** Correlate worker restarts, unexpected child processes and new static files with recent uploads. Preserve job events after queue entries disappear.

## Remediation Priorities

1. Suspend theme installation, disable the seeded account and rotate exposed secrets.
2. Restore trusted templates and worker files from a known release. Review recent upload activity.
3. Enforce destination containment and complete archive validation before extraction.
4. Separate upload storage from executable application content and restrict each service account's write access.

## Retest Plan

| Check | Expected result |
| --- | --- |
| Install a valid theme with a declared stylesheet | Only the approved files appear in its assigned directory. |
| Compare missing, extra and duplicate members | Each archive is rejected before any files are written. |
| Test an out-of-directory destination in an isolated fixture | The import fails and the external control file remains unchanged. |
| Compare template checksums before and after import | The template stays unchanged across worker restarts. |
| Submit an ordinary theme and observe the worker | The upload creates no executable job. |
| Recheck the login HTML, retired account and prior sessions | No credentials appear and neither old access method works. |

## Lessons Learned

The most useful comparison was between a declared file that was missing and a present file that was undeclared. Together they showed exactly where validation and extraction disagreed.

Saving the original login response also paid off twice. It preserved the HTML comment that explained initial access and gave me a reference for checking the restored page at the end.
