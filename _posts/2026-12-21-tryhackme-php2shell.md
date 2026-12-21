---
title: "TryHackMe: PHP2Shell"
date: 2026-12-21 19:00:00 +0100
categories: [TryHackMe]
tags: [linux, web, php, apache, docker, memory-corruption, cve-2026-109618, cve-2026-109619]
description: >-
  A PHP page returned OK while Apache workers crashed. PHP2Shell shows how
  process identity, file permissions, and container logs establish what happened.
author: lenovolegion7
media_subpath: /images/tryhackme_php2shell
image:
  path: room_image.webp
  alt: "Cracked red PHP lettering with falling binary digits from TryHackMe PHP2Shell"
toc: true
comments: false
---

PHP2Shell is a Linux web security walkthrough built around a PHP page that prints a single word. The page returned `OK` during the baseline check. Later, Apache logged successful HTTP responses alongside worker crashes. Docker continued to report the container as running.

Those observations describe three different things. The HTTP response records what the client received, the Apache log records what happened to a worker, and Docker reports whether the container is still running. Comparing all three made it possible to explain the result.

> Passwords, hashes, target addresses, and TryHackMe flags are redacted.
{: .prompt-warning }

[![TryHackMe PHP2Shell room card](room_card.webp){: w="302" h="196" .shadow }](https://tryhackme.com/room/cvephp2shell){: .center }

## Executive Summary

The target exposed the following relevant services:

```text
22/tcp     SSH    OpenSSH 9.6p1          Reachable from the assessment network
8088/tcp   HTTP   Apache 2.4.69 and PHP  Host loopback only
```

The validated attack path was:

1. Establish the host identity using the room-provided SSH account.
2. Confirm which application the local HTTP listener served.
3. Compare the PHP build, Apache modules, and worker identities.
4. Review the two recorded lab runs for evidence of execution and file access.
5. Correlate the results with the proof file, worker crashes, and final container state.

**Result:** The room-provided test demonstrated code execution as `www-data` inside the application container. A second run confirmed access to the room's proof file. The assessment did not demonstrate root execution or a container escape.

## Scope and Safety Context

This assessment was performed only against the authorized TryHackMe PHP2Shell laboratory on December 21, 2026. The room supplied SSH access to the Ubuntu host and a controlled PHP environment. Access to the host was part of the exercise.

The terminal excerpts show recorded baseline checks and post-test observations. The local HTTP command uses `localhost` in place of the numeric loopback address. Selected output is shortened, and columns have been aligned for readability. Exploit requests, memory addresses, and private proof values are omitted.

The two runs replaced the contents of the designated proof file. No new file appeared in the web root. The assessment created no accounts, services, scheduled tasks, or persistence mechanisms. Apache replaced failed workers without a manual container restart.

## Initial Enumeration

The external scan identified one open TCP port. The full scan accounted for the remaining ports as follows:

| State | TCP ports |
|---|---:|
| Open | 1 |
| Closed | 61,450 |
| Filtered | 4,084 |
| Total | 65,535 |

Neither of the two ICMP probes received a reply. SSH remained accessible. The local web service became visible from the host because its listener was bound to loopback.

After signing in with the supplied account, the first checks established the host and user context.

```console
$ hostname
tryhackme-2404
$ id
uid=1000(ubuntu) gid=1000(ubuntu)
```

The account above belongs to the SSH session. It is the baseline for comparison with the identity reported by the web process later in the exercise.

```console
$ uname -a
Linux tryhackme-2404 6.8.0-1017-aws #18-Ubuntu SMP Wed Oct 2 20:17:03 UTC 2024 x86_64
```

The host ran an Ubuntu kernel. The Apache build later identified itself as Debian. The container boundary explains why the two observations are compatible.

## Application Container and HTTP Baseline

The container inventory identified the image and showed how long the application had been running at the time of inspection.

```console
$ docker ps --format '{% raw %}{{.Names}} {{.Image}} {{.Status}}{% endraw %}'
php2shell-target php:8.4.26-apache Up 15 minutes
```

The local HTTP request established the expected response for the application.

```console
$ curl -s http://localhost:8088/index.php
OK
```

The source of the page explained the entire body.

```console
$ docker exec php2shell-target cat /var/www/html/index.php
<?php echo "OK\n"; ?>
```

There was no application logic here to authenticate a user, read an uploaded file, or call a system utility. The page gave a useful baseline for distinguishing the PHP runtime's request processing from the code in the application.

## PHP Build and Apache Modules

The image tag gave an initial version. The installed PHP executable provided a second check.

```console
$ docker exec php2shell-target php -v
PHP 8.4.26 (cli) (built: Oct 21 2026 00:31:19) (NTS)
Copyright (c) The PHP Group
Built by https://github.com/docker-library/php
Zend Engine v4.4.26, Copyright (c) Zend Technologies
```

The `(cli)` label matters. This command identifies the command-line build. It does not establish how Apache handles web requests. Two Apache checks supplied that context.

```console
$ docker exec php2shell-target apache2 -v | head -2
Server version: Apache/2.4.69 (Debian)
Server built:    2026-10-01T16:54:08
```

```console
$ docker exec php2shell-target apache2ctl -M | grep -iE 'mpm|php'
 mpm_prefork_module (shared)
 php_module (shared)
```

Apache had loaded both the prefork process module and the PHP module. That made individual Apache workers the relevant unit for investigating the crashes.

## Runtime Configuration and Worker Model

The following excerpt shows the CLI configuration recorded inside the container. The command has been joined onto one line.

```console
$ docker exec php2shell-target php -i | grep -E '^(display_errors|memory_limit|session\.save_path|session\.upload_progress\.enabled) '
display_errors => STDOUT => STDOUT
memory_limit => 8M => 8M
session.save_path => /tmp => /tmp
session.upload_progress.enabled => On => On
```

The CLI reported an 8 MB memory limit and enabled session upload tracking. These values document the lab configuration. A production review should also verify the effective web configuration because Apache and the CLI can load different settings.

The next command read the prefork configuration from the container.

```console
$ docker exec php2shell-target grep -E 'StartServers|MaxRequestWorkers|MaxConnectionsPerChild' \
    /etc/apache2/mods-enabled/mpm_prefork.conf
StartServers              5
MaxRequestWorkers         150
MaxConnectionsPerChild 0
```

These are configured limits. The live process table answers a separate question about which processes were actually present. The post-test snapshot appears below with spacing adjusted.

```console
$ docker top php2shell-target | head -10
UID       PID    PPID   C   STIME   TTY   TIME       CMD
root      1403   1379   0   19:10   ?     00:00:00   apache2 -DFOREGROUND
www-data  2116   1403   0   19:27   ?     00:00:00   apache2 -DFOREGROUND
```

The parent ran as root. The child handling requests ran as `www-data`. The recorded execution evidence matched the child account.

## PHP Request Processing and the Two Test Runs

The [PHP security advisory](https://www.php.net/news/2026-10-21-5/security-advisory-critical-remote-code-execution-vulnerabilities-update-now) describes two defects affecting request processing. CVE-2026-109618 concerns incomplete initialization when PHP runs out of memory. CVE-2026-109619 concerns request state that outlives the memory backing it.

The report associates the lab with both issues. Its two runs tested different outcomes of the same room exercise. They do not establish a separate, isolated reproduction of each CVE.

### Run 1 - Execution Identity

The first run returned the following proof line:

```text
PROOF: uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

The group list and numeric identity tie the result to the web account. Compare that with the earlier SSH output, where the user ID was 1000.

The room also shipped with a placeholder in its output directory. Its text already resembled an identity result. A file containing `www-data` would therefore have been weak evidence on its own. The run transcript, the changed artifact, and the live worker identity support the conclusion together.

### Run 2 - File Access

The second run returned the room proof. The value is withheld. The next checks explain why the web account could read a file owned by root.

```console
$ docker exec php2shell-target ls -la /var/www/html/ /f
-rw-r--r-- 1 root root   37 Oct 22 09:07 /f

/var/www/html/:
total 12
drwxrwxr-x 2 1000 1000 4096 Oct 22 08:54 .
drwxr-xr-x 3 root root 4096 Oct 21 00:29 ..
-rw-rw-r-- 1 1000 1000   22 Oct 22 08:54 index.php
```

The final `r--` in the mode of `/f` granted read access to other users. The directory listing also showed the original application page as the only regular file in the web root.

```console
$ docker exec php2shell-target wc -c /f
37 /f
```

The original file contained 37 bytes. The assessment then checked the output artifact from the room workspace.

```console
$ ls -la out/ | grep p1
-rw-r--r-- 1 www-data www-data 37 Dec 21 19:27 p1
```

The output belonged to the web account and matched the source length. The second run recorded the actual proof value in the private report. Matching lengths by themselves cannot establish that two files contain the same data.

## Apache Error Logs and Container State

The following excerpt preserves the order of selected access and error records. The client address is redacted.

```console
$ docker logs php2shell-target 2>&1 | tail -10
[client] - - [21/Dec/2026:19:27:42 +0000] "POST /index.php HTTP/1.1" 200 693 "-" "-"
zend_mm_heap corrupted
[Mon Dec 21 19:27:43.606129 2026] [core:notice] [pid 1:tid 1] AH00051: child pid 43 exit signal Abort (6), possible coredump in /etc/apache2
[client] - - [21/Dec/2026:19:27:44 +0000] "POST /index.php HTTP/1.1" 200 693 "-" "-"
[client] - - [21/Dec/2026:19:27:44 +0000] "POST /index.php HTTP/1.1" 200 855 "-" "-"
[client] - - [21/Dec/2026:19:27:44 +0000] "POST /index.php HTTP/1.1" 200 693 "-" "-"
zend_mm_heap corrupted
[Mon Dec 21 19:27:45.609716 2026] [core:notice] [pid 1:tid 1] AH00051: child pid 44 exit signal Abort (6), possible coredump in /etc/apache2
```

The excerpt shows two worker exits. The full assessment recorded a third affected worker, PID 45. The access log alone showed HTTP 200 responses, while the error stream recorded memory corruption and aborted children.

The final container check returned:

```console
$ docker inspect --format '{% raw %}{{.Config.Image}} {{.State.Status}}{% endraw %}' php2shell-target
php:8.4.26-apache running
```

The parent survived and replaced workers. Docker accurately reported a running container even though individual request handlers had failed. The process IDs in the Apache logs and the host-side process listing use different PID namespaces.

## Findings

The ratings below follow the lab assessment's CVSS 3.1 scores. The findings describe related effects and configuration observations from a single environment.

### F-01 - Unauthenticated Code Execution in PHP Request Processing

- **Severity:** Critical (CVSS 3.1 score 9.8)
- **Affected component:** PHP 8.4.26 under Apache with mod_php
- **Impact:** Code execution under the web worker account and access to files readable by that account.

The lab required SSH access to reach the loopback listener. Once the HTTP service was reachable, the application required no login. The assessment did not establish direct exposure of this listener to the public Internet.

**Remediation:**

- rebuild the image using a current supported PHP release containing both fixes;
- redeploy every affected replica and verify the runtime actually serving requests;
- restrict worker access to files and mounted directories required by the application.

### F-02 - Worker Memory Disclosure in a Session Response

- **Severity:** High (CVSS 3.1 score 7.5)
- **Affected component:** PHP session response handling
- **Impact:** A response disclosed data from the worker's memory.

The assessment observed an abnormally large session cookie containing internal process data. The public evidence omits the cookie value and internal addresses.

**Remediation:**

- apply the PHP security update and replace affected workers;
- review the exposure window and invalidate sessions or secrets that may have been disclosed;
- record unusual response-header sizes without collecting raw session identifiers.

### F-03 - Vulnerable Image and Risky Runtime Settings

- **Severity:** Medium (CVSS 3.1 score 6.5)
- **Affected component:** Container image and PHP configuration
- **Impact:** The deployed image retained the vulnerable runtime and settings relevant to the lab failure.

The image tag and installed executable agreed on PHP 8.4.26. The [PHP 8.4.27 release announcement](https://www.php.net/news/2026-10-21-3/php-8-4-27-released) identifies the first 8.4 release containing both fixes.

**Remediation:**

- enforce a patched image baseline in CI and replace obsolete running containers;
- disable error display in production web responses and retain restricted server logs;
- size memory limits for the workload and disable unused upload tracking after compatibility testing.

These configuration changes complement the PHP update. They cannot replace it.

## Additional Observation

### O-01 - A Running Container Can Hide Repeated Worker Failures

The application returned successful HTTP statuses while Apache replaced failed children. A health check limited to the Docker state or the page's HTTP status would have missed the crashes. This observation carries no separate risk score.

## Security Impact

The confirmed security boundary was the web worker's account inside the container. The proof file demonstrated how a root-owned file can remain accessible through ordinary Unix permissions. In a production deployment, the corresponding review should cover application configuration, mounted secrets, and shared output directories.

No evidence established root execution, host compromise, or persistence. The interrupted workers also represent an availability concern, even though the service remained running throughout the test.

## Detection Opportunities

Useful monitoring controls include:

- alert on PHP allocator corruption messages and Apache child exits such as `AH00051`;
- correlate successful HTTP responses with worker failures in the same time window;
- measure abnormal session header lengths without logging session contents;
- track child-process replacement rates independently of container restarts;
- investigate unexpected writes by the web account to shared application paths.

For this incident, the strongest signal was the repeated pairing of `zend_mm_heap corrupted` with an Apache abort. A single HTTP 200 or a running container could not rule out that failure.

## Remediation Priorities

1. Replace the affected PHP image and verify that every replica runs a fixed build.
2. Preserve relevant logs and assess which application data the worker could read.
3. Invalidate potentially exposed credentials and sessions based on the review.
4. Restrict file access and review differences between web and CLI configuration.
5. Add worker-level monitoring to the existing availability checks.

## Retest Plan

1. Verify the deployed image digest and the PHP version used by the web server.
2. Confirm that normal page requests, uploads, and session handling still work.
3. Verify in an isolated regression environment that the prior failure no longer produces worker crashes or unintended execution.
4. Confirm that session responses have expected lengths and contain no internal process data.
5. Verify that the worker cannot read a restricted test file and cannot modify the web root.
6. Confirm that a controlled test alert reaches monitoring even when the container remains healthy.

## Lessons Learned

An `OK` page, a running container, and a root-owned file each answered a narrower question than they first appeared to. The application body explained normal behavior. The error log revealed worker failures. The file mode explained access to the proof.

The clearest evidence came from comparing identities. The host session ran as `ubuntu`, the Apache parent ran as root, and the test output matched the `www-data` child. Keeping those identities separate made it possible to report the impact precisely.
