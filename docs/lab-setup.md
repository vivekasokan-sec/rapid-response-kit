# Lab setup

This rebuilds the three machines in [VALIDATION.md](../VALIDATION.md): VIVEKA-WEB, VIVEKA-FTS, and VIVEKA-CL1. It does not start a domain controller.

You need Docker and `iptables-legacy`. The host also needs Python 3.11 or newer, because the host is what downloads NVD, the KEV catalog, and EPSS. The Ubuntu containers cannot.

The subnet is `192.0.2.0/24` from RFC 5737.

## 1. Run the script

From the repository root:

```bash
bash lab/run.sh
```

Expected, last line:

```text
wrote /path/to/rapid-response-kit/lab/results
```

The script is safe to repeat. It removes `viveka-web`, `viveka-fts`, and `viveka-cl1`, and it also removes a leftover `viveka-dc` if one is still there.

What it does, in order:

1. Creates the Docker network `viveka` if it is missing.
2. Inserts an `iptables-legacy` FORWARD accept so VIVEKA-CL1 can open TCP to VIVEKA-FTS.
3. Starts `viveka-web` from the pinned `httpd` image. The command rewrites `Listen 80` to `Listen 127.0.0.1:8080` and sets `ServerName VIVEKA-WEB`, then runs `httpd-foreground`. No host port is published.
4. Starts `viveka-fts` at 192.0.2.20 and `viveka-cl1` at 192.0.2.30 from the pinned Ubuntu image. Those two mount the host `/usr`, `/lib`, and `/lib64` read-only so they have Python 3.12.3. VIVEKA-WEB does not.
5. Adds the accounts `viveka`, `viveka.admin`, and `svc-viveka-backup` on VIVEKA-CL1.
6. On the host, downloads the NVD record, the KEV catalog, and the EPSS row for `CVE-2021-41773`, and writes them as intake cache envelopes.
7. Copies that directory to VIVEKA-FTS and serves it on port 8080.
8. As `viveka` on VIVEKA-CL1, copies the three files into `/tmp/rrk-cache`.
9. Runs `rrk intake --offline`, `rrk score --exposure 1`, and `rrk pack`.
10. Requests `http://127.0.0.1:8080/` from VIVEKA-WEB's network namespace, and tries `192.0.2.40:8080` from VIVEKA-CL1.

## 2. Read the summary

```bash
cat lab/results/summary.txt
```

On the 2026-12-15 run the summary contained:

```text
hostname-web VIVEKA-WEB
hostname-fts VIVEKA-FTS
hostname-cl1 VIVEKA-CL1
httpd-v Server version: Apache/2.4.49 (Unix) Server built:   Sep 28 2021 07:46:54
web-status running
loopback status 200 server Apache/2.4.49 (Unix)
from-cl1 ConnectionRefusedError: [Errno 111] Connection refused
fts hits after feed copy 3
fts hits after rrk 3
intake wrote /tmp/facts.json
pack wrote pack to /tmp/pack
```

The stdout of that run also printed `retrieved_at 2026-12-15T11:10:16Z`. A later run prints a new timestamp. The hit count after `rrk` matches the count after the feed copy. Intake, score, and pack do not contact the file server.

## 3. Read the score

```bash
python3 -m rapid_response_kit score \
  --facts lab/results/pack/facts.json \
  --exposure 1 \
  --format markdown
```

That file exists after `bash lab/run.sh` and is not committed. Expected first lines, from the run on VIVEKA-CL1:

```text
# Score: CVE-2021-41773

Blind priority: 0.6667
Band: accelerate
Operational action: act-now
```

The action is `act-now` because the KEV catalog that was loaded lists this CVE. The blind band stays `accelerate`. Exposure `1` is the number the operator typed: the listener is on loopback, and VIVEKA-CL1 was refused.

## Why the two images are different

VIVEKA-WEB is the Apache image, digest `sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc`. Its own `httpd -v` is the version under test. VIVEKA-FTS and VIVEKA-CL1 are Ubuntu 24.04.5 so the client can run this repository. They do not supply the web server's binary.
