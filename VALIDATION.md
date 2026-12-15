# Validation

Date of the runs below: 2026-12-15.

Authorized use: the lab machines are local containers on `192.0.2.0/24`. The public measurement reads NVD, the CISA KEV catalog, and FIRST EPSS. No third-party host was scanned. `rrk` did not connect to `VIVEKA-WEB` or `VIVEKA-FTS`.

## Test lab

Vivek A built a 3-machine lab: VIVEKA-WEB (Apache/2.4.49, the version named in the NVD record for CVE-2021-41773, listening on 127.0.0.1:8080), VIVEKA-FTS (the advisory feed for that CVE), and VIVEKA-CL1 (the client that ran `rrk intake`, `rrk score`, and `rrk pack`).

```mermaid
flowchart LR
  CL1["VIVEKA-CL1\n192.0.2.30\nrrk"]
  FTS["VIVEKA-FTS\n192.0.2.20\nadvisory feed"]
  WEB["VIVEKA-WEB\n192.0.2.40\nApache 2.4.49\n127.0.0.1:8080"]
  CL1 -- "copies the feed" --- FTS
```

| Machine | Role | OS / image | What was running |
| --- | --- | --- | --- |
| VIVEKA-WEB | Pinned old web server | `public.ecr.aws/docker/library/httpd@sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc`. `httpd -v` printed `Server version: Apache/2.4.49 (Unix)` and `Server built: Sep 28 2021 07:46:54`. The image's `/etc/os-release` is Debian GNU/Linux 10 (buster). | `Listen 127.0.0.1:8080` and `ServerName VIVEKA-WEB`. No host port is published. A request from that container's loopback returned status 200 and `Server: Apache/2.4.49 (Unix)`. |
| VIVEKA-FTS | Advisory feed | Ubuntu 24.04.5 LTS, image digest `sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391`. Python 3.12.3 from the host bind mount. | Serves the intake cache for CVE-2021-41773: NVD, the CISA KEV catalog, and FIRST EPSS. Retrieved at `2026-12-15T11:13:21Z`. Each GET appends one line to `/tmp/hits`. |
| VIVEKA-CL1 | Client | Same Ubuntu image and Python 3.12.3. | Users `viveka`, `viveka.admin`, and `svc-viveka-backup`. The repository is mounted at `/opt/rapid-response-kit`. `viveka` copied the feed and ran intake, score, and pack. |

The containers on the Ubuntu image cannot reach the public feeds. The host downloaded the three documents and copied them onto VIVEKA-FTS. VIVEKA-WEB does not use that mount. Its `httpd` binary is the one in the pinned image.

The lab does not send the requests described in the advisory. `rrk` does not connect to the web server. Exposure was typed as `1` because VIVEKA-CL1's connection to `192.0.2.40:8080` was refused.

### Command

```bash
bash lab/run.sh
```

Expected last line: `wrote .../lab/results`. This run wrote:

```text
hostname-web VIVEKA-WEB
hostname-fts VIVEKA-FTS
hostname-cl1 VIVEKA-CL1
httpd-v Server version: Apache/2.4.49 (Unix) Server built:   Sep 28 2021 07:46:54
web-status running
loopback status 200 server Apache/2.4.49 (Unix)
from-cl1 ConnectionRefusedError: [Errno 111] Connection refused
allowlist UsageError: refusing host 192.0.2.20
fts hits after feed copy 3
fts hits after rrk 3
intake wrote /tmp/facts.json
pack wrote pack to /tmp/pack
```

`/proc/net/tcp` on VIVEKA-WEB had a LISTEN row (`st` `0A`) for `0100007F:1F90`, which is 127.0.0.1:8080. The process was still running after intake, score, and pack.

The score command on VIVEKA-CL1 printed:

```text
# Score: CVE-2021-41773

Blind priority: 0.6667
Band: accelerate
Operational action: act-now

Listed in the CISA KEV snapshot. The blind score is unchanged; the action is floored at act-now.
```

Exposure `1` is in the table under that heading. The full Markdown is `lab/results/score.md` after a local run. That file is not committed. A rebuild prints a new `retrieved_at`.

### What the lab showed

| Check | Result |
| --- | --- |
| `hostname` | `VIVEKA-WEB`, `VIVEKA-FTS`, and `VIVEKA-CL1`. |
| Apache stayed up | Yes. `web-status running` after the pack command. Version `Apache/2.4.49 (Unix)`. |
| Listener scope | Loopback only. Status 200 from 127.0.0.1 inside that network namespace. `Connection refused` from VIVEKA-CL1 to 192.0.2.40:8080. |
| Feed copy | Three GETs, hit count 3: the NVD record, the KEV catalog, and the EPSS row. |
| `rrk intake`, `rrk score`, `rrk pack` | Intake wrote `/tmp/facts.json` from that cache with `--offline`. Score and pack used it. The hit count stayed 3. |
| Allowlist | `UsageError: refusing host 192.0.2.20` for `https://192.0.2.20/nvd/CVE-2021-41773.json`. |

## Public cohort

No machine in this scenario is a target. The inputs are the NVD 2.0 yearly feeds, the CISA KEV catalog `2026.12.11`, and the FIRST EPSS CSV dated 2026-12-14. Hashes are in `samples/measured/PROVENANCE.json`. The full feeds are not committed.

```bash
python3 -m rapid_response_kit measure \
  --cohort samples/measured/cohort.jsonl \
  --provenance samples/measured/PROVENANCE.json
```

The held-out result for the weights the tool ships: AUROC 0.8208, recall 0.8523 (225/264), false-positive rate 0.3450 (69/200). Prevalence-adjusted precision at the accelerate cut is 0.0112. The full block is in [docs/explained/measurement.md](docs/explained/measurement.md).

A candidate with impact weight 0 reached test AUROC 0.8876 and false-positive rate 0.4800. It was not adopted.

## Twelve famous CVEs

```bash
python3 -m rapid_response_kit eval --labels samples/labelled_set.json
```

AUROC 0.4722. Accelerate false-positive rate 0.8333 (5/6). The table is in [docs/explained/famous-set.md](docs/explained/famous-set.md). This set was not used to pick weights.

## What this run does not claim

- The blind band for CVE-2021-41773 at exposure 1 is `accelerate` (0.6667). The action is `act-now` only because the loaded KEV catalog lists it.
- The cohort false-positive rate is 0.3450 at the accelerate cut, and the adjusted precision is 0.0112.
- The famous-set AUROC is 0.4722. Severe public bugs look alike on this rubric whether or not they are listed.
- The lab subnet still has no route to the Ubuntu archive or to NVD. The host fetched the feed.
