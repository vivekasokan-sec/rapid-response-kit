# Troubleshooting

## `refusing host` or `refusing non-https`

Intake only talks to `services.nvd.nist.gov`, `www.cisa.gov`, and `api.first.org`. Any other host, including `192.0.2.20`, is refused before a connection is opened.

```text
UsageError: refusing host 192.0.2.20
```

Score and pack read a local facts file. They do not take a URL.

## A cached record looks stale

```bash
python3 -m rapid_response_kit intake CVE-2021-44228 --refresh
```

`--offline` never opens the network and fails if the cache is missing. Delete `.rrk-cache/` to start over. Do not commit that directory.

## The lab file server is unreachable from the client

ARP can succeed while TCP times out. On this host the legacy FORWARD policy is DROP, and the Docker chain only accepts `docker0`. `lab/run.sh` inserts an accept for the `viveka` bridge. If you built the containers by hand, add the same rule for `br-` plus the first 12 characters of the network id.

## Intake says the cache is missing

`rrk intake --offline` reads `/tmp/rrk-cache` on VIVEKA-CL1 only after the three files have been copied from VIVEKA-FTS. If `lab/results/summary.txt` shows a hit count of 0, the file server was not up yet. Re-run `bash lab/run.sh`. Do not point intake at `192.0.2.20`. That host is refused.

## Apache on VIVEKA-WEB is not running

`lab/results/summary.txt` should say `web-status running` and the loopback line should say `server Apache/2.4.49 (Unix)`. If the container exited, read `sudo docker logs viveka-web`. The image's `Listen` line is rewritten to `127.0.0.1:8080` before `httpd-foreground`. A connection from VIVEKA-CL1 to `192.0.2.40:8080` is refused on a healthy run.

## The containers cannot `apt-get`

`archive.ubuntu.com` on port 80 and 443 times out from the lab subnet. The host can reach those ports. VIVEKA-FTS and VIVEKA-CL1 use Python from the host bind mount. VIVEKA-WEB does not. It is the pinned `httpd` image. Do not add a NAT workaround that gives the lab a path to the public internet.

## `make verify` says the measurement block is missing

The checker looks for the exact text of `rrk measure --cohort`. If you edited a digit in the README or in `docs/explained/measurement.md`, put the command's output back. Do not round it.

## Ruff or mypy fails after a docs-only edit

`make verify` still typechecks and tests. A docs change does not exempt the tree. Run `python3 -m ruff format src tests scripts` if the failure is formatting.
