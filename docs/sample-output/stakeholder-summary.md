# Stakeholder summary: CVE-2099-4242

Authorized use: only use this tool on systems and code you own or are authorized to assess. It reads public vulnerability records and writes local response documents. It does not scan hosts, authenticate to targets, or generate exploit code.

## Decision

Operational action: **act-now**.

Not listed in the CISA KEV snapshot. The action follows the blind band.

Blind priority 0.7778 (21 / 27), band act-now. The blind number ignores KEV membership.

## What we know

CVSS 3.1 9.8 CRITICAL (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H), source lab@viveka.lab, type Primary.

EPSS probability 0.42000 (percentile 0.97000) dated 2099-04-02.

Not in CISA KEV lab (released 2099-04-02T00:00:00Z).

NVD description:

> Synthetic lab record only. The component named in the runbook sits on VIVEKA-WEB in the DNS zone viveka.lab. File copies land on VIVEKA-FTS at 192.0.2.20. The account in the runbook is viveka.admin. This text is not an advisory and not a detection.

## What we do not know

- Which of our systems run the affected component.
- Whether a path from an untrusted network exists.

## What we are asking

- Business owner:
- Systems in scope:
- Decision needed by:
- Approve an emergency change, or wait for the exposure checklist:

## Clock

This pack does not start the clock. When the response starts, run `rrk timeline init CVE-2099-4242 --state timeline.json`. The windows are 0-24h, 24-48h, and 48-72h from that start.

## Sources

- lab: https://github.com/vivekasokan-sec/rapid-response-kit (retrieved 2099-04-02T00:00:00Z)
