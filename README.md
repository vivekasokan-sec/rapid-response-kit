# rapid-response-kit

[![CI](https://github.com/vivekasokan-sec/rapid-response-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/rapid-response-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A 72-hour defensive response pack for one newly disclosed [CVE](docs/explained/cve.md).

Authorized use: only use this tool on systems and code you own or are authorized to assess. It reads public vulnerability records and writes local response documents. It does not scan hosts, authenticate to targets, or generate exploit code.

This product uses the NVD API but is not endorsed or certified by the NVD.

## The problem

On 10 December 2021, CISA added [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) (Log4Shell) to the [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). The public record was already a 10.0 network bug in a logging library, and teams still spent the next days arguing about [CVSS](docs/explained/cvss.md) while they tried to find where the library sat. This kit is the 72-hour workflow for that kind of week: pull the public facts, score them with a rubric you can read, and write the documents the response needs.

It is for a defender who has to make the next call on one CVE. A student can follow the steps below. The design notes live under [docs/explained/](docs/explained/how-it-works.md).

The [triage score](docs/explained/triage-score.md) is an aid for that call. It is not a predictor of exploitation.

## Why it matters now

On 16 April 2025, CISA said that on 15 April 2025 it executed the option period on the contract so there would be no lapse in critical CVE services ([CISA statement on the CVE Program](https://www.cisa.gov/news-events/news/cisa-statement-cve-program)). Teams that triage from NVD, the [KEV](docs/explained/kev.md) catalog, and [EPSS](docs/explained/epss.md) depend on that public data.

On 3 July 2024 the oss-security list carried the write-up of [CVE-2024-6387](http://www.openwall.com/lists/oss-security/2024/07/03/3), a security regression in OpenSSH. The public record arrived in one post. The checklist, the mitigation table, and the note for stakeholders still had to be written.

## The gap

NVD says what a CVE is. The KEV catalog says whether CISA lists it. EPSS gives a daily probability. Those records do not write an exposure checklist, a mitigation table, a detection stub, a stakeholder summary, or a 72-hour task list, and they do not show how much of a weighted score is the EPSS number.

## Where this fits

rapid-response-kit complements those public records. It answers a different question: for one CVE, with an exposure value you type, what the records imply on a rubric you can read, and which response documents to draft. It does not scan hosts. The findings below state how much of the held-out result comes from EPSS.

## Findings

Held-out cohort, default weights: AUROC 0.8208, recall 0.8523 (225/264), false positive rate 0.3450 (69/200). Prevalence-adjusted precision at the accelerate cut is 0.0112. Most of the score's power comes from EPSS (0.6403 without it). Method: [measurement](docs/explained/measurement.md). [What AUROC means](docs/explained/auroc.md).

On twelve famous CVEs the same default score had AUROC 0.4722 and a false-positive rate of 0.8333 at the accelerate cut. Those bugs are famous because they already look severe, so the score cannot separate them. Table: [docs/explained/famous-set.md](docs/explained/famous-set.md).

```bash
python -m rapid_response_kit eval --labels samples/labelled_set.json
```

The lab run on VIVEKA-CL1 scored CVE-2021-41773 at exposure 1: blind priority 0.6667, band accelerate, action `act-now` because the loaded KEV catalog lists it. Table: [VALIDATION.md](VALIDATION.md). Rebuild: [docs/lab-setup.md](docs/lab-setup.md).

![Quickstart on the viveka lab](docs/demo/quickstart.gif)

The recording is the terminal session: prompt `viveka@viveka-lab:~$`, hostnames VIVEKA-WEB, VIVEKA-FTS, and VIVEKA-CL1, then intake, score, and pack. A [SARIF](docs/explained/sarif.md) file in the workflows is a Scorecard report. This tool does not write one.

The block below is what `make verify` checks:

```text
# Cohort measurement

Frame: 115187 non-rejected NVD CVEs published in [2023-01-01, 2026-01-01).
Cohort: all 528 KEV members in that frame, plus 400 non-KEV CVEs drawn with seed 20261215.
Split: train 464, held-out test 464, stratified by KEV, seed 20261215. Exposure held at 2.
Rows with no EPSS score: 0.

Default weights on the held-out test: AUROC 0.8208, recall 0.8523 (225/264), false positive rate 0.3450 (69/200), precision 0.7653.
Default weights, act-now cut, held-out test: recall 0.2955, false positive rate 0.0000.
Prevalence-adjusted precision at the default accelerate cut, using the frame KEV base rate rather than the oversampled cohort: 0.0112.
Candidate weights (exploitability 4, exposure 3, impact 0, detection gap 1) on the held-out test: AUROC 0.8876, recall 0.9318 (246/264), false positive rate 0.4800 (96/200), precision 0.7193.
Ship gates: test AUROC must rise by at least 0.02, and the accelerate false-positive rate must not rise. Default test AUROC 0.8208, candidate 0.8876. Default test false-positive rate 0.3450, candidate 0.4800. The tool still ships the default weights. The candidate's impact weight is 0. That ranks KEV membership and drops damage, so the file stays a comparison, not the score the pack uses.

EPSS label on the held-out test (probability >= 0.10), default weights: AUROC 0.8691, recall 0.9749, false positive rate 0.3774. The score reads EPSS, so this agreement is partly by construction.
Ease-only score (EPSS removed) on the held-out test: AUROC against KEV 0.6403, AUROC against the EPSS label 0.6550.
Spearman correlation of the default score with EPSS on the held-out test, rows that have a score: 0.6478.
```

## Quick start

Python 3.11 or newer. No libraries beyond this package.

1. Install, then check the version.

```bash
python3 -m pip install -e ".[dev]"
python3 -m rapid_response_kit --version
```

Expected:

```text
rrk 0.2.0
```

2. Score the synthetic lab record. Exposure `2` means you have decided that users or lateral movement can reach it. You type that number. The tool does not discover it. The names in that file are the [test lab](docs/lab-setup.md).

```bash
python3 -m rapid_response_kit score \
  --facts lab/facts.json \
  --exposure 2 \
  --format markdown
```

Expected, opening lines:

```text
# Score: CVE-2099-4242

Blind priority: 0.7778
Band: act-now
Operational action: act-now
```

3. Write the [response pack](docs/explained/response-pack.md).

```bash
python3 -m rapid_response_kit pack \
  --facts lab/facts.json \
  --exposure 2 \
  --out /tmp/rrk-pack
```

Expected: `wrote pack to /tmp/rrk-pack`, and that directory contains `stakeholder-summary.md`. A copy of this synthetic run is in [docs/sample-output/](docs/sample-output/stakeholder-summary.md).

4. Read the band. `act-now` means the blind priority is at least 0.75, or the CVE is in the KEV snapshot you loaded. `accelerate` starts at 0.50. The bands are round cuts, not a fit to a dataset. Longer note: [the score](docs/explained/triage-score.md). The [timeline](docs/explained/timeline.md) is a local list of tasks for 0–24h, 24–48h, and 48–72h. [Detection readiness](docs/explained/detection-readiness.md) is one axis of the score. It is not a claim that a detection exists.

If a command fails, start with [troubleshooting](docs/troubleshooting.md). Questions that come up more than once are in the [FAQ](docs/faq.md).

Historical packs for three public CVEs are in `samples/packs/`. They were built from the snapshots in [samples/PROVENANCE.md](samples/PROVENANCE.md).

## Problem background

- NVD record for CVE-2021-44228 (Log4Shell). https://nvd.nist.gov/vuln/detail/CVE-2021-44228
- CISA Emergency Directive 22-02, Apache Log4j recommended mitigation measures. https://www.cisa.gov/uscert/ed-22-02-apache-log4j-recommended-mitigation-measures
- CISA Known Exploited Vulnerabilities catalog. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST, Exploit Prediction Scoring System (EPSS). https://www.first.org/epss/
- Microsoft MSRC, CVE-2023-23397. https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-23397

## Our approach

Takes one CVE, reads the public NVD, CISA KEV and FIRST EPSS records, scores it with a published rubric and writes a response pack: exposure checklist, mitigation table, detection stub and stakeholder summary. It does not scan hosts or generate exploit code.

## Third-party components and data

Full notices: [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md).

- NVD and CVE Record data in samples/ and docs/sample-output (CVE text: Copyright The MITRE Corporation, CVE Terms of Use; "This product uses the NVD API but is not endorsed or certified by the NVD").
- CISA Known Exploited Vulnerabilities catalog data, CC0 1.0. Use does not imply endorsement by CISA or DHS.
- FIRST EPSS scores in samples/measured, free to use; attribution: FIRST EPSS, https://www.first.org/epss/.
- MITRE CWE and ATT&CK names and ids, used under the MITRE terms.
- No runtime dependencies.

## Related open-source tools

CISA Vulnrichment, CC0 1.0. https://github.com/cisagov/vulnrichment

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Known limitations

- At the default accelerate cut on the held-out half, the false-positive rate is 0.3450 (69 of 200 non-KEV CVEs). The act-now cut on that half flagged 0 of those 200, and missed 186 of 264 KEV rows (recall 0.2955).
- Prevalence-adjusted precision at accelerate is 0.0112. Do not quote the cohort precision of 0.7653 as a field rate.
- The twelve-CVE false-positive rate is 0.8333. One row moves that rate by one sixth.
- EPSS is an input. Agreement with an EPSS label is partly by construction. With EPSS removed, held-out AUROC against KEV falls to 0.6403.
- A weight search that maximises KEV ranking sets impact to 0 and raises the false-positive rate to 0.4800. That file is [examples/weights-calibrated.toml](examples/weights-calibrated.toml). The tool does not load it unless you pass `--weights`.
- Snapshots age. The cohort's EPSS date is 2026-12-14 and the KEV catalog is 2026.12.11.
- Detection stubs are not detections.

More limits and the rubric: [docs/explained/how-it-works.md](docs/explained/how-it-works.md).

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

[Changelog](CHANGELOG.md) · [Citation](CITATION.cff) · [Contributing](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md)

```bash
make verify
```

That runs ruff, mypy, pytest, and checks this README still contains the measurement block above.
