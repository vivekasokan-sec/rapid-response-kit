# Changelog

## Unreleased

- Docs and licence notices for the NVD, CVE record, CISA KEV, FIRST EPSS, CWE, and ATT&CK material kept in this tree.
- Removed an unverified discussion link from the CVE-2024-6387 sample.
- Re-encoded the quickstart GIF.

## 0.2.0 - 2026-12-15

- Measured the default weights on a frozen cohort of 928 CVEs published in 2023–2025, with a stratified held-out half. The default weights stay. A candidate that sets impact to 0 is recorded and not shipped.
- Documented a three-machine lab: Apache/2.4.49 on VIVEKA-WEB, the CVE-2021-41773 advisory feed on VIVEKA-FTS, and intake, score, and pack on VIVEKA-CL1. A synthetic pack for `CVE-2099-4242` remains the offline quickstart.
- Escaped advisory text in Markdown tables and summaries.
- Pinned GitHub Actions by commit, pinned the container image by digest, and hash-locked the Python 3.12 development wheels.

## 0.1.0 - 2026-12-15

- Intake for one CVE from NVD API 2.0, the CISA KEV catalog, and FIRST EPSS, with a disk cache and an offline mode.
- A 0–3 triage rubric for exploitability, exposure, impact, and detection-readiness, with configurable weights.
- A Markdown response pack: exposure checklist, Sigma skeleton, mitigation table, stakeholder summary, plus JSON.
- A 72-hour timeline tracker.
- A labelled evaluation of twelve historical CVEs against KEV membership on the 2026-12-11 catalog.
