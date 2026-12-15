# Third-party components and data

This tool has no runtime dependencies. The notices below are the same text as [NOTICE](NOTICE). Nothing here is a claim of endorsement.

## NVD and CVE records

Present in `samples/facts/`, `samples/packs/`, `docs/sample-output/`, and the fields of `samples/measured/cohort.jsonl`. Intake also calls the NVD API at runtime.

This product uses the NVD API but is not endorsed or certified by the NVD.

CVE™ Record data is used under the CVE Terms of Use, https://www.cve.org/Legal/TermsOfUse. MITRE grants a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute CVE, provided that MITRE's copyright designation and this license are reproduced in the copy. Copyright © 1999-2026, The MITRE Corporation.

## CISA Known Exploited Vulnerabilities catalog

Present as KEV flags, dates, and required-action text in `samples/facts/`, `samples/packs/`, and `samples/measured/cohort.jsonl`.

CISA Known Exploited Vulnerabilities catalog data is distributed under Creative Commons CC0 1.0. Use of the data does not authorize use of the CISA logo or DHS seal and does not imply endorsement by CISA or DHS.

## FIRST EPSS

Scores in `samples/measured/cohort.jsonl`, and the single-CVE rows in `samples/facts/`. Intake calls the API for one CVE. FIRST's guidance is that the API is for lookups and the daily CSV is the right source for bulk data. The committed cohort was built from the daily CSV dated 2026-12-14.

EPSS scores are published by the EPSS Special Interest Group at FIRST, https://www.first.org/epss/. Copyright © 2015-2026 Forum of Incident Response and Security Teams, Inc. Scores are free to use; attribution is requested.

## MITRE CWE

Names in `docs/framework-ids.md` and in generated score text, taken from the CWE 1000 view.

CWE™ names and identifiers are used under the CWE Terms of Use, https://cwe.mitre.org/about/termsofuse.html: free to use for research, development and commercial purposes, on the condition that MITRE's copyright designation and the license are reproduced in any copy. Copyright © 2006–2026, The MITRE Corporation.

## MITRE ATT&CK

Technique names and ids in `docs/framework-ids.md` (T1190, T1210, T1068, T1203) and the hypothesis lines a pack may print.

MITRE ATT&CK® is used under the ATT&CK Terms of Use, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/. The MITRE Corporation grants a non-exclusive, royalty-free license to use ATT&CK for research, development, and commercial purposes. Any copy made for such purposes is authorized provided that MITRE's copyright designation and this license are reproduced in the copy. "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

## Development tools

Not imported by the package. The hash lock in `requirements-dev.txt` pins them for tests and for the container image.

- mypy, MIT
- pytest, MIT
- ruff, MIT
- setuptools, MIT
- wheel, MIT

## Sigma stubs

The detection stub is generated here. Its rule id is a UUID5 of this project's own URL, so it is not a SigmaHQ rule. The Sigma specification is not copied into this repository.
