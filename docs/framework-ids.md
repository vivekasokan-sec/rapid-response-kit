# Framework identifiers

Every id this project emits was checked against a public source on 2026-12-15. If you add one, add the source in the same change. Do not invent an id because the name sounds right.

This project does not cite NIST SP 800-61, the NIST Cybersecurity Framework, or OWASP category ids. The 72-hour windows are this repository's clock.

## CWE

Names are the `Name` column of MITRE CWE view 1000, file `1000.csv.zip`, downloaded from <https://cwe.mitre.org/data/csv/1000.csv.zip> on 2026-12-15. The readiness kind is this project's judgment, not a CWE field.

| CWE | Name in the CSV | Kind in this rubric |
| --- | --- | --- |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | network_logged |
| CWE-23 | Relative Path Traversal | network_logged |
| CWE-36 | Absolute Path Traversal | network_logged |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | network_logged |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | network_logged |
| CWE-79 | Improper Neutralization of Input During Web Page Generation | network_logged |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | network_logged |
| CWE-287 | Improper Authentication | network_logged |
| CWE-294 | Authentication Bypass by Capture-replay | network_logged |
| CWE-306 | Missing Authentication for Critical Functionality | network_logged |
| CWE-862 | Missing Authorization | network_logged |
| CWE-863 | Incorrect Authorization | network_logged |
| CWE-918 | Server-Side Request Forgery | network_logged |
| CWE-94 | Improper Control of Generation of Code | partial |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | partial |
| CWE-502 | Deserialization of Untrusted Data | partial |
| CWE-611 | Improper Restriction of XML External Entity Reference | partial |
| CWE-917 | Improper Neutralization of Special Elements used in an Expression Language Statement | partial |
| CWE-119 | Improper Restriction of Operations within the Bounds of a Memory Buffer | memory |
| CWE-120 | Buffer Copy without Checking Size of Input | memory |
| CWE-121 | Stack-based Buffer Overflow | memory |
| CWE-122 | Heap-based Buffer Overflow | memory |
| CWE-125 | Out-of-bounds Read | memory |
| CWE-190 | Integer Overflow or Wraparound | memory |
| CWE-193 | Off-by-one Error | memory |
| CWE-269 | Improper Privilege Management | memory |
| CWE-362 | Concurrent Execution using Shared Resource with Improper Synchronization | memory |
| CWE-364 | Signal Handler Race Condition | memory |
| CWE-416 | Use After Free | memory |
| CWE-476 | NULL Pointer Dereference | memory |
| CWE-787 | Out-of-bounds Write | memory |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | info_exposure |
| CWE-20 | Improper Input Validation | broad |
| CWE-400 | Uncontrolled Resource Consumption | broad |
| CWE-506 | Embedded Malicious Code | supply_chain |
| CWE-327 | Use of a Broken or Risky Cryptographic Algorithm | crypto |
| CWE-330 | Use of Insufficiently Random Values | crypto |

`NVD-CWE-noinfo` and `NVD-CWE-Other` are not CWE ids. The parser stores them with `cwe_id` null, and detection-readiness treats that record as unmapped.

CWE-1325, "Improperly Controlled Sequential Memory Allocation", is a real view-1000 entry and is intentionally absent from the table.

## MITRE ATT&CK

Technique pages fetched on 2026-12-15. The stub tags the id. It does not claim MITRE mapped the CVE.

| Id | Name | Version | Last modified | Page |
| --- | --- | --- | --- | --- |
| T1190 | Exploit Public-Facing Application | 2.8 | 12 May 2026 | <https://attack.mitre.org/techniques/T1190/> |
| T1210 | Exploitation of Remote Services | 1.2 | 04 August 2026 | <https://attack.mitre.org/techniques/T1210/> |
| T1068 | Exploitation for Privilege Escalation | 1.6 | 24 October 2025 | <https://attack.mitre.org/techniques/T1068/> |
| T1203 | Exploitation for Client Execution | 1.5 | 24 October 2025 | <https://attack.mitre.org/techniques/T1203/> |

Sigma tag form is the specification's: lowercase, dotted, `attack.t1190`. The CVE tag is `cve.` plus the id with hyphens turned into dots, for example `cve.2021.44228`.

## Sigma

Specification 2.1.0, released 2025-08-02.

<https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html>

Required fields used here: `title`, `logsource`, and `detection` with a `condition`. `status: experimental` and `level: informational` are values the specification lists. The rule `id` is a UUID5 in the RFC 4122 URL namespace (`6ba7b811-9dad-11d1-80b4-00c04fd430c8`) of `https://github.com/vivekasokan-sec/rapid-response-kit/sigma/{cve}`, so it cannot collide with a SigmaHQ rule id. `author` on the stub is `rapid-response-kit`.

`logsource.category` is `webserver` only for CWE-22, CWE-23, CWE-36, CWE-77, CWE-78, CWE-79, CWE-89, or CWE-918 when the selected vector has AV NETWORK. Otherwise it is `process_creation`. Both category names appear in the specification's examples.

## NVD

Developer documentation, checked 2026-12-15:

- <https://nvd.nist.gov/developers/vulnerabilities>
- <https://nvd.nist.gov/developers/start-here>

CVE API 2.0 base URL: `https://services.nvd.nist.gov/rest/json/cves/2.0`. The current query parameter is `cveIds`. The older `cveId` parameter is documented as deprecated. Without an API key the public limit is 5 requests in a rolling 30 seconds. With a key the documented header is `apiKey`.

## CISA KEV

Feed, checked 2026-12-15:

`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`

Schema:

`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json`

Schema file sha256 on that date: `0d5865c98694c5bfba2c78a26caf814f406b3fce8bfb81bef79e99c7f288b0e7`.

The schema's CVE pattern is `^CVE-[0-9]{4}-[0-9]{4,19}$`. This tool uses that pattern.

`knownRansomwareCampaignUse` is `Known` or `Unknown`. The schema's description of `forensicTriage` is: 'Yes' if this vulnerability requires forensic triage per BOD 26-04; 'No' if forensic triage is not required per BOD 26-04.

The snapshot used for samples is catalogVersion `2026.12.11`, `dateReleased` `2026-12-11T20:18:40.5654Z`, `count` 1826.

## FIRST EPSS

API, checked 2026-12-15:

- <https://api.first.org/data/v1/epss>
- <https://api.first.org/epss/>

The `epss` and `percentile` fields are strings. This tool keeps the strings and refuses a value that does not parse as a probability in `[0, 1]`. The sample scores are dated `2026-12-14`. Intake uses the API for one CVE. The measured cohort was built from the daily CSV, which is the bulk source.
