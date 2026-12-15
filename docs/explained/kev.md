# What is KEV?

KEV is CISA's Known Exploited Vulnerabilities catalog. A row means CISA has evidence the vulnerability is being used, and it names a required action and a due date. `knownRansomwareCampaignUse` is `Known` or `Unknown`. `forensicTriage` is `Yes` or `No` under BOD 26-04. The schema sentence is quoted in [framework-ids.md](../framework-ids.md).

This tool copies those fields into the facts file and the checklist. It does not add them into the blind score. If `present` is true, the operational action is at least `act-now`.

## Example

`CVE-2021-44228` was added on 2021-12-10 with due date 2021-12-24. That is the incident in the README. The catalog snapshot used for the cohort is version `2026.12.11`.

## Why it matters

"Not in KEV" is not a finding that nobody is using the bug. The checklist says that. The twelve-CVE set includes `CVE-2024-3094`, which is not in that snapshot and still scores `act-now`.
