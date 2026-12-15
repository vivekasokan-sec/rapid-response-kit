# What is EPSS?

EPSS is a probability, published daily by FIRST, that a CVE will be exploited in the next 30 days. The API returns the probability and a percentile as strings. This tool keeps the strings.

Intake calls that API for one CVE. FIRST's guidance is that the API is for lookups and the daily CSV is the right source for bulk data. The committed cohort was built from the daily CSV dated 2026-12-14.

The rubric bins the probability. These cuts belong to this project. They are not a FIRST recommendation.

| Band | Probability |
| --- | --- |
| 3 | at least 0.50 |
| 2 | at least 0.10 |
| 1 | at least 0.02 |
| 0 | below 0.02 |

A missing EPSS is not a zero. The other half of exploitability, CVSS ease, stands alone and the score is flagged.

## Example

On the lab record the probability is `0.42000`, which is band 2. CVSS ease is 3. The mean, with halves rounded up, is 3.

## Why it matters

EPSS already contains observations of exploitation. Using it and then asking "does the score match KEV?" double-counts some of the same history. The [measurement](measurement.md) reports a second score with EPSS removed so that double-count is visible. Held-out AUROC against KEV drops from 0.8208 to 0.6403.
