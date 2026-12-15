# Measurement

The [triage score](triage-score.md) is checked here against public labels. It is still a triage aid. A higher [AUROC](auroc.md) does not mean the tool predicts which CVE will be exploited next week.

## What was measured

Two labels, both taken from public files retrieved on 2026-12-15:

- **KEV.** The CVE id is in the CISA catalog `2026.12.11` (1826 records). This is the label the weight search uses.
- **EPSS high.** The FIRST score dated 2026-12-14 is at least 0.10. The default score already reads EPSS, so this second label is a circularity check, not a second product claim.

The frame is every non-rejected CVE in the NVD 2.0 yearly feeds for id-years 2021 through 2026 whose `published` timestamp falls in `[2023-01-01, 2026-01-01)`. That is 115187 CVEs. 528 of them are in the KEV catalog.

The cohort keeps all 528 KEV rows and 400 other rows drawn with `random.Random(20261215)` after sorting ids. It is stratified. It is not a simple random sample of NVD, and the cohort precision is not the precision you would see on a random CVE.

The split is half and half, stratified again with the same seed. Train selects weights. Test is scored once.

Exposure is 2 on every row, so the exposure weight cannot change the order. The grid varies exploitability, impact, and detection gap over the integers 0 through 4, and drops the all-zero corner. Band cuts stay 0.75 / 0.50 / 0.25.

A candidate is shipped only if test AUROC rises by at least 0.02 and the accelerate false-positive rate does not rise. The search itself maximises training AUROC only. The false-positive gate is what stopped a candidate that deletes impact.

## The block `make verify` checks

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

## How to rebuild the cohort

The raw feeds are not in the git tree. Download them, then:

```bash
python3 scripts/build_cohort.py \
  --feeds /path/to/feeds \
  --out samples/measured \
  --retrieved-at 2026-12-15T10:31:00Z
```

Feed URLs and sha256 values are in `samples/measured/PROVENANCE.json`. A later download will not match those hashes. NVD and the KEV catalog are U.S. government works. The EPSS file is FIRST's daily CSV, linked from `https://epss.empiricalsecurity.com/epss_scores-2026-12-14.csv.gz`. FIRST's guidance is that the API is for lookups and the daily CSV is the right source for bulk data. Intake calls the API for one CVE. The committed file is the compact cohort, not the full feeds.

## Earlier twelve-CVE result

Before this cohort, the same default weights were scored on twelve famous CVEs and produced AUROC 0.4722. That result is unchanged and is written up in [famous-set.md](famous-set.md). The cohort AUROC is higher because a random non-KEV CVE is often not a critical network bug. The famous set is mostly critical network bugs, in KEV or not.
