# The twelve famous CVEs

This is the earlier set. It is not a random sample. Reproduce it with:

```bash
python3 -m rapid_response_kit eval --labels samples/labelled_set.json
```

Expected output:

```text
# Blind score against KEV labels

n=12, KEV=6, not KEV=6, exposure held at 2.
The blind score does not read KEV. Label mismatches, if any, are counted and not repaired.

Primary operating point (blind band at or above accelerate): recall 1.0000 (6/6), false positive rate 0.8333 (5/6), precision 0.5455.
Second operating point (blind band at or above act-now): recall 0.8333 (5/6), false positive rate 0.6667 (4/6).
AUROC: 0.4722.
Label mismatches: 0.

| Rank | CVE | KEV label | Blind priority | Band |
| --- | --- | --- | --- | --- |
| 1 | CVE-2017-0144 | yes | 0.8519 | act-now |
| 2 | CVE-2020-1472 | yes | 0.8519 | act-now |
| 3 | CVE-2022-37434 | no | 0.8519 | act-now |
| 4 | CVE-2023-38545 | no | 0.8519 | act-now |
| 5 | CVE-2024-3094 | no | 0.8519 | act-now |
| 6 | CVE-2021-44228 | yes | 0.8148 | act-now |
| 7 | CVE-2022-42889 | no | 0.8148 | act-now |
| 8 | CVE-2023-23397 | yes | 0.7778 | act-now |
| 9 | CVE-2024-3400 | yes | 0.7778 | act-now |
| 10 | CVE-2021-3156 | yes | 0.7407 | accelerate |
| 11 | CVE-2024-6387 | no | 0.7407 | accelerate |
| 12 | CVE-2020-1971 | no | 0.4815 | schedule |
```
