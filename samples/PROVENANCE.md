# Snapshot provenance

The files in `samples/facts/` and `samples/packs/` were built offline from three public responses retrieved at `2026-12-15T09:12:07Z`. `samples/PROVENANCE.json` records the sha256 of each response. A later download will not match those hashes. EPSS moves daily, and the KEV catalog is republished.

| File | sha256 | What it is |
| --- | --- | --- |
| NVD batch | `e712141de9a44509a321595ab98a91d97bc74bb76e816c0f176bff49342f772e` | CVE API 2.0, `totalResults` 14, `timestamp` `2026-12-15T09:12:07.617` |
| KEV catalog | `efe803f6ad8c0da7e5989c87c658b3ebc656f59d9b9bbc47e84506ddfc232c22` | catalogVersion `2026.12.11`, 1826 records, `dateReleased` `2026-12-11T20:18:40.5654Z` |
| EPSS | `92ea8f53d322b4419e5d22025755e5d1be3215702362b569f17b61b12e10b88f` | score date `2026-12-14` |

The NVD and EPSS calls used this CVE list, in this order:

```text
CVE-2021-44228,CVE-2023-23397,CVE-2017-0144,CVE-2024-3400,CVE-2020-1472,CVE-2021-3156,CVE-2023-38545,CVE-2024-6387,CVE-2022-42889,CVE-2024-3094,CVE-2020-1971,CVE-2024-2511,CVE-2022-37434,CVE-2021-42574
```

NVD URL: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=` plus that list.

EPSS URL: `https://api.first.org/data/v1/epss?cve=` plus that list.

KEV URL: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.

Two ids in the batch are not in the labelled set. CVE-2021-42574 and CVE-2024-2511 were fetched and then left out. CVE-2024-2511 has no `nvd@nist.gov` v3 score on that response, which is a useful parser case and not a measurement row.

The labelled set keeps twelve of the fourteen. Each facts file's `sources.*.url` is the single-CVE URL the CLI would call, not the batch URL. The body was parsed from the batch. Reference lists are capped at 12 and CPE lists at 20; the totals on the object are the counts before the cap. The CVE-2024-6387 snapshot drops one capped reference, a discussion thread that was not verified. That list has 11 entries. `references_total` is still the count from the NVD response before the cap.

The full KEV catalog is not committed. Rebuild the samples from local copies of the three responses:

```bash
python3 scripts/rebuild_snapshots.py \
  --nvd nvd.json \
  --kev kev.json \
  --epss epss.json \
  --out samples \
  --retrieved-at 2026-12-15T09:12:07Z
```

The script refuses to write a facts file whose KEV membership disagrees with the label baked into the script. After a rebuild, run:

```bash
python -m rapid_response_kit eval --labels samples/labelled_set.json
```

If you change the rubric, expect this command's output to change, and change the README in the same commit. Do not edit the rubric to make the AUROC look better.
