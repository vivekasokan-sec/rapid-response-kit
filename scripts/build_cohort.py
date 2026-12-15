"""Build the measured cohort from local NVD, KEV, and EPSS files.

The feeds are not committed. Download them, then run this script. It writes a
compact cohort the scorer can replay offline.

Sampling is fixed here so a later run of the same files draws the same CVEs:

- Frame: NVD 2.0 yearly feeds, vulnStatus other than Rejected, published
  timestamp in [2023-01-01, 2026-01-01).
- Positives: every frame CVE that is in the KEV catalog.
- Negatives: 400 frame CVEs that are not in KEV, drawn with
  random.Random(20261215) after sorting ids.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import random
from pathlib import Path
from typing import Any

from rapid_response_kit.intake.nvd import cve_scoring_features
from rapid_response_kit.jsonio import dump_json

SEED = 20261215
NEGATIVE_DRAW = 400
WINDOW_START = "2023-01-01"
WINDOW_END = "2026-01-01"
FEED_YEARS = (2021, 2022, 2023, 2024, 2025, 2026)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the offline measurement cohort")
    parser.add_argument("--feeds", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--retrieved-at", required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    kev_path = args.feeds / "kev.json"
    epss_path = args.feeds / "epss.csv.gz"
    kev_ids, kev_meta = _load_kev(kev_path)
    epss, epss_date = _load_epss(epss_path)

    frame: list[dict[str, Any]] = []
    seen: set[str] = set()
    feed_meta: list[dict[str, Any]] = []
    per_year: dict[str, int] = {}
    for year in FEED_YEARS:
        path = args.feeds / f"nvdcve-2.0-{year}.json.gz"
        digest = _sha256(path)
        added = _consume_feed(path, seen, frame)
        per_year[str(year)] = added
        feed_meta.append(
            {
                "year": year,
                "file": path.name,
                "sha256": digest,
                "url": f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz",
                "in_window": added,
            }
        )
        print(f"{year}: {added} in window", flush=True)

    positives = [row for row in frame if row["cve_id"] in kev_ids]
    negatives = [row for row in frame if row["cve_id"] not in kev_ids]
    rng = random.Random(SEED)
    negatives.sort(key=lambda row: str(row["cve_id"]))
    rng.shuffle(negatives)
    drawn = negatives[:NEGATIVE_DRAW]
    for row in positives + drawn:
        hit = epss.get(str(row["cve_id"]))
        row["kev"] = row["cve_id"] in kev_ids
        if hit is None:
            row["epss"] = None
            row["percentile"] = None
        else:
            row["epss"] = hit[0]
            row["percentile"] = hit[1]
    cohort = sorted(positives + drawn, key=lambda row: str(row["cve_id"]))
    cohort_path = args.out / "cohort.jsonl"
    with cohort_path.open("w", encoding="utf-8") as handle:
        for row in cohort:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
            handle.write("\n")
    provenance = {
        "retrieved_at": args.retrieved_at,
        "window_start": WINDOW_START,
        "window_end_exclusive": WINDOW_END,
        "seed": SEED,
        "negative_draw": NEGATIVE_DRAW,
        "frame_n": len(frame),
        "frame_kev": len(positives),
        "frame_not_kev": len(negatives),
        "cohort_n": len(cohort),
        "cohort_kev": sum(1 for row in cohort if row["kev"]),
        "cohort_missing_epss": sum(1 for row in cohort if row["epss"] is None),
        "in_window_by_feed_year": per_year,
        "feeds": feed_meta,
        "kev": {
            "url": (
                "https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json"
            ),
            "sha256": _sha256(kev_path),
            **kev_meta,
        },
        "epss": {
            "url": "https://epss.empiricalsecurity.com/epss_scores-2026-12-14.csv.gz",
            "sha256": _sha256(epss_path),
            "score_date": epss_date,
        },
    }
    dump_json(args.out / "PROVENANCE.json", provenance)
    print(
        f"frame {len(frame)} kev {len(positives)} cohort {len(cohort)}",
        flush=True,
    )


def _consume_feed(path: Path, seen: set[str], frame: list[dict[str, Any]]) -> int:
    added = 0
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        document = json.load(handle)
    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise SystemExit(f"{path} has no vulnerabilities array")
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        features = cve_scoring_features(cve)
        if features is None:
            continue
        cve_id = features["cve_id"]
        if cve_id in seen:
            continue
        seen.add(cve_id)
        frame.append(features)
        added += 1
    del document
    return added


def _load_kev(path: Path) -> tuple[set[str], dict[str, Any]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    rows = document.get("vulnerabilities")
    if not isinstance(rows, list):
        raise SystemExit("KEV catalog has no vulnerabilities array")
    ids: set[str] = set()
    for item in rows:
        if isinstance(item, dict) and isinstance(item.get("cveID"), str):
            ids.add(item["cveID"])
    count = document.get("count")
    return ids, {
        "catalog_version": document.get("catalogVersion"),
        "date_released": document.get("dateReleased"),
        "count": count if isinstance(count, int) else None,
        "records": len(rows),
    }


def _load_epss(path: Path) -> tuple[dict[str, tuple[str, str]], str]:
    scores: dict[str, tuple[str, str]] = {}
    score_date = ""
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                if "score_date:" in stripped:
                    score_date = stripped.split("score_date:", 1)[1].split(",", 1)[0].strip()
                continue
            if stripped.startswith("cve,"):
                continue
            parts = stripped.split(",")
            if len(parts) < 3:
                continue
            scores[parts[0]] = (parts[1], parts[2])
    if not score_date:
        raise SystemExit("EPSS file has no score_date header")
    return scores, score_date


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


if __name__ == "__main__":
    main()
