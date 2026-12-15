"""Rebuild sample facts from local copies of the public JSON feeds.

This script does not open a network connection. Download the three files
yourself, then point it at them. See samples/PROVENANCE.md for the URLs and
the hashes of the copies used for the committed snapshot.
"""

import argparse
import hashlib
import json
from pathlib import Path

from rapid_response_kit.generate.pack import write_pack
from rapid_response_kit.intake.assemble import assemble_facts
from rapid_response_kit.jsonio import dump_json
from rapid_response_kit.models import SourceStamp
from rapid_response_kit.scoring.score import score_facts
from rapid_response_kit.sources import KEV_CATALOG_URL, epss_cve_url, nvd_cve_url

# KEV membership checked against catalogVersion 2026.12.11 on 2026-12-15.
LABELLED: tuple[tuple[str, bool], ...] = (
    ("CVE-2021-44228", True),
    ("CVE-2023-23397", True),
    ("CVE-2017-0144", True),
    ("CVE-2024-3400", True),
    ("CVE-2021-3156", True),
    ("CVE-2020-1472", True),
    ("CVE-2024-6387", False),
    ("CVE-2023-38545", False),
    ("CVE-2022-42889", False),
    ("CVE-2024-3094", False),
    ("CVE-2020-1971", False),
    ("CVE-2022-37434", False),
)

PACKS = ("CVE-2021-44228", "CVE-2023-23397", "CVE-2024-6387")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nvd", type=Path, required=True)
    parser.add_argument("--kev", type=Path, required=True)
    parser.add_argument("--epss", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="Directory for samples/")
    parser.add_argument("--retrieved-at", default="2026-12-15T09:12:07Z")
    args = parser.parse_args()

    nvd_body = json.loads(args.nvd.read_text(encoding="utf-8"))
    kev_body = json.loads(args.kev.read_text(encoding="utf-8"))
    epss_body = json.loads(args.epss.read_text(encoding="utf-8"))
    facts_dir = args.out / "facts"
    facts_dir.mkdir(parents=True, exist_ok=True)
    items = []
    for cve_id, kev_label in LABELLED:
        sources = (
            SourceStamp("nvd", nvd_cve_url(cve_id), args.retrieved_at),
            SourceStamp("kev", KEV_CATALOG_URL, args.retrieved_at),
            SourceStamp("epss", epss_cve_url(cve_id), args.retrieved_at),
        )
        facts = assemble_facts(cve_id, nvd_body, kev_body, epss_body, sources)
        if facts.kev.present != kev_label:
            raise SystemExit(f"{cve_id} KEV presence {facts.kev.present} != label {kev_label}")
        dump_json(facts_dir / f"{cve_id}.json", facts.to_dict())
        items.append({"cve_id": cve_id, "kev": kev_label, "facts": f"facts/{cve_id}.json"})
        if cve_id in PACKS:
            score = score_facts(facts, exposure=2)
            write_pack(facts, score, args.out / "packs" / cve_id)
    dump_json(
        args.out / "labelled_set.json",
        {
            "name": "historical-cve-kev-snapshot",
            "exposure": 2,
            "positive_if_band_at_or_above": "accelerate",
            "items": items,
        },
    )
    provenance = {
        "retrieved_at": args.retrieved_at,
        "nvd_sha256": _sha256(args.nvd),
        "kev_sha256": _sha256(args.kev),
        "epss_sha256": _sha256(args.epss),
        "nvd_timestamp": nvd_body.get("timestamp"),
        "kev_catalog_version": kev_body.get("catalogVersion"),
        "kev_date_released": kev_body.get("dateReleased"),
        "kev_count": kev_body.get("count"),
        "epss_score_date": epss_body["data"][0]["date"] if epss_body.get("data") else None,
        "cve_ids": [cve_id for cve_id, _label in LABELLED],
    }
    dump_json(args.out / "PROVENANCE.json", provenance)
    print(f"wrote {len(items)} fact files under {facts_dir}")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


if __name__ == "__main__":
    main()
