"""Parse the CISA Known Exploited Vulnerabilities catalog.

Field meanings used in the pack are taken from the catalog schema retrieved
2026-12-15 from
https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json
``forensicTriage`` is stored and displayed. It is not a scoring input.
"""

import re
from typing import Any

from rapid_response_kit.errors import SourceError
from rapid_response_kit.models import KevFacts

_CWE_ID = re.compile(r"^CWE-\d+$")


def parse_kev(body: dict[str, Any], cve_id: str) -> KevFacts:
    if not isinstance(body, dict):
        raise SourceError("KEV catalog was not a JSON object")
    vulnerabilities = body.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise SourceError("KEV catalog is missing a vulnerabilities array")
    catalog_count = body.get("count")
    if catalog_count is not None and (
        isinstance(catalog_count, bool) or not isinstance(catalog_count, int)
    ):
        raise SourceError("KEV count must be an integer when it is present")
    version = body.get("catalogVersion")
    released = body.get("dateReleased")
    seen: set[str] = set()
    duplicate = False
    entry: dict[str, Any] | None = None
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        item_id = item.get("cveID")
        if not isinstance(item_id, str):
            continue
        if item_id in seen:
            duplicate = True
            continue
        seen.add(item_id)
        if item_id == cve_id and entry is None:
            entry = item
    records = len(vulnerabilities)
    count_matches = catalog_count == records
    catalog_version = version if isinstance(version, str) else None
    date_released = released if isinstance(released, str) else None
    catalog_count_value = catalog_count if isinstance(catalog_count, int) else None
    if entry is None:
        return KevFacts(
            present=False,
            catalog_version=catalog_version,
            date_released=date_released,
            catalog_count=catalog_count_value,
            records_in_feed=records,
            count_matches_records=count_matches,
            duplicate_ids=duplicate,
        )
    cwes_raw = entry.get("cwes") or []
    cwes: tuple[str, ...] = ()
    if isinstance(cwes_raw, list):
        cwes = tuple(item for item in cwes_raw if isinstance(item, str) and _CWE_ID.fullmatch(item))
    return KevFacts(
        present=True,
        catalog_version=catalog_version,
        date_released=date_released,
        catalog_count=catalog_count_value,
        records_in_feed=records,
        count_matches_records=count_matches,
        duplicate_ids=duplicate,
        date_added=_opt(entry.get("dateAdded")),
        due_date=_opt(entry.get("dueDate")),
        vendor_project=_opt(entry.get("vendorProject")),
        product=_opt(entry.get("product")),
        name=_opt(entry.get("vulnerabilityName")),
        short_description=_opt(entry.get("shortDescription")),
        required_action=_opt(entry.get("requiredAction")),
        ransomware_use=_opt(entry.get("knownRansomwareCampaignUse")),
        notes=_opt(entry.get("notes")),
        cwes=cwes,
        forensic_triage=_opt(entry.get("forensicTriage")),
    )


def _opt(value: Any) -> str | None:
    return value if isinstance(value, str) else None
