"""Mitigation and patch tracking table.

Rows quote KEV and NVD. They do not invent a fixed version.
"""

from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.textutil import md_cell


def mitigation_rows(facts: VulnerabilityFacts) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    if facts.kev.present:
        detail = facts.kev.required_action or "The catalog entry has no required action text."
        if facts.kev.due_date:
            detail = f"{detail} Due {facts.kev.due_date}."
        rows.append(
            {
                "item": "KEV required action",
                "source": _kev_source(facts),
                "detail": detail,
                "owner": "unassigned",
                "status": "open",
            }
        )
    else:
        version = facts.kev.catalog_version or "unknown version"
        released = facts.kev.date_released or "unknown release time"
        rows.append(
            {
                "item": "KEV required action",
                "source": _kev_source(facts),
                "detail": (
                    f"Not present in KEV catalog {version} released {released}. "
                    "Absence is not a finding that the vulnerability is unused."
                ),
                "owner": "unassigned",
                "status": "open",
            }
        )
    if facts.kev.forensic_triage:
        rows.append(
            {
                "item": "KEV forensicTriage flag",
                "source": "CISA KEV schema",
                "detail": (
                    f"Value {facts.kev.forensic_triage}. "
                    "The schema says Yes if this vulnerability requires forensic triage "
                    "per BOD 26-04, and No if it does not. The flag is not a score input."
                ),
                "owner": "unassigned",
                "status": "open",
            }
        )
    advisory_rows = 0
    for ref in facts.references:
        if not any(tag in {"Vendor Advisory", "Patch", "Mitigation"} for tag in ref.tags):
            continue
        advisory_rows += 1
        rows.append(
            {
                "item": "Vendor advisory or patch link",
                "source": ", ".join(ref.tags) or ref.source,
                "detail": ref.url,
                "owner": "unassigned",
                "status": "open",
            }
        )
    if advisory_rows == 0:
        rows.append(
            {
                "item": "Vendor advisory or patch link",
                "source": "NVD references",
                "detail": (
                    "No reference tagged Vendor Advisory, Patch, or Mitigation "
                    "was in this snapshot."
                ),
                "owner": "unassigned",
                "status": "open",
            }
        )
    rows.append(
        {
            "item": "Fixed version",
            "source": "operator, from the advisory",
            "detail": "Record the fixed version from the vendor advisory. Do not invent one.",
            "owner": "unassigned",
            "status": "open",
        }
    )
    rows.append(
        {
            "item": "Emergency mitigation while the patch is pending",
            "source": "operator",
            "detail": "Name the control, where it sits, and what it does not cover.",
            "owner": "unassigned",
            "status": "open",
        }
    )
    rows.append(
        {
            "item": "Residual risk",
            "source": "operator",
            "detail": "What remains true after the action above, and who accepts it.",
            "owner": "unassigned",
            "status": "open",
        }
    )
    return rows


def render_mitigation(facts: VulnerabilityFacts) -> str:
    lines = [
        f"# Mitigation and patch tracking: {facts.cve_id}",
        "",
        (
            "Fill owner and status. The detail column quotes a source "
            "or leaves a blank the operator has to fill."
        ),
        "",
        "| Item | Source | Detail | Owner | Status |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in mitigation_rows(facts):
        lines.append(
            "| "
            + " | ".join(
                md_cell(row[key]) for key in ("item", "source", "detail", "owner", "status")
            )
            + " |"
        )
    lines.append("")
    return "\n".join(lines)


def _kev_source(facts: VulnerabilityFacts) -> str:
    version = facts.kev.catalog_version or "unknown"
    return f"CISA KEV {version}"
