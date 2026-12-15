"""Exposure-check checklist. It asks questions. It does not answer them."""

from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.scoring.score import ScoreResult
from rapid_response_kit.textutil import md_cell


def checklist_items(facts: VulnerabilityFacts, score: ScoreResult) -> list[str]:
    items = [
        "Confirm the CVE id and vulnStatus against the saved NVD snapshot before you act on it.",
        "List the products and versions you actually run. CPE statements are not an inventory.",
        (
            "Record whether any untrusted network path can reach the component. "
            "This tool does not scan."
        ),
        "Replace the exposure score with evidence. Keep the 0-3 rubric definition you used.",
        (
            "Read the NVD description for scope limits. "
            "The score does not interpret phrases like 'only if'."
        ),
    ]
    if score.exposure_assumed:
        items.append(
            "Exposure was assumed from the default. Do not brief that number as a finding."
        )
    if facts.cvss is None:
        items.append("No CVSS v3 score was selected. Do not backfill one from memory.")
    elif facts.cvss_note:
        items.append(
            "The selected CVSS score needs a note. "
            "Read cvss_note and the alternate scores before you quote a number."
        )
    if facts.epss is None:
        items.append("EPSS had no row. Do not treat a missing score as a low score.")
    if facts.kev.present:
        items.append(
            "Copy the KEV required action and due date into the mitigation table. "
            f"Due date on this snapshot: {facts.kev.due_date or 'not stated'}."
        )
    else:
        items.append(
            "This CVE was not in the KEV snapshot. "
            "Absence is not a finding that nobody is using it."
        )
    if not facts.kev.count_matches_records:
        items.append(
            "The KEV count field did not match the number of records in the file. "
            "Treat the catalog copy as suspect until you refresh it."
        )
    if score.detection_gap >= 2:
        items.append(
            "Detection readiness is 0 or 1. Name a log owner before the 24-48h window ends."
        )
    items.append(
        "Open every vendor advisory and patch link in the mitigation table "
        "and write down the fixed version yourself."
    )
    items.append(
        "Decide the operational action with someone who owns the system. "
        "The band is an input to that decision."
    )
    return items


def render_checklist(facts: VulnerabilityFacts, score: ScoreResult) -> str:
    lines = [
        f"# Exposure checklist: {facts.cve_id}",
        "",
        "Work the boxes in order. Leave a box open if you do not have the evidence.",
        "",
    ]
    for item in checklist_items(facts, score):
        lines.append(f"- [ ] {item}")
    lines.extend(["", "## CPE applicability in this snapshot", ""])
    if not facts.cpes:
        lines.append("No CPE criteria were in the snapshot.")
    else:
        lines.append(
            f"{facts.cpe_total} vulnerable CPE criteria were parsed"
            f"{' (list truncated)' if facts.cpe_truncated else ''}."
        )
        lines.append("")
        for cpe in facts.cpes:
            lines.append(f"- `{cpe}`")
    if facts.kev.cwes:
        lines.extend(
            [
                "",
                "## CWE codes on the KEV entry",
                "",
                "These are not inputs to the blind score. NVD weaknesses are.",
                "",
            ]
        )
        for cwe in facts.kev.cwes:
            lines.append(f"- {cwe}")
    alternates = [item for item in facts.cvss_alternates if not item.selected]
    if alternates:
        lines.extend(
            [
                "",
                "## Other CVSS scores on the NVD record",
                "",
                "| Family | Type | Source | Score | Vector |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for alternate in alternates:
            score_text = "" if alternate.base_score is None else f"{alternate.base_score:.1f}"
            lines.append(
                "| "
                + " | ".join(
                    [
                        md_cell(alternate.metric_family),
                        md_cell(alternate.metric_type),
                        md_cell(alternate.source),
                        md_cell(score_text),
                        md_cell(alternate.vector or ""),
                    ]
                )
                + " |"
            )
    lines.append("")
    return "\n".join(lines)
