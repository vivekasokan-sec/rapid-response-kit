"""Stakeholder summary. Known facts are filled. Unknowns stay blank on purpose."""

from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.notice import AUTHORIZED_USE
from rapid_response_kit.scoring.score import ScoreResult
from rapid_response_kit.textutil import md_escape


def render_summary(facts: VulnerabilityFacts, score: ScoreResult) -> str:
    cvss_line = "No CVSS v3 score was selected."
    if facts.cvss is not None:
        cvss_line = (
            f"CVSS {facts.cvss.version} {facts.cvss.base_score:.1f} {facts.cvss.base_severity} "
            f"({facts.cvss.vector}), source {facts.cvss.source}, type {facts.cvss.metric_type}."
        )
    if facts.epss is None:
        epss_line = "EPSS had no row for this CVE on the snapshot."
    else:
        epss_line = (
            f"EPSS probability {facts.epss.score_raw} "
            f"(percentile {facts.epss.percentile_raw}) dated {facts.epss.score_date}."
        )
    if facts.kev.present:
        kev_line = (
            f"In CISA KEV {facts.kev.catalog_version}, added {facts.kev.date_added}, "
            f"due {facts.kev.due_date}, ransomware use {facts.kev.ransomware_use}."
        )
    else:
        kev_line = (
            f"Not in CISA KEV {facts.kev.catalog_version} (released {facts.kev.date_released})."
        )
    unknowns = [
        "Which of our systems run the affected component.",
        "Whether a path from an untrusted network exists.",
    ]
    if score.exposure_assumed:
        unknowns.insert(0, "The exposure score. The number in this pack is the unassessed default.")
    if facts.cvss is None:
        unknowns.append("A CVSS v3 base score from NVD. None was selected.")
    lines = [
        f"# Stakeholder summary: {facts.cve_id}",
        "",
        AUTHORIZED_USE,
        "",
        "## Decision",
        "",
        f"Operational action: **{score.operational_action}**.",
        "",
        score.operational_reason,
        "",
        (
            f"Blind priority {score.blind_priority:.4f} "
            f"({_fmt(score.numerator)} / {_fmt(score.denominator)}), band {score.band}. "
            "The blind number ignores KEV membership."
        ),
        "",
        "## What we know",
        "",
        cvss_line,
        "",
        epss_line,
        "",
        kev_line,
        "",
        "NVD description:",
        "",
        _quote(facts.description or "The NVD record had no English description."),
        "",
    ]
    if facts.kev.short_description:
        lines.extend(["KEV short description:", "", _quote(facts.kev.short_description), ""])
    lines.extend(["## What we do not know", ""])
    for item in unknowns:
        lines.append(f"- {item}")
    lines.extend(
        [
            "",
            "## What we are asking",
            "",
            "- Business owner:",
            "- Systems in scope:",
            "- Decision needed by:",
            "- Approve an emergency change, or wait for the exposure checklist:",
            "",
            "## Clock",
            "",
            "This pack does not start the clock. When the response starts, run "
            f"`rrk timeline init {facts.cve_id} --state timeline.json`. "
            "The windows are 0-24h, 24-48h, and 48-72h from that start.",
            "",
            "## Sources",
            "",
        ]
    )
    if not facts.sources:
        lines.append("No source stamps were stored with these facts.")
    for source in facts.sources:
        lines.append(f"- {source.name}: {source.url} (retrieved {source.retrieved_at})")
    lines.append("")
    return "\n".join(lines)


def _quote(text: str) -> str:
    body = md_escape(text).replace("\r\n", "\n").replace("\r", "\n").strip()
    return "\n".join(f"> {line}" if line else ">" for line in body.split("\n"))


def _fmt(value: float) -> str:
    if value.is_integer():
        return str(int(value))
    return f"{value:.4f}"
