"""A Sigma skeleton.

The fence is a stub a person has to replace. It has the fields Sigma
specification 2.1.0 requires (title, logsource, detection with a condition)
and it does not contain a match value. Status is ``experimental`` and level is
``informational`` because nothing here has been tried against logs.

Specification checked 2026-12-15:
https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html
"""

import uuid

from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.scoring.rubric import select_cwe_rule
from rapid_response_kit.scoring.score import ScoreResult
from rapid_response_kit.textutil import yaml_double_quoted

# RFC 4122 URL namespace. The UUID marks a locally generated stub, not a SigmaHQ rule id.
_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")

_BLURBS = {
    "network_logged": (
        "Look in the access log of the affected service for requests that should not "
        "have been allowed. Replace the placeholder with a field you collect. Take "
        "specific tokens from the vendor advisory, not from an exploit write-up."
    ),
    "partial": (
        "This class sometimes shows up in application errors or unexpected evaluation. "
        "There is no stable token in this stub. Use the vendor advisory before writing a match."
    ),
    "memory": (
        "Prefer process crashes, exploit-protection events, and unexpected child "
        "processes of the affected service. A content signature is a poor fit."
    ),
    "supply_chain": (
        "Start with the package versions in the advisory and with the integrity of the "
        "build. Do not treat a network signature as sufficient."
    ),
    "crypto": (
        "This is usually a design or configuration issue. Review the component version "
        "and its settings. A log signature is unlikely to describe it."
    ),
    "broad": (
        "The weakness id is too broad to imply a log source. Read the advisory and name "
        "the component before writing a match."
    ),
    "info_exposure": (
        "Review whether the affected service logs successful access to the data the "
        "advisory names. Do not add data values to the rule."
    ),
    "unmapped": (
        "The NVD record has no mapped weakness. "
        "Do not invent a log source. Read the advisory first."
    ),
}

_WEB = frozenset(
    {
        "CWE-22",
        "CWE-23",
        "CWE-36",
        "CWE-77",
        "CWE-78",
        "CWE-79",
        "CWE-89",
        "CWE-918",
    }
)


def chosen_kind(facts: VulnerabilityFacts) -> tuple[str, str | None]:
    """Return the kind and CWE id that drove detection readiness, if any."""

    cwe_ids = tuple(item.cwe_id for item in facts.weaknesses if item.cwe_id is not None)
    vector = None if facts.cvss is None else facts.cvss.attack_vector
    picked = select_cwe_rule(cwe_ids, vector)
    if picked is None:
        return "unmapped", None
    rule, _readiness = picked
    return rule.kind, rule.cwe_id


def sigma_document(facts: VulnerabilityFacts, score: ScoreResult) -> str:
    kind, cwe_id = chosen_kind(facts)
    category = (
        "webserver"
        if cwe_id in _WEB and facts.cvss and facts.cvss.attack_vector == "NETWORK"
        else "process_creation"
    )
    rule_id = uuid.uuid5(
        _NAMESPACE,
        f"https://github.com/vivekasokan-sec/rapid-response-kit/sigma/{facts.cve_id}",
    )
    description = (
        f"Placeholder only for {facts.cve_id}. {_BLURBS[kind]} "
        "ATT&CK tags, when present, are hypotheses from the CVSS vector, "
        "not a MITRE mapping of this CVE."
    )
    # Sigma tag character set: lowercase letters, numerals, underscores, hyphens, and dots.
    tags = ["cve." + facts.cve_id[4:].lower().replace("-", ".")]
    tags.extend(item.tag for item in score.attack_hypotheses)
    lines = [
        f"title: {yaml_double_quoted('Placeholder detection stub for ' + facts.cve_id)}",
        f"id: {yaml_double_quoted(str(rule_id))}",
        "status: experimental",
        f"description: {yaml_double_quoted(description)}",
        "author: rapid-response-kit",
        "logsource:",
        f"  category: {category}",
        "  definition: Replace this with the log you actually collect. The category is a hint.",
        "detection:",
        "  selection_placeholder:",
        "    placeholder_field: '<replace-with-a-log-field-and-value>'",
        "  condition: selection_placeholder",
        "falsepositives:",
        "  - This stub has not been matched against real logs.",
        "level: informational",
        "tags:",
    ]
    for tag in tags:
        lines.append(f"  - {tag}")
    return "\n".join(lines) + "\n"


def render_detection_stub(facts: VulnerabilityFacts, score: ScoreResult) -> str:
    kind, cwe_id = chosen_kind(facts)
    lines = [
        f"# Detection stub: {facts.cve_id}",
        "",
        "This is a skeleton for a reviewer. It is not a detection, and it is not ready to deploy.",
        "",
        f"Class used for the prose: {kind}" + (f" ({cwe_id})." if cwe_id else "."),
        "",
        _BLURBS[kind],
        "",
    ]
    if score.attack_hypotheses:
        lines.append("Vector hypotheses, checked as real ATT&CK technique ids and nothing more:")
        lines.append("")
        for item in score.attack_hypotheses:
            lines.append(f"- {item.technique_id} {item.name}. {item.reason}")
        lines.append("")
    else:
        lines.append("No ATT&CK hypothesis was produced from the CVSS vector.")
        lines.append("")
    lines.extend(
        [
            "```yaml",
            sigma_document(facts, score).rstrip("\n"),
            "```",
            "",
        ]
    )
    return "\n".join(lines)
