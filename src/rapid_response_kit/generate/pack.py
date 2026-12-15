"""Assemble the response pack as Markdown files plus one JSON document."""

from pathlib import Path
from typing import Any

from rapid_response_kit import __version__
from rapid_response_kit.generate.checklist import checklist_items, render_checklist
from rapid_response_kit.generate.mitigation import mitigation_rows, render_mitigation
from rapid_response_kit.generate.score_md import render_score
from rapid_response_kit.generate.sigma_stub import render_detection_stub, sigma_document
from rapid_response_kit.generate.summary import render_summary
from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.notice import AUTHORIZED_USE
from rapid_response_kit.scoring.score import ScoreResult

PACK_MARKDOWN = (
    "exposure-checklist.md",
    "detection-stub.md",
    "mitigation-table.md",
    "stakeholder-summary.md",
    "score.md",
)


def pack_document(facts: VulnerabilityFacts, score: ScoreResult) -> dict[str, Any]:
    return {
        "pack_version": 1,
        "generator": "rapid-response-kit",
        "generator_version": __version__,
        "authorized_use": AUTHORIZED_USE,
        "cve_id": facts.cve_id,
        "blind_priority": score.blind_priority,
        "band": score.band,
        "operational_action": score.operational_action,
        "operational_reason": score.operational_reason,
        "checklist": [{"text": item, "state": "open"} for item in checklist_items(facts, score)],
        "mitigation": mitigation_rows(facts),
        "detection_stub": {
            "sigma": sigma_document(facts, score),
            "hypotheses": [item.to_dict() for item in score.attack_hypotheses],
        },
        "markdown_files": list(PACK_MARKDOWN),
    }


def render_pack(facts: VulnerabilityFacts, score: ScoreResult) -> dict[str, str]:
    document = pack_document(facts, score)
    return {
        "exposure-checklist.md": render_checklist(facts, score),
        "detection-stub.md": render_detection_stub(facts, score),
        "mitigation-table.md": render_mitigation(facts),
        "stakeholder-summary.md": render_summary(facts, score),
        "score.md": render_score(score),
        "score.json": _dumps(score.to_dict()),
        "facts.json": _dumps(facts.to_dict()),
        "pack.json": _dumps(document),
    }


def write_pack(facts: VulnerabilityFacts, score: ScoreResult, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, text in render_pack(facts, score).items():
        (out_dir / name).write_text(text, encoding="utf-8")


def _dumps(payload: dict[str, Any]) -> str:
    import json

    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
