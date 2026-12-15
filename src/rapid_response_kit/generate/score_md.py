"""Short Markdown rendering of a score, for the pack and for `rrk score`."""

from rapid_response_kit.scoring.score import ScoreResult
from rapid_response_kit.textutil import md_cell


def render_score(score: ScoreResult) -> str:
    lines = [
        f"# Score: {score.cve_id}",
        "",
        f"Blind priority: {score.blind_priority:.4f}",
        f"Band: {score.band}",
        f"Operational action: {score.operational_action}",
        "",
        score.operational_reason,
        "",
        "| Dimension | Score | Why |",
        "| --- | --- | --- |",
    ]
    for dimension in (
        score.exploitability,
        score.exposure,
        score.impact,
        score.detection_readiness,
    ):
        flags = ""
        if dimension.flags:
            flags = " Flags: " + ", ".join(dimension.flags) + "."
        lines.append(
            "| "
            + " | ".join(
                (
                    md_cell(dimension.name),
                    str(dimension.score),
                    md_cell(dimension.rationale + flags),
                )
            )
            + " |"
        )
    lines.extend(
        [
            "",
            f"Detection gap (3 minus detection readiness): {score.detection_gap}.",
            "",
            (
                "Weights: "
                f"exploitability {score.weights.exploitability:g}, "
                f"exposure {score.weights.exposure:g}, "
                f"impact {score.weights.impact:g}, "
                f"detection gap {score.weights.detection_gap:g}."
            ),
            "",
        ]
    )
    return "\n".join(lines)
