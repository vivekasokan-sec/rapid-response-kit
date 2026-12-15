"""Composite blind score.

The number does not read KEV. ``operational_action`` does: a KEV listing floors
the action at act-now and leaves ``blind_priority`` unchanged. That split is
what makes a later comparison with KEV non-circular.
"""

from dataclasses import dataclass
from typing import Any

from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.scoring.hypotheses import AttackHypothesis, hypotheses_from_cvss
from rapid_response_kit.scoring.rubric import (
    Dimension,
    score_detection,
    score_exploitability,
    score_exposure,
    score_impact,
)
from rapid_response_kit.scoring.weights import (
    DEFAULT_WEIGHTS,
    Weights,
    band_for,
)

SCORE_VERSION = 1

_METHOD = (
    "Blind priority uses CVSS v3 ease, the EPSS band, the supplied exposure, "
    "CVSS impact, and the detection gap from NVD CWE classes. "
    "KEV membership does not change the number. "
    "A KEV listing sets operational_action to act-now."
)


@dataclass(frozen=True)
class ScoreResult:
    cve_id: str
    exploitability: Dimension
    exposure: Dimension
    impact: Dimension
    detection_readiness: Dimension
    detection_gap: int
    weights: Weights
    exposure_assumed: bool
    numerator: float
    denominator: float
    blind_priority: float
    band: str
    kev_listed: bool
    operational_action: str
    operational_reason: str
    attack_hypotheses: tuple[AttackHypothesis, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "score_version": SCORE_VERSION,
            "method": _METHOD,
            "cve_id": self.cve_id,
            "exploitability": self.exploitability.to_dict(),
            "exposure": self.exposure.to_dict(),
            "impact": self.impact.to_dict(),
            "detection_readiness": self.detection_readiness.to_dict(),
            "detection_gap": self.detection_gap,
            "weights": self.weights.to_dict(),
            "exposure_assumed": self.exposure_assumed,
            "numerator": self.numerator,
            "denominator": self.denominator,
            "blind_priority": self.blind_priority,
            "band": self.band,
            "kev_listed": self.kev_listed,
            "operational_action": self.operational_action,
            "operational_reason": self.operational_reason,
            "attack_hypotheses": [item.to_dict() for item in self.attack_hypotheses],
        }


def score_facts(
    facts: VulnerabilityFacts,
    *,
    exposure: int | None,
    weights: Weights | None = None,
) -> ScoreResult:
    chosen = weights if weights is not None else DEFAULT_WEIGHTS
    cvss = facts.cvss
    exploitability = score_exploitability(
        cvss_present=cvss is not None,
        attack_vector=None if cvss is None else cvss.attack_vector,
        attack_complexity=None if cvss is None else cvss.attack_complexity,
        privileges_required=None if cvss is None else cvss.privileges_required,
        user_interaction=None if cvss is None else cvss.user_interaction,
        epss=None if facts.epss is None else facts.epss.score,
        epss_raw=None if facts.epss is None else facts.epss.score_raw,
    )
    impact = score_impact(
        cvss_present=cvss is not None,
        confidentiality=None if cvss is None else cvss.confidentiality,
        integrity=None if cvss is None else cvss.integrity,
        availability=None if cvss is None else cvss.availability,
        scope=None if cvss is None else cvss.scope,
    )
    cwe_ids = tuple(item.cwe_id for item in facts.weaknesses if item.cwe_id is not None)
    detection = score_detection(cwe_ids, None if cvss is None else cvss.attack_vector)
    exposure_dimension, assumed = score_exposure(exposure, default=chosen.unassessed_exposure)
    gap = 3 - detection.score
    numerator = (
        chosen.exploitability * exploitability.score
        + chosen.exposure * exposure_dimension.score
        + chosen.impact * impact.score
        + chosen.detection_gap * gap
    )
    denominator = 3.0 * (
        chosen.exploitability + chosen.exposure + chosen.impact + chosen.detection_gap
    )
    priority = numerator / denominator
    band = band_for(priority, chosen)
    if facts.kev.present:
        action = "act-now"
        reason = (
            "Listed in the CISA KEV snapshot. The blind score is unchanged; "
            "the action is floored at act-now."
        )
    else:
        action = band
        reason = "Not listed in the CISA KEV snapshot. The action follows the blind band."
    return ScoreResult(
        cve_id=facts.cve_id,
        exploitability=exploitability,
        exposure=exposure_dimension,
        impact=impact,
        detection_readiness=detection,
        detection_gap=gap,
        weights=chosen,
        exposure_assumed=assumed,
        numerator=numerator,
        denominator=denominator,
        blind_priority=priority,
        band=band,
        kev_listed=facts.kev.present,
        operational_action=action,
        operational_reason=reason,
        attack_hypotheses=hypotheses_from_cvss(cvss),
    )
