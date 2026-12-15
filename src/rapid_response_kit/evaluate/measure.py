"""Rank a labelled set against KEV membership.

The label is the ``kev`` boolean in the label file. The score under test is the
blind priority at a fixed exposure. KEV is not an input to that number.

The precommitted 72-hour operating point is the ``accelerate`` band or higher
(blind priority >= 0.50 with the default bands). ``act-now`` is a second
operating point defined by the same bands, reported so a reader can see the
tradeoff. Neither cut was chosen by searching this sample.

Recall is the fraction of KEV-labelled CVEs at or above the operating point.
The false-positive rate is the fraction of non-KEV CVEs at or above it.
AUROC is the probability that a random KEV CVE scores strictly above a random
non-KEV CVE, with ties counted as one half. On a set this small, one CVE moves
the rate by 1/n.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rapid_response_kit.errors import UsageError
from rapid_response_kit.jsonio import load_json
from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.scoring.score import ScoreResult, score_facts
from rapid_response_kit.scoring.weights import (
    BAND_ACCELERATE,
    BAND_ACT_NOW,
    Weights,
    band_at_or_above,
)


@dataclass(frozen=True)
class ScoredLabel:
    cve_id: str
    kev_label: bool
    facts_kev_present: bool
    label_matches_facts: bool
    blind_priority: float
    band: str
    rank: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "kev_label": self.kev_label,
            "facts_kev_present": self.facts_kev_present,
            "label_matches_facts": self.label_matches_facts,
            "blind_priority": self.blind_priority,
            "band": self.band,
            "rank": self.rank,
        }


@dataclass(frozen=True)
class OperatingPoint:
    name: str
    rule: str
    tp: int
    fp: int
    tn: int
    fn: int
    recall: float | None
    false_positive_rate: float | None
    precision: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "rule": self.rule,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "recall": self.recall,
            "false_positive_rate": self.false_positive_rate,
            "precision": self.precision,
        }


@dataclass(frozen=True)
class Measurement:
    n: int
    positives: int
    negatives: int
    exposure: int
    auroc: float | None
    label_mismatches: int
    primary: OperatingPoint
    act_now: OperatingPoint
    rows: tuple[ScoredLabel, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "measurement_version": 1,
            "n": self.n,
            "positives": self.positives,
            "negatives": self.negatives,
            "exposure": self.exposure,
            "auroc": self.auroc,
            "label_mismatches": self.label_mismatches,
            "primary_operating_point": self.primary.to_dict(),
            "act_now_operating_point": self.act_now.to_dict(),
            "rows": [row.to_dict() for row in self.rows],
        }


def auroc(scores: list[float], labels: list[bool]) -> float | None:
    positives = [score for score, label in zip(scores, labels, strict=True) if label]
    negatives = [score for score, label in zip(scores, labels, strict=True) if not label]
    if not positives or not negatives:
        return None
    wins = 0.0
    for positive in positives:
        for negative in negatives:
            if positive > negative:
                wins += 1.0
            elif positive == negative:
                wins += 0.5
    return wins / (len(positives) * len(negatives))


def operating_point(rows: list[ScoredLabel], band: str) -> OperatingPoint:
    tp = fp = tn = fn = 0
    for row in rows:
        predicted = band_at_or_above(row.band, band)
        if predicted and row.kev_label:
            tp += 1
        elif predicted and not row.kev_label:
            fp += 1
        elif not predicted and not row.kev_label:
            tn += 1
        else:
            fn += 1
    positives = tp + fn
    negatives = fp + tn
    predicted_total = tp + fp
    return OperatingPoint(
        name=band,
        rule=f"blind band at or above {band}",
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        recall=None if positives == 0 else tp / positives,
        false_positive_rate=None if negatives == 0 else fp / negatives,
        precision=None if predicted_total == 0 else tp / predicted_total,
    )


def measure_scores(
    scored: list[tuple[VulnerabilityFacts, bool, ScoreResult]], exposure: int
) -> Measurement:
    order = sorted(scored, key=lambda item: (-item[2].blind_priority, item[0].cve_id))
    rows: list[ScoredLabel] = []
    for rank, (facts, label, score) in enumerate(order, start=1):
        rows.append(
            ScoredLabel(
                cve_id=facts.cve_id,
                kev_label=label,
                facts_kev_present=facts.kev.present,
                label_matches_facts=facts.kev.present == label,
                blind_priority=score.blind_priority,
                band=score.band,
                rank=rank,
            )
        )
    scores = [row.blind_priority for row in rows]
    labels = [row.kev_label for row in rows]
    mismatches = sum(1 for row in rows if not row.label_matches_facts)
    return Measurement(
        n=len(rows),
        positives=sum(1 for label in labels if label),
        negatives=sum(1 for label in labels if not label),
        exposure=exposure,
        auroc=auroc(scores, labels),
        label_mismatches=mismatches,
        primary=operating_point(rows, BAND_ACCELERATE),
        act_now=operating_point(rows, BAND_ACT_NOW),
        rows=tuple(rows),
    )


def load_labelled_set(
    path: Path,
    *,
    weights: Weights | None = None,
) -> tuple[int, list[tuple[VulnerabilityFacts, bool, ScoreResult]]]:
    document = load_json(path)
    exposure = document.get("exposure")
    if isinstance(exposure, bool) or not isinstance(exposure, int) or exposure not in (0, 1, 2, 3):
        raise UsageError(f"{path} exposure must be 0, 1, 2, or 3")
    items = document.get("items")
    if not isinstance(items, list) or not items:
        raise UsageError(f"{path} needs a non-empty items list")
    scored: list[tuple[VulnerabilityFacts, bool, ScoreResult]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise UsageError(f"{path} has an item that is not an object")
        cve_id = item.get("cve_id")
        label = item.get("kev")
        relative = item.get("facts")
        if (
            not isinstance(cve_id, str)
            or not isinstance(label, bool)
            or not isinstance(relative, str)
        ):
            raise UsageError(f"{path} items need cve_id, boolean kev, and facts")
        if cve_id in seen:
            raise UsageError(f"duplicate labelled CVE: {cve_id}")
        seen.add(cve_id)
        facts_path = (path.parent / relative).resolve()
        facts = VulnerabilityFacts.from_dict(load_json(facts_path))
        if facts.cve_id != cve_id:
            raise UsageError(f"{facts_path} is for {facts.cve_id}, not {cve_id}")
        scored.append((facts, label, score_facts(facts, exposure=exposure, weights=weights)))
    return exposure, scored


def measure_file(path: Path, *, weights: Weights | None = None) -> Measurement:
    exposure, scored = load_labelled_set(path, weights=weights)
    return measure_scores(scored, exposure)


def render_measurement(measurement: Measurement) -> str:
    primary = measurement.primary
    second = measurement.act_now
    lines = [
        "# Blind score against KEV labels",
        "",
        (
            f"n={measurement.n}, KEV={measurement.positives}, "
            f"not KEV={measurement.negatives}, exposure held at {measurement.exposure}."
        ),
        (
            "The blind score does not read KEV. Label mismatches, if any, "
            "are counted and not repaired."
        ),
        "",
        (
            f"Primary operating point ({primary.rule}): "
            f"recall {_rate(primary.recall)} ({primary.tp}/{primary.tp + primary.fn}), "
            f"false positive rate {_rate(primary.false_positive_rate)} "
            f"({primary.fp}/{primary.fp + primary.tn}), "
            f"precision {_rate(primary.precision)}."
        ),
        (
            f"Second operating point ({second.rule}): "
            f"recall {_rate(second.recall)} ({second.tp}/{second.tp + second.fn}), "
            f"false positive rate {_rate(second.false_positive_rate)} "
            f"({second.fp}/{second.fp + second.tn})."
        ),
        f"AUROC: {_rate(measurement.auroc)}.",
        f"Label mismatches: {measurement.label_mismatches}.",
        "",
        "| Rank | CVE | KEV label | Blind priority | Band |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in measurement.rows:
        mark = "yes" if row.kev_label else "no"
        lines.append(
            f"| {row.rank} | {row.cve_id} | {mark} | {row.blind_priority:.4f} | {row.band} |"
        )
    lines.append("")
    return "\n".join(lines)


def _rate(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.4f}"
