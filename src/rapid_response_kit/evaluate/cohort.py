"""Held-out measurement of the blind score on the frozen public cohort.

The cohort is a stratified draw, not a simple random sample of NVD:

- every non-rejected CVE published in 2023, 2024, or 2025 that is in the KEV
  catalog snapshot
- 400 CVEs from the same window that are not in KEV, drawn with seed 20261215

Exposure is 2 on every row, so the exposure weight cannot change rank order.
The weight search therefore varies only exploitability, impact, and
detection gap, each over the integers 0 through 4, and skips the all-zero
combination. Exposure stays at 3. Band cuts are not searched.

Selection uses the training half only. The test half is scored once. A
candidate replaces the default weights only when its test AUROC against KEV
is at least 0.02 higher and its accelerate false-positive rate does not rise.
Those bars are fixed here so a small training win is not shipped.

EPSS is also stored as a label (probability at least 0.10). The default score
reads EPSS, so a high AUROC against that label is partly by construction. The
report also scores a copy of the rows with EPSS removed, which is a diagnostic
and not a second tuned model.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from typing import Any

from rapid_response_kit.evaluate.measure import auroc
from rapid_response_kit.models import (
    CvssFacts,
    EpssFacts,
    KevFacts,
    VulnerabilityFacts,
    Weakness,
)
from rapid_response_kit.scoring.score import score_facts
from rapid_response_kit.scoring.weights import (
    DEFAULT_WEIGHTS,
    Weights,
    band_at_or_above,
    band_for,
)

SEED = 20261215
EXPOSURE = 2
EPSS_HIGH = 0.10
EPSS_DATE = "2026-12-14"
ADOPT_MIN_GAIN = 0.02
_GRID = (0, 1, 2, 3, 4)


@dataclass(frozen=True)
class CohortRow:
    cve_id: str
    published: str
    kev: bool
    epss: float | None
    epss_raw: str | None
    percentile_raw: str | None
    cvss: CvssFacts | None
    cwe_ids: tuple[str, ...]


@dataclass(frozen=True)
class Axes:
    cve_id: str
    kev: bool
    epss_high: bool
    epss: float | None
    exploitability: int
    impact: int
    detection_gap: int


@dataclass(frozen=True)
class SliceMetrics:
    n: int
    positives: int
    negatives: int
    auroc: float | None
    recall: float | None
    false_positive_rate: float | None
    precision: float | None
    tp: int
    fp: int
    tn: int
    fn: int
    act_now_recall: float | None
    act_now_false_positive_rate: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "n": self.n,
            "positives": self.positives,
            "negatives": self.negatives,
            "auroc": self.auroc,
            "recall": self.recall,
            "false_positive_rate": self.false_positive_rate,
            "precision": self.precision,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "act_now_recall": self.act_now_recall,
            "act_now_false_positive_rate": self.act_now_false_positive_rate,
        }


@dataclass(frozen=True)
class CohortReport:
    frame_n: int
    frame_kev: int
    cohort_n: int
    cohort_kev: int
    train_n: int
    test_n: int
    missing_epss: int
    default_weights: Weights
    candidate: Weights
    adopted: bool
    default_train: SliceMetrics
    default_test: SliceMetrics
    candidate_train: SliceMetrics
    candidate_test: SliceMetrics
    default_test_epss: SliceMetrics
    ease_only_test_epss_auroc: float | None
    ease_only_test_kev_auroc: float | None
    spearman_epss: float | None
    adjusted_precision: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "frame_n": self.frame_n,
            "frame_kev": self.frame_kev,
            "cohort_n": self.cohort_n,
            "cohort_kev": self.cohort_kev,
            "train_n": self.train_n,
            "test_n": self.test_n,
            "missing_epss": self.missing_epss,
            "adopted": self.adopted,
            "candidate": self.candidate.to_dict(),
            "default_test": self.default_test.to_dict(),
            "candidate_test": self.candidate_test.to_dict(),
            "default_test_epss_label": self.default_test_epss.to_dict(),
            "ease_only_test_epss_auroc": self.ease_only_test_epss_auroc,
            "ease_only_test_kev_auroc": self.ease_only_test_kev_auroc,
            "spearman_epss": self.spearman_epss,
            "adjusted_precision": self.adjusted_precision,
        }


def load_cohort(path: Path) -> list[CohortRow]:
    rows: list[CohortRow] = []
    seen: set[str] = set()
    text = path.read_text(encoding="utf-8")
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_number} is not JSON") from exc
        row = _row(raw, f"{path}:{line_number}")
        if row.cve_id in seen:
            raise ValueError(f"duplicate cohort CVE: {row.cve_id}")
        seen.add(row.cve_id)
        rows.append(row)
    if not rows:
        raise ValueError(f"{path} is empty")
    return rows


def stratified_split(
    rows: list[CohortRow], seed: int = SEED
) -> tuple[list[CohortRow], list[CohortRow]]:
    """Training half, then held-out half. An odd count gives the extra row to train."""

    positives = sorted((row for row in rows if row.kev), key=lambda row: row.cve_id)
    negatives = sorted((row for row in rows if not row.kev), key=lambda row: row.cve_id)
    rng = random.Random(seed)
    rng.shuffle(positives)
    rng.shuffle(negatives)
    train = positives[: (len(positives) + 1) // 2] + negatives[: (len(negatives) + 1) // 2]
    test = positives[(len(positives) + 1) // 2 :] + negatives[(len(negatives) + 1) // 2 :]
    train.sort(key=lambda row: row.cve_id)
    test.sort(key=lambda row: row.cve_id)
    return train, test


def axes_for(rows: list[CohortRow], *, drop_epss: bool = False) -> list[Axes]:
    built: list[Axes] = []
    for row in rows:
        facts = row_to_facts(row, drop_epss=drop_epss)
        score = score_facts(facts, exposure=EXPOSURE)
        epss_high = row.epss is not None and row.epss >= EPSS_HIGH
        built.append(
            Axes(
                cve_id=row.cve_id,
                kev=row.kev,
                epss_high=epss_high,
                epss=row.epss,
                exploitability=score.exploitability.score,
                impact=score.impact.score,
                detection_gap=score.detection_gap,
            )
        )
    return built


def priority_of(axes: Axes, weights: Weights) -> float:
    numerator = (
        weights.exploitability * axes.exploitability
        + weights.exposure * EXPOSURE
        + weights.impact * axes.impact
        + weights.detection_gap * axes.detection_gap
    )
    denominator = 3.0 * (
        weights.exploitability + weights.exposure + weights.impact + weights.detection_gap
    )
    return numerator / denominator


def select_weights(train: list[Axes]) -> Weights:
    """Maximise training AUROC against KEV. Ties break toward the default weights."""

    best: Weights | None = None
    best_key: tuple[float, float, float, float, float] | None = None
    for weights in candidate_weights():
        metrics = metrics_for(train, weights, label="kev")
        auroc_value = -1.0 if metrics.auroc is None else metrics.auroc
        distance = (
            abs(weights.exploitability - DEFAULT_WEIGHTS.exploitability)
            + abs(weights.impact - DEFAULT_WEIGHTS.impact)
            + abs(weights.detection_gap - DEFAULT_WEIGHTS.detection_gap)
        )
        key = (
            auroc_value,
            -distance,
            weights.exploitability,
            weights.impact,
            weights.detection_gap,
        )
        if best_key is None or key > best_key:
            best_key = key
            best = weights
    if best is None:
        raise ValueError("weight grid was empty")
    return best


def candidate_weights() -> tuple[Weights, ...]:
    found: list[Weights] = []
    for exploitability, impact, detection_gap in product(_GRID, repeat=3):
        if exploitability == 0 and impact == 0 and detection_gap == 0:
            continue
        found.append(
            Weights(
                exploitability=float(exploitability),
                exposure=DEFAULT_WEIGHTS.exposure,
                impact=float(impact),
                detection_gap=float(detection_gap),
                act_now=DEFAULT_WEIGHTS.act_now,
                accelerate=DEFAULT_WEIGHTS.accelerate,
                schedule=DEFAULT_WEIGHTS.schedule,
                unassessed_exposure=DEFAULT_WEIGHTS.unassessed_exposure,
            )
        )
    return tuple(found)


def metrics_for(rows: list[Axes], weights: Weights, *, label: str) -> SliceMetrics:
    scores: list[float] = []
    labels: list[bool] = []
    bands: list[str] = []
    for row in rows:
        priority = priority_of(row, weights)
        scores.append(priority)
        bands.append(band_for(priority, weights))
        labels.append(row.kev if label == "kev" else row.epss_high)
    return _slice(scores, labels, bands)


def build_report(
    rows: list[CohortRow],
    *,
    frame_n: int,
    frame_kev: int,
) -> CohortReport:
    train_rows, test_rows = stratified_split(rows)
    train = axes_for(train_rows)
    test = axes_for(test_rows)
    candidate = select_weights(train)
    default_test = metrics_for(test, DEFAULT_WEIGHTS, label="kev")
    candidate_test = metrics_for(test, candidate, label="kev")
    default_auc = -1.0 if default_test.auroc is None else default_test.auroc
    candidate_auc = -1.0 if candidate_test.auroc is None else candidate_test.auroc
    default_fpr = default_test.false_positive_rate
    candidate_fpr = candidate_test.false_positive_rate
    # AUROC alone would ship a weight set that deletes impact and raises the
    # accelerate false-positive rate. Both gates have to pass.
    adopted = (
        candidate_auc >= default_auc + ADOPT_MIN_GAIN
        and default_fpr is not None
        and candidate_fpr is not None
        and candidate_fpr <= default_fpr
    )
    test_epss = metrics_for(test, DEFAULT_WEIGHTS, label="epss")
    ease_test = axes_for(test_rows, drop_epss=True)
    ease_epss = metrics_for(ease_test, DEFAULT_WEIGHTS, label="epss")
    ease_kev = metrics_for(ease_test, DEFAULT_WEIGHTS, label="kev")
    paired = [(row.epss, priority_of(row, DEFAULT_WEIGHTS)) for row in test if row.epss is not None]
    spearman = None
    if len(paired) >= 2:
        spearman = _spearman([item[0] for item in paired], [item[1] for item in paired])
    return CohortReport(
        frame_n=frame_n,
        frame_kev=frame_kev,
        cohort_n=len(rows),
        cohort_kev=sum(1 for row in rows if row.kev),
        train_n=len(train_rows),
        test_n=len(test_rows),
        missing_epss=sum(1 for row in rows if row.epss is None),
        default_weights=DEFAULT_WEIGHTS,
        candidate=candidate,
        adopted=adopted,
        default_train=metrics_for(train, DEFAULT_WEIGHTS, label="kev"),
        default_test=default_test,
        candidate_train=metrics_for(train, candidate, label="kev"),
        candidate_test=candidate_test,
        default_test_epss=test_epss,
        ease_only_test_epss_auroc=ease_epss.auroc,
        ease_only_test_kev_auroc=ease_kev.auroc,
        spearman_epss=spearman,
        adjusted_precision=_adjusted_precision(
            default_test.recall,
            default_test.false_positive_rate,
            frame_kev / frame_n if frame_n else 0.0,
        ),
    )


def render_report(report: CohortReport) -> str:
    default = report.default_test
    chosen = report.candidate_test
    epss = report.default_test_epss
    if report.adopted:
        decision = "Both ship gates pass, so the candidate replaces the default weights."
    else:
        decision = (
            "Ship gates: test AUROC must rise by at least 0.02, and the accelerate "
            "false-positive rate must not rise. "
            f"Default test AUROC {_fmt(default.auroc)}, candidate {_fmt(chosen.auroc)}. "
            f"Default test false-positive rate {_fmt(default.false_positive_rate)}, "
            f"candidate {_fmt(chosen.false_positive_rate)}. "
            "The tool still ships the default weights."
        )
        if report.candidate.impact == 0:
            decision += (
                " The candidate's impact weight is 0. "
                "That ranks KEV membership and drops damage, so the file stays a "
                "comparison, not the score the pack uses."
            )
    lines = [
        "# Cohort measurement",
        "",
        (f"Frame: {report.frame_n} non-rejected NVD CVEs published in [2023-01-01, 2026-01-01)."),
        (
            f"Cohort: all {report.frame_kev} KEV members in that frame, plus "
            f"{report.cohort_n - report.cohort_kev} non-KEV CVEs drawn with seed {SEED}."
        ),
        (
            f"Split: train {report.train_n}, held-out test {report.test_n}, "
            f"stratified by KEV, seed {SEED}. Exposure held at {EXPOSURE}."
        ),
        f"Rows with no EPSS score: {report.missing_epss}.",
        "",
        (
            "Default weights on the held-out test: "
            f"AUROC {_fmt(default.auroc)}, "
            f"recall {_fmt(default.recall)} ({default.tp}/{default.tp + default.fn}), "
            f"false positive rate {_fmt(default.false_positive_rate)} "
            f"({default.fp}/{default.fp + default.tn}), "
            f"precision {_fmt(default.precision)}."
        ),
        (
            "Default weights, act-now cut, held-out test: "
            f"recall {_fmt(default.act_now_recall)}, "
            f"false positive rate {_fmt(default.act_now_false_positive_rate)}."
        ),
        (
            "Prevalence-adjusted precision at the default accelerate cut, "
            "using the frame KEV base rate rather than the oversampled cohort: "
            f"{_fmt(report.adjusted_precision)}."
        ),
        (
            "Candidate weights "
            f"(exploitability {report.candidate.exploitability:g}, "
            f"exposure {report.candidate.exposure:g}, "
            f"impact {report.candidate.impact:g}, "
            f"detection gap {report.candidate.detection_gap:g}) "
            "on the held-out test: "
            f"AUROC {_fmt(chosen.auroc)}, "
            f"recall {_fmt(chosen.recall)} ({chosen.tp}/{chosen.tp + chosen.fn}), "
            f"false positive rate {_fmt(chosen.false_positive_rate)} "
            f"({chosen.fp}/{chosen.fp + chosen.tn}), "
            f"precision {_fmt(chosen.precision)}."
        ),
        decision,
        "",
        (
            "EPSS label on the held-out test (probability >= 0.10), default weights: "
            f"AUROC {_fmt(epss.auroc)}, "
            f"recall {_fmt(epss.recall)}, "
            f"false positive rate {_fmt(epss.false_positive_rate)}. "
            "The score reads EPSS, so this agreement is partly by construction."
        ),
        (
            "Ease-only score (EPSS removed) on the held-out test: "
            f"AUROC against KEV {_fmt(report.ease_only_test_kev_auroc)}, "
            f"AUROC against the EPSS label {_fmt(report.ease_only_test_epss_auroc)}."
        ),
        (
            "Spearman correlation of the default score with EPSS on the held-out "
            f"test, rows that have a score: {_fmt(report.spearman_epss)}."
        ),
        "",
    ]
    return "\n".join(lines)


def row_to_facts(row: CohortRow, *, drop_epss: bool = False) -> VulnerabilityFacts:
    epss = None
    if row.epss is not None and row.epss_raw is not None and not drop_epss:
        percentile_raw = row.percentile_raw if row.percentile_raw is not None else "0"
        epss = EpssFacts(
            score=row.epss,
            score_raw=row.epss_raw,
            percentile=float(percentile_raw),
            percentile_raw=percentile_raw,
            score_date=EPSS_DATE,
        )
    return VulnerabilityFacts(
        cve_id=row.cve_id,
        vuln_status="Analyzed",
        published=row.published,
        last_modified=None,
        description="",
        nvd_source=None,
        cvss=row.cvss,
        cvss_note=None,
        cvss_alternates=(),
        weaknesses=tuple(
            Weakness(cwe_id=cwe_id, raw=cwe_id, source="nvd@nist.gov", metric_type="Primary")
            for cwe_id in row.cwe_ids
        ),
        references=(),
        references_total=0,
        references_truncated=False,
        cpes=(),
        cpe_total=0,
        cpe_truncated=False,
        epss=epss,
        kev=KevFacts(
            present=row.kev,
            catalog_version=None,
            date_released=None,
            catalog_count=None,
            records_in_feed=0,
            count_matches_records=True,
            duplicate_ids=False,
        ),
        sources=(),
    )


def _row(raw: Any, label: str) -> CohortRow:
    if not isinstance(raw, dict):
        raise ValueError(f"{label} is not an object")
    cve_id = raw.get("cve_id")
    published = raw.get("published")
    kev = raw.get("kev")
    if not isinstance(cve_id, str) or not isinstance(published, str) or not isinstance(kev, bool):
        raise ValueError(f"{label} needs cve_id, published, and boolean kev")
    epss_raw = raw.get("epss")
    percentile_raw = raw.get("percentile")
    epss: float | None
    if epss_raw is None:
        epss = None
    elif isinstance(epss_raw, str):
        epss = float(epss_raw)
        if not 0.0 <= epss <= 1.0:
            raise ValueError(f"{label} EPSS is outside 0 to 1")
    else:
        raise ValueError(f"{label} epss must be a string or null")
    if percentile_raw is not None and not isinstance(percentile_raw, str):
        raise ValueError(f"{label} percentile must be a string or null")
    cvss_raw = raw.get("cvss")
    cvss = CvssFacts.from_dict(cvss_raw) if isinstance(cvss_raw, dict) else None
    cwe_raw = raw.get("cwe_ids")
    if not isinstance(cwe_raw, list) or not all(isinstance(item, str) for item in cwe_raw):
        raise ValueError(f"{label} cwe_ids must be a list of strings")
    return CohortRow(
        cve_id=cve_id,
        published=published,
        kev=kev,
        epss=epss,
        epss_raw=epss_raw if isinstance(epss_raw, str) else None,
        percentile_raw=percentile_raw if isinstance(percentile_raw, str) else None,
        cvss=cvss,
        cwe_ids=tuple(cwe_raw),
    )


def _slice(scores: list[float], labels: list[bool], bands: list[str]) -> SliceMetrics:
    tp = fp = tn = fn = 0
    act_tp = act_fp = act_tn = act_fn = 0
    for band, label in zip(bands, labels, strict=True):
        flagged = band_at_or_above(band, "accelerate")
        if flagged and label:
            tp += 1
        elif flagged and not label:
            fp += 1
        elif label:
            fn += 1
        else:
            tn += 1
        act = band_at_or_above(band, "act-now")
        if act and label:
            act_tp += 1
        elif act and not label:
            act_fp += 1
        elif label:
            act_fn += 1
        else:
            act_tn += 1
    positives = tp + fn
    negatives = fp + tn
    predicted_n = tp + fp
    act_positives = act_tp + act_fn
    act_negatives = act_fp + act_tn
    return SliceMetrics(
        n=len(scores),
        positives=positives,
        negatives=negatives,
        auroc=auroc(scores, labels),
        recall=None if positives == 0 else tp / positives,
        false_positive_rate=None if negatives == 0 else fp / negatives,
        precision=None if predicted_n == 0 else tp / predicted_n,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        act_now_recall=None if act_positives == 0 else act_tp / act_positives,
        act_now_false_positive_rate=None if act_negatives == 0 else act_fp / act_negatives,
    )


def _adjusted_precision(
    recall: float | None, false_positive_rate: float | None, prevalence: float
) -> float | None:
    if recall is None or false_positive_rate is None or prevalence <= 0:
        return None
    denominator = recall * prevalence + false_positive_rate * (1 - prevalence)
    if denominator == 0:
        return None
    return (recall * prevalence) / denominator


def _fmt(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.4f}"


def _spearman(xs: list[float], ys: list[float]) -> float | None:
    rx = _ranks(xs)
    ry = _ranks(ys)
    mean_x = sum(rx) / len(rx)
    mean_y = sum(ry) / len(ry)
    numerator = float(sum((a - mean_x) * (b - mean_y) for a, b in zip(rx, ry, strict=True)))
    den_x = math.sqrt(float(sum((a - mean_x) ** 2 for a in rx)))
    den_y = math.sqrt(float(sum((b - mean_y) ** 2 for b in ry)))
    if den_x == 0 or den_y == 0:
        return None
    return numerator / (den_x * den_y)


def _ranks(values: list[float]) -> list[float]:
    order = sorted(range(len(values)), key=lambda index: values[index])
    ranks = [0.0] * len(values)
    cursor = 0
    while cursor < len(order):
        end = cursor
        while end + 1 < len(order) and values[order[end + 1]] == values[order[cursor]]:
            end += 1
        average = (cursor + 1 + end + 1) / 2
        for index in range(cursor, end + 1):
            ranks[order[index]] = average
        cursor = end + 1
    return ranks
