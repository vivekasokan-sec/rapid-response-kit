"""Held-out weight search. The grid is small and the tie-break is fixed."""

from pathlib import Path

from rapid_response_kit.evaluate.cohort import (
    SEED,
    Axes,
    build_report,
    candidate_weights,
    load_cohort,
    metrics_for,
    render_report,
    select_weights,
    stratified_split,
)
from rapid_response_kit.jsonio import load_json
from rapid_response_kit.scoring.weights import DEFAULT_WEIGHTS

ROOT = Path(__file__).resolve().parents[1]


def _axes(cve_id: str, kev: bool, exploitability: int, impact: int, gap: int) -> Axes:
    return Axes(
        cve_id=cve_id,
        kev=kev,
        epss_high=False,
        epss=None,
        exploitability=exploitability,
        impact=impact,
        detection_gap=gap,
    )


def test_grid_skips_the_all_zero_corner_and_keeps_exposure_fixed() -> None:
    weights = candidate_weights()
    assert len(weights) == 5**3 - 1
    assert all(item.exposure == 3 for item in weights)
    assert all(item.act_now == 0.75 for item in weights)


def test_perfect_separation_keeps_the_default_weights() -> None:
    rows = [
        _axes("CVE-2099-0001", True, 3, 3, 3),
        _axes("CVE-2099-0002", False, 0, 0, 0),
    ]
    chosen = select_weights(rows)
    assert chosen.exploitability == DEFAULT_WEIGHTS.exploitability
    assert chosen.impact == DEFAULT_WEIGHTS.impact
    assert chosen.detection_gap == DEFAULT_WEIGHTS.detection_gap


def test_exposure_weight_does_not_change_rank_when_exposure_is_fixed() -> None:
    rows = [
        _axes("CVE-2099-0001", True, 2, 1, 1),
        _axes("CVE-2099-0002", False, 1, 3, 0),
    ]
    light = DEFAULT_WEIGHTS
    heavy = type(light)(
        exploitability=light.exploitability,
        exposure=99,
        impact=light.impact,
        detection_gap=light.detection_gap,
        act_now=light.act_now,
        accelerate=light.accelerate,
        schedule=light.schedule,
        unassessed_exposure=light.unassessed_exposure,
    )
    light_auroc = metrics_for(rows, light, label="kev").auroc
    heavy_auroc = metrics_for(rows, heavy, label="kev").auroc
    assert light_auroc == heavy_auroc


def test_split_is_deterministic_and_stratified() -> None:
    from rapid_response_kit.evaluate.cohort import CohortRow

    rows = [
        CohortRow(
            f"CVE-2099-{index:04d}",
            "2024-01-01T00:00:00.000",
            index % 2 == 0,
            None,
            None,
            None,
            None,
            (),
        )
        for index in range(10)
    ]
    first = stratified_split(rows, seed=SEED)
    second = stratified_split(rows, seed=SEED)
    assert [row.cve_id for row in first[0]] == [row.cve_id for row in second[0]]
    train_ids = {row.cve_id for row in first[0]}
    test_ids = {row.cve_id for row in first[1]}
    assert train_ids.isdisjoint(test_ids)
    assert train_ids | test_ids == {row.cve_id for row in rows}


def test_committed_cohort_matches_the_readme() -> None:
    provenance = load_json(ROOT / "samples" / "measured" / "PROVENANCE.json")
    rows = load_cohort(ROOT / "samples" / "measured" / "cohort.jsonl")
    report = build_report(rows, frame_n=provenance["frame_n"], frame_kev=provenance["frame_kev"])
    rendered = render_report(report).strip()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    note = (ROOT / "docs" / "explained" / "measurement.md").read_text(encoding="utf-8")
    assert rendered in readme
    assert rendered in note
    assert report.adopted is False
    assert report.candidate.impact == 0
    assert report.default_test.auroc is not None
    assert report.default_test.auroc > report.ease_only_test_kev_auroc  # type: ignore[operator]
