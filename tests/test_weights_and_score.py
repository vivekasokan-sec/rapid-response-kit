"""Weights files and the composite, including the KEV split."""

from dataclasses import replace
from pathlib import Path

import pytest
from tests.factories import epss_body, kev_body, kev_entry, make_facts, metric, nvd_body, weakness

from rapid_response_kit.errors import UsageError
from rapid_response_kit.scoring.score import score_facts
from rapid_response_kit.scoring.weights import (
    BAND_ACCELERATE,
    BAND_ACT_NOW,
    BAND_MONITOR,
    BAND_SCHEDULE,
    DEFAULT_WEIGHTS,
    band_for,
    load_weights,
    weights_from_mapping,
)

FIXTURES = Path(__file__).parent / "fixtures" / "weights"
ROOT = Path(__file__).resolve().parents[1]


def test_default_weights_match_the_example_file() -> None:
    loaded = load_weights(ROOT / "examples" / "weights.toml")
    assert loaded == DEFAULT_WEIGHTS


@pytest.mark.parametrize(
    "name",
    ["negative.toml", "bad-bands.toml", "extra.toml", "zero.toml"],
)
def test_bad_weight_files(name: str) -> None:
    with pytest.raises(UsageError):
        load_weights(FIXTURES / name)


def test_missing_weights_file() -> None:
    with pytest.raises(UsageError):
        load_weights(FIXTURES / "no-such.toml")


def test_band_boundaries() -> None:
    assert band_for(0.75, DEFAULT_WEIGHTS) == BAND_ACT_NOW
    assert band_for(0.7499, DEFAULT_WEIGHTS) == BAND_ACCELERATE
    assert band_for(0.50, DEFAULT_WEIGHTS) == BAND_ACCELERATE
    assert band_for(0.4999, DEFAULT_WEIGHTS) == BAND_SCHEDULE
    assert band_for(0.25, DEFAULT_WEIGHTS) == BAND_SCHEDULE
    assert band_for(0.2499, DEFAULT_WEIGHTS) == BAND_MONITOR


def test_high_fact_lands_on_the_hand_computed_fraction() -> None:
    facts = make_facts(
        nvd=nvd_body(weaknesses=[weakness("CWE-78")]),
        epss=epss_body(epss="0.800000000"),
    )
    score = score_facts(facts, exposure=3)
    # ease 3, epss band 3 -> 3; impact 3; detection 3; gap 0; exposure 3
    # 3*3 + 3*3 + 2*3 + 1*0 = 24; denominator 27
    assert score.numerator == 24
    assert score.denominator == 27
    assert score.blind_priority == pytest.approx(24 / 27)
    assert score.band == BAND_ACT_NOW
    assert score.exposure_assumed is False


def test_missing_inputs_use_the_documented_defaults() -> None:
    facts = make_facts(
        nvd=nvd_body(metrics={}, weaknesses=[]),
        epss={"status": "OK", "data": []},
        kev=kev_body(),
    )
    score = score_facts(facts, exposure=None)
    # exposure default 1 * 3, detection gap 2 * 1 = 5 / 27
    assert score.exploitability.score == 0
    assert "cvss_unavailable" in score.exploitability.flags
    assert "epss_missing" in score.exploitability.flags
    assert score.detection_readiness.score == 1
    assert score.exposure_assumed is True
    assert score.numerator == 5
    assert score.band == BAND_MONITOR


def test_kev_does_not_change_the_blind_number() -> None:
    quiet = nvd_body(
        metrics={
            "cvssMetricV31": [
                metric(
                    attack_vector="PHYSICAL",
                    confidentiality="NONE",
                    integrity="NONE",
                    availability="NONE",
                    base_score=0.0,
                    base_severity="NONE",
                )
            ]
        },
        weaknesses=[],
    )
    low_epss = epss_body(epss="0.000000000")
    absent = make_facts(nvd=quiet, epss=low_epss, kev=kev_body())
    listed = make_facts(
        nvd=quiet,
        epss=low_epss,
        kev=kev_body([kev_entry(cwes=["CWE-79"], requiredAction="Apply updates | now")]),
    )
    left = score_facts(absent, exposure=0)
    right = score_facts(listed, exposure=0)
    assert left.blind_priority == right.blind_priority
    assert left.detection_readiness.score == right.detection_readiness.score == 1
    assert left.operational_action == left.band
    assert right.operational_action == BAND_ACT_NOW
    assert right.kev_listed is True


def test_description_text_is_not_a_score_input() -> None:
    plain = make_facts()
    scary = make_facts(nvd=nvd_body(description="remote code execution worm ransomware " * 5))
    assert (
        score_facts(plain, exposure=2).blind_priority
        == score_facts(scary, exposure=2).blind_priority
    )


def test_custom_weights_move_the_band() -> None:
    facts = make_facts(nvd=nvd_body(weaknesses=[weakness("CWE-78")]))
    heavy_gap = weights_from_mapping(
        {
            "weights": {"exploitability": 0, "exposure": 0, "impact": 0, "detection_gap": 5},
            "bands": {"act_now": 0.75, "accelerate": 0.5, "schedule": 0.25},
            "defaults": {"unassessed_exposure": 1},
        },
        label="test",
    )
    score = score_facts(facts, exposure=3, weights=heavy_gap)
    # detection readiness 3, gap 0, so the only weight sees a zero
    assert score.blind_priority == 0
    assert score.band == BAND_MONITOR


def test_integer_score_boundaries_with_default_weights() -> None:
    # 13/27 is schedule, 14/27 is accelerate, 20/27 is accelerate, 21/27 is act-now.
    assert band_for(13 / 27, DEFAULT_WEIGHTS) == BAND_SCHEDULE
    assert band_for(14 / 27, DEFAULT_WEIGHTS) == BAND_ACCELERATE
    assert band_for(20 / 27, DEFAULT_WEIGHTS) == BAND_ACCELERATE
    assert band_for(21 / 27, DEFAULT_WEIGHTS) == BAND_ACT_NOW


def test_replace_keeps_score_stable_when_only_notes_change() -> None:
    facts = make_facts(kev=kev_body([kev_entry()]))
    changed = replace(facts, description="different words, same metrics")
    assert (
        score_facts(facts, exposure=1).blind_priority
        == score_facts(changed, exposure=1).blind_priority
    )
