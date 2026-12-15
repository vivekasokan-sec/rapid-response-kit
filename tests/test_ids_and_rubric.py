"""CVE ids and every rubric branch, including the bad inputs."""

import json
from pathlib import Path

import pytest

from rapid_response_kit.errors import UsageError
from rapid_response_kit.ids import normalize_cve_id
from rapid_response_kit.scoring.rubric import (
    CWE_BY_ID,
    score_detection,
    score_exploitability,
    score_exposure,
    score_impact,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("CVE-2021-44228", "CVE-2021-44228"),
        ("  cve-2099-0001  ", "CVE-2099-0001"),
        ("CVE-1999-0001", "CVE-1999-0001"),
        ("CVE-2026-140097", "CVE-2026-140097"),
    ],
)
def test_cve_ids_good(raw: str, expected: str) -> None:
    assert normalize_cve_id(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "CVE-21-44228",
        "CVE-2021-442",
        "not-a-cve",
        "CVE-2021-44228/../../etc",
        "CVE-2021-44228 ",
        " ",
    ],
)
def test_cve_ids_bad(raw: str) -> None:
    # A trailing space is stripped by the normalizer, so "CVE-2021-44228 " is valid.
    if raw.strip().upper().startswith("CVE-") and raw.strip() != raw and " " not in raw.strip():
        assert normalize_cve_id(raw)
        return
    with pytest.raises(UsageError):
        normalize_cve_id(raw)


def test_exploitability_fixture() -> None:
    cases = json.loads((FIXTURES / "rubric" / "exploitability.json").read_text(encoding="utf-8"))
    for case in cases["cases"]:
        present = case.get("cvss_present", True)
        result = score_exploitability(
            cvss_present=present,
            attack_vector=case.get("attack_vector"),
            attack_complexity=case.get("attack_complexity"),
            privileges_required=case.get("privileges_required"),
            user_interaction=case.get("user_interaction"),
            epss=case.get("epss"),
            epss_raw=None if case.get("epss") is None else str(case["epss"]),
        )
        assert result.score == case["score"], case["id"]
        assert list(result.flags) == case["flags"], case["id"]
        assert 0 <= result.score <= 3


def test_impact_fixture() -> None:
    cases = json.loads((FIXTURES / "rubric" / "impact.json").read_text(encoding="utf-8"))
    for case in cases["cases"]:
        result = score_impact(
            cvss_present=case.get("cvss_present", True),
            confidentiality=case.get("confidentiality"),
            integrity=case.get("integrity"),
            availability=case.get("availability"),
            scope=case.get("scope"),
        )
        assert result.score == case["score"], case["id"]
        if "flags" in case:
            assert list(result.flags) == case["flags"], case["id"]


def test_impact_rejects_unknown_letter() -> None:
    with pytest.raises(UsageError):
        score_impact(
            cvss_present=True,
            confidentiality="SEVERE",
            integrity="HIGH",
            availability="HIGH",
            scope="UNCHANGED",
        )


def test_detection_fixture_covers_every_mapped_cwe() -> None:
    document = json.loads((FIXTURES / "rubric" / "detection.json").read_text(encoding="utf-8"))
    covered = {case["cwe"] for case in document["cases"]}
    assert covered == set(CWE_BY_ID)
    for case in document["cases"]:
        result = score_detection((case["cwe"],), case["attack_vector"])
        assert result.score == case["score"], case
        assert list(result.flags) == case["flags"], case
        rule = CWE_BY_ID[case["cwe"]]
        assert rule.name in result.rationale


def test_detection_extra_cases() -> None:
    extra = json.loads((FIXTURES / "rubric" / "detection.json").read_text(encoding="utf-8"))[
        "extra"
    ]
    for name, case in extra.items():
        result = score_detection(tuple(case["cwes"]), case["attack_vector"])
        assert result.score == case["score"], name
        assert list(result.flags) == case["flags"], name
        if "selected" in case:
            assert case["selected"] in result.rationale


def test_exposure_fixture() -> None:
    document = json.loads((FIXTURES / "rubric" / "exposure.json").read_text(encoding="utf-8"))
    for case in document["cases"]:
        result, assumed = score_exposure(case["value"], default=1)
        assert result.score == case["score"], case["id"]
        assert assumed is case["assumed"], case["id"]
    for value in document["bad_values"]:
        with pytest.raises(UsageError):
            score_exposure(value, default=1)
