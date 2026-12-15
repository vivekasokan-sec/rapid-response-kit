"""Good and bad fixtures for NVD, KEV, and EPSS parsing."""

import json
from pathlib import Path

import pytest
from tests.factories import epss_body, kev_body, kev_entry, metric, nvd_body, weakness

from rapid_response_kit.errors import NotFoundError, SourceError
from rapid_response_kit.intake.epss import parse_epss
from rapid_response_kit.intake.kev import parse_kev
from rapid_response_kit.intake.nvd import parse_nvd

FIXTURES = Path(__file__).parent / "fixtures"


def test_nvd_empty_fixture() -> None:
    body = json.loads((FIXTURES / "nvd" / "empty.json").read_text(encoding="utf-8"))
    with pytest.raises(NotFoundError):
        parse_nvd(body, "CVE-2099-0001")


def test_nvd_rejected_fixture() -> None:
    body = json.loads((FIXTURES / "nvd" / "rejected.json").read_text(encoding="utf-8"))
    with pytest.raises(NotFoundError, match="rejected"):
        parse_nvd(body, "CVE-2099-0002")


def test_nvd_not_object_fixture() -> None:
    body = json.loads((FIXTURES / "nvd" / "not-object.json").read_text(encoding="utf-8"))
    with pytest.raises(SourceError):
        parse_nvd(body, "CVE-2099-0001")


def test_nvd_missing_vulnerabilities_key() -> None:
    with pytest.raises(SourceError):
        parse_nvd({"format": "NVD_CVE"}, "CVE-2099-0001")


def test_epss_bad_fixtures() -> None:
    not_ok = json.loads((FIXTURES / "epss" / "not-ok.json").read_text(encoding="utf-8"))
    bad = json.loads((FIXTURES / "epss" / "bad-score.json").read_text(encoding="utf-8"))
    high = json.loads((FIXTURES / "epss" / "out-of-range.json").read_text(encoding="utf-8"))
    with pytest.raises(SourceError):
        parse_epss(not_ok, "CVE-2099-0001")
    with pytest.raises(SourceError):
        parse_epss(bad, "CVE-2099-0001")
    with pytest.raises(SourceError):
        parse_epss(high, "CVE-2099-0001")


def test_epss_nan_and_missing_row() -> None:
    with pytest.raises(SourceError):
        parse_epss(
            {
                "status": "OK",
                "data": [
                    {"cve": "CVE-2099-0001", "epss": "nan", "percentile": "0", "date": "2099-01-01"}
                ],
            },
            "CVE-2099-0001",
        )
    assert parse_epss({"status": "OK", "data": []}, "CVE-2099-0001") is None


def test_epss_keeps_the_raw_string() -> None:
    parsed = parse_epss(epss_body(epss="0.123450000", percentile="0.500000000"), "CVE-2099-0001")
    assert parsed is not None
    assert parsed.score_raw == "0.123450000"
    assert parsed.score == pytest.approx(0.12345)


def test_kev_bad_fixtures() -> None:
    missing = json.loads((FIXTURES / "kev" / "no-array.json").read_text(encoding="utf-8"))
    bad_count = json.loads((FIXTURES / "kev" / "bad-count.json").read_text(encoding="utf-8"))
    with pytest.raises(SourceError):
        parse_kev(missing, "CVE-2099-0001")
    with pytest.raises(SourceError):
        parse_kev(bad_count, "CVE-2099-0001")


def test_kev_miss_duplicate_and_count_mismatch() -> None:
    body = kev_body(
        [kev_entry("CVE-2099-0001"), kev_entry("CVE-2099-0001"), {"not": "a cve"}],
        count=9,
    )
    parsed = parse_kev(body, "CVE-2099-0099")
    assert parsed.present is False
    assert parsed.duplicate_ids is True
    assert parsed.count_matches_records is False
    assert parsed.catalog_version == "2099.01.01"
    hit = parse_kev(body, "CVE-2099-0001")
    assert hit.present is True
    assert hit.required_action == "Apply updates per vendor instructions."
    assert hit.cwes == ("CWE-79",)
    assert hit.forensic_triage == "No"


def test_cvss_prefers_nvd_primary_then_nvd_secondary() -> None:
    vendor_primary = metric(source="vendor@viveka.lab", metric_type="Primary", base_score=4.0)
    nvd_secondary = metric(source="nvd@nist.gov", metric_type="Secondary", base_score=9.0)
    nvd_primary = metric(source="nvd@nist.gov", metric_type="Primary", base_score=8.0)
    both = parse_nvd(
        nvd_body(metrics={"cvssMetricV31": [vendor_primary, nvd_secondary, nvd_primary]}),
        "CVE-2099-0001",
    )
    assert both.cvss is not None
    assert both.cvss.base_score == 8.0
    assert both.cvss.metric_type == "Primary"
    assert both.cvss_note is None

    secondary_only = parse_nvd(
        nvd_body(
            metrics={
                "cvssMetricV31": [
                    metric(
                        source="secure@viveka.lab",
                        metric_type="Secondary",
                        attack_vector="LOCAL",
                        base_score=5.5,
                    ),
                    metric(source="nvd@nist.gov", metric_type="Secondary", base_score=10.0),
                ],
                "cvssMetricV2": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "2.0",
                            "vectorString": "AV:N/AC:M/Au:N/C:C/I:C/A:C",
                            "baseScore": 9.3,
                        },
                    }
                ],
                "ssvcV203": [{"type": "Secondary", "source": "example"}],
            }
        ),
        "CVE-2099-0001",
    )
    assert secondary_only.cvss is not None
    assert secondary_only.cvss.base_score == 10.0
    assert secondary_only.cvss.metric_type == "Secondary"
    assert secondary_only.cvss_note is not None
    families = {item.metric_family for item in secondary_only.cvss_alternates}
    assert "cvssMetricV2" in families
    assert "ssvcV203" not in families
    assert any(
        item.base_score == 5.5 and not item.selected for item in secondary_only.cvss_alternates
    )


def test_vendor_primary_beats_nvd_secondary() -> None:
    parsed = parse_nvd(
        nvd_body(
            metrics={
                "cvssMetricV31": [
                    metric(source="vendor@viveka.lab", metric_type="Primary", base_score=5.0),
                    metric(source="nvd@nist.gov", metric_type="Secondary", base_score=9.9),
                ]
            }
        ),
        "CVE-2099-0001",
    )
    assert parsed.cvss is not None
    assert parsed.cvss.base_score == 5.0
    assert parsed.cvss.source == "vendor@viveka.lab"
    assert parsed.cvss_note is not None


def test_incomplete_primary_is_skipped() -> None:
    broken = metric()
    del broken["cvssData"]["attackVector"]
    parsed = parse_nvd(
        nvd_body(metrics={"cvssMetricV31": [broken, metric(base_score=7.5)]}),
        "CVE-2099-0001",
    )
    assert parsed.cvss is not None
    assert parsed.cvss.base_score == 7.5


def test_only_ssvc_does_not_score() -> None:
    parsed = parse_nvd(nvd_body(metrics={"ssvcV203": [{"source": "example"}]}), "CVE-2099-0001")
    assert parsed.cvss is None
    assert parsed.cvss_note is not None


def test_references_and_cpes_filters() -> None:
    parsed = parse_nvd(
        nvd_body(
            references=[
                {"url": "javascript:alert(1)", "source": "x", "tags": ["Vendor Advisory"]},
                {
                    "url": "https://github.com/vivekasokan-sec/rapid-response-kit/a",
                    "source": "x",
                    "tags": ["Vendor Advisory"],
                },
                {
                    "url": "https://github.com/vivekasokan-sec/rapid-response-kit/a",
                    "source": "dup",
                    "tags": ["Patch"],
                },
                {
                    "url": "http://github.com/vivekasokan-sec/rapid-response-kit/plain",
                    "source": "x",
                    "tags": [],
                },
                *[
                    {
                        "url": f"https://github.com/vivekasokan-sec/rapid-response-kit/n{i}",
                        "source": "x",
                        "tags": [],
                    }
                    for i in range(20)
                ],
            ],
            configurations=[
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:example:widget:1.0:*:*:*:*:*:*:*",
                                },
                                {
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:o:example:os:1:*:*:*:*:*:*:*",
                                },
                                {
                                    "vulnerable": True,
                                    "cpe23Uri": "cpe:2.3:a:example:widget:1.1:*:*:*:*:*:*:*",
                                },
                            ],
                            "children": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:example:plugin:2:*:*:*:*:*:*:*",
                                        }
                                    ]
                                }
                            ],
                        }
                    ]
                }
            ],
            weaknesses=[weakness("CWE-79"), weakness("NVD-CWE-noinfo"), weakness("CWE-79")],
        ),
        "CVE-2099-0001",
    )
    urls = [item.url for item in parsed.references]
    assert "javascript:alert(1)" not in urls
    assert urls[0] == "https://github.com/vivekasokan-sec/rapid-response-kit/a"
    assert urls.count("https://github.com/vivekasokan-sec/rapid-response-kit/a") == 1
    assert "http://github.com/vivekasokan-sec/rapid-response-kit/plain" in urls
    assert parsed.references_truncated is True
    assert parsed.references_total == 22
    assert parsed.cpes == (
        "cpe:2.3:a:example:widget:1.0:*:*:*:*:*:*:*",
        "cpe:2.3:a:example:widget:1.1:*:*:*:*:*:*:*",
        "cpe:2.3:a:example:plugin:2:*:*:*:*:*:*:*",
    )
    assert [item.cwe_id for item in parsed.weaknesses] == ["CWE-79", None, "CWE-79"]
