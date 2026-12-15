"""Committed historical facts, packs, and the README measurement block."""

from pathlib import Path

from rapid_response_kit.evaluate.measure import measure_file, render_measurement
from rapid_response_kit.generate.pack import render_pack
from rapid_response_kit.jsonio import load_json
from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.scoring.rubric import CWE_RULES
from rapid_response_kit.scoring.score import score_facts

ROOT = Path(__file__).resolve().parents[1]
FACTS = ROOT / "samples" / "facts"
PACKS = (
    "CVE-2021-44228",
    "CVE-2023-23397",
    "CVE-2024-6387",
)
DENY = (
    "${jndi:",
    "ldap://",
    "rmi://",
    "/dev/tcp",
    "bash -i",
    "cmd.exe /c",
    "powershell -enc",
    "nc -e",
    "msfvenom",
    "meterpreter",
)


def _facts(cve_id: str) -> VulnerabilityFacts:
    return VulnerabilityFacts.from_dict(load_json(FACTS / f"{cve_id}.json"))


def test_labelled_facts_match_the_public_record() -> None:
    log4j = _facts("CVE-2021-44228")
    assert log4j.cvss is not None and log4j.epss is not None
    assert log4j.cvss.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert log4j.cvss.base_score == 10.0
    assert log4j.cvss.metric_type == "Primary"
    assert log4j.epss.score_raw == "0.999990000"
    assert log4j.description.startswith("Apache Log4j2 2.0-beta9")
    assert log4j.kev.present is True
    assert log4j.kev.date_added == "2021-12-10"
    assert log4j.kev.due_date == "2021-12-24"
    assert log4j.kev.ransomware_use == "Known"
    assert log4j.kev.forensic_triage == "No"
    assert log4j.kev.cwes == ("CWE-20", "CWE-400", "CWE-502")

    outlook = _facts("CVE-2023-23397")
    assert outlook.cvss is not None and outlook.epss is not None
    assert outlook.cvss.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert outlook.cvss.base_score == 9.8
    assert outlook.epss.score_raw == "0.967390000"
    assert outlook.description == "Microsoft Outlook Elevation of Privilege Vulnerability"
    assert outlook.kev.present is True
    assert outlook.kev.date_added == "2023-03-14"
    assert outlook.kev.ransomware_use == "Unknown"
    assert outlook.kev.cwes == ("CWE-294",)

    zerologon = _facts("CVE-2020-1472")
    assert zerologon.cvss is not None
    assert zerologon.cvss.base_score == 10.0
    assert zerologon.cvss.metric_type == "Secondary"
    assert zerologon.cvss.source == "nvd@nist.gov"
    assert zerologon.cvss.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert zerologon.cvss_note is not None and "Secondary" in zerologon.cvss_note
    vendor = [
        item
        for item in zerologon.cvss_alternates
        if item.base_score == 5.5 and item.selected is False
    ]
    assert vendor and vendor[0].source == "secure@microsoft.com"
    assert zerologon.description.startswith("An elevation of privilege vulnerability exists")

    sudo = _facts("CVE-2021-3156")
    assert sudo.cvss is not None and sudo.cvss.vector.startswith("CVSS:3.1/AV:L/")
    assert sudo.cvss.base_score == 7.8
    assert sudo.epss is not None and sudo.epss.score_raw == "0.999320000"
    assert sudo.kev.present is True
    assert sudo.description.startswith("Sudo before 1.9.5p2")

    regreSSHion = _facts("CVE-2024-6387")
    assert regreSSHion.kev.present is False
    assert regreSSHion.cvss is not None
    assert regreSSHion.cvss.vector == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert regreSSHion.cvss.base_score == 8.1
    assert regreSSHion.epss is not None and regreSSHion.epss.score_raw == "0.973060000"
    assert regreSSHion.description.startswith("A security regression (CVE-2006-5051)")

    xz = _facts("CVE-2024-3094")
    assert xz.kev.present is False
    assert any(item.cwe_id == "CWE-506" for item in xz.weaknesses)
    assert xz.description.startswith("Malicious code was discovered in the upstream tarballs of xz")

    openssl = _facts("CVE-2020-1971")
    assert openssl.kev.present is False
    assert openssl.cvss is not None and openssl.cvss.base_score == 5.9
    assert openssl.epss is not None and openssl.epss.score_raw == "0.069940000"


def test_committed_packs_match_the_renderer_and_stay_free_of_exploit_syntax() -> None:
    for cve_id in PACKS:
        facts = _facts(cve_id)
        rendered = render_pack(facts, score_facts(facts, exposure=2))
        directory = ROOT / "samples" / "packs" / cve_id
        for name, text in rendered.items():
            assert (directory / name).read_text(encoding="utf-8") == text
        stub = rendered["detection-stub.md"].lower()
        for banned in DENY:
            assert banned not in stub


def test_eval_numbers_and_readme_block() -> None:
    measurement = measure_file(ROOT / "samples" / "labelled_set.json")
    assert measurement.n == 12
    assert measurement.positives == 6
    assert measurement.negatives == 6
    assert measurement.label_mismatches == 0
    assert measurement.primary.tp == 6
    assert measurement.primary.fp == 5
    assert measurement.primary.fn == 0
    assert measurement.primary.tn == 1
    assert measurement.act_now.tp == 5
    assert measurement.act_now.fp == 4
    assert measurement.act_now.fn == 1
    assert measurement.auroc == 17 / 36
    rendered = render_measurement(measurement).strip()
    famous = (ROOT / "docs" / "explained" / "famous-set.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert rendered in famous
    assert "AUROC 0.4722" in readme
    assert "false-positive rate of 0.8333" in readme
    assert "python -m rapid_response_kit eval --labels samples/labelled_set.json" in readme
    assert "Authorized use:" in readme


def test_framework_doc_names_every_mapped_cwe() -> None:
    text = (ROOT / "docs" / "framework-ids.md").read_text(encoding="utf-8")
    for rule in CWE_RULES:
        assert rule.cwe_id in text
        assert rule.name in text
    for technique in ("T1190", "T1210", "T1068", "T1203"):
        assert technique in text
    assert "2.1.0" in text
    assert "forensicTriage" in text
    assert "cveIds" in text
