"""Pack generators, the 72-hour timeline, and the KEV measurement math."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from tests.factories import epss_body, kev_body, kev_entry, make_facts, metric, nvd_body, weakness

from rapid_response_kit.errors import UsageError
from rapid_response_kit.evaluate.measure import ScoredLabel, auroc, measure_file, operating_point
from rapid_response_kit.generate.pack import render_pack
from rapid_response_kit.generate.sigma_stub import sigma_document
from rapid_response_kit.generate.summary import render_summary
from rapid_response_kit.jsonio import dump_json
from rapid_response_kit.notice import AUTHORIZED_USE
from rapid_response_kit.scoring.score import score_facts
from rapid_response_kit.timeline.tracker import (
    TASKS,
    complete_task,
    init_at,
    init_timeline,
    load_timeline,
    render_timeline,
    task_status,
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


def _pack_text(facts_kwargs: dict[str, object] | None = None) -> str:
    facts = make_facts(**(facts_kwargs or {}))
    score = score_facts(facts, exposure=2)
    rendered = render_pack(facts, score)
    return "\n".join(rendered.values())


def test_pack_has_the_four_markdown_documents_and_json() -> None:
    facts = make_facts(
        nvd=nvd_body(
            description="a | b [link](javascript:alert(1))",
            weaknesses=[weakness("CWE-78")],
            references=[
                {
                    "url": "https://github.com/vivekasokan-sec/rapid-response-kit/advisory",
                    "source": "x",
                    "tags": ["Patch"],
                }
            ],
        ),
        kev=kev_body([kev_entry(requiredAction="Apply updates | carefully")]),
    )
    score = score_facts(facts, exposure=2)
    rendered = render_pack(facts, score)
    for name in (
        "exposure-checklist.md",
        "detection-stub.md",
        "mitigation-table.md",
        "stakeholder-summary.md",
        "score.md",
        "score.json",
        "facts.json",
        "pack.json",
    ):
        assert name in rendered
    assert AUTHORIZED_USE in rendered["stakeholder-summary.md"]
    assert "Do not invent one" in rendered["mitigation-table.md"]
    assert rendered["mitigation-table.md"].count("|") > 0
    # The pipe inside the action must stay inside one cell.
    action_row = next(
        line
        for line in rendered["mitigation-table.md"].splitlines()
        if "KEV required action" in line
    )
    assert r"\|" in action_row
    hostile = make_facts(nvd=nvd_body(description="<script>alert(1)</script> & more"))
    summary = render_summary(hostile, score_facts(hostile, exposure=1))
    assert "<script>" not in summary
    assert "&lt;script&gt;" in summary
    assert "&amp; more" in summary
    stub = rendered["detection-stub.md"].lower()
    for banned in DENY:
        assert banned not in stub
    sigma = sigma_document(facts, score)
    assert "title:" in sigma
    assert "logsource:" in sigma
    assert "condition: selection_placeholder" in sigma
    assert "status: experimental" in sigma
    assert "level: informational" in sigma
    assert "placeholder_field:" in sigma
    assert "attack.t1190" in sigma


def test_hypotheses_follow_the_vector_only() -> None:
    local = make_facts(
        nvd=nvd_body(
            metrics={"cvssMetricV31": [metric(attack_vector="LOCAL", privileges_required="LOW")]}
        )
    )
    client = make_facts(
        nvd=nvd_body(
            metrics={
                "cvssMetricV31": [
                    metric(
                        attack_vector="NETWORK",
                        privileges_required="NONE",
                        user_interaction="REQUIRED",
                    )
                ]
            }
        )
    )
    adjacent = make_facts(
        nvd=nvd_body(metrics={"cvssMetricV31": [metric(attack_vector="ADJACENT_NETWORK")]})
    )
    physical = make_facts(
        nvd=nvd_body(metrics={"cvssMetricV31": [metric(attack_vector="PHYSICAL")]}, weaknesses=[])
    )
    assert [item.technique_id for item in score_facts(local, exposure=1).attack_hypotheses] == [
        "T1068"
    ]
    assert [item.technique_id for item in score_facts(client, exposure=1).attack_hypotheses] == [
        "T1190",
        "T1203",
    ]
    assert [item.technique_id for item in score_facts(adjacent, exposure=1).attack_hypotheses] == [
        "T1210"
    ]
    assert score_facts(physical, exposure=1).attack_hypotheses == ()


def test_timeline_windows_and_idempotent_completion(tmp_path: Path) -> None:
    start = datetime(2026, 12, 1, tzinfo=UTC)
    path = tmp_path / "timeline.json"
    init_at(path, "CVE-2099-0001", start, force=False)
    with pytest.raises(UsageError):
        init_at(path, "CVE-2099-0001", start, force=False)
    init_at(path, "CVE-2099-0001", start, force=True)
    timeline = load_timeline(path)
    assert [task.task_id for task in timeline.tasks] == [task.task_id for task in TASKS]
    assert timeline.tasks[0].deadline == "2026-12-02T00:00:00Z"
    assert timeline.tasks[-1].deadline == "2026-12-04T00:00:00Z"
    later = start + timedelta(hours=30)
    assert task_status(timeline.tasks[0], later) == "overdue"
    assert task_status(timeline.tasks[-1], later) == "pending"
    updated, changed = complete_task(timeline, "intake", later)
    assert changed is True
    again, changed_again = complete_task(updated, "intake", later + timedelta(hours=1))
    assert changed_again is False
    assert again.tasks[0].done_at == "2026-12-02T06:00:00Z"
    with pytest.raises(UsageError):
        complete_task(timeline, "not-a-task", later)
    text = render_timeline(updated, later)
    assert "0-24h" in text and "24-48h" in text and "48-72h" in text
    assert "[overdue]" in text
    assert "[done]" in text


def test_timeline_rejects_a_bad_state(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    timeline = init_timeline("CVE-2099-0001", datetime(2026, 12, 1, tzinfo=UTC))
    payload = timeline.to_dict()
    payload["tasks"] = payload["tasks"][:-1]
    path.write_text(__import__("json").dumps(payload), encoding="utf-8")
    with pytest.raises(UsageError):
        load_timeline(path)
    with pytest.raises(UsageError):
        init_timeline("CVE-2099-0001", datetime(2026, 12, 1))


def test_auroc_known_values() -> None:
    assert auroc([3, 1], [True, True]) is None
    assert auroc([3, 1], [True, False]) == pytest.approx(1)
    assert auroc([1, 3], [True, False]) == pytest.approx(0)
    assert auroc([1, 1], [True, False]) == pytest.approx(0.5)
    assert auroc([3, 1, 2, 0], [True, True, False, False]) == pytest.approx(0.75)


def test_measure_file_counts_a_label_mismatch(tmp_path: Path) -> None:
    facts_dir = tmp_path / "facts"
    facts_dir.mkdir()
    high = make_facts(
        "CVE-2099-0100",
        nvd=nvd_body("CVE-2099-0100", weaknesses=[weakness("CWE-78")]),
        epss=epss_body("CVE-2099-0100", epss="0.900000000"),
        kev=kev_body([kev_entry("CVE-2099-0100")]),
    )
    low = make_facts(
        "CVE-2099-0101",
        nvd=nvd_body(
            "CVE-2099-0101",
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
        ),
        epss=epss_body("CVE-2099-0101", epss="0.000000000"),
        kev=kev_body(),
    )
    dump_json(facts_dir / "CVE-2099-0100.json", high.to_dict())
    dump_json(facts_dir / "CVE-2099-0101.json", low.to_dict())
    labels = {
        "exposure": 2,
        "items": [
            {"cve_id": "CVE-2099-0100", "kev": False, "facts": "facts/CVE-2099-0100.json"},
            {"cve_id": "CVE-2099-0101", "kev": False, "facts": "facts/CVE-2099-0101.json"},
        ],
    }
    dump_json(tmp_path / "labels.json", labels)
    measurement = measure_file(tmp_path / "labels.json")
    assert measurement.label_mismatches == 1
    assert measurement.primary.fp == 1
    assert measurement.primary.tn == 1
    assert measurement.rows[0].cve_id == "CVE-2099-0100"
    labels["items"].append(labels["items"][0])
    dump_json(tmp_path / "dup.json", labels)
    with pytest.raises(UsageError, match="duplicate"):
        measure_file(tmp_path / "dup.json")


def test_operating_point_counts() -> None:
    rows = [
        ScoredLabel("A", True, True, True, 0.9, "act-now", 1),
        ScoredLabel("B", True, True, True, 0.6, "accelerate", 2),
        ScoredLabel("C", False, False, True, 0.8, "act-now", 3),
        ScoredLabel("D", False, False, True, 0.2, "monitor", 4),
    ]
    point = operating_point(rows, "accelerate")
    assert (point.tp, point.fp, point.tn, point.fn) == (2, 1, 1, 0)
    assert point.recall == pytest.approx(1)
    assert point.false_positive_rate == pytest.approx(0.5)
