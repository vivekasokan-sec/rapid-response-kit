"""CLI help, exit codes, and the offline commands."""

import json
from datetime import UTC, datetime
from pathlib import Path

from tests.factories import make_facts

from rapid_response_kit.cli import main
from rapid_response_kit.jsonio import dump_json
from rapid_response_kit.notice import AUTHORIZED_USE, NVD_NOTICE


def test_help_states_authorized_use(capsys) -> None:
    assert main(["--help"]) == 0
    captured = capsys.readouterr()
    assert AUTHORIZED_USE in captured.out
    assert NVD_NOTICE in captured.out
    assert main(["score", "--help"]) == 0
    score_help = capsys.readouterr().out
    assert "Authorized use" in score_help
    assert NVD_NOTICE in score_help


def test_bad_cve_and_missing_command_exit_2(capsys) -> None:
    assert main([]) == 2
    assert main(["intake", "not-a-cve", "--out", "x.json"]) == 2
    err = capsys.readouterr().err
    assert "not a CVE id" in err


def test_score_and_pack_round_trip(tmp_path: Path, capsys) -> None:
    facts = make_facts()
    path = tmp_path / "facts.json"
    dump_json(path, facts.to_dict())
    assert main(["score", "--facts", str(path), "--exposure", "2"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["cve_id"] == "CVE-2099-0001"
    assert "blind_priority" in payload
    assert payload["kev_listed"] is False
    out = tmp_path / "pack"
    assert main(["pack", "--facts", str(path), "--out", str(out), "--exposure", "2"]) == 0
    assert (out / "stakeholder-summary.md").is_file()
    assert (out / "pack.json").is_file()
    document = json.loads((out / "pack.json").read_text(encoding="utf-8"))
    assert document["operational_action"] == payload["operational_action"]
    assert "Authorized use" in document["authorized_use"]


def test_timeline_and_eval_commands(tmp_path: Path, capsys) -> None:
    state = tmp_path / "timeline.json"
    assert (
        main(
            [
                "timeline",
                "init",
                "cve-2099-0001",
                "--state",
                str(state),
                "--start",
                "2026-12-01T00:00:00Z",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["timeline", "show", "--state", str(state), "--now", "2026-12-03T00:00:00Z"]) == 0
    shown = capsys.readouterr().out
    assert "[overdue]" in shown
    assert (
        main(
            [
                "timeline",
                "complete",
                "intake",
                "--state",
                str(state),
                "--at",
                "2026-12-01T03:00:00Z",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "timeline",
                "complete",
                "intake",
                "--state",
                str(state),
                "--at",
                "2026-12-01T04:00:00Z",
            ]
        )
        == 0
    )
    assert "already complete" in capsys.readouterr().err
    saved = json.loads(state.read_text(encoding="utf-8"))
    intake = next(task for task in saved["tasks"] if task["task_id"] == "intake")
    assert intake["done_at"] == "2026-12-01T03:00:00Z"

    facts = make_facts()
    facts_path = tmp_path / "facts" / "CVE-2099-0001.json"
    dump_json(facts_path, facts.to_dict())
    labels = tmp_path / "labels.json"
    dump_json(
        labels,
        {
            "exposure": 2,
            "items": [
                {"cve_id": "CVE-2099-0001", "kev": False, "facts": "facts/CVE-2099-0001.json"}
            ],
        },
    )
    assert main(["eval", "--labels", str(labels), "--format", "json"]) == 0
    measurement = json.loads(capsys.readouterr().out)
    assert measurement["n"] == 1
    assert measurement["primary_operating_point"]["fp"] == 1
    assert datetime.now(UTC).tzinfo is not None
