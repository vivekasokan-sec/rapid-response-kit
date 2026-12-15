"""Command line. ``main`` returns a process exit code and does not call sys.exit."""

import argparse
import json
import sys
from datetime import timedelta
from pathlib import Path

from rapid_response_kit import __version__
from rapid_response_kit.errors import RrkError, UsageError
from rapid_response_kit.evaluate.cohort import build_report, load_cohort, render_report
from rapid_response_kit.evaluate.measure import measure_file, render_measurement
from rapid_response_kit.generate.pack import write_pack
from rapid_response_kit.generate.score_md import render_score
from rapid_response_kit.ids import normalize_cve_id
from rapid_response_kit.intake.cache import CacheStore
from rapid_response_kit.intake.http import UrllibTransport
from rapid_response_kit.intake.service import intake_cve
from rapid_response_kit.jsonio import dump_json, load_json
from rapid_response_kit.models import VulnerabilityFacts
from rapid_response_kit.notice import AUTHORIZED_USE, NVD_NOTICE
from rapid_response_kit.scoring.score import score_facts
from rapid_response_kit.scoring.weights import load_weights
from rapid_response_kit.timeline.tracker import (
    clock_or,
    complete_task,
    init_at,
    load_timeline,
    render_timeline,
    save_timeline,
)

_DESCRIPTION = (
    "Build a 72-hour defensive response pack from public CVE facts.\n\n"
    + AUTHORIZED_USE
    + "\n\n"
    + NVD_NOTICE
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rrk",
        description=_DESCRIPTION,
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"rrk {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    intake = sub.add_parser(
        "intake",
        help="Fetch NVD, KEV, and EPSS facts for one CVE",
        description=_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    intake.add_argument("cve_id")
    intake.add_argument("--cache", type=Path, default=Path(".rrk-cache"))
    intake.add_argument("--out", type=Path, required=True)
    intake.add_argument("--offline", action="store_true")
    intake.add_argument("--refresh", action="store_true")
    intake.add_argument("--max-age-hours", type=float, default=24.0)
    intake.set_defaults(func=_cmd_intake)

    score = sub.add_parser(
        "score",
        help="Score a facts file",
        description=_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    score.add_argument("--facts", type=Path, required=True)
    score.add_argument("--exposure", type=_exposure_arg)
    score.add_argument("--weights", type=Path)
    score.add_argument("--format", choices=("json", "markdown"), default="json")
    score.set_defaults(func=_cmd_score)

    pack = sub.add_parser(
        "pack",
        help="Write the response pack for a facts file",
        description=_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    pack.add_argument("--facts", type=Path, required=True)
    pack.add_argument("--out", type=Path, required=True)
    pack.add_argument("--exposure", type=_exposure_arg)
    pack.add_argument("--weights", type=Path)
    pack.set_defaults(func=_cmd_pack)

    timeline = sub.add_parser(
        "timeline",
        help="Track 0-24h, 24-48h, and 48-72h milestones",
        description=_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    timeline_sub = timeline.add_subparsers(dest="timeline_command", required=True)

    init = timeline_sub.add_parser("init", help="Start a timeline")
    init.add_argument("cve_id")
    init.add_argument("--state", type=Path, required=True)
    init.add_argument("--start", help="Timezone-aware start time, default now")
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=_cmd_timeline_init)

    show = timeline_sub.add_parser("show", help="Show milestone status")
    show.add_argument("--state", type=Path, required=True)
    show.add_argument("--now", help="Timezone-aware clock for overdue checks")
    show.add_argument("--format", choices=("markdown", "json"), default="markdown")
    show.set_defaults(func=_cmd_timeline_show)

    complete = timeline_sub.add_parser("complete", help="Mark one milestone done")
    complete.add_argument("task_id")
    complete.add_argument("--state", type=Path, required=True)
    complete.add_argument("--at", help="Timezone-aware completion time, default now")
    complete.set_defaults(func=_cmd_timeline_complete)

    evaluate = sub.add_parser(
        "eval",
        help="Rank a labelled CVE set against KEV membership",
        description=_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    evaluate.add_argument("--labels", type=Path, required=True)
    evaluate.add_argument("--weights", type=Path)
    evaluate.add_argument("--format", choices=("markdown", "json"), default="markdown")
    evaluate.set_defaults(func=_cmd_eval)

    measure = sub.add_parser(
        "measure",
        help="Score the frozen public cohort and compare weights",
        description=_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    measure.add_argument("--cohort", type=Path, required=True)
    measure.add_argument("--provenance", type=Path, required=True)
    measure.add_argument(
        "--check",
        type=Path,
        nargs="*",
        help="Files that must contain the rendered report",
    )
    measure.set_defaults(func=_cmd_measure)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return int(code)
    try:
        return int(args.func(args))
    except RrkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code


def _cmd_intake(args: argparse.Namespace) -> int:
    if args.max_age_hours < 0:
        raise UsageError("--max-age-hours must be >= 0")
    cache = CacheStore(args.cache, max_age=timedelta(hours=args.max_age_hours))
    facts = intake_cve(
        args.cve_id,
        cache=cache,
        transport=UrllibTransport(),
        offline=args.offline,
        refresh=args.refresh,
    )
    dump_json(args.out, facts.to_dict())
    print(f"wrote {args.out}")
    return 0


def _cmd_score(args: argparse.Namespace) -> int:
    facts = _load_facts(args.facts)
    weights = load_weights(args.weights)
    score = score_facts(facts, exposure=args.exposure, weights=weights)
    if args.format == "markdown":
        print(render_score(score), end="")
    else:
        print(json.dumps(score.to_dict(), indent=2, ensure_ascii=False))
    return 0


def _cmd_pack(args: argparse.Namespace) -> int:
    facts = _load_facts(args.facts)
    weights = load_weights(args.weights)
    score = score_facts(facts, exposure=args.exposure, weights=weights)
    write_pack(facts, score, args.out)
    print(f"wrote pack to {args.out}")
    return 0


def _cmd_timeline_init(args: argparse.Namespace) -> int:
    cve_id = normalize_cve_id(args.cve_id)
    timeline = init_at(args.state, cve_id, clock_or(args.start), force=args.force)
    print(f"started {timeline.cve_id} at {timeline.started_at} -> {args.state}")
    return 0


def _cmd_timeline_show(args: argparse.Namespace) -> int:
    timeline = load_timeline(args.state)
    now = clock_or(args.now)
    if args.format == "json":
        print(json.dumps(timeline.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_timeline(timeline, now), end="")
    return 0


def _cmd_timeline_complete(args: argparse.Namespace) -> int:
    timeline = load_timeline(args.state)
    updated, changed = complete_task(timeline, args.task_id, clock_or(args.at))
    save_timeline(args.state, updated)
    if changed:
        print(f"completed {args.task_id}")
    else:
        print(f"{args.task_id} was already complete", file=sys.stderr)
    return 0


def _cmd_measure(args: argparse.Namespace) -> int:
    provenance = load_json(args.provenance)
    frame_n = provenance.get("frame_n")
    frame_kev = provenance.get("frame_kev")
    if isinstance(frame_n, bool) or not isinstance(frame_n, int):
        raise UsageError("provenance frame_n must be an integer")
    if isinstance(frame_kev, bool) or not isinstance(frame_kev, int):
        raise UsageError("provenance frame_kev must be an integer")
    report = build_report(load_cohort(args.cohort), frame_n=frame_n, frame_kev=frame_kev)
    rendered = render_report(report)
    if args.check:
        missing = [
            str(path)
            for path in args.check
            if rendered.strip() not in path.read_text(encoding="utf-8")
        ]
        if missing:
            print("measurement text missing from: " + ", ".join(missing), file=sys.stderr)
            return 1
    print(rendered, end="")
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    weights = load_weights(args.weights)
    measurement = measure_file(args.labels, weights=weights)
    if args.format == "json":
        print(json.dumps(measurement.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_measurement(measurement), end="")
    return 0


def _load_facts(path: Path) -> VulnerabilityFacts:
    return VulnerabilityFacts.from_dict(load_json(path))


def _exposure_arg(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("exposure must be 0, 1, 2, or 3") from exc
    if number not in (0, 1, 2, 3):
        raise argparse.ArgumentTypeError("exposure must be 0, 1, 2, or 3")
    return number
