"""Configurable weights and band cut points.

Weights are relative. They do not need to sum to 1. The composite divides by
``3 * sum(weights)`` so a dimension scored 3 with all the weight still lands at 1.

Default weights put exploitability and exposure ahead of impact, and detection
gap last. The gap is ``3 - detection_readiness``: a vulnerability that is hard
to see raises priority, a vulnerability that is easy to see does not.

Bands were chosen as round cuts on that 0-1 scale, not fitted to the sample:
- act-now: at least 0.75
- accelerate: at least 0.50
- schedule: at least 0.25
- monitor: below 0.25
"""

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rapid_response_kit.errors import UsageError

BAND_MONITOR = "monitor"
BAND_SCHEDULE = "schedule"
BAND_ACCELERATE = "accelerate"
BAND_ACT_NOW = "act-now"
BAND_RANK = (BAND_MONITOR, BAND_SCHEDULE, BAND_ACCELERATE, BAND_ACT_NOW)


@dataclass(frozen=True)
class Weights:
    exploitability: float
    exposure: float
    impact: float
    detection_gap: float
    act_now: float
    accelerate: float
    schedule: float
    unassessed_exposure: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "exploitability": self.exploitability,
            "exposure": self.exposure,
            "impact": self.impact,
            "detection_gap": self.detection_gap,
            "act_now": self.act_now,
            "accelerate": self.accelerate,
            "schedule": self.schedule,
            "unassessed_exposure": self.unassessed_exposure,
        }


DEFAULT_WEIGHTS = Weights(
    exploitability=3.0,
    exposure=3.0,
    impact=2.0,
    detection_gap=1.0,
    act_now=0.75,
    accelerate=0.50,
    schedule=0.25,
    unassessed_exposure=1,
)

_WEIGHT_KEYS = ("exploitability", "exposure", "impact", "detection_gap")
_BAND_KEYS = ("act_now", "accelerate", "schedule")


def load_weights(path: Path | None) -> Weights:
    if path is None:
        return DEFAULT_WEIGHTS
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError(f"cannot read weights file {path}: {exc}") from exc
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise UsageError(f"{path} is not valid TOML: {exc}") from exc
    if not isinstance(parsed, dict):
        raise UsageError(f"{path} must be a TOML table")
    return weights_from_mapping(parsed, label=str(path))


def weights_from_mapping(parsed: dict[str, Any], *, label: str) -> Weights:
    unknown = set(parsed) - {"weights", "bands", "defaults"}
    if unknown:
        raise UsageError(f"{label} has unknown tables: {', '.join(sorted(unknown))}")
    weight_table = _table(parsed, "weights", label)
    band_table = _table(parsed, "bands", label)
    default_table = _table(parsed, "defaults", label)
    _reject_unknown(weight_table, _WEIGHT_KEYS, f"{label} [weights]")
    _reject_unknown(band_table, _BAND_KEYS, f"{label} [bands]")
    _reject_unknown(default_table, ("unassessed_exposure",), f"{label} [defaults]")

    values = {key: _non_negative(weight_table, key, f"{label} [weights]") for key in _WEIGHT_KEYS}
    if sum(values.values()) <= 0:
        raise UsageError(f"{label} [weights] must contain a positive total")

    act_now = _unit_interval(band_table, "act_now", f"{label} [bands]")
    accelerate = _unit_interval(band_table, "accelerate", f"{label} [bands]")
    schedule = _unit_interval(band_table, "schedule", f"{label} [bands]")
    if not (act_now > accelerate > schedule > 0):
        raise UsageError(f"{label} [bands] must satisfy act_now > accelerate > schedule > 0")
    exposure = _exposure_default(default_table, f"{label} [defaults]")
    return Weights(
        exploitability=values["exploitability"],
        exposure=values["exposure"],
        impact=values["impact"],
        detection_gap=values["detection_gap"],
        act_now=act_now,
        accelerate=accelerate,
        schedule=schedule,
        unassessed_exposure=exposure,
    )


def band_for(priority: float, weights: Weights) -> str:
    if priority >= weights.act_now:
        return BAND_ACT_NOW
    if priority >= weights.accelerate:
        return BAND_ACCELERATE
    if priority >= weights.schedule:
        return BAND_SCHEDULE
    return BAND_MONITOR


def band_at_or_above(band: str, threshold: str) -> bool:
    if band not in BAND_RANK or threshold not in BAND_RANK:
        raise UsageError(f"unknown band: {band!r} or {threshold!r}")
    return BAND_RANK.index(band) >= BAND_RANK.index(threshold)


def _table(parsed: dict[str, Any], key: str, label: str) -> dict[str, Any]:
    value = parsed.get(key)
    if not isinstance(value, dict):
        raise UsageError(f"{label} is missing [{key}]")
    return value


def _reject_unknown(table: dict[str, Any], allowed: tuple[str, ...], label: str) -> None:
    unknown = set(table) - set(allowed)
    if unknown:
        raise UsageError(f"{label} has unknown keys: {', '.join(sorted(unknown))}")
    missing = [key for key in allowed if key not in table]
    if missing:
        raise UsageError(f"{label} is missing {', '.join(missing)}")


def _non_negative(table: dict[str, Any], key: str, label: str) -> float:
    value = table[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise UsageError(f"{label} {key} must be a number")
    number = float(value)
    if number < 0:
        raise UsageError(f"{label} {key} must be >= 0")
    return number


def _unit_interval(table: dict[str, Any], key: str, label: str) -> float:
    number = _non_negative(table, key, label)
    if number > 1:
        raise UsageError(f"{label} {key} must be <= 1")
    return number


def _exposure_default(table: dict[str, Any], label: str) -> int:
    value = table["unassessed_exposure"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise UsageError(f"{label} unassessed_exposure must be an integer")
    if value not in (0, 1, 2, 3):
        raise UsageError(f"{label} unassessed_exposure must be 0, 1, 2, or 3")
    return value
