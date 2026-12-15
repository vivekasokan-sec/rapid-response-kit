"""Parse a FIRST EPSS API v1 response for one CVE.

A missing row is not an error and is not a score of zero. A row that is present
but not a probability is an error: we do not coerce it.
"""

from typing import Any

from rapid_response_kit.errors import SourceError
from rapid_response_kit.models import EpssFacts


def parse_epss(body: dict[str, Any], cve_id: str) -> EpssFacts | None:
    if not isinstance(body, dict):
        raise SourceError("EPSS response was not a JSON object")
    status = body.get("status")
    if status != "OK":
        raise SourceError(f"EPSS status was {status!r}, expected 'OK'")
    data = body.get("data")
    if not isinstance(data, list):
        raise SourceError("EPSS response is missing a data array")
    for item in data:
        if not isinstance(item, dict) or item.get("cve") != cve_id:
            continue
        score, score_raw = _probability(item.get("epss"), "epss")
        percentile, percentile_raw = _probability(item.get("percentile"), "percentile")
        score_date = item.get("date")
        if not isinstance(score_date, str) or not score_date:
            raise SourceError("EPSS row is missing a date")
        return EpssFacts(
            score=score,
            score_raw=score_raw,
            percentile=percentile,
            percentile_raw=percentile_raw,
            score_date=score_date,
        )
    return None


def _probability(value: Any, field: str) -> tuple[float, str]:
    if isinstance(value, str):
        raw = value.strip()
        try:
            number = float(raw)
        except ValueError as exc:
            raise SourceError(f"EPSS {field} is not a number: {value!r}") from exc
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        raw = f"{number:.9f}"
    else:
        raise SourceError(f"EPSS {field} is missing or not a number")
    if number != number or number < 0.0 or number > 1.0:
        raise SourceError(f"EPSS {field} is outside 0 to 1: {value!r}")
    return number, raw
