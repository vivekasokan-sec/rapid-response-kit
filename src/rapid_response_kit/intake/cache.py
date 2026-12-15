"""File cache for raw source responses.

A record is fresh for ``max_age``. ``--offline`` uses any age. ``--refresh``
ignores the cache. A stale cache is not used silently: the caller refetches,
and if the network fails the error tells the operator the stale file is still
there and that ``--offline`` will read it.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from rapid_response_kit.errors import SourceError, UsageError
from rapid_response_kit.jsonio import dump_json, load_json

_KEY = re.compile(r"^[A-Za-z0-9._-]+$")


def utc_now() -> datetime:
    return datetime.now(UTC)


def format_utc(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise UsageError(f"not a timestamp: {value}") from exc
    if parsed.tzinfo is None:
        raise UsageError("timestamp must include a timezone")
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class CachedBody:
    body: dict[str, Any]
    retrieved_at: str
    url: str
    fresh: bool


class CacheStore:
    def __init__(
        self,
        root: Path,
        *,
        max_age: timedelta = timedelta(hours=24),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.root = root
        self.max_age = max_age
        self._clock = clock or utc_now

    def load(
        self,
        kind: str,
        key: str,
        *,
        url: str,
        offline: bool,
        refresh: bool,
    ) -> CachedBody | None:
        if refresh:
            return None
        path = self._path(kind, key)
        if not path.is_file():
            if offline:
                raise SourceError(
                    f"offline mode has no cached {kind} record for {key}. "
                    "Fetch it once without --offline."
                )
            return None
        envelope = load_json(path)
        cached_url = envelope.get("url")
        retrieved = envelope.get("retrieved_at")
        body = envelope.get("body")
        if (
            not isinstance(cached_url, str)
            or not isinstance(retrieved, str)
            or not isinstance(body, dict)
        ):
            raise SourceError(f"cache file {path} is not a response envelope")
        if cached_url != url:
            if offline:
                raise SourceError(f"cached {kind} record for {key} was stored for a different URL")
            return None
        moment = parse_utc(retrieved)
        fresh = self._clock() - moment <= self.max_age
        if fresh or offline:
            return CachedBody(body=body, retrieved_at=retrieved, url=cached_url, fresh=fresh)
        return None

    def save(
        self, kind: str, key: str, *, url: str, body: dict[str, Any], retrieved_at: str
    ) -> None:
        path = self._path(kind, key)
        dump_json(
            path,
            {"url": url, "retrieved_at": retrieved_at, "body": body},
        )

    def _path(self, kind: str, key: str) -> Path:
        if not _KEY.fullmatch(kind) or not _KEY.fullmatch(key):
            raise UsageError("cache key contains unsupported characters")
        return self.root / kind / f"{key}.json"
