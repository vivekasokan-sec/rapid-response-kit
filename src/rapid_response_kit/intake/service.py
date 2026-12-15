"""Intake one CVE: cache, fetch the three sources, normalize."""

import os
from collections.abc import Callable
from datetime import datetime
from typing import Any

from rapid_response_kit.errors import SourceError
from rapid_response_kit.ids import normalize_cve_id
from rapid_response_kit.intake.assemble import assemble_facts
from rapid_response_kit.intake.cache import CacheStore, format_utc, utc_now
from rapid_response_kit.intake.http import Transport, get_json, request_headers
from rapid_response_kit.models import SourceStamp, VulnerabilityFacts
from rapid_response_kit.sources import KEV_CATALOG_URL, epss_cve_url, nvd_cve_url


def intake_cve(
    cve_id: str,
    *,
    cache: CacheStore,
    transport: Transport,
    offline: bool = False,
    refresh: bool = False,
    nvd_api_key: str | None = None,
    clock: Callable[[], datetime] | None = None,
    sleeper: Callable[[float], None] | None = None,
) -> VulnerabilityFacts:
    canonical = normalize_cve_id(cve_id)
    if offline and refresh:
        raise SourceError("choose either --offline or --refresh, not both")
    key = nvd_api_key if nvd_api_key is not None else os.environ.get("NVD_API_KEY") or None
    if key == "":
        key = None
    now = clock or utc_now
    sleep = sleeper or _sleep

    nvd_url = nvd_cve_url(canonical)
    epss_url = epss_cve_url(canonical)
    nvd_body, nvd_at = _load(
        cache,
        transport,
        kind="nvd",
        key=canonical,
        url=nvd_url,
        offline=offline,
        refresh=refresh,
        api_key=key,
        clock=now,
        sleeper=sleep,
    )
    kev_body, kev_at = _load(
        cache,
        transport,
        kind="kev",
        key="catalog",
        url=KEV_CATALOG_URL,
        offline=offline,
        refresh=refresh,
        api_key=None,
        clock=now,
        sleeper=sleep,
    )
    epss_body, epss_at = _load(
        cache,
        transport,
        kind="epss",
        key=canonical,
        url=epss_url,
        offline=offline,
        refresh=refresh,
        api_key=None,
        clock=now,
        sleeper=sleep,
    )
    sources = (
        SourceStamp("nvd", nvd_url, nvd_at),
        SourceStamp("kev", KEV_CATALOG_URL, kev_at),
        SourceStamp("epss", epss_url, epss_at),
    )
    return assemble_facts(canonical, nvd_body, kev_body, epss_body, sources)


def _load(
    cache: CacheStore,
    transport: Transport,
    *,
    kind: str,
    key: str,
    url: str,
    offline: bool,
    refresh: bool,
    api_key: str | None,
    clock: Callable[[], datetime],
    sleeper: Callable[[float], None],
) -> tuple[dict[str, Any], str]:
    cached = cache.load(kind, key, url=url, offline=offline, refresh=refresh)
    if cached is not None:
        return cached.body, cached.retrieved_at
    if offline:
        raise SourceError(f"offline mode has no usable {kind} cache for {key}")
    try:
        body = get_json(
            transport,
            url,
            request_headers(url, api_key if kind == "nvd" else None),
            sleeper=sleeper,
            secret=api_key,
        )
    except SourceError as exc:
        stale = _stale_hint(cache, kind, key)
        if stale:
            raise SourceError(f"{exc} {stale}") from exc
        raise
    retrieved_at = format_utc(clock())
    cache.save(kind, key, url=url, body=body, retrieved_at=retrieved_at)
    return body, retrieved_at


def _stale_hint(cache: CacheStore, kind: str, key: str) -> str:
    path = cache.root / kind / f"{key}.json"
    if path.is_file():
        return "A cached copy exists. Re-run with --offline to use it."
    return ""


def _sleep(seconds: float) -> None:
    import time

    time.sleep(seconds)
