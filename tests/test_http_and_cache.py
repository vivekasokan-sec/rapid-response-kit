"""HTTP allowlist, cache freshness, and offline intake."""

import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from tests.factories import epss_body, kev_body, nvd_body

from rapid_response_kit.errors import SourceError, UsageError
from rapid_response_kit.intake.cache import CacheStore
from rapid_response_kit.intake.http import (
    AllowlistRedirectHandler,
    HttpResult,
    assert_allowed_url,
    get_json,
    request_headers,
)
from rapid_response_kit.intake.service import intake_cve
from rapid_response_kit.sources import nvd_cve_url


class FakeTransport:
    def __init__(self, responses: list[HttpResult]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, str]]] = []

    def get(self, url: str, headers: dict[str, str]) -> HttpResult:
        assert_allowed_url(url)
        self.calls.append((url, dict(headers)))
        if not self.responses:
            raise AssertionError("unexpected request")
        return self.responses.pop(0)


def _json_result(payload: dict[str, object], status: int = 200) -> HttpResult:
    import json

    return HttpResult(status=status, headers={}, body=json.dumps(payload).encode("utf-8"))


def test_allowlist_rejects_other_hosts_and_schemes() -> None:
    with pytest.raises(UsageError):
        assert_allowed_url("http://services.nvd.nist.gov/rest/json/cves/2.0")
    with pytest.raises(UsageError):
        assert_allowed_url("https://evil.example/cve")
    assert_allowed_url(nvd_cve_url("CVE-2099-0001"))


def test_redirect_handler_refuses_a_disallowed_target() -> None:
    handler = AllowlistRedirectHandler()
    request = urllib.request.Request("https://services.nvd.nist.gov/rest/json/cves/2.0")
    with pytest.raises(UsageError):
        handler.redirect_request(request, None, 302, "Found", {}, "https://evil.example/land")


def test_api_key_header_is_only_sent_to_nvd_and_is_redacted() -> None:
    headers = request_headers(nvd_cve_url("CVE-2099-0001"), "example-nvd-key")
    assert headers["apiKey"] == "example-nvd-key"
    epss_headers = request_headers(
        "https://api.first.org/data/v1/epss?cve=CVE-2099-0001", "example-nvd-key"
    )
    assert "apiKey" not in epss_headers
    transport = FakeTransport(
        [HttpResult(status=500, headers={}, body=b"leaked example-nvd-key in the body")]
    )
    with pytest.raises(SourceError) as caught:
        get_json(
            transport,
            nvd_cve_url("CVE-2099-0001"),
            headers,
            sleeper=lambda _seconds: None,
            secret="example-nvd-key",
        )
    assert "example-nvd-key" not in str(caught.value)
    assert "[redacted]" in str(caught.value)


def test_retries_http_429_once() -> None:
    transport = FakeTransport(
        [
            HttpResult(status=429, headers={"retry-after": "0"}, body=b"slow"),
            _json_result({"ok": True}),
        ]
    )
    slept: list[float] = []
    body = get_json(
        transport,
        "https://api.first.org/data/v1/epss?cve=CVE-2099-0001",
        request_headers("https://api.first.org/data/v1/epss?cve=CVE-2099-0001", None),
        sleeper=slept.append,
    )
    assert body == {"ok": True}
    assert slept == [0.0]
    assert len(transport.calls) == 2


def test_cache_freshness_offline_and_refresh(tmp_path: Path) -> None:
    clock = {"now": datetime(2026, 12, 15, tzinfo=UTC)}
    store = CacheStore(tmp_path, max_age=timedelta(hours=24), clock=lambda: clock["now"])
    url = nvd_cve_url("CVE-2099-0001")
    store.save(
        "nvd", "CVE-2099-0001", url=url, body={"hello": 1}, retrieved_at="2026-12-15T00:00:00Z"
    )
    fresh = store.load("nvd", "CVE-2099-0001", url=url, offline=False, refresh=False)
    assert fresh is not None and fresh.fresh
    assert store.load("nvd", "CVE-2099-0001", url=url, offline=False, refresh=True) is None
    clock["now"] = datetime(2026, 12, 16, 1, tzinfo=UTC)
    assert store.load("nvd", "CVE-2099-0001", url=url, offline=False, refresh=False) is None
    stale = store.load("nvd", "CVE-2099-0001", url=url, offline=True, refresh=False)
    assert stale is not None and stale.fresh is False
    with pytest.raises(SourceError):
        store.load(
            "nvd", "CVE-2099-0002", url=nvd_cve_url("CVE-2099-0002"), offline=True, refresh=False
        )
    with pytest.raises(UsageError):
        store.load("nvd", "../escape", url=url, offline=True, refresh=False)


def test_intake_offline_does_not_call_transport(tmp_path: Path) -> None:
    cve = "CVE-2099-0001"
    store = CacheStore(tmp_path, clock=lambda: datetime(2099, 1, 2, tzinfo=UTC))
    store.save(
        "nvd", cve, url=nvd_cve_url(cve), body=nvd_body(cve), retrieved_at="2099-01-02T00:00:00Z"
    )
    store.save(
        "kev",
        "catalog",
        url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        body=kev_body(),
        retrieved_at="2099-01-02T00:00:00Z",
    )
    store.save(
        "epss",
        cve,
        url=f"https://api.first.org/data/v1/epss?cve={cve}",
        body=epss_body(cve),
        retrieved_at="2099-01-02T00:00:00Z",
    )
    transport = FakeTransport([])
    facts = intake_cve(cve, cache=store, transport=transport, offline=True)
    assert facts.cve_id == cve
    assert transport.calls == []
    assert "example-nvd-key" not in (tmp_path / "nvd" / f"{cve}.json").read_text(encoding="utf-8")


def test_intake_writes_cache_and_second_call_is_local(tmp_path: Path) -> None:
    cve = "CVE-2099-0001"
    transport = FakeTransport(
        [
            _json_result(nvd_body(cve)),
            _json_result(kev_body()),
            _json_result(epss_body(cve)),
        ]
    )
    frozen = datetime(2099, 1, 2, tzinfo=UTC)
    store = CacheStore(tmp_path, clock=lambda: frozen)
    first = intake_cve(
        cve,
        cache=store,
        transport=transport,
        nvd_api_key="example-nvd-key",
        clock=lambda: frozen,
    )
    assert first.epss is not None
    assert len(transport.calls) == 3
    assert transport.calls[0][1]["apiKey"] == "example-nvd-key"
    assert "apiKey" not in transport.calls[1][1]
    cached = (tmp_path / "nvd" / f"{cve}.json").read_text(encoding="utf-8")
    assert "example-nvd-key" not in cached
    again = intake_cve(cve, cache=store, transport=FakeTransport([]))
    assert again.cve_id == first.cve_id


def test_failed_refresh_mentions_offline_when_a_stale_cache_exists(tmp_path: Path) -> None:
    cve = "CVE-2099-0001"
    store = CacheStore(
        tmp_path,
        max_age=timedelta(hours=1),
        clock=lambda: datetime(2099, 1, 3, tzinfo=UTC),
    )
    store.save(
        "nvd", cve, url=nvd_cve_url(cve), body=nvd_body(cve), retrieved_at="2099-01-01T00:00:00Z"
    )
    transport = FakeTransport([HttpResult(status=503, headers={}, body=b"down")])
    with pytest.raises(SourceError, match="--offline"):
        intake_cve(cve, cache=store, transport=transport)
