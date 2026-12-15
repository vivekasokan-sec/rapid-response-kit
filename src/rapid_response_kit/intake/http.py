"""HTTPS client limited to the three public vulnerability hosts.

Redirects are checked against the same host allowlist. Response bodies are
capped. An optional NVD API key is read from the environment by the caller and
sent only to services.nvd.nist.gov. It is never written into an error string.
"""

import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlparse

from rapid_response_kit.errors import SourceError, UsageError
from rapid_response_kit.sources import ALLOWED_HOSTS, USER_AGENT

MAX_BYTES = 25_000_000


def assert_allowed_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise UsageError(f"refusing non-https URL scheme: {parsed.scheme or 'missing'}")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise UsageError(f"refusing host {parsed.hostname}")


class AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when the target is still on the allowlist."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        assert_allowed_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass(frozen=True)
class HttpResult:
    status: int
    headers: Mapping[str, str]
    body: bytes


class Transport(Protocol):
    def get(self, url: str, headers: Mapping[str, str]) -> HttpResult:
        """Perform one GET. Implementations must not follow a disallowed host."""


class UrllibTransport:
    def __init__(self, timeout: float = 30.0) -> None:
        self._timeout = timeout
        self._opener = urllib.request.build_opener(AllowlistRedirectHandler)

    def get(self, url: str, headers: Mapping[str, str]) -> HttpResult:
        assert_allowed_url(url)
        request = urllib.request.Request(url, headers=dict(headers), method="GET")
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                payload = _read_limited(response, MAX_BYTES)
                status = int(response.status)
                header_map = {key.lower(): value for key, value in response.headers.items()}
        except UsageError:
            raise
        except urllib.error.HTTPError as exc:
            snippet = exc.read(400).decode("utf-8", errors="replace")
            raise SourceError(
                f"HTTP {exc.code} from {urlparse(url).hostname}: {snippet[:180]}"
            ) from exc
        except urllib.error.URLError as exc:
            raise SourceError(f"request to {urlparse(url).hostname} failed: {exc.reason}") from exc
        return HttpResult(status=status, headers=header_map, body=payload)


def request_headers(url: str, nvd_api_key: str | None) -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    host = urlparse(url).hostname
    if host == "services.nvd.nist.gov" and nvd_api_key:
        headers["apiKey"] = nvd_api_key
    return headers


def get_json(
    transport: Transport,
    url: str,
    headers: Mapping[str, str],
    *,
    sleeper: Callable[[float], None],
    secret: str | None = None,
) -> dict[str, Any]:
    assert_allowed_url(url)
    result = transport.get(url, headers)
    if result.status == 429:
        sleeper(_retry_after(result.headers))
        result = transport.get(url, headers)
    if result.status != 200:
        snippet = result.body[:180].decode("utf-8", errors="replace")
        raise SourceError(_redact(f"HTTP {result.status}: {snippet}", secret))
    try:
        parsed = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SourceError(f"response from {urlparse(url).hostname} was not JSON") from exc
    if not isinstance(parsed, dict):
        raise SourceError(f"response from {urlparse(url).hostname} was not a JSON object")
    return parsed


def _retry_after(headers: Mapping[str, str]) -> float:
    raw = headers.get("retry-after") or headers.get("Retry-After")
    if raw is None:
        return 1.0
    try:
        seconds = float(raw)
    except ValueError:
        return 1.0
    if seconds < 0:
        return 1.0
    return min(seconds, 5.0)


def _read_limited(response: Any, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        block = response.read(65536)
        if not block:
            break
        total += len(block)
        if total > limit:
            raise SourceError("response exceeded the size limit")
        chunks.append(block)
    return b"".join(chunks)


def _redact(text: str, secret: str | None) -> str:
    if secret and secret in text:
        return text.replace(secret, "[redacted]")
    return text
