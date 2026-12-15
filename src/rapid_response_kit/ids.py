"""CVE id checks.

The pattern matches the CISA KEV schema (retrieved 2026-12-15):
``^CVE-[0-9]{4}-[0-9]{4,19}$``.
"""

import re

from rapid_response_kit.errors import UsageError

_CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")


def normalize_cve_id(value: str) -> str:
    """Return the canonical id, or raise UsageError."""

    text = value.strip().upper()
    if not _CVE_ID.fullmatch(text):
        raise UsageError(
            f"not a CVE id: {value!r}. Expected CVE-YYYY-NNNN (at least four digits, "
            "at most nineteen)."
        )
    return text
