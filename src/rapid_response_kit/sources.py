"""Public endpoints the intake command is allowed to call.

Verified 2026-12-15:
- NVD CVE API 2.0: https://nvd.nist.gov/developers/vulnerabilities
  ``cveId`` is deprecated there; ``cveIds`` is the current parameter.
- CISA KEV JSON feed:
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- FIRST EPSS API v1: https://api.first.org/data/v1/epss
"""

import urllib.parse

NVD_CVES_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"

ALLOWED_HOSTS = frozenset(
    {
        "services.nvd.nist.gov",
        "www.cisa.gov",
        "api.first.org",
    }
)

USER_AGENT = "rapid-response-kit/0.2.0"


def nvd_cve_url(cve_id: str) -> str:
    query = urllib.parse.urlencode({"cveIds": cve_id})
    return f"{NVD_CVES_URL}?{query}"


def epss_cve_url(cve_id: str) -> str:
    query = urllib.parse.urlencode({"cve": cve_id})
    return f"{EPSS_URL}?{query}"
