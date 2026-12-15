"""Builders for synthetic CVE records. Values are fictional."""

from typing import Any

from rapid_response_kit.intake.assemble import assemble_facts
from rapid_response_kit.models import SourceStamp, VulnerabilityFacts


def metric(
    *,
    source: str = "nvd@nist.gov",
    metric_type: str = "Primary",
    attack_vector: str = "NETWORK",
    attack_complexity: str = "LOW",
    privileges_required: str = "NONE",
    user_interaction: str = "NONE",
    scope: str = "UNCHANGED",
    confidentiality: str = "HIGH",
    integrity: str = "HIGH",
    availability: str = "HIGH",
    base_score: float = 9.8,
    base_severity: str = "CRITICAL",
    version: str = "3.1",
) -> dict[str, Any]:
    vector = (
        f"CVSS:{version}/AV:{attack_vector[:1]}/AC:{attack_complexity[:1]}/"
        f"PR:{privileges_required[:1]}/UI:{user_interaction[:1]}/S:{scope[:1]}/"
        f"C:{confidentiality[:1]}/I:{integrity[:1]}/A:{availability[:1]}"
    )
    return {
        "source": source,
        "type": metric_type,
        "cvssData": {
            "version": version,
            "vectorString": vector,
            "attackVector": attack_vector,
            "attackComplexity": attack_complexity,
            "privilegesRequired": privileges_required,
            "userInteraction": user_interaction,
            "scope": scope,
            "confidentialityImpact": confidentiality,
            "integrityImpact": integrity,
            "availabilityImpact": availability,
            "baseScore": base_score,
            "baseSeverity": base_severity,
        },
    }


def nvd_body(
    cve_id: str = "CVE-2099-0001",
    *,
    status: str = "Analyzed",
    metrics: dict[str, Any] | None = None,
    weaknesses: list[dict[str, Any]] | None = None,
    references: list[dict[str, Any]] | None = None,
    configurations: list[dict[str, Any]] | None = None,
    description: str = "Example vulnerability in a fictional product.",
) -> dict[str, Any]:
    cve: dict[str, Any] = {
        "id": cve_id,
        "sourceIdentifier": "example@viveka.lab",
        "published": "2099-01-01T00:00:00.000",
        "lastModified": "2099-01-02T00:00:00.000",
        "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {"cvssMetricV31": [metric()]} if metrics is None else metrics,
        "weaknesses": [] if weaknesses is None else weaknesses,
        "references": [] if references is None else references,
    }
    if configurations is not None:
        cve["configurations"] = configurations
    return {
        "resultsPerPage": 1,
        "totalResults": 1,
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2099-01-02T00:00:00.000",
        "vulnerabilities": [{"cve": cve}],
    }


def weakness(
    value: str, *, metric_type: str = "Primary", source: str = "nvd@nist.gov"
) -> dict[str, Any]:
    return {
        "source": source,
        "type": metric_type,
        "description": [{"lang": "en", "value": value}],
    }


def kev_entry(cve_id: str = "CVE-2099-0001", **overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "cveID": cve_id,
        "vendorProject": "Example",
        "product": "Widget",
        "vulnerabilityName": "Example Widget Vulnerability",
        "dateAdded": "2099-01-01",
        "shortDescription": "Example only.",
        "requiredAction": "Apply updates per vendor instructions.",
        "dueDate": "2099-01-15",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "https://github.com/vivekasokan-sec/rapid-response-kit/advisory",
        "cwes": ["CWE-79"],
        "forensicTriage": "No",
    }
    entry.update(overrides)
    return entry


def kev_body(
    entries: list[dict[str, Any]] | None = None, *, count: int | None = None
) -> dict[str, Any]:
    rows = [] if entries is None else entries
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2099.01.01",
        "dateReleased": "2099-01-01T00:00:00.0000Z",
        "count": len(rows) if count is None else count,
        "vulnerabilities": rows,
    }


def epss_body(
    cve_id: str = "CVE-2099-0001",
    epss: str = "0.800000000",
    percentile: str = "0.990000000",
    score_date: str = "2099-01-01",
) -> dict[str, Any]:
    return {
        "status": "OK",
        "status-code": 200,
        "version": "1.0",
        "total": 1,
        "data": [
            {"cve": cve_id, "epss": epss, "percentile": percentile, "date": score_date},
        ],
    }


def make_facts(
    cve_id: str = "CVE-2099-0001",
    *,
    nvd: dict[str, Any] | None = None,
    kev: dict[str, Any] | None = None,
    epss: dict[str, Any] | None = None,
) -> VulnerabilityFacts:
    sources = (
        SourceStamp(
            "nvd",
            "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=" + cve_id,
            "2099-01-02T00:00:00Z",
        ),
        SourceStamp(
            "kev",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "2099-01-02T00:00:00Z",
        ),
        SourceStamp(
            "epss", "https://api.first.org/data/v1/epss?cve=" + cve_id, "2099-01-02T00:00:00Z"
        ),
    )
    return assemble_facts(
        cve_id,
        nvd if nvd is not None else nvd_body(cve_id),
        kev if kev is not None else kev_body(),
        epss if epss is not None else epss_body(cve_id),
        sources,
    )
