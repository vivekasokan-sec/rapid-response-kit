"""Parse one CVE object from an NVD API 2.0 response.

CVSS selection order, first hit wins:

1. CVSS v3.1, type Primary, source nvd@nist.gov
2. CVSS v3.1, type Primary, any source
3. CVSS v3.0, type Primary, source nvd@nist.gov
4. CVSS v3.0, type Primary, any source
5. CVSS v3.1, source nvd@nist.gov, any type
6. CVSS v3.0, source nvd@nist.gov, any type

Step 5 is what selects the NVD 10.0 score on CVE-2020-1472, which the API
returns as type Secondary. Vendor scores stay in ``cvss_alternates`` and are
not scored. CVSS v2 and SSVC are recorded or ignored, never scored: v2 metrics
do not use the same letters, and SSVC is a different decision model.
"""

import re
from typing import Any

from rapid_response_kit.errors import NotFoundError, SourceError
from rapid_response_kit.models import CvssAlternate, CvssFacts, Reference, Weakness

_CWE_ID = re.compile(r"^CWE-\d+$")
_PREFERRED_TAGS = frozenset({"Vendor Advisory", "Patch", "Mitigation", "US Government Resource"})
_REFERENCE_LIMIT = 12
_CPE_LIMIT = 20
_V3_FIELDS = (
    "version",
    "vectorString",
    "baseScore",
    "baseSeverity",
    "attackVector",
    "attackComplexity",
    "privilegesRequired",
    "userInteraction",
    "scope",
    "confidentialityImpact",
    "integrityImpact",
    "availabilityImpact",
)
_SELECTION_STEPS = (
    ("cvssMetricV31", "primary_nvd"),
    ("cvssMetricV31", "primary_any"),
    ("cvssMetricV30", "primary_nvd"),
    ("cvssMetricV30", "primary_any"),
    ("cvssMetricV31", "nvd_any"),
    ("cvssMetricV30", "nvd_any"),
)


class NvdRecord:
    """Parsed NVD fields for one CVE. Not frozen: assembled once then copied."""

    def __init__(
        self,
        *,
        vuln_status: str | None,
        published: str | None,
        last_modified: str | None,
        description: str,
        nvd_source: str | None,
        cvss: CvssFacts | None,
        cvss_note: str | None,
        cvss_alternates: tuple[CvssAlternate, ...],
        weaknesses: tuple[Weakness, ...],
        references: tuple[Reference, ...],
        references_total: int,
        references_truncated: bool,
        cpes: tuple[str, ...],
        cpe_total: int,
        cpe_truncated: bool,
    ) -> None:
        self.vuln_status = vuln_status
        self.published = published
        self.last_modified = last_modified
        self.description = description
        self.nvd_source = nvd_source
        self.cvss = cvss
        self.cvss_note = cvss_note
        self.cvss_alternates = cvss_alternates
        self.weaknesses = weaknesses
        self.references = references
        self.references_total = references_total
        self.references_truncated = references_truncated
        self.cpes = cpes
        self.cpe_total = cpe_total
        self.cpe_truncated = cpe_truncated


def cve_scoring_features(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Compact scoring fields for one NVD CVE object.

    Returns None when the record is rejected, has no id, or was published
    outside 2023-01-01 inclusive to 2026-01-01 exclusive. The window is the
    measurement frame, not a limit of the single-CVE parser.
    """

    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not cve_id:
        return None
    status = cve.get("vulnStatus")
    if isinstance(status, str) and status.lower() == "rejected":
        return None
    published = cve.get("published")
    if not isinstance(published, str):
        return None
    if published < "2023-01-01" or published >= "2026-01-01":
        return None
    cvss, _note, _alternates = _select_cvss(cve.get("metrics"))
    cwe_ids = [item.cwe_id for item in _weaknesses(cve.get("weaknesses")) if item.cwe_id]
    cvss_payload: dict[str, Any] | None
    if cvss is None:
        cvss_payload = None
    else:
        cvss_payload = cvss.to_dict()
    return {"cve_id": cve_id, "published": published, "cvss": cvss_payload, "cwe_ids": cwe_ids}


def parse_nvd(body: dict[str, Any], cve_id: str) -> NvdRecord:
    if not isinstance(body, dict):
        raise SourceError("NVD response was not a JSON object")
    vulnerabilities = body.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise SourceError("NVD response is missing a vulnerabilities array")
    match: dict[str, Any] | None = None
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if isinstance(cve, dict) and cve.get("id") == cve_id:
            match = cve
            break
    if match is None:
        raise NotFoundError(f"{cve_id} was not in the NVD response")
    status = match.get("vulnStatus")
    if isinstance(status, str) and status.lower() == "rejected":
        raise NotFoundError(f"{cve_id} is rejected in the NVD record")
    cvss, note, alternates = _select_cvss(match.get("metrics"))
    references, ref_total, ref_truncated = _references(match.get("references"))
    cpes, cpe_total, cpe_truncated = _cpes(match.get("configurations"))
    return NvdRecord(
        vuln_status=status if isinstance(status, str) else None,
        published=_opt_str(match.get("published")),
        last_modified=_opt_str(match.get("lastModified")),
        description=_description(match.get("descriptions")),
        nvd_source=_opt_str(match.get("sourceIdentifier")),
        cvss=cvss,
        cvss_note=note,
        cvss_alternates=alternates,
        weaknesses=_weaknesses(match.get("weaknesses")),
        references=references,
        references_total=ref_total,
        references_truncated=ref_truncated,
        cpes=cpes,
        cpe_total=cpe_total,
        cpe_truncated=cpe_truncated,
    )


def _select_cvss(
    metrics: Any,
) -> tuple[CvssFacts | None, str | None, tuple[CvssAlternate, ...]]:
    if metrics is None:
        return None, "No CVSS object was present on the NVD record.", ()
    if not isinstance(metrics, dict):
        raise SourceError("NVD metrics was not an object")
    families = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
    alternates: list[CvssAlternate] = []
    chosen_key: tuple[str, int] | None = None
    chosen_metric: dict[str, Any] | None = None
    for family, mode in _SELECTION_STEPS:
        entries = metrics.get(family)
        if not isinstance(entries, list):
            continue
        for index, metric in enumerate(entries):
            if not isinstance(metric, dict) or not _matches(metric, mode):
                continue
            if not _usable_v3(metric):
                continue
            chosen_key = (family, index)
            chosen_metric = metric
            break
        if chosen_metric is not None:
            break

    for family in families:
        entries = metrics.get(family)
        if not isinstance(entries, list):
            continue
        for index, metric in enumerate(entries):
            if not isinstance(metric, dict):
                continue
            data = metric.get("cvssData")
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            vector = data.get("vectorString")
            severity = data.get("baseSeverity")
            if severity is None:
                severity = metric.get("baseSeverity")
            alternates.append(
                CvssAlternate(
                    metric_family=family,
                    metric_type=_text(metric.get("type")) or "",
                    source=_text(metric.get("source")) or "",
                    base_score=float(score)
                    if isinstance(score, (int, float)) and not isinstance(score, bool)
                    else None,
                    base_severity=severity if isinstance(severity, str) else None,
                    vector=vector if isinstance(vector, str) else None,
                    selected=chosen_key == (family, index),
                )
            )
    if chosen_metric is None or chosen_key is None:
        return (
            None,
            "No usable NVD CVSS v3 score was selected. v2 and SSVC are not scored.",
            tuple(alternates),
        )
    facts = _cvss_facts(chosen_metric, chosen_key[0])
    return facts, _selection_note(facts), tuple(alternates)


def _matches(metric: dict[str, Any], mode: str) -> bool:
    source = metric.get("source")
    metric_type = metric.get("type")
    if mode == "primary_nvd":
        return metric_type == "Primary" and source == "nvd@nist.gov"
    if mode == "primary_any":
        return metric_type == "Primary"
    if mode == "nvd_any":
        return source == "nvd@nist.gov"
    return False


def _usable_v3(metric: dict[str, Any]) -> bool:
    data = metric.get("cvssData")
    if not isinstance(data, dict):
        return False
    for field in _V3_FIELDS:
        value = data.get(field)
        if value is None or value == "":
            return False
    score = data.get("baseScore")
    return isinstance(score, (int, float)) and not isinstance(score, bool)


def _cvss_facts(metric: dict[str, Any], family: str) -> CvssFacts:
    data = metric["cvssData"]
    assert isinstance(data, dict)
    return CvssFacts(
        version=str(data["version"]),
        vector=str(data["vectorString"]),
        base_score=float(data["baseScore"]),
        base_severity=str(data["baseSeverity"]),
        attack_vector=str(data["attackVector"]),
        attack_complexity=str(data["attackComplexity"]),
        privileges_required=str(data["privilegesRequired"]),
        user_interaction=str(data["userInteraction"]),
        scope=str(data["scope"]),
        confidentiality=str(data["confidentialityImpact"]),
        integrity=str(data["integrityImpact"]),
        availability=str(data["availabilityImpact"]),
        source=str(metric.get("source") or ""),
        metric_type=str(metric.get("type") or ""),
        metric_family=family,
    )


def _selection_note(facts: CvssFacts) -> str | None:
    if facts.metric_type != "Primary" and facts.source == "nvd@nist.gov":
        return (
            "Selected the NVD CVSS v3 score marked type Secondary because the "
            "record has no Primary v3 score from NVD. Other scores on the record "
            "are listed as alternates and are not used for the rubric."
        )
    if facts.source != "nvd@nist.gov":
        return (
            "Selected a Primary CVSS v3 score whose source is not nvd@nist.gov. "
            "There was no NVD-authored v3 score earlier in the selection order."
        )
    return None


def _description(descriptions: Any) -> str:
    if not isinstance(descriptions, list):
        return ""
    english = ""
    fallback = ""
    for item in descriptions:
        if not isinstance(item, dict):
            continue
        value = item.get("value")
        if not isinstance(value, str):
            continue
        if item.get("lang") == "en" and not english:
            english = value
        elif not fallback:
            fallback = value
    return english or fallback


def _weaknesses(blocks: Any) -> tuple[Weakness, ...]:
    if blocks is None:
        return ()
    if not isinstance(blocks, list):
        raise SourceError("NVD weaknesses was not a list")
    found: list[Weakness] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        source = _text(block.get("source")) or ""
        metric_type = _text(block.get("type")) or ""
        descriptions = block.get("description")
        if not isinstance(descriptions, list):
            continue
        for item in descriptions:
            if not isinstance(item, dict):
                continue
            if item.get("lang") not in (None, "en"):
                continue
            raw = item.get("value")
            if not isinstance(raw, str) or not raw:
                continue
            cwe_id = raw if _CWE_ID.fullmatch(raw) else None
            found.append(Weakness(cwe_id=cwe_id, raw=raw, source=source, metric_type=metric_type))
    return tuple(found)


def _references(references: Any) -> tuple[tuple[Reference, ...], int, bool]:
    if references is None:
        return (), 0, False
    if not isinstance(references, list):
        raise SourceError("NVD references was not a list")
    parsed: list[Reference] = []
    seen: set[str] = set()
    for item in references:
        if not isinstance(item, dict):
            continue
        url = item.get("url")
        if not isinstance(url, str):
            continue
        if not (url.startswith("https://") or url.startswith("http://")):
            continue
        if url in seen:
            continue
        seen.add(url)
        tags_raw = item.get("tags") or []
        tags = (
            tuple(tag for tag in tags_raw if isinstance(tag, str))
            if isinstance(tags_raw, list)
            else ()
        )
        parsed.append(Reference(url=url, source=_text(item.get("source")) or "", tags=tags))
    preferred = [ref for ref in parsed if any(tag in _PREFERRED_TAGS for tag in ref.tags)]
    others = [ref for ref in parsed if ref not in preferred]
    ordered = preferred + others
    kept = tuple(ordered[:_REFERENCE_LIMIT])
    return kept, len(parsed), len(parsed) > len(kept)


def _cpes(configurations: Any) -> tuple[tuple[str, ...], int, bool]:
    if configurations is None:
        return (), 0, False
    if not isinstance(configurations, list):
        raise SourceError("NVD configurations was not a list")
    found: list[str] = []
    seen: set[str] = set()

    def walk(nodes: Any) -> None:
        if not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            matches = node.get("cpeMatch")
            if isinstance(matches, list):
                for match in matches:
                    if not isinstance(match, dict):
                        continue
                    if match.get("vulnerable") is False:
                        continue
                    criteria = match.get("criteria")
                    if not isinstance(criteria, str):
                        criteria = match.get("cpe23Uri")
                    if isinstance(criteria, str) and criteria not in seen:
                        seen.add(criteria)
                        found.append(criteria)
            walk(node.get("children"))

    for config in configurations:
        if isinstance(config, dict):
            walk(config.get("nodes"))
    kept = tuple(found[:_CPE_LIMIT])
    return kept, len(found), len(found) > len(kept)


def _opt_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None
