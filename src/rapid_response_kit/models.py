"""Normalized facts and the JSON shape written to disk.

``facts_version`` is 1. A later version should fail the loader rather than
silently drop a field.
"""

from dataclasses import dataclass
from typing import Any

from rapid_response_kit.errors import UsageError

FACTS_VERSION = 1


@dataclass(frozen=True)
class CvssFacts:
    version: str
    vector: str
    base_score: float
    base_severity: str
    attack_vector: str
    attack_complexity: str
    privileges_required: str
    user_interaction: str
    scope: str
    confidentiality: str
    integrity: str
    availability: str
    source: str
    metric_type: str
    metric_family: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "vector": self.vector,
            "base_score": self.base_score,
            "base_severity": self.base_severity,
            "attack_vector": self.attack_vector,
            "attack_complexity": self.attack_complexity,
            "privileges_required": self.privileges_required,
            "user_interaction": self.user_interaction,
            "scope": self.scope,
            "confidentiality": self.confidentiality,
            "integrity": self.integrity,
            "availability": self.availability,
            "source": self.source,
            "metric_type": self.metric_type,
            "metric_family": self.metric_family,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CvssFacts":
        return cls(
            version=_req_str(data, "version"),
            vector=_req_str(data, "vector"),
            base_score=_req_float(data, "base_score"),
            base_severity=_req_str(data, "base_severity"),
            attack_vector=_req_str(data, "attack_vector"),
            attack_complexity=_req_str(data, "attack_complexity"),
            privileges_required=_req_str(data, "privileges_required"),
            user_interaction=_req_str(data, "user_interaction"),
            scope=_req_str(data, "scope"),
            confidentiality=_req_str(data, "confidentiality"),
            integrity=_req_str(data, "integrity"),
            availability=_req_str(data, "availability"),
            source=_req_str(data, "source"),
            metric_type=_req_str(data, "metric_type"),
            metric_family=_req_str(data, "metric_family"),
        )


@dataclass(frozen=True)
class CvssAlternate:
    metric_family: str
    metric_type: str
    source: str
    base_score: float | None
    base_severity: str | None
    vector: str | None
    selected: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "metric_family": self.metric_family,
            "metric_type": self.metric_type,
            "source": self.source,
            "base_score": self.base_score,
            "base_severity": self.base_severity,
            "vector": self.vector,
            "selected": self.selected,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CvssAlternate":
        score = data.get("base_score")
        if score is not None:
            score = _as_float(score, "base_score")
        return cls(
            metric_family=_req_str(data, "metric_family"),
            metric_type=_req_str(data, "metric_type"),
            source=_req_str(data, "source"),
            base_score=score,
            base_severity=_opt_str(data, "base_severity"),
            vector=_opt_str(data, "vector"),
            selected=_req_bool(data, "selected"),
        )


@dataclass(frozen=True)
class Weakness:
    cwe_id: str | None
    raw: str
    source: str
    metric_type: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cwe_id": self.cwe_id,
            "raw": self.raw,
            "source": self.source,
            "metric_type": self.metric_type,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Weakness":
        cwe = data.get("cwe_id")
        if cwe is not None and not isinstance(cwe, str):
            raise UsageError("weakness cwe_id must be a string or null")
        return cls(
            cwe_id=cwe,
            raw=_req_str(data, "raw"),
            source=_req_str(data, "source"),
            metric_type=_req_str(data, "metric_type"),
        )


@dataclass(frozen=True)
class Reference:
    url: str
    source: str
    tags: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "source": self.source, "tags": list(self.tags)}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Reference":
        tags = data.get("tags")
        if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            raise UsageError("reference tags must be a list of strings")
        return cls(url=_req_str(data, "url"), source=_req_str(data, "source"), tags=tuple(tags))


@dataclass(frozen=True)
class EpssFacts:
    score: float
    score_raw: str
    percentile: float
    percentile_raw: str
    score_date: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "score_raw": self.score_raw,
            "percentile": self.percentile,
            "percentile_raw": self.percentile_raw,
            "score_date": self.score_date,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EpssFacts":
        return cls(
            score=_req_float(data, "score"),
            score_raw=_req_str(data, "score_raw"),
            percentile=_req_float(data, "percentile"),
            percentile_raw=_req_str(data, "percentile_raw"),
            score_date=_req_str(data, "score_date"),
        )


@dataclass(frozen=True)
class KevFacts:
    present: bool
    catalog_version: str | None
    date_released: str | None
    catalog_count: int | None
    records_in_feed: int
    count_matches_records: bool
    duplicate_ids: bool
    date_added: str | None = None
    due_date: str | None = None
    vendor_project: str | None = None
    product: str | None = None
    name: str | None = None
    short_description: str | None = None
    required_action: str | None = None
    ransomware_use: str | None = None
    notes: str | None = None
    cwes: tuple[str, ...] = ()
    forensic_triage: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "catalog_version": self.catalog_version,
            "date_released": self.date_released,
            "catalog_count": self.catalog_count,
            "records_in_feed": self.records_in_feed,
            "count_matches_records": self.count_matches_records,
            "duplicate_ids": self.duplicate_ids,
            "date_added": self.date_added,
            "due_date": self.due_date,
            "vendor_project": self.vendor_project,
            "product": self.product,
            "name": self.name,
            "short_description": self.short_description,
            "required_action": self.required_action,
            "ransomware_use": self.ransomware_use,
            "notes": self.notes,
            "cwes": list(self.cwes),
            "forensic_triage": self.forensic_triage,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KevFacts":
        cwes = data.get("cwes", [])
        if not isinstance(cwes, list) or not all(isinstance(item, str) for item in cwes):
            raise UsageError("kev.cwes must be a list of strings")
        count = data.get("catalog_count")
        if count is not None and not isinstance(count, int):
            raise UsageError("kev.catalog_count must be an integer or null")
        return cls(
            present=_req_bool(data, "present"),
            catalog_version=_opt_str(data, "catalog_version"),
            date_released=_opt_str(data, "date_released"),
            catalog_count=count,
            records_in_feed=_req_int(data, "records_in_feed"),
            count_matches_records=_req_bool(data, "count_matches_records"),
            duplicate_ids=_req_bool(data, "duplicate_ids"),
            date_added=_opt_str(data, "date_added"),
            due_date=_opt_str(data, "due_date"),
            vendor_project=_opt_str(data, "vendor_project"),
            product=_opt_str(data, "product"),
            name=_opt_str(data, "name"),
            short_description=_opt_str(data, "short_description"),
            required_action=_opt_str(data, "required_action"),
            ransomware_use=_opt_str(data, "ransomware_use"),
            notes=_opt_str(data, "notes"),
            cwes=tuple(cwes),
            forensic_triage=_opt_str(data, "forensic_triage"),
        )


@dataclass(frozen=True)
class SourceStamp:
    name: str
    url: str
    retrieved_at: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "url": self.url, "retrieved_at": self.retrieved_at}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SourceStamp":
        return cls(
            name=_req_str(data, "name"),
            url=_req_str(data, "url"),
            retrieved_at=_req_str(data, "retrieved_at"),
        )


@dataclass(frozen=True)
class VulnerabilityFacts:
    cve_id: str
    vuln_status: str | None
    published: str | None
    last_modified: str | None
    description: str
    nvd_source: str | None
    cvss: CvssFacts | None
    cvss_note: str | None
    cvss_alternates: tuple[CvssAlternate, ...]
    weaknesses: tuple[Weakness, ...]
    references: tuple[Reference, ...]
    references_total: int
    references_truncated: bool
    cpes: tuple[str, ...]
    cpe_total: int
    cpe_truncated: bool
    epss: EpssFacts | None
    kev: KevFacts
    sources: tuple[SourceStamp, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "facts_version": FACTS_VERSION,
            "cve_id": self.cve_id,
            "vuln_status": self.vuln_status,
            "published": self.published,
            "last_modified": self.last_modified,
            "description": self.description,
            "nvd_source": self.nvd_source,
            "cvss": None if self.cvss is None else self.cvss.to_dict(),
            "cvss_note": self.cvss_note,
            "cvss_alternates": [item.to_dict() for item in self.cvss_alternates],
            "weaknesses": [item.to_dict() for item in self.weaknesses],
            "references": [item.to_dict() for item in self.references],
            "references_total": self.references_total,
            "references_truncated": self.references_truncated,
            "cpes": list(self.cpes),
            "cpe_total": self.cpe_total,
            "cpe_truncated": self.cpe_truncated,
            "epss": None if self.epss is None else self.epss.to_dict(),
            "kev": self.kev.to_dict(),
            "sources": [item.to_dict() for item in self.sources],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "VulnerabilityFacts":
        version = data.get("facts_version")
        if version != FACTS_VERSION:
            raise UsageError(f"unsupported facts_version: {version!r}")
        cvss_raw = data.get("cvss")
        cvss = CvssFacts.from_dict(_as_object(cvss_raw, "cvss")) if cvss_raw is not None else None
        epss_raw = data.get("epss")
        epss = EpssFacts.from_dict(_as_object(epss_raw, "epss")) if epss_raw is not None else None
        return cls(
            cve_id=_req_str(data, "cve_id"),
            vuln_status=_opt_str(data, "vuln_status"),
            published=_opt_str(data, "published"),
            last_modified=_opt_str(data, "last_modified"),
            description=_req_str_allow_empty(data, "description"),
            nvd_source=_opt_str(data, "nvd_source"),
            cvss=cvss,
            cvss_note=_opt_str(data, "cvss_note"),
            cvss_alternates=tuple(
                CvssAlternate.from_dict(_as_object(item, "cvss_alternates"))
                for item in _as_list(data.get("cvss_alternates"), "cvss_alternates")
            ),
            weaknesses=tuple(
                Weakness.from_dict(_as_object(item, "weaknesses"))
                for item in _as_list(data.get("weaknesses"), "weaknesses")
            ),
            references=tuple(
                Reference.from_dict(_as_object(item, "references"))
                for item in _as_list(data.get("references"), "references")
            ),
            references_total=_req_int(data, "references_total"),
            references_truncated=_req_bool(data, "references_truncated"),
            cpes=_str_tuple(data.get("cpes"), "cpes"),
            cpe_total=_req_int(data, "cpe_total"),
            cpe_truncated=_req_bool(data, "cpe_truncated"),
            epss=epss,
            kev=KevFacts.from_dict(_as_object(data.get("kev"), "kev")),
            sources=tuple(
                SourceStamp.from_dict(_as_object(item, "sources"))
                for item in _as_list(data.get("sources"), "sources")
            ),
        )


def _as_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise UsageError(f"{label} must be a JSON object")
    return value


def _as_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise UsageError(f"{label} must be a list")
    return value


def _str_tuple(value: Any, label: str) -> tuple[str, ...]:
    items = _as_list(value, label)
    if not all(isinstance(item, str) for item in items):
        raise UsageError(f"{label} must be a list of strings")
    return tuple(items)


def _req_str(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or value == "":
        raise UsageError(f"missing string field {key}")
    return value


def _req_str_allow_empty(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise UsageError(f"missing string field {key}")
    return value


def _opt_str(data: dict[str, Any], key: str) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise UsageError(f"{key} must be a string or null")
    return value


def _req_bool(data: dict[str, Any], key: str) -> bool:
    value = data.get(key)
    if not isinstance(value, bool):
        raise UsageError(f"{key} must be a boolean")
    return value


def _req_int(data: dict[str, Any], key: str) -> int:
    value = data.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise UsageError(f"{key} must be an integer")
    return value


def _req_float(data: dict[str, Any], key: str) -> float:
    return _as_float(data.get(key), key)


def _as_float(value: Any, key: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise UsageError(f"{key} must be a number")
    return float(value)
