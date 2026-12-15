"""Join the three parsed sources into one facts document."""

from typing import Any

from rapid_response_kit.intake.epss import parse_epss
from rapid_response_kit.intake.kev import parse_kev
from rapid_response_kit.intake.nvd import parse_nvd
from rapid_response_kit.models import SourceStamp, VulnerabilityFacts


def assemble_facts(
    cve_id: str,
    nvd_body: dict[str, Any],
    kev_body: dict[str, Any],
    epss_body: dict[str, Any],
    sources: tuple[SourceStamp, ...],
) -> VulnerabilityFacts:
    nvd = parse_nvd(nvd_body, cve_id)
    kev = parse_kev(kev_body, cve_id)
    epss = parse_epss(epss_body, cve_id)
    return VulnerabilityFacts(
        cve_id=cve_id,
        vuln_status=nvd.vuln_status,
        published=nvd.published,
        last_modified=nvd.last_modified,
        description=nvd.description,
        nvd_source=nvd.nvd_source,
        cvss=nvd.cvss,
        cvss_note=nvd.cvss_note,
        cvss_alternates=nvd.cvss_alternates,
        weaknesses=nvd.weaknesses,
        references=nvd.references,
        references_total=nvd.references_total,
        references_truncated=nvd.references_truncated,
        cpes=nvd.cpes,
        cpe_total=nvd.cpe_total,
        cpe_truncated=nvd.cpe_truncated,
        epss=epss,
        kev=kev,
        sources=sources,
    )
