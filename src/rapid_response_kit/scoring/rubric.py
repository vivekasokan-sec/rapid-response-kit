"""The 0-3 rubric.

Each dimension is an integer from 0 to 3. The rationale string is part of the
result so a pack can show why a number was chosen. Flags name missing inputs.
They do not change the integer by themselves; the integer's rule already says
what a missing input does.

Exploitability mixes two different public signals and says so:

- CVSS ease is how the vulnerability is reached (vector, complexity, privileges,
  interaction). It is not a statement that an exploit exists.
- EPSS band is FIRST's probability that the CVE is exploited in the next 30
  days, cut at 0.50, 0.10, and 0.02. Those cuts are this rubric's. They are not
  a FIRST recommendation.

When both are present the score is the mean of the two integers, halves rounded
up. When one is missing, the other stands alone and a flag is set. A missing
EPSS is not treated as zero.

Impact uses the CIA letters and scope, not the CVSS base score. The base score
already folds in exploitability, which has its own dimension.

Detection readiness is how practical a first look is, from the NVD CWE list
only. KEV CWE codes are not an input: a CVE that is not in KEV would not have
them, and the blind score is compared with KEV membership later. Higher means
easier to see. The composite uses the gap ``3 - readiness``.
"""

from dataclasses import dataclass
from typing import Literal

from rapid_response_kit.errors import UsageError

Kind = Literal[
    "network_logged",
    "partial",
    "memory",
    "supply_chain",
    "crypto",
    "broad",
    "info_exposure",
]

_NETWORK = frozenset({"NETWORK", "ADJACENT_NETWORK"})


@dataclass(frozen=True)
class Dimension:
    name: str
    score: int
    rationale: str
    flags: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "score": self.score,
            "rationale": self.rationale,
            "flags": list(self.flags),
        }


@dataclass(frozen=True)
class CweRule:
    cwe_id: str
    name: str
    kind: Kind


def _rules() -> tuple[CweRule, ...]:
    network: tuple[tuple[str, str], ...] = (
        ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory"),
        ("CWE-23", "Relative Path Traversal"),
        ("CWE-36", "Absolute Path Traversal"),
        ("CWE-77", "Improper Neutralization of Special Elements used in a Command"),
        ("CWE-78", "Improper Neutralization of Special Elements used in an OS Command"),
        ("CWE-79", "Improper Neutralization of Input During Web Page Generation"),
        ("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command"),
        ("CWE-287", "Improper Authentication"),
        ("CWE-294", "Authentication Bypass by Capture-replay"),
        ("CWE-306", "Missing Authentication for Critical Functionality"),
        ("CWE-862", "Missing Authorization"),
        ("CWE-863", "Incorrect Authorization"),
        ("CWE-918", "Server-Side Request Forgery"),
    )
    partial: tuple[tuple[str, str], ...] = (
        ("CWE-94", "Improper Control of Generation of Code"),
        ("CWE-434", "Unrestricted Upload of File with Dangerous Type"),
        ("CWE-502", "Deserialization of Untrusted Data"),
        ("CWE-611", "Improper Restriction of XML External Entity Reference"),
        (
            "CWE-917",
            "Improper Neutralization of Special Elements used in an Expression Language Statement",
        ),
    )
    memory: tuple[tuple[str, str], ...] = (
        ("CWE-119", "Improper Restriction of Operations within the Bounds of a Memory Buffer"),
        ("CWE-120", "Buffer Copy without Checking Size of Input"),
        ("CWE-121", "Stack-based Buffer Overflow"),
        ("CWE-122", "Heap-based Buffer Overflow"),
        ("CWE-125", "Out-of-bounds Read"),
        ("CWE-190", "Integer Overflow or Wraparound"),
        ("CWE-193", "Off-by-one Error"),
        ("CWE-269", "Improper Privilege Management"),
        ("CWE-362", "Concurrent Execution using Shared Resource with Improper Synchronization"),
        ("CWE-364", "Signal Handler Race Condition"),
        ("CWE-416", "Use After Free"),
        ("CWE-476", "NULL Pointer Dereference"),
        ("CWE-787", "Out-of-bounds Write"),
    )
    rows: list[CweRule] = [CweRule(cwe, name, "network_logged") for cwe, name in network]
    rows.extend(CweRule(cwe, name, "partial") for cwe, name in partial)
    rows.extend(CweRule(cwe, name, "memory") for cwe, name in memory)
    rows.append(
        CweRule(
            "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor", "info_exposure"
        )
    )
    rows.append(CweRule("CWE-20", "Improper Input Validation", "broad"))
    rows.append(CweRule("CWE-400", "Uncontrolled Resource Consumption", "broad"))
    rows.append(CweRule("CWE-506", "Embedded Malicious Code", "supply_chain"))
    rows.append(CweRule("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm", "crypto"))
    rows.append(CweRule("CWE-330", "Use of Insufficiently Random Values", "crypto"))
    return tuple(rows)


CWE_RULES: tuple[CweRule, ...] = _rules()
CWE_BY_ID: dict[str, CweRule] = {rule.cwe_id: rule for rule in CWE_RULES}


def cvss_ease(
    attack_vector: str,
    attack_complexity: str,
    privileges_required: str,
    user_interaction: str,
) -> int:
    """Map a CVSS v3 vector to 0-3. Unknown vectors return 0."""

    if (
        attack_vector == "NETWORK"
        and attack_complexity == "LOW"
        and privileges_required == "NONE"
        and user_interaction == "NONE"
    ):
        return 3
    if (
        attack_vector == "NETWORK"
        and attack_complexity == "LOW"
        and privileges_required in {"NONE", "LOW"}
        and user_interaction in {"NONE", "REQUIRED"}
    ):
        return 2
    if attack_vector in {"NETWORK", "ADJACENT_NETWORK", "LOCAL"}:
        return 1
    if attack_vector == "PHYSICAL":
        return 0
    return 0


def epss_band(score: float) -> int:
    if score >= 0.50:
        return 3
    if score >= 0.10:
        return 2
    if score >= 0.02:
        return 1
    return 0


def rounded_mean(left: int, right: int) -> int:
    """Mean of two 0-3 integers, halves rounded up."""

    return (left + right + 1) // 2


def score_exploitability(
    *,
    cvss_present: bool,
    attack_vector: str | None,
    attack_complexity: str | None,
    privileges_required: str | None,
    user_interaction: str | None,
    epss: float | None,
    epss_raw: str | None,
) -> Dimension:
    flags: list[str] = []
    if not cvss_present:
        flags.append("cvss_unavailable")
        ease: int | None = None
        ease_text = "no selected CVSS v3 vector"
    else:
        ease = cvss_ease(
            attack_vector or "",
            attack_complexity or "",
            privileges_required or "",
            user_interaction or "",
        )
        ease_text = (
            f"CVSS ease {ease} "
            f"(AV:{attack_vector} AC:{attack_complexity} "
            f"PR:{privileges_required} UI:{user_interaction})"
        )
    if epss is None:
        flags.append("epss_missing")
        band: int | None = None
        epss_text = "EPSS has no row"
    else:
        band = epss_band(epss)
        shown = epss_raw if epss_raw is not None else f"{epss:.6f}"
        epss_text = f"EPSS band {band} (probability {shown}; cuts 0.50 / 0.10 / 0.02)"

    if ease is None and band is None:
        score = 0
        how = "Neither CVSS nor EPSS was available, so exploitability is 0."
    elif ease is None and band is not None:
        score = band
        how = "CVSS was not selected, so the EPSS band stands alone."
    elif ease is not None and band is None:
        score = ease
        how = "EPSS was missing, so CVSS ease stands alone. Missing is not zero."
    else:
        assert ease is not None and band is not None
        score = rounded_mean(ease, band)
        how = f"Mean of ease and EPSS band, halves rounded up, is {score}."
    rationale = f"{ease_text}. {epss_text}. {how}"
    return Dimension("exploitability", score, rationale, tuple(flags))


_IMPACT_LETTER = {"HIGH": 1.0, "LOW": 0.5, "NONE": 0.0}


def impact_points(confidentiality: str, integrity: str, availability: str, scope: str) -> float:
    try:
        points = (
            _IMPACT_LETTER[confidentiality]
            + _IMPACT_LETTER[integrity]
            + _IMPACT_LETTER[availability]
        )
    except KeyError as exc:
        raise UsageError(f"unsupported CVSS impact value: {exc}") from exc
    if scope == "CHANGED":
        points += 0.5
    elif scope != "UNCHANGED":
        raise UsageError(f"unsupported CVSS scope: {scope}")
    return points


def impact_band(points: float) -> int:
    if points >= 3.0:
        return 3
    if points >= 2.0:
        return 2
    if points >= 1.0:
        return 1
    return 0


def score_impact(
    *,
    cvss_present: bool,
    confidentiality: str | None,
    integrity: str | None,
    availability: str | None,
    scope: str | None,
) -> Dimension:
    if not cvss_present:
        return Dimension(
            "impact",
            0,
            "No selected CVSS v3 vector, so impact is 0.",
            ("cvss_unavailable",),
        )
    points = impact_points(
        confidentiality or "",
        integrity or "",
        availability or "",
        scope or "",
    )
    score = impact_band(points)
    rationale = (
        f"CIA points {points:.1f} from C:{confidentiality} I:{integrity} "
        f"A:{availability} scope {scope}. "
        "HIGH is 1, LOW is 0.5, and scope CHANGED adds 0.5. "
        f"Band is {score} (3 at >= 3, 2 at >= 2, 1 at >= 1)."
    )
    return Dimension("impact", score, rationale, ())


def _readiness_for(rule: CweRule, attack_vector: str | None) -> tuple[int, tuple[str, ...]]:
    flags: tuple[str, ...] = ()
    if rule.kind == "network_logged":
        if attack_vector in _NETWORK:
            return 3, flags
        if attack_vector is None:
            return 2, ("attack_vector_missing",)
        return 2, flags
    if rule.kind == "info_exposure":
        if attack_vector in _NETWORK:
            return 2, flags
        if attack_vector is None:
            return 1, ("attack_vector_missing",)
        return 1, flags
    if rule.kind == "partial":
        return 2, flags
    if rule.kind == "crypto":
        return 0, flags
    return 1, flags


def select_cwe_rule(
    cwe_ids: tuple[str, ...], attack_vector: str | None
) -> tuple[CweRule, int] | None:
    """Return the first highest-readiness mapped rule, or None."""

    chosen: tuple[CweRule, int] | None = None
    for cwe_id in cwe_ids:
        rule = CWE_BY_ID.get(cwe_id)
        if rule is None:
            continue
        readiness, _flags = _readiness_for(rule, attack_vector)
        if chosen is None or readiness > chosen[1]:
            chosen = (rule, readiness)
    return chosen


def score_detection(cwe_ids: tuple[str, ...], attack_vector: str | None) -> Dimension:
    """Score NVD CWE ids. The first highest-readiness mapped id wins."""

    considered: list[tuple[str, int]] = []
    chosen: tuple[CweRule, int, tuple[str, ...]] | None = None
    for cwe_id in cwe_ids:
        rule = CWE_BY_ID.get(cwe_id)
        if rule is None:
            continue
        readiness, flags = _readiness_for(rule, attack_vector)
        considered.append((cwe_id, readiness))
        if chosen is None or readiness > chosen[1]:
            chosen = (rule, readiness, flags)
    if chosen is None:
        return Dimension(
            "detection_readiness",
            1,
            "No mapped CWE in the NVD record. Detection readiness defaults to 1 "
            "so an unknown class does not by itself force the top band. "
            "This is a placeholder, not a judgment that logs exist.",
            ("detection_class_unmapped",),
        )
    rule, readiness, flags = chosen
    others = ", ".join(cwe_id for cwe_id, _score in considered if cwe_id != rule.cwe_id)
    also = f" Also present: {others}." if others else ""
    rationale = (
        f"Selected {rule.cwe_id} {rule.name} ({rule.kind}), readiness {readiness}."
        f"{also} KEV CWE codes are not an input to this dimension."
    )
    return Dimension("detection_readiness", readiness, rationale, flags)


_EXPOSURE_TEXT = {
    0: "Not deployed, or no reachable instance.",
    1: "Present on a segmented system with no untrusted path known.",
    2: "Present where users or lateral movement can reach it.",
    3: "Internet-facing, or on a privileged or shared path.",
}


def score_exposure(value: int | None, *, default: int) -> tuple[Dimension, bool]:
    """Return the dimension and whether the default was used."""

    if value is None:
        score = default
        assumed = True
        prefix = (
            f"Assumed default {score} because exposure was not supplied. "
            "The checklist has to replace this."
        )
    else:
        if value not in _EXPOSURE_TEXT:
            raise UsageError("exposure must be 0, 1, 2, or 3")
        score = value
        assumed = False
        prefix = "Operator supplied this exposure."
    rationale = f"{prefix} {_EXPOSURE_TEXT[score]}"
    return Dimension("exposure", score, rationale, ()), assumed
