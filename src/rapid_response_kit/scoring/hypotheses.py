"""ATT&CK technique ids suggested from the CVSS vector.

These are hypotheses for where to start a detection note. They are not a MITRE
mapping of the CVE. Technique names were checked on 2026-12-15 against
attack.mitre.org. See docs/framework-ids.md.
"""

from dataclasses import dataclass

from rapid_response_kit.models import CvssFacts


@dataclass(frozen=True)
class AttackHypothesis:
    technique_id: str
    name: str
    tag: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tag": self.tag,
            "reason": self.reason,
        }


_TECHNIQUES = {
    "T1190": "Exploit Public-Facing Application",
    "T1210": "Exploitation of Remote Services",
    "T1068": "Exploitation for Privilege Escalation",
    "T1203": "Exploitation for Client Execution",
}


def _hypothesis(technique_id: str, reason: str) -> AttackHypothesis:
    return AttackHypothesis(
        technique_id=technique_id,
        name=_TECHNIQUES[technique_id],
        tag=f"attack.{technique_id.lower()}",
        reason=reason,
    )


def hypotheses_from_cvss(cvss: CvssFacts | None) -> tuple[AttackHypothesis, ...]:
    if cvss is None:
        return ()
    found: list[AttackHypothesis] = []
    if cvss.attack_vector == "NETWORK" and cvss.privileges_required == "NONE":
        found.append(
            _hypothesis(
                "T1190",
                "CVSS attack vector is NETWORK and privileges required is NONE.",
            )
        )
    if cvss.attack_vector == "ADJACENT_NETWORK" or (
        cvss.attack_vector == "NETWORK" and cvss.privileges_required in {"LOW", "HIGH"}
    ):
        found.append(
            _hypothesis(
                "T1210",
                "CVSS attack vector is "
                f"{cvss.attack_vector} and privileges required is {cvss.privileges_required}.",
            )
        )
    if cvss.attack_vector == "LOCAL":
        found.append(_hypothesis("T1068", "CVSS attack vector is LOCAL."))
    if cvss.user_interaction == "REQUIRED":
        found.append(_hypothesis("T1203", "CVSS user interaction is REQUIRED."))
    return tuple(found)
