# The response pack

`rrk pack` writes eight files:

| File | What it is |
| --- | --- |
| exposure-checklist.md | Questions. It does not answer them. |
| detection-stub.md | A Sigma skeleton. Not a detection. |
| mitigation-table.md | Owners, status, and a blank for the fixed version. |
| stakeholder-summary.md | What is known, what is not, and the action. |
| score.md and score.json | The triage score and the reasons. |
| facts.json | The normalized record. |
| pack.json | Paths plus the authorized-use notice. |

Sigma is a YAML format for detection ideas. Specification 2.1.0 requires `title`, `logsource`, and `detection` with a `condition`. The stub sets `status: experimental` and `level: informational`, and its condition is `selection_placeholder`. Do not deploy it.

ATT&CK tags on the stub, when the vector supports them, are hypotheses from the CVSS vector. They are not a MITRE mapping of the CVE. The ids are listed in [framework-ids.md](../framework-ids.md).

## Example

The lab pack is [docs/sample-output/](../sample-output/stakeholder-summary.md). The summary names `viveka.lab`, `VIVEKA-FTS`, and `viveka.admin` because those strings are in the synthetic description. The tool copied them. It did not discover them.

## Why it matters

The folder is the thing you can hand to someone who was not in the room. The score is one input on the first page, next to the sentence that says what the tool does not know.
