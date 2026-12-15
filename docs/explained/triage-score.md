# The triage score

Four integers, each 0 to 3.

| Axis | Where it comes from |
| --- | --- |
| Exploitability | CVSS ease and the [EPSS](epss.md) band. Mean, halves rounded up. |
| Exposure | You type it. 0 not present, 1 segmented, 2 reachable by users or lateral movement, 3 internet-facing or on a shared privileged path. |
| Impact | CVSS confidentiality, integrity, availability, and scope. Not the base score. |
| Detection-readiness | The [CWE](detection-readiness.md) class. Higher means easier to see. The math uses the gap, `3 - readiness`. |

Default weights: exploitability 3, exposure 3, impact 2, detection gap 1.

```text
priority = weighted sum / (3 * sum of weights)
```

With the defaults the denominator is 27. Bands: `act-now` at or above 0.75, `accelerate` at or above 0.50, `schedule` at or above 0.25, otherwise `monitor`. A value on the boundary belongs to the higher band.

## Example

The lab record at exposure 2 is exploitability 3, exposure 2, impact 3, detection gap 0.

```text
3*3 + 3*2 + 2*3 + 1*0 = 21
21 / 27 = 0.7778
```

That is `act-now`.

## Why it matters

The weights are relative and written in TOML so a team can argue with them. [examples/weights-calibrated.toml](../../examples/weights-calibrated.toml) is the training-set winner. It sets impact to 0. The tool does not use it as the default, because a triage aid that ignores damage is no longer a triage aid. The numbers are in [measurement.md](measurement.md).
