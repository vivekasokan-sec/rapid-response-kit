# Score: CVE-2099-4242

Blind priority: 0.7778
Band: act-now
Operational action: act-now

Not listed in the CISA KEV snapshot. The action follows the blind band.

| Dimension | Score | Why |
| --- | --- | --- |
| exploitability | 3 | CVSS ease 3 (AV:NETWORK AC:LOW PR:NONE UI:NONE). EPSS band 2 (probability 0.42000; cuts 0.50 / 0.10 / 0.02). Mean of ease and EPSS band, halves rounded up, is 3. |
| exposure | 2 | Operator supplied this exposure. Present where users or lateral movement can reach it. |
| impact | 3 | CIA points 3.0 from C:HIGH I:HIGH A:HIGH scope UNCHANGED. HIGH is 1, LOW is 0.5, and scope CHANGED adds 0.5. Band is 3 (3 at &gt;= 3, 2 at &gt;= 2, 1 at &gt;= 1). |
| detection_readiness | 3 | Selected CWE-79 Improper Neutralization of Input During Web Page Generation (network_logged), readiness 3. KEV CWE codes are not an input to this dimension. |

Detection gap (3 minus detection readiness): 0.

Weights: exploitability 3, exposure 3, impact 2, detection gap 1.
