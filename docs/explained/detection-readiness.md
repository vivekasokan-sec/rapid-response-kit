# Detection-readiness

This axis asks a narrow question: given the weakness class NVD recorded, how practical is a first look in a log you might already have? It is not a claim that a Sigma rule exists.

Higher is easier to see. The score then uses the gap, `3 - readiness`, so a class that is hard to watch weighs more.

| Kind | Readiness |
| --- | --- |
| network_logged | 3 on a network or adjacent vector, otherwise 2 |
| partial | 2 |
| info_exposure | 2 on a network or adjacent vector, otherwise 1 |
| broad, memory, supply_chain | 1 |
| crypto | 0 |
| unmapped | 1, and a flag |

The id list and the official CWE names are in [framework-ids.md](../framework-ids.md). KEV's CWE list is not read. Every NVD CWE id is eligible, in the order NVD listed them. The first id with the highest readiness is the one named in the rationale.

## Example

The lab record is CWE-79 on a network vector, kind `network_logged`, readiness 3, gap 0. The Sigma stub uses `logsource.category: webserver` for that class. The selection inside the stub is still a placeholder.

## Why it matters

An unknown class defaults to 1 rather than 0. Treating "we do not know" as "invisible" would push unknown bugs to the top for a reason that is not in the advisory.
