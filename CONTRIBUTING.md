# Contributing

Use the tool on systems and code you own or are authorized to assess. Patches that add exploit payloads, scan third-party hosts, or drop the authorized-use notice will be rejected.

## Setup

Python 3.11 or newer.

```bash
python -m pip install -e ".[dev]"
python -m ruff check src tests scripts
python -m ruff format --check src tests scripts
python -m mypy src
python -m pytest
```

`mypy` runs in strict mode. Do not weaken that to get a change in.

## Tests

Every scoring rule and every parser failure mode needs a fixture. Good cases live next to bad ones: a rejected CVE, a non-object body, an EPSS value that is not a probability, a KEV count that is not an integer, a weights file with a negative number. Synthetic ids use `CVE-2099-*` and the lab host `viveka.lab`. Do not put real credentials in a fixture. The string `example-nvd-key` is the stand-in for an API key.

Historical facts belong in `samples/`. If you refresh them, start from the public responses, run `scripts/rebuild_snapshots.py`, and update `samples/PROVENANCE.json` with the new hashes. Do not commit the full KEV catalog. After a refresh, run `rrk eval` and update the measured block in the README so it matches the command. A test checks that the README still contains that block.

## Static analysis reports

Scorecard writes a [SARIF](docs/explained/sarif.md) file from GitHub Actions. This repository does not add a SARIF emitter to `rrk`.

## Framework ids

A new CWE, ATT&CK technique, or other framework id needs a row in `docs/framework-ids.md` with the public URL and the date you checked it. Copy the CWE name from the view 1000 CSV. Do not paraphrase it.

## Scope

The rubric is documented and measured. A change to a weight, a band, or a CWE kind is a product change: update the tests, rerun the labelled evaluation, and write down the new rates. Do not tune the rubric so the AUROC against KEV goes up. The measurement is there to show the gap, not to close it.
