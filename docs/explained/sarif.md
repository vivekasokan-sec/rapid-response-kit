# What is a SARIF file?

SARIF is a JSON format for static-analysis results. This tool does not write SARIF. The OpenSSF Scorecard workflow does, as `results.sarif`, and CodeQL uploads that file.

A SARIF run lists rules and locations. It is a report, not a patch. Treat a Scorecard finding as something to read. Do not treat a missing finding as proof the repository is safe.

## Example

`.github/workflows/scorecard.yml` sets `results_format: sarif` and `publish_results: false`. The workflow is not run from a laptop.

## Why it matters

People ask for the file when a security tab is empty. The file is produced by GitHub Actions on the `main` branch and on a weekly schedule, after the repository is hosted somewhere those actions can run.
