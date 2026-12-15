# What is a CVE?

A CVE is a public id for one vulnerability, shaped like `CVE-2021-44228`. MITRE and CNA partners assign the ids. NVD publishes a record for many of them: a description, references, and usually a [CVSS](cvss.md) vector.

This tool accepts the same shape the CISA catalog schema uses: `CVE-` plus a four-digit year plus a dash plus 4 to 19 digits.

## Example

`CVE-2099-4242` in `lab/facts.json` is not a real assignment. It exists so the lab report can be shown without pointing at a product and calling it vulnerable. Real worked examples are `CVE-2021-44228`, `CVE-2023-23397`, and `CVE-2024-6387` under `samples/packs/`.

## Why it matters

The id is the join key. NVD, KEV, and EPSS all key off it. If the id is wrong, every later page is about a different bug.
