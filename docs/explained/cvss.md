# What is CVSS?

CVSS is a way to write down how a vulnerability can be reached and what it can change. Version 3.1 looks like this:

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
```

`AV:N` means the network. `AC:L` means low complexity. `PR:N` means no privileges. `UI:N` means no user has to click. `S:U` means the scope does not change. The three `H` letters are confidentiality, integrity, and availability.

NVD often stores more than one vector. This tool picks the first usable one in a fixed order: v3.1 Primary from `nvd@nist.gov`, then any v3.1 Primary, then the same two steps for v3.0, then an NVD v3.1 of any type, then an NVD v3.0 of any type. v2 and SSVC are kept as alternates and are not scored.

## Example

`CVE-2020-1472` has no Primary v3 score. The selector takes the NVD vector marked Secondary (10.0, network) and keeps the vendor 5.5 as an alternate. The pack says so.

## Why it matters

The base score already mixes "how easy" and "how bad." This kit splits those into exploitability and impact so a 9.8 and a 10.0 are not the whole decision. The letters are the input. The base score is displayed and not used as a weight.
