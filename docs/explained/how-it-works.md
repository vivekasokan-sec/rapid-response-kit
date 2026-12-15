# How it works

A new [CVE](cve.md) arrives as a page of text. This tool turns that page into a local folder a person can brief from. It does not decide for them.

1. `rrk intake` downloads three public records and stores them under `.rrk-cache`.
2. `rrk score` applies the [triage score](triage-score.md) to those records plus the exposure number you type.
3. `rrk pack` writes the [response pack](response-pack.md).
4. `rrk timeline init` starts the [72-hour clock](timeline.md) when you say the response has started. The pack does not start the clock by itself.

The score ignores [KEV](kev.md) membership. The action does not: a listed CVE is floored at `act-now`. That split is what lets the [measurement](measurement.md) compare the number with KEV without the comparison being circular.

## Worked example

`lab/facts.json` is a synthetic record for `CVE-2099-4242` about hosts in `viveka.lab`. Scoring it at exposure 2 produces blind priority 0.7778, band `act-now`. The arithmetic is in [triage-score.md](triage-score.md).

## Why the split matters

If KEV membership were added into the number, every later chart of "does the score find KEV?" would be marking its own homework. The chart in the README is allowed to be disappointing. On the famous set it is.
