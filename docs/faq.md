# Questions

## Does a high score mean the vulnerability is being exploited?

No. The number is a triage aid. [KEV](explained/kev.md) membership is the public label for "CISA says it is being used," and that label is not an input to the number. A listed CVE is still floored at `act-now` when the pack is written.

## Why is the cohort precision 0.7653 and the adjusted precision 0.0112?

The cohort keeps every in-frame KEV row and only 400 other rows. That is far more positives than the full frame, where 528 of 115187 CVEs are listed. Precision moves with that mix. [AUROC](explained/auroc.md) does not. Quote 0.0112 if you are talking about a random CVE from the frame.

## Why not ship the weights that scored AUROC 0.8876?

Those weights set impact to 0, and the false-positive rate on the held-out half rose from 0.3450 to 0.4800. The ship rule requires the false-positive rate not to rise. The file is `examples/weights-calibrated.toml` so the comparison stays visible.

## Why was AUROC 0.4722 on the famous CVEs?

Those twelve are mostly critical, network-reachable bugs. Several that are not in the KEV snapshot still look like the ones that are. A score built from CVSS and EPSS cannot separate them. The larger cohort looks better because many non-KEV rows are not in that class. Both results are reported.

## What are the lab machines?

VIVEKA-WEB runs Apache/2.4.49 on 127.0.0.1. VIVEKA-FTS serves the public NVD, KEV, and EPSS documents for CVE-2021-41773. VIVEKA-CL1 copies that feed and runs intake, score, and pack. There is no domain controller. A directory service is not an input to this kit. Details: [VALIDATION.md](../VALIDATION.md).

## Can I point it at my subnet?

No. The only outbound hosts are NVD, CISA, and FIRST. A lab URL is refused. See [troubleshooting](troubleshooting.md).

## Is the Sigma file a detection?

No. The condition is `selection_placeholder`. The [pack note](explained/response-pack.md) says what each file is.

## Where do the fixed versions go?

You type them. The mitigation table leaves that cell blank. The tool does not guess a package version from the advisory.

## What is the exposure number?

You type it, from 0 to 3. The tool cannot see your network. Holding it at 2 in the measurement is a way to stop the exposure weight from pretending to be data.

## Who is the lab named after?

The lab names use "Vivek A" and the short form `viveka`. The repository credit line uses the full name Vivek Asokan. The GitHub handle in the project URL is `vivekasokan-sec`. Those are different on purpose.

## Does the tool phone home?

No. There is no telemetry. The cache is local.

## What is a SARIF file, and why is one in the workflows?

[SARIF](explained/sarif.md) is a static-analysis report format. Scorecard writes one. This tool does not.
