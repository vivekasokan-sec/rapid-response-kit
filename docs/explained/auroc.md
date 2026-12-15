# What is AUROC?

AUROC here is the chance that a random positive row scores strictly above a random negative row. A tie counts as one half. 0.5 is a coin flip. 1.0 is perfect order.

It does not depend on how many positives you put in the sample. Precision does. That is why the cohort can show AUROC 0.8208 and a prevalence-adjusted precision of 0.0112 at the same time.

## Example

On the held-out half, default weights, KEV label: AUROC 0.8208. On the twelve famous CVEs: AUROC 0.4722. Both numbers are in the README. Neither one is a probability that the next CVE will be exploited.

## Why it matters

A weight search that only chases AUROC will delete any axis that does not help the label. Impact lost that contest. The false-positive rate went up. The default weights stayed.
