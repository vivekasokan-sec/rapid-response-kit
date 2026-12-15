# Security

rapid-response-kit reads public vulnerability feeds and writes local notes. Use it on systems and code you own or are authorized to assess.

## Reporting

Open a private security advisory or a GitHub issue that describes the behavior. Do not include exploit payloads, proof-of-concept requests, or credentials. A report that the parser mishandles a public JSON record is useful. A working exploit is not something this project wants, and it will not be merged.

## What this project will not accept

- Exploit code, payloads, or scan modules, including "for detection."
- Features that connect to a host other than the NVD, CISA KEV, and FIRST EPSS endpoints.
- Changes that hide the authorized-use notice.

## Data handling

- The optional NVD API key is read from the `NVD_API_KEY` environment variable. It is sent only to `services.nvd.nist.gov` and is redacted from error text. Do not pass it on the command line.
- The cache stores public response bodies. Treat the cache directory as public data with timestamps, not as a secret store.
- There is no telemetry.
- TLS uses the operating system's trust store. This client does not pin certificates.
- The lab web server is a pinned Apache 2.4.49 process bound to 127.0.0.1. The lab does not send exploit traffic to it, and `rrk` is not given a path to it.

## Detections

The Sigma files this tool writes are skeletons with a placeholder selection. They are not detections. Do not deploy them, and do not treat a clean run of the stub as evidence that an attack would be caught.

Stakeholder summaries quote NVD and KEV text. That text describes impact. Quoting it is not an invitation to turn it into a procedure.
