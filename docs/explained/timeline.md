# The 72-hour clock

The windows are this project's clock. They are not a NIST phase model.

| Window | Tasks |
| --- | --- |
| 0–24h | intake, exposure, notice, mitigation, detect |
| 24–48h | checklist, detect-review, patch-status, update |
| 48–72h | mitigate-or-schedule, gaps, handoff, retro |

## Example

```bash
python3 -m rapid_response_kit timeline init CVE-2099-4242 --state /tmp/timeline.json
python3 -m rapid_response_kit timeline show --state /tmp/timeline.json
```

Expected: a table of tasks with deadlines 24, 48, and 72 hours after the start you just set. Completing a task twice keeps the first timestamp and exits 0.

## Why it matters

The pack can sit on disk for a week. The clock starts when someone owns the response, not when the file was generated.
