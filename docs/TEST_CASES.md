# Test cases

88 tests in `tests/`, grouped by area. Run with `python -m pytest -v`.

## Telemetry (`tests/test_telemetry.py`, 9 tests)

- Normal dataset: 50 events, 5 hosts, all four sources present
- Attack dataset: 23 events, all six event types present
- Mixed dataset: normal + 15 attack events, includes WS-014
- Generation is deterministic (same seed → same events)
- Unknown scenario raises ValueError
- JSON round-trip preserves events

## Detection (`tests/test_detection.py`, 36 tests)

- Suspicious process: `-enc` → Critical, `-EncodedCommand` → Critical,
  rundll32 javascript → High, mshta http → High, certutil `-urlcache` →
  High; benign PowerShell and benign rundll32 do not fire; one alert per event
- Credential dumping: mimikatz → Critical (T1003.001); `lsass` in the
  command line fires; two dump events on one host group into one alert;
  a normal process does not fire
- Lateral movement: 2 hosts → no alert; 3 → High (T1021.002); 6 →
  Critical; repeated connections to one host → no alert; external 445 →
  no alert
- Beaconing: 8 regular → High (T1071.001); 5 is the minimum; 4 → no
  alert; irregular timing → no alert; 10-second gaps → no alert; normal
  browsing → no alert
- Known-bad hash: listed hash → Critical (T1105); unlisted hash → no alert
- Privilege escalation: SYSTEM child of explorer.exe → High (T1068);
  SYSTEM child of services.exe → no alert; Medium integrity → no alert
- Whole datasets: normal → 0 alerts; attack → 8 alerts (3 Critical,
  5 High) with the expected rule mix; mixed → 6 alerts (2 Critical,
  4 High); alerts numbered ALT-001… in severity order; `--rule` filter
  limits to one rule

## Triage (`tests/test_triage.py`, 22 tests)

- Queue filters by severity and status; assign sets the analyst
- Valid transitions: New → In Progress, In Progress → Escalated,
  New → Closed; notes recorded on transition
- Invalid transitions raise: New → Escalated, anything from Closed,
  unknown alert
- Dispositions: False Positive / Benign → Closed; True Positive →
  Escalated (only after review); Escalate / True Positive from New raise;
  unknown disposition raises; disposing a Closed alert raises
- Severity mapping: encoded PowerShell → Critical, lateral movement
  boundary at 3/6 hosts, all six rules mapped, unknown rule → Medium

## Correlation, reports, database, CLI (`tests/test_correlation_reports_cli.py`, 21 tests)

- Timeline is time-ordered and filters by host; IP scope finds events
  across hosts; no scope raises ValueError
- Scope summary counts (23 attack events: 8 endpoint, 1 identity,
  13 network, 1 cloud); pivot indicators list the C2 IP, processes, hashes
- Case report contains case ID, host, user, severity, summary, actions,
  escalation, follow-up; handoff lists open alerts and watch items;
  empty handoff says the queue is clear; JSON round-trip; Markdown
  sections; console summary
- Database round-trip: 23 events, 8 alerts, 1 case stored and reloaded
- CLI: attack → exit 1 with "Alerts: 8"; normal → exit 0; mixed → exit 1
  with "Alerts: 6"; missing file → exit 2; unknown rule → exit 2;
  `--severity Critical` shows only Critical; `--rule beaconing` shows 1
  alert; `--json`/`--md` outputs written; `--db` stores 8 alerts + 23 events
