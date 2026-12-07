# Test results

All results below are real, from running the commands on this machine.
Nothing here is estimated or copied from another project.

## Environment

- Python 3.12.3
- pytest 8.3.4, pandas, plotly, matplotlib, streamlit 1.68.0
- Command: `.venv/bin/python -m pytest -v` from the project root
- Date run: 7 December 2026

## Test run

```
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.7.0 -- /home/hatch/workspace/soc-xdr-investigation-lab/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/hatch/workspace/soc-xdr-investigation-lab
plugins: anyio-4.16.0
collecting ... collected 88 items

tests/test_correlation_reports_cli.py::test_timeline_is_time_ordered PASSED [  1%]
tests/test_correlation_reports_cli.py::test_timeline_filters_by_host PASSED [  2%]
tests/test_correlation_reports_cli.py::test_timeline_by_ip_includes_other_hosts PASSED [  3%]
tests/test_correlation_reports_cli.py::test_timeline_needs_a_scope PASSED [  4%]
tests/test_correlation_reports_cli.py::test_scope_summary_counts PASSED  [  5%]
tests/test_correlation_reports_cli.py::test_related_indicators_pivot PASSED [  6%]
tests/test_correlation_reports_cli.py::test_correlate_alert_returns_timeline PASSED [  7%]
tests/test_correlation_reports_cli.py::test_alert_counts PASSED          [  9%]
tests/test_correlation_reports_cli.py::test_case_report_contains_key_fields PASSED [ 10%]
tests/test_correlation_reports_cli.py::test_handoff_report_lists_open_alerts PASSED [ 11%]
tests/test_correlation_reports_cli.py::test_handoff_report_empty_queue PASSED [ 12%]
tests/test_correlation_reports_cli.py::test_alerts_json_round_trip PASSED [ 13%]
tests/test_correlation_reports_cli.py::test_alerts_markdown_has_sections PASSED [ 14%]
tests/test_correlation_reports_cli.py::test_console_summary PASSED       [ 15%]
tests/test_correlation_reports_cli.py::test_database_round_trip PASSED   [ 17%]
tests/test_correlation_reports_cli.py::test_cli_attack_exit_code_1 PASSED [ 18%]
tests/test_correlation_reports_cli.py::test_cli_normal_exit_code_0 PASSED [ 19%]
tests/test_correlation_reports_cli.py::test_cli_mixed_exit_code_1 PASSED [ 20%]
tests/test_correlation_reports_cli.py::test_cli_missing_file_exit_code_2 PASSED [ 21%]
tests/test_correlation_reports_cli.py::test_cli_unknown_rule_exit_code_2 PASSED [ 22%]
tests/test_correlation_reports_cli.py::test_cli_severity_filter PASSED   [ 23%]
tests/test_correlation_reports_cli.py::test_cli_rule_filter PASSED       [ 25%]
tests/test_correlation_reports_cli.py::test_cli_writes_json_and_md PASSED [ 26%]
tests/test_correlation_reports_cli.py::test_cli_writes_db PASSED         [ 27%]
tests/test_detection.py::test_powershell_enc_is_critical PASSED          [ 28%]
tests/test_detection.py::test_powershell_encodedcommand_is_critical PASSED [ 29%]
tests/test_detection.py::test_rundll32_javascript_is_high PASSED         [ 30%]
tests/test_detection.py::test_mshta_http_is_high PASSED                  [ 31%]
tests/test_detection.py::test_certutil_urlcache_is_high PASSED           [ 32%]
tests/test_detection.py::test_benign_powershell_does_not_fire PASSED     [ 34%]
tests/test_detection.py::test_benign_rundll32_does_not_fire PASSED       [ 35%]
tests/test_detection.py::test_suspicious_process_one_alert_per_event PASSED [ 36%]
tests/test_detection.py::test_mimikatz_is_critical PASSED                [ 37%]
tests/test_detection.py::test_lsass_in_command_line_fires PASSED         [ 38%]
tests/test_detection.py::test_dump_events_group_into_one_alert_per_host PASSED [ 39%]
tests/test_detection.py::test_normal_process_does_not_dump PASSED        [ 40%]
tests/test_detection.py::test_lateral_two_hosts_is_no_alert PASSED       [ 42%]
tests/test_detection.py::test_lateral_three_hosts_is_high PASSED         [ 43%]
tests/test_detection.py::test_lateral_six_hosts_is_critical PASSED       [ 44%]
tests/test_detection.py::test_lateral_same_host_repeated_is_no_alert PASSED [ 45%]
tests/test_detection.py::test_external_445_is_not_lateral_movement PASSED [ 46%]
tests/test_detection.py::test_beaconing_eight_regular_is_high PASSED     [ 47%]
tests/test_detection.py::test_beaconing_five_is_minimum PASSED           [ 48%]
tests/test_detection.py::test_beaconing_four_is_no_alert PASSED          [ 50%]
tests/test_detection.py::test_beaconing_irregular_timing_is_no_alert PASSED [ 51%]
tests/test_detection.py::test_beaconing_too_fast_is_no_alert PASSED      [ 52%]
tests/test_detection.py::test_normal_browsing_is_not_beaconing PASSED    [ 53%]
tests/test_detection.py::test_known_bad_hash_is_critical PASSED          [ 54%]
tests/test_detection.py::test_unknown_hash_does_not_fire PASSED          [ 55%]
tests/test_detection.py::test_system_child_of_explorer_is_high PASSED    [ 56%]
tests/test_detection.py::test_system_child_of_service_does_not_fire PASSED [ 57%]
tests/test_detection.py::test_medium_integrity_does_not_fire PASSED      [ 59%]
tests/test_detection.py::test_normal_dataset_has_no_alerts PASSED        [ 60%]
tests/test_detection.py::test_attack_dataset_alert_counts PASSED         [ 61%]
tests/test_detection.py::test_attack_dataset_severity_breakdown PASSED   [ 62%]
tests/test_detection.py::test_mixed_dataset_alert_counts PASSED          [ 63%]
tests/test_detection.py::test_detect_all_numbers_alerts_in_severity_order PASSED [ 64%]
tests/test_detection.py::test_rule_filter_limits_rules PASSED            [ 65%]
tests/test_telemetry.py::test_normal_dataset_event_count PASSED          [ 67%]
tests/test_telemetry.py::test_normal_dataset_hosts PASSED                [ 68%]
tests/test_telemetry.py::test_normal_dataset_has_four_sources PASSED     [ 69%]
tests/test_telemetry.py::test_attack_dataset_event_count PASSED          [ 70%]
tests/test_telemetry.py::test_attack_dataset_has_all_event_types PASSED  [ 71%]
tests/test_telemetry.py::test_mixed_dataset_is_normal_plus_reduced_attack PASSED [ 72%]
tests/test_telemetry.py::test_generation_is_deterministic PASSED         [ 73%]
tests/test_telemetry.py::test_unknown_scenario_raises PASSED             [ 75%]
tests/test_telemetry.py::test_event_round_trip_json PASSED               [ 76%]
tests/test_triage.py::test_queue_filters_by_severity PASSED              [ 77%]
tests/test_triage.py::test_queue_filters_by_status PASSED                [ 78%]
tests/test_triage.py::test_assign_sets_analyst PASSED                    [ 79%]
tests/test_triage.py::test_valid_transition_new_to_in_progress PASSED    [ 80%]
tests/test_triage.py::test_valid_transition_in_progress_to_escalated PASSED [ 81%]
tests/test_triage.py::test_valid_transition_new_to_closed PASSED         [ 82%]
tests/test_triage.py::test_invalid_transition_new_to_escalated PASSED    [ 84%]
tests/test_triage.py::test_invalid_transition_closed_is_terminal PASSED  [ 85%]
tests/test_triage.py::test_transition_unknown_alert_raises PASSED        [ 86%]
tests/test_triage.py::test_transition_records_note PASSED                [ 87%]
tests/test_triage.py::test_dispose_false_positive_closes PASSED          [ 88%]
tests/test_triage.py::test_dispose_benign_closes PASSED                  [ 89%]
tests/test_triage.py::test_dispose_true_positive_escalates_after_review PASSED [ 90%]
tests/test_triage.py::test_dispose_escalate_from_new_raises PASSED       [ 92%]
tests/test_triage.py::test_dispose_true_positive_from_new_raises PASSED  [ 93%]
tests/test_triage.py::test_dispose_unknown_disposition_raises PASSED     [ 94%]
tests/test_triage.py::test_dispose_closed_alert_raises PASSED            [ 95%]
tests/test_triage.py::test_add_note PASSED                               [ 96%]
tests/test_triage.py::test_assess_severity_encoded_powershell PASSED     [ 97%]
tests/test_triage.py::test_assess_severity_lateral_movement_boundary PASSED [ 98%]
tests/test_triage.py::test_assess_severity_known_rules PASSED            [100%]

============================== 88 passed in 0.90s ==============================
```

## CLI runs (real output)

```text
$ python cli.py data/normal.json
Events analysed: 50
Alerts: 0
exit code: 0

$ python cli.py data/attack.json
Events analysed: 23
Alerts: 8
  Critical: 3
  High: 5
  ALT-001 [Critical] suspicious_process (T1059.001) Suspicious process: powershell.exe (Encoded PowerShell command (-enc))
  ALT-002 [Critical] known_bad_hash (T1105) Known-bad file hash on WS-014
  ALT-003 [Critical] credential_dumping (T1003.001) Credential dumping pattern on WS-014
  ALT-004 [High] suspicious_process (T1059.001) Suspicious process: rundll32.exe (rundll32 executing a javascript payload)
  ALT-005 [High] suspicious_process (T1059.001) Suspicious process: mshta.exe (mshta fetching a remote HTA file)
  ALT-006 [High] privilege_escalation (T1068) Privilege escalation pattern on WS-014
  ALT-007 [High] lateral_movement (T1021.002) Lateral movement: 5 hosts from WS-014
  ALT-008 [High] beaconing (T1071.001) Beaconing to 185.220.101.47 from WS-014
exit code: 1

$ python cli.py data/mixed.json
Events analysed: 65
Alerts: 6
  Critical: 2
  High: 4
  ALT-001 [Critical] suspicious_process (T1059.001) Suspicious process: powershell.exe (Encoded PowerShell command (-enc))
  ALT-002 [Critical] known_bad_hash (T1105) Known-bad file hash on WS-014
  ALT-003 [High] suspicious_process (T1059.001) Suspicious process: rundll32.exe (rundll32 executing a javascript payload)
  ALT-004 [High] suspicious_process (T1059.001) Suspicious process: mshta.exe (mshta fetching a remote HTA file)
  ALT-005 [High] lateral_movement (T1021.002) Lateral movement: 3 hosts from WS-014
  ALT-006 [High] beaconing (T1071.001) Beaconing to 185.220.101.47 from WS-014
exit code: 1
```

## Alert counts by dataset

| Dataset | Events | Alerts | Critical | High | Rules fired |
|---------|--------|--------|----------|------|-------------|
| normal  | 50     | 0      | 0        | 0    | — |
| attack  | 23     | 8      | 3        | 5    | suspicious_process ×3, credential_dumping, lateral_movement, beaconing, known_bad_hash, privilege_escalation |
| mixed   | 65     | 6      | 2        | 4    | suspicious_process ×3, known_bad_hash, lateral_movement, beaconing |

## Streamlit smoke test

```text
$ streamlit run app.py --server.port 8507 --server.headless true
$ curl http://localhost:8507/
HTTP 200
```

The server was killed after the check. No dashboard screenshot is
included: this machine is headless, so none was faked.

## Diagrams

Generated from a real run with `scripts/make_diagrams.py`:
`docs/architecture.png`, `docs/screenshots/alerts-by-severity.png`,
`docs/screenshots/alerts-by-technique.png`.
