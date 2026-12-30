# Changelog

Synthetic-test history for this repository only. No real data, credentials, or
private product material belongs here. Entries record the real result of each
run, including failures; earlier history is summarized as recorded, not
rewritten. This file was started on 2026-12-30.

## 2026-12-30

- Dashboards UI readiness fixed (commit `4f544e92`, run
  [52781426346](https://github.com/mohammadlali0707-stack/siem-core-selection-test/actions/runs/52781426346)):
  status **success**. The earlier readiness check used the wrong protocol for
  the internal Dashboards service; the corrected fail-closed check recorded an
  HTTP 302 response and green status for OpenSearch Dashboards 3.10.0, with
  6 synthetic positive logs ingested automatically, a new alert, and no alert
  for the control case. Limitation: searching for and viewing the event and
  alert inside the Dashboards UI is not yet exercised by the test code, and
  the count/ID match of the 2 control events plus malformed-log behaviour
  still need proof.
- Dashboards first integrated run (commit `1ad9a4a1`, run
  [52777706808](https://github.com/mohammadlali0707-stack/siem-core-selection-test/actions/runs/52777706808)):
  workflow status **success**, but the UI claim was **invalid**: the Verify
  Dashboards step printed code `000` on all 60 attempts and its status parse
  raised `JSONDecodeError`, yet the workflow did not fail. Automatic
  ingestion of 6 events and the alert after 51.2 seconds were confirmed;
  UI readiness was not. Superseded by the fix above.
- Dashboards first attempt (commit `29d8c7a1`, run 52774089257): status
  **failure**. Recorded as-is; the following commits corrected the setup.
- Automatic log ingestion via Fluent Bit (run
  [52769441224](https://github.com/mohammadlali0707-stack/siem-core-selection-test/actions/runs/52769441224)):
  status **success**. 8 synthetic events produced, 6 positive events received
  within 7 seconds, alert after 51.2 seconds, control case produced no
  alert. An earlier run (52765466391) received 0 events because events were
  sent before the collector process was started; the start order was fixed
  and a single-event probe was required before the full test. An old test
  artifact that contained a generated config file was deleted, and new runs
  publish only pre-specified non-sensitive files.
- Authenticated temporary panel demo (run 52753485202): status **success**,
  observed live: alerts went from 4 to 5 after one synthetic injection.
  An earlier run (52751049260) was cancelled after review found wrong
  injection fields/index; it is not counted as proof. Public tunnels used in
  an earlier demo had no user authentication and were closed; no new public
  link was opened.
- Threshold correlation, webhook delivery to a loopback receiver, password
  spraying, success-after-failures, and an integrated synthetic sample were
  each proven in isolated synthetic environments on this date, with execution
  and independent review recorded separately in the coordination log.
  Limitations: external webhook delivery and real-network performance remain
  unproven.

## 2026-12-29

- Wazuh custom-rule rerun (commit `6b70d41a`, run 52623448280): status
  **success**. Custom rule produced 26 findings (24 correct, 2 wrong,
  0 missed); webhook delivery remained unproven. A previous run on commit
  `403898ae` (run 52602910331) **failed** on detector data-source validation
  because a backing-index name was used instead of the data-stream name;
  commit `6b70d41a` corrected only that conversion.
- OpenSearch core test (commit `17e750b`, run 52565485115): status
  **success**, 26 findings (24 correct, 2 wrong, 0 missed), matching the
  Wazuh result on detection and customization in this synthetic comparison.
- Core selection closed for the prototype: OpenSearch, for its simpler
  customization path and shorter runtime in these tests. This is a prototype
  choice only, not a final-product decision; distribution licences still need
  a separate check.
