# Test plan (pre-registered before runtime execution)

Scope: choose a core for a customizable SIEM sample. Not a full product build.
Constraints: isolated ephemeral runner only; synthetic data only; standard
GitHub-hosted runner; job timeout capped at 60 minutes; no paid services.
Both stacks sequential, single-node, minimal configuration, identical dataset.

## Dataset (identical for both)
- `data/synthetic-auth-logs.ndjson` — 31 events, 8694 bytes,
  SHA-256 73cff88ab799f730346dc9c2cdacdcd01aafa3c9effe8f9b18848b1ce1368b94
- `data/synthetic-auth-logs.syslog` — same 31 events, sshd syslog format, 3155 bytes,
  SHA-256 f8f1242db9a8d4aa4c4fe9e13dbab15325add9cfd45b386311dc2cd17b5e00db
- Fixed timestamps 2026-01-01; attacker IPs from TEST-NET-3 (203.0.113.0/24);
  internal IPs 10.0.0.0/24. No real data.
- Event-time handling at ingestion (identical for both stacks,
  `scripts/common.py` `rebase`): offsets inside each scenario are preserved
  exactly, the gap between scenarios is compressed to 60 seconds (scenario
  end to next scenario start), and the last event is placed 3 minutes before
  the run. The compressed span is 27 minutes, entirely in the recent past, so
  every scenario sits inside the detector/correlation window. Ground truth is
  unchanged. Each result records the actual re-based event time range and
  per-scenario windows under `event_time_range`.

## Scenarios and expected results
| ID | Scenario | Events | Expected |
|----|----------|--------|----------|
| S1 | Normal successful logins | 2 | No alert |
| S2 | Brute force: 10 failures, one user/IP, 5 min (threshold + multi-event correlation) | 10 | Alert |
| S3 | 6 failures then success, same user/IP (correlation) | 7 | Alert |
| S4 | Password spraying: 8 users × 1 failure, one IP, 4 min (correlation) | 8 | Alert |
| S5 | sudo to root shell | 1 | Alert, or at least searchable privileged event (record which) |
| S6 | Negative control: 2 failures then normal success | 3 | No brute-force alert |
Duplicate findings for one scenario count once as TP; duplicate count recorded
separately (deduplication behavior is part of the ground truth).

## Detection unit and alert matching
- Unit = one scenario-level finding. S2–S5 expect ≥1 finding; S1/S6 expect zero.
- A finding matches a scenario iff rule/detector class corresponds to the expected
  class (or is the custom rule written for it), user and/or source IP match the
  scenario entities, and evidence event timestamps overlap the scenario window
  (event time; if re-basing is needed it is identical for both and recorded).
- FP = finding on S1/S6 or matching no positive scenario. FN = positive scenario
  with no matching finding. Built-in vs custom rule recorded per scenario.
- Evidence completeness per finding: user, source IP, timestamps, raw event(s),
  rule id/name, severity.

## Decision-layer criteria
1. Detection per scenario table above, ingestion completeness (31/31 searchable),
   time from ingestion to finding.
2. Install + startup time, steps/commands; tuning and customization person-hours
   recorded next to install time.
3. Resources: RAM/CPU/disk idle and during ingestion+detection; runner specs and
   free disk recorded before any installation. If the standard runner cannot fit
   a full stack, that is recorded as a result/limitation, not escalated.
4. Base security of the SIEM itself: default passwords, open ports, TLS between
   components.
5. Customization as code: export and re-import one custom rule and one dashboard;
   both kept in Git.
6. Alert output proof: findings retrievable via API or delivered to a webhook
   (test-local receiver). Specific chat/automation integrations are out of scope.
7. Resilience probe: one restart mid-ingestion; count lost and duplicate events.
   Full offline-queue behavior is out of scope.
8. Exact versions and per-component licenses from official sources (stack-lock).

## Record layer (documented, not scored in this test)
Full offline queue; specific Telegram/n8n alert integrations; branding and
Persian/RTL support (documentation claim or absence only, no runtime score).

## Reproducibility
All commands, versions, dataset hashes and raw outputs are committed under
`results/` so an independent reviewer can repeat the test exactly.
Documentation claims and measured results are reported separately.
