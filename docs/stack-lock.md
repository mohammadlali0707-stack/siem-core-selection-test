# Stack lock: versions, licenses, boundaries

## Wazuh 5.0.0
Boundary: agent 5.0.0 + manager 5.0.0 + indexer 5.0.0 + dashboard 5.0.0,
single node, one agent. Excluded: vulnerability feed, paid CTI feed, Active
Response, clustering, hosted cloud.
| Component | License (official source) |
|---|---|
| Agent, most of manager | GPL-2.0 (wazuh/wazuh LICENSE at v5.0.0) |
| Manager normalization engine (`src/engine`) | AGPL-3.0-or-later |
| Listed `src/shared_modules/` | Dual GPL-2.0-only / AGPL-3.0-or-later |
| Indexer (OpenSearch 3.x based; detection in indexer, Sigma-like rules) | Apache-2.0 (wazuh/wazuh-indexer) |
| Dashboard | Apache-2.0 (wazuh/wazuh-dashboard) |
| Standard detection content (via Wazuh CTI) | Not settled by repo LICENSE — open item |
| Bundled JDK | Adoptium/OpenJDK GPL-2.0 + Classpath Exception |
Ingestion: agent reads the synthetic log file → manager HTTPS 1517/TCP →
normalization (WCS) → indexer 9200/TCP → detection in indexer → dashboard.
5.0 removed remote syslog input and Filebeat.
Official minimum (Docker single-node): 4 CPU, 8 GB RAM, 50 GB storage
(retention-based sizing). Vulnerability feed alone needs ~15 GB; it is disabled
in this test configuration, and if it cannot be disabled that is recorded.

## OpenSearch 3.10.1 (Dashboards 3.10.0)
Boundary: OpenSearch 3.10.1 + Security, Security Analytics, Alerting and
Job Scheduler plugins (3.10.1) + Dashboards 3.10.0 +
Security Analytics Dashboards plugin 3.10.0.0, single node.
3.10.1 updates the bundled JDK for CVE-2026-114938.
| Component | License (official source) |
|---|---|
| Core, Security, Security Analytics, Alerting, Job Scheduler | Apache-2.0 (each project repo) |
| Dashboards, Security Analytics Dashboards plugin | Apache-2.0 (each project repo) |
| Bundled JDK | Adoptium/OpenJDK GPL-2.0 + Classpath Exception |
Ingestion: test harness → bulk API with explicit mapping and ingest pipeline →
Security Analytics detector (Sigma rules) → findings → Dashboards.
No agent/collector in this stack: a real deployment needs a collector
(e.g. Data Prepper or Fluent Bit, Apache-2.0), counted as integration effort.
Harness parsing/normalization work is measured and reported.

## Runner
Standard GitHub-hosted runner, public repository: `ubuntu-24.04`,
4 CPU / 16 GB RAM / 14 GB SSD per GitHub documentation, free and unlimited for
standard runners on public repositories. Job timeout capped at 60 minutes,
one job at a time, no larger runners, no paid services. Actual CPU/RAM/free
disk are recorded at the start of every job before installation.


## Runner alignment (measured)

Standard public runner measured by runner-check run 52548747202:
4 CPU, 15 GiB RAM, 85 GiB free disk (see docs/runner-evidence.md).
Gates: Wazuh 4 CPU / 8 GB RAM / 50 GB free disk; OpenSearch
4 CPU / 8 GB RAM / 20 GB free disk. Content Manager external CTI
synchronization is disabled in indexer configuration for this test
(scheduled, on-demand and telemetry off; packaged snapshots loaded
offline); vulnerability detection is disabled in the manager.
