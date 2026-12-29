# Runner evidence (measured, runner-check run 52548747202)

- Workflow: manual `runner-check`, `ubuntu-24.04`, success.
- Run: https://github.com/mohammadlali0707-stack/siem-core-selection-test/actions/runs/52548747202
- CPU: 4 cores (AMD EPYC 7763)
- RAM: 15 GiB total, 14 GiB free
- Disk: 85 GiB free of 145 GiB
- OS: Ubuntu 24.04.5; Docker 28.0.4; vm.max_map_count 262144

Resource gates in both test workflows use stack-lock minimums
(Wazuh: 4 CPU / 8 GB RAM / 50 GB free disk; OpenSearch: 4 CPU /
8 GB RAM / 20 GB free disk), which the measured runner satisfies.
Actual resources are re-recorded at the start of every job; a job
stops before installation if the gate fails.
