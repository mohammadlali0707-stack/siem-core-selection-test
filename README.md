# SIEM core selection test

Reproducible comparison of two open-source SIEM cores for a customizable sample:

- Wazuh 5.0.0 (agent + manager + indexer + dashboard, single node)
- OpenSearch 3.10.1 with Security Analytics (Dashboards 3.10.0)

Synthetic data only. No real logs, no credentials, no private configuration.
Both stacks are tested sequentially, single-node, minimal configuration, on a
standard GitHub-hosted runner (`ubuntu-24.04`, job timeout capped at 60 minutes),
with the identical pre-registered dataset in `data/`.

See `docs/test-plan.md` for scenarios, expected results, measurement unit and
alert-matching rules, and `docs/stack-lock.md` for component versions, licenses,
stack boundaries and ingestion paths. Raw outputs land in `results/`.
