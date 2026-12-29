# PRADI

**Intelligent DevOps Troubleshooting, Root-Cause Analysis and Permission-Based Auto-Remediation CLI**

> **Current status:** Phase 1 and Phase 2 complete (CLI foundation, system diagnostics, SQLite storage, log collection, normalization, secret redaction, error classification, grouping, and incident recording). Phase 3 (root-cause analysis & permission-based auto-remediation) is pending review and approval.

## Key Principles
- **Local-first & offline-capable**: Works without any external AI API.
- **Least privilege**: Phases 1–2 are strictly read-only on the host and never require root.
- **Privacy by design**: `privacy.local_only=true` by default; best-effort secret redaction before output/storage; no hardcoded secrets; owner-only (`0600`) config and SQLite file permissions.
- **Extensible connector architecture**: Decoupled interfaces (`BaseConnector`, `ConnectorRegistry`) ready for future Docker, Kubernetes, Nginx, PostgreSQL, and Prometheus integrations.

## Quick Start (Kali Linux / Linux)

```bash
cd ~/projects/pradi
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Optional: keep all runtime config and SQLite history inside the repo while developing
export PRADI_HOME="$PWD/.pradi"

pradi --help
pradi version
pradi status
pradi scan
pradi logs --file examples/sample_logs/mixed_structured.log --last 20
pradi diagnose --file examples/sample_logs/all_categories.log
cat examples/sample_logs/mixed_structured.log | pradi diagnose - --no-save
pradi config
pradi history
```

## Documentation
- [Installation Guide](docs/installation.md)
- [Command Reference](docs/commands.md)
- [Architecture Overview](docs/architecture.md)
- [Security & Privacy Boundaries](docs/security.md)
- [Testing Guide](docs/testing.md)
- [Development Plan](DEVELOPMENT_PLAN.md) | [Tasks](TASKS.md) | [Testing Log](TESTING.md)
