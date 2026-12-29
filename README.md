# PRADI

**Intelligent DevOps Troubleshooting, Root-Cause Analysis and Permission-Based Auto-Remediation CLI**

> **Current status:** Phase 1 complete (CLI foundation, system diagnostics, local SQLite storage, configuration, privacy defaults, and future-ready connector interfaces). Phases 2 (log analysis) and 3 (root-cause analysis & permission-based remediation) are planned and pending phase-by-phase review.

## Key Principles
- **Local-first & offline-capable**: Works without any external AI API.
- **Least privilege**: Phase 1 is strictly read-only on system diagnostics and never requires root.
- **Privacy by design**: `privacy.local_only=true` by default; no hardcoded secrets; owner-only (`0600`) config and SQLite file permissions.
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
