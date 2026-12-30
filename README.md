# PRADI

**Intelligent DevOps Troubleshooting, Root-Cause Analysis and Permission-Based Auto-Remediation CLI**

> **Current status:** Phases 1–4 implemented (Phase 1: CLI & system diagnostics, Phase 2: log analysis & secret redaction, Phase 3: root-cause analysis & permission-based auto-remediation, Phase 4: Docker & Docker Compose integration via `DockerConnector`). Future cloud/service integrations remain decoupled behind `src/pradi/integrations/`.

## Key Principles
- **Local-first & offline-capable**: Works deterministically without any external AI API.
- **Permission-first remediation**: `approval` mode is the default. Every change shows target, diff preview, risk level, backup, verification, and rollback before asking `[Y/N/P/D]`.
- **AI & prompt-injection safety**: Logs are always untrusted data. AI cannot execute shell commands and never bypasses policy checks.
- **Privacy by design**: `privacy.local_only=true` by default; best-effort secret redaction before output/storage; no hardcoded secrets; owner-only (`0600`) config, SQLite DB, backups, and audit log.
- **Extensible connector architecture**: Decoupled interfaces (`BaseConnector`, `ConnectorRegistry`) ready for future Docker, Kubernetes, Nginx, PostgreSQL, and Prometheus integrations.

## Quick Start (Kali Linux / Linux)

```bash
cd ~/projects/pradi
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Optional: keep all runtime config, DB, backups, and audit logs inside the repo
export PRADI_HOME="$PWD/.pradi"

pradi --help
pradi version
pradi status
pradi scan
pradi logs --file examples/sample_logs/mixed_structured.log --last 20
pradi diagnose --file examples/sample_logs/all_categories.log
cat examples/sample_logs/mixed_structured.log | pradi diagnose - --no-save
pradi fix --incident PRADI-0001 --config-file /path/to/app.json --key port --value 8080 --dry-run
pradi verify --config-file /path/to/app.json --key port --expected 8080
pradi docker status
pradi docker ps
pradi docker inspect <container>
pradi docker logs <container> --last 100 --diagnose
pradi compose status
pradi compose ps
pradi compose logs <service> --last 100
pradi compose diagnose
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
