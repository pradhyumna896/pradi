# PRADI Development Plan

PRADI is built sequentially in three reviewed phases. Each phase must be implemented, tested, linted, and approved before moving to the next phase.

## Development Environment
- **Host OS**: Windows with Google Antigravity over SSH
- **Target Workspace**: Kali Linux Rolling (`2026.3`, `x86_64`) in VirtualBox at `~/projects/pradi`
- **Python**: 3.14.10 in project virtual environment (`.venv`), supporting Python 3.11+
- **Quality Tools**: `pytest`, `ruff`
- **Version Control**: Git with milestone commits

## Phase 1 — CLI Foundation and System Diagnostics *(Current)*
- Modular Python package (`src/pradi/`) with Typer + Rich CLI
- Pydantic configuration stored safely as JSON with `0600` permissions
- Local-only default privacy posture and `PRADI_HOME` override support
- Safe SQLite + SQLAlchemy initialization with schema covering Phases 1–3
- Read-only Linux system diagnostics and DevOps utility detection (`git`, `python3`, `docker`, `kubectl`, `systemctl`, `journalctl`)
- Health scanner distinguishing `INFO`, `WARNING`, and `CRITICAL` findings
- Future-ready connector interface, registry, and discovery (no concrete integrations yet)
- Commands: `pradi --help`, `pradi version`, `pradi status`, `pradi scan`, `pradi config`, `pradi history`
- Unit and integration tests + Ruff checks + Phase 1 review gate

## Phase 2 — Log Collection, Normalization and Error Analysis *(Pending Phase 1 Approval)*
- File, stdin, pasted text, and permission-checked Linux system log collection
- Format normalization preserving original evidence
- Secret redaction pipeline
- Rule-based error classification and grouping
- Commands: `pradi logs`, `pradi diagnose`
- Realistic sample logs and Phase 2 test suite

## Phase 3 — Root-Cause Analysis and Permission-Based Auto-Remediation *(Pending Phase 2 Approval)*
- Hybrid root-cause analysis (rules + context + history + optional provider-independent AI interface)
- Strict prompt-injection isolation (logs are untrusted data; AI never runs shell commands)
- Structured remediation plans with risk levels (`LOW`, `MEDIUM`, `HIGH`, `RESTRICTED`)
- Three operating modes: `observe`, `approval` (default), `policy`
- Pre-execution revalidation, backups, least-privilege execution, verification, and safe rollback
- Commands: `pradi fix`, `pradi verify` and full `pradi history` workflow
- Security test suite covering approval, rejection, rollback, unauthorized/restricted actions, and prompt injection

## Phase 4 — Docker & Docker Compose Integration *(Current)*
- Modular `DockerConnector(BaseConnector)` registered in `ConnectorRegistry`
- Safe `shell=False` Docker & Docker Compose CLI integration (`docker`, `docker compose`)
- Docker environment & permission detection (`CLI_MISSING`, `DAEMON_UNAVAILABLE`, `PERMISSION_DENIED`, `AVAILABLE`)
- Container & Compose service inspection (state, restarts, health, exit codes, OOMKilled, ports, env key names only)
- Container & Compose log collection piped through Phase 2 redaction, normalization, and classification
- Intelligent Docker/Compose failure diagnosis connected to Phase 3 incident history & approval-gated remediation (`--docker-restart`, `--compose-restart`, `--compose-rebuild`)
- Commands: `pradi docker status|ps|inspect|logs`, `pradi compose status|ps|logs|diagnose`
