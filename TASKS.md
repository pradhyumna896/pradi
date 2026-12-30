# PRADI Task Tracker

## Phase 1 — CLI Foundation and System Diagnostics
- [x] Inspect Kali Linux SSH environment and verify `~/projects/pradi`
- [x] Present architecture and Phase 1 plan and receive approval
- [x] Create project scaffold, `.venv`, `pyproject.toml`, `.gitignore`, `.env.example`
- [x] Implement core layer (`exceptions`, `models`, `config`, `environment`)
- [x] Implement storage layer (`database`, `models`, `repository`)
- [x] Implement collectors (`system`), health scanner, and security/privacy helpers
- [x] Implement connector foundation (`interfaces`, `registry`, `discovery`)
- [x] Implement CLI commands (`version`, `status`, `scan`, `config`, `history`)
- [x] Write unit and integration tests (27 tests)
- [x] Run `pytest`, `ruff check`, `ruff format --check`, and manual CLI checks
- [x] Complete Phase 1 documentation and create Git checkpoint (`fcdda03`)
- [x] User review and approval to begin Phase 2

## Phase 2 — Log Collection and Error Analysis
- [x] Implement log models (`src/pradi/log_engine/models.py`)
- [x] Implement best-effort secret redaction (`src/pradi/log_engine/redaction.py`)
- [x] Implement parser & normalizer for JSON, syslog, bracketed, and plain logs
- [x] Implement rule-based classifier covering all 14 error categories + grouping & correlation
- [x] Implement authorized log collector (`file`, `stdin`, `text`, `journalctl`, connector lines)
- [x] Wire `pradi logs` and `pradi diagnose` CLI commands
- [x] Add realistic sample logs under `examples/sample_logs/`
- [x] Add Phase 2 unit, integration, and security tests (44 total tests passing)
- [x] Branch to `phase-2` and verify

## Phase 3 — Root-Cause Analysis and Auto-Remediation
- [x] Implement hybrid root-cause analyzer (`src/pradi/diagnosis/analyzer.py`)
- [x] Implement provider-independent AI interface + local fallback + prompt-injection isolation (`src/pradi/ai/`)
- [x] Implement typed remediation models, planner, policies, approvals, backup/rollback, verifier, and safe executor (`src/pradi/remediation/`)
- [x] Implement append-only JSONL audit logging (`src/pradi/security/audit.py`)
- [x] Extend SQLite repository for remediations, approvals, verifications, and incident status transitions
- [x] Wire `pradi fix`, `pradi verify`, and enhanced `pradi history --type remediations`
- [x] Add Phase 3 unit, integration, and security tests (57 total tests)
- [x] Update documentation (`README.md`, `TASKS.md`, `TESTING.md`, `docs/*`)
- [ ] User final review and commit/push to GitHub branch

## Phase 4 — Docker & Docker Compose Integration
- [x] Inspect Phases 1–3 architecture and branch `phase-4` from `phase-3`
- [x] Implement Docker environment & permission detection (`src/pradi/integrations/docker/client.py`)
- [x] Implement `DockerConnector(BaseConnector)` and register in `discovery.py`
- [x] Implement container inspection (`pradi docker status|ps|inspect`)
- [x] Integrate container log collection with Phase 2 redaction/normalizer/classifier (`pradi docker logs`)
- [x] Implement Docker Compose project/service inspection, logs, and diagnostics (`pradi compose status|ps|logs|diagnose`)
- [x] Integrate Docker diagnosis & approval-gated Phase 3 remediation (`--docker-restart`, `--compose-restart`, `--compose-rebuild`)
- [x] Write Phase 4 unit, integration, and security tests
- [x] Update documentation (`README.md`, `DEVELOPMENT_PLAN.md`, `TASKS.md`, `TESTING.md`, `docs/*`)
- [ ] User review and commit/push on `phase-4`
