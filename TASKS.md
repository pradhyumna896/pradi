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
- [x] Wire `pradi logs` and `pradi diagnose` CLI commands (with plain-text Rich rendering against markup injection)
- [x] Add realistic sample logs under `examples/sample_logs/`
- [x] Add Phase 2 unit, integration, and security tests (44 total tests passing)
- [x] Verify `pytest`, `ruff check`, `ruff format --check`, and live CLI smoke tests
- [x] Update documentation (`README.md`, `TASKS.md`, `TESTING.md`, `docs/*`)
- [ ] Switch to `phase-2` branch (after pushing `main` to GitHub), commit checkpoint, and approve Phase 3

## Phase 3 — Root-Cause Analysis and Auto-Remediation
- [ ] Pending Phase 2 review and approval
