# PRADI Testing Log

All test results recorded here reflect actual command executions. No test is marked passed without being run.

## Phase 1 Acceptance Checklist
- [x] Editable installation succeeds in `~/projects/pradi/.venv` (`pradi 0.1.0`)
- [x] `pradi --help` works
- [x] `pradi version` works
- [x] `pradi status` works
- [x] `pradi scan` works
- [x] `pradi config` works (`show`, `get`, `set`, `init`, `path`)
- [x] `pradi history` works
- [x] Invalid commands and options fail gracefully without raw tracebacks (`exit=2`)
- [x] Missing utilities (`kubectl`) do not crash the application (reported as `WARNING`)
- [x] SQLite database initializes safely and never overwrites existing data (`0600` permissions)
- [x] Automated unit and integration tests pass (`27 passed in 5.96s`)
- [x] Linting passes (`ruff check src tests` — All checks passed)
- [x] Formatting passes (`ruff format --check src tests` — 27 files already formatted)
- [x] No root privileges required (verified as user `lob`)

## Test Execution History

### 2026-12-29 — Phase 1 Verification (Kali GNU/Linux Rolling 2026.3, Python 3.14.10)
- `ruff format src tests`: 3 files reformatted, 24 unchanged
- `ruff check src tests`: `All checks passed!`
- `ruff format --check src tests`: `27 files already formatted`
- `pytest -v`: **27 passed in 5.96s**
  - `tests/integration/test_cli.py`: 6 passed
  - `tests/unit/test_config.py`: 8 passed
  - `tests/unit/test_connectors.py`: 3 passed
  - `tests/unit/test_environment.py`: 5 passed
  - `tests/unit/test_scanner.py`: 3 passed
  - `tests/unit/test_storage.py`: 2 passed
- Live CLI smoke test (`PRADI_HOME=/home/lob/projects/pradi/.pradi`):
  - `pradi --help`: exit 0
  - `pradi version`: `PRADI version 0.1.0 (Python 3.14.10 on Kali GNU/Linux Rolling)`
  - `pradi status`: detected Kali 2026.3, SSH session, non-root user `lob`, `git`, `python3`, `docker` (socket accessible), `systemctl`, `journalctl`, missing `kubectl`, local-only AI status, and 5 planned connectors
  - `pradi scan`: `SCAN-0001`, `WARNING` (0 critical, 2 warnings: disk `/` 91.0% full with 3.17 GiB free, missing `kubectl`; 2 info checks) — saved to `.pradi/pradi.db`
  - `pradi config`: displayed all validated settings and default notice
  - `pradi history`: listed `SCAN-0001` from SQLite
  - `pradi invalid-cmd`: clean Rich error panel, `exit=2`, no Python traceback
