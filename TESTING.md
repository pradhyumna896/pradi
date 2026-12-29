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

## Phase 2 Acceptance Checklist
- [x] Analyze sample log files (`all_categories.log`, `mixed_structured.log`, `secrets_redaction_sample.log`)
- [x] Analyze standard input (`pradi diagnose -`)
- [x] Handle empty files without crashing
- [x] Handle malformed JSON/unstructured log lines
- [x] Handle restricted/unreadable files (`PermissionBoundaryError`)
- [x] Enforce `security.allowed_log_paths` when configured
- [x] Stream and bound large files within configured limits (`max_file_size_mb`, `--last`)
- [x] Correctly classify all 14 required error categories
- [x] Group repeated errors with occurrence counts and timestamp correlation
- [x] Separate warnings from errors
- [x] Preserve redacted evidence and surrounding context
- [x] Test secret redaction (passwords, bearer/basic auth, API keys, tokens, DB URLs, PEM blocks)
- [x] Protect Rich terminal rendering from untrusted markup brackets
- [x] Persist diagnosed incidents into SQLite and retrieve via `pradi history --type incidents`
- [x] Pass automated tests (`44 passed in 6.64s`) and Ruff checks (`All checks passed!`)

### 2026-12-29 — Phase 2 Verification (Kali GNU/Linux Rolling 2026.3, Python 3.14.10)
- `ruff format src tests`: 6 files reformatted, 31 unchanged
- `ruff check src tests`: `All checks passed!`
- `ruff format --check src tests`: `37 files already formatted`
- `pytest -v`: **44 passed in 6.64s**
  - `tests/integration/test_cli.py`: 6 passed
  - `tests/integration/test_phase2_cli.py`: 4 passed
  - `tests/security/test_redaction.py`: 4 passed
  - `tests/unit/test_config.py`: 8 passed
  - `tests/unit/test_connectors.py`: 3 passed
  - `tests/unit/test_environment.py`: 5 passed
  - `tests/unit/test_log_engine.py`: 9 passed
  - `tests/unit/test_scanner.py`: 3 passed
  - `tests/unit/test_storage.py`: 2 passed
- Live CLI smoke tests (`PRADI_HOME=/home/lob/projects/pradi/.pradi`):
  - `pradi logs --file examples/sample_logs/mixed_structured.log --last 10`: parsed JSON/syslog/malformed lines and redacted 1 API key span
  - `pradi diagnose - --no-save < examples/sample_logs/secrets_redaction_sample.log`: redacted 9 potential secret spans across passwords, tokens, auth headers, DB URL, JSON keys, and multi-line PEM block; reported no system modifications
  - `pradi diagnose --file examples/sample_logs/mixed_structured.log --no-save`: classified `CONNECTION_REFUSED` and `AUTH_FAILURE`, separated `WARN-01` warning from errors
