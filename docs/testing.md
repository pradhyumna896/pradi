# Testing Guide

## Running Automated Tests and Linting

```bash
cd ~/projects/pradi
source .venv/bin/activate

pytest -v
ruff check src tests
ruff format --check src tests
```

## Test Isolation
All tests use the `pradi_home` pytest fixture (`tests/conftest.py`), which sets `PRADI_HOME` to a disposable `tmp_path` directory so real user configuration and SQLite databases are never touched.

## Phase 1 Test Coverage
- **Unit (`tests/unit/`)**:
  - `test_config.py`: defaults, atomic save & `0600` permissions, coercion, threshold validation, raw API key rejection, malformed JSON, env overrides, unknown keys
  - `test_environment.py`: `/etc/os-release` parsing, hostname privacy flag, missing tool safety, `python3` detection, AI local-only blocking
  - `test_scanner.py`: warning vs critical vs confirmed findings, missing utility warning, live read-only scan, `enforce_local_only`
  - `test_storage.py`: non-destructive SQLite re-initialization, `0600` permissions, sequential IDs, incident persistence & search
  - `test_connectors.py`: planned connector discovery, decoupled custom connector registration, blank name rejection
- **Integration (`tests/integration/`)**:
  - `test_cli.py`: `pradi --help`, `version --json`, `config` lifecycle, `status`/`scan`/`history` end-to-end, graceful invalid command handling, and subprocess entry-point error handling without raw tracebacks
