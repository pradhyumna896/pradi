# Architecture Overview

PRADI is structured as a layered Python package (`src/pradi/`) so data collection, persistence, security checks, and future integrations remain decoupled.

```text
CLI (cli.py, main.py)
  ├── core/          config.py, models.py, exceptions.py, environment.py
  ├── collectors/    system.py  (Phase 2 adds logs.py)
  ├── storage/       database.py, models.py, repository.py
  ├── security/      privacy.py (Phase 3 adds permissions & audit)
  └── integrations/  interfaces.py, registry.py, discovery.py
```

## Module Responsibilities (Phases 1 & 2)
- **`core/config.py`**: Pydantic-validated configuration stored atomically as JSON (`0600`). Supports `PRADI_HOME` and `PRADI_LOCAL_ONLY` overrides.
- **`core/models.py`**: Shared Pydantic schemas (`SystemSnapshot`, `ScanFinding`, `ScanReport`, `ToolStatus`, `AIStatus`, `ConnectorSummary`).
- **`core/exceptions.py`**: Typed exception hierarchy mapped to CLI exit codes so ordinary users never see raw tracebacks.
- **`core/environment.py`**: Safe `/etc/os-release` parsing, read-only tool version probes (no `shell=True`, fixed args, bounded timeout), SSH session detection, and local-only AI status inspection.
- **`collectors/system.py`**: Read-only `psutil` diagnostics plus threshold-based health scan evaluation. Handles `AccessDenied` and missing mounts gracefully.
- **`collectors/logs.py`**: Streaming tail collector for explicit files, stdin, pasted text, `journalctl` (fixed args, no `shell=True`), and future connector log streams; enforces `max_file_size_mb`, `default_tail_lines`, and optional `security.allowed_log_paths`.
- **`log_engine/`**:
  - `models.py`: Pydantic models (`LogCollectionResult`, `NormalizedLogEntry`, `ErrorGroup`, `DiagnosticReport`)
  - `redaction.py`: Best-effort regex + multi-line PEM block secret redaction
  - `parser.py`: JSON lines, syslog, bracketed ISO, level-first, and plain-text parsing
  - `normalizer.py`: Unified entries with preserved redacted evidence and surrounding context lines
  - `classifier.py`: 14-category rule classifier, volatile-token fingerprinting, warning/error separation, and honest confidence ratings
- **`storage/`**: SQLAlchemy 2.0 ORM with SQLite (`WAL` mode + foreign keys). `init_database()` uses `create_all` so existing data is never overwritten. Schema already defines tables for Phases 1–3 (`scans`, `incidents`, `diagnostics`, `remediations`, `approvals`, `verifications`).
- **`security/privacy.py`**: Local-only boundary enforcement, privacy posture summary, and POSIX `0600`/`0700` permission helper.
- **`integrations/`**: `BaseConnector` contract (`detect`, `health_check`, `collect_diagnostics`, `collect_logs`, `describe_resources`), `ConnectorRegistry`, and metadata-only `PLANNED_CONNECTORS` catalog.

## Planned Layers (Not Yet Implemented)
- **Phase 3**: `diagnosis/`, `remediation/` (planner, policies, approvals, executor, verification, rollback), `ai/` (provider-independent interface with strict prompt-injection isolation)
