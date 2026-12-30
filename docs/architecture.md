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

## Completed Layers (Phases 1, 2 & 3)
- **`diagnosis/analyzer.py`**: Hybrid evidence-based diagnosis separating `confirmed_facts`, `strongly_supported_causes`, `possible_causes`, and `unknown_information`.
- **`ai/providers.py` & `ai/assistant.py`**: Provider-independent `AIProvider` interface, deterministic `LocalRuleFallbackProvider`, local-only & explicit-consent gate, prompt-injection detection, and `[UNTRUSTED_LOG_DATA]` framing. AI never runs commands.
- **`remediation/`**:
  - `models.py`: Typed allowlisted `ActionType` enum, `RiskLevel` (`LOW`/`MEDIUM`/`HIGH`/`RESTRICTED`), `RemediationPlan` with SHA-256 `plan_hash`
  - `policies.py`: Mode enforcement (`observe`, `approval`, `policy`), unconditional `RESTRICTED` block, root guard, target path traversal validation, and post-approval hash revalidation
  - `planner.py`: Structured previewable plans with diff previews
  - `approvals.py`: Interactive `[Y] Approve / [N] Reject / [P] Preview / [D] Details` prompt
  - `rollback.py`: Owner-only (`0600`) backups and SHA-256-verified rollback
  - `verification.py`: Independent state verifier (never assumes command success == resolution)
  - `executor.py`: Enforces policy → approval → hash revalidation → backup → typed execution → verify → automatic rollback on failed verification
- **`security/audit.py`**: Append-only `audit.jsonl` (`0600`) event log.
- **`integrations/docker/`** *(Phase 4)*:
  - `models.py`: Typed Pydantic models for Docker environment, containers, Compose projects/services, and findings
  - `client.py`: Safe `shell=False` `docker` CLI wrapper with identifier validation and permission/daemon error classification
  - `connector.py`: `DockerConnector(BaseConnector)` registered in `ConnectorRegistry`
  - `compose.py`: Read-only Compose project/service discovery, dependency inspection, and service log collection
  - `diagnosis.py`: Bridges container/Compose state + Phase 2 log engine + Phase 3 incident persistence and diagnosis
