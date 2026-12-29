# Security and Privacy Boundaries

## Phase 1 Safeguards
1. **Local-first & offline by default**: `privacy.local_only` defaults to `true`. Phase 1 makes zero outbound network requests.
2. **Read-only host inspection**: Diagnostics never modify system files, services, packages, or permissions outside PRADI's own config/data directory.
3. **Least privilege**: Designed to run as an ordinary non-root user. Detects root execution and emits a warning if run as `uid 0`.
4. **No `shell=True` subprocess calls**: Tool version probes execute fixed argument lists via `subprocess.run(..., timeout=3.0)`.
5. **No hardcoded or stored secrets**: `pradi config set` refuses storing raw API keys in `config.json`. Only environment variable names (`ai.api_key_env_var`) are stored in config.
6. **Safe file permissions**: PRADI config/data directory is created with `0700`; `config.json` and `pradi.db` are set to `0600`.
7. **Minimal data collection**: Collects OS/resource/tool metadata only. Does not read SSH keys, browser data, personal files, or MAC addresses. Hostname collection can be disabled via `privacy.include_hostname=false`.
8. **Safe error output**: `main.py` catches `PradiError` and unexpected exceptions so raw tracebacks are hidden unless `PRADI_DEBUG=1`.

## Honest Limitations (Phase 1)
- Secret redaction for arbitrary log streams is implemented in **Phase 2** (not yet active because log ingestion is not implemented in Phase 1).
- AI prompt-injection isolation, remediation policy allowlists, approval prompts, backups, verification, and rollback belong to **Phase 3**.
- File permissions protect against other local OS users, not against a compromised user account or root on the same host.
- Detecting a CLI binary (e.g., `docker`) does not confirm permission to use its daemon.
