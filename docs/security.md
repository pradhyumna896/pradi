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

## Phase 2 Safeguards
9. **Best-effort secret redaction before output or storage**: Passwords, API key prefixes, tokens, `Authorization` headers, DB URL passwords, JSON secret fields, and multi-line PEM private key blocks are redacted prior to normalization, display, and SQLite persistence.
10. **Bounded log collection & explicit scopes**: Only explicitly supplied files, stdin, text, or `journalctl` queries are read. Files are streamed with `max_file_size_mb` and `--last` caps, overly long lines are clipped, and optional `security.allowed_log_paths` restricts file access. No recursive directory scanning.
11. **Untrusted log rendering safety**: Raw log lines are rendered as plain `rich.text.Text` objects (never `from_markup`), preventing malicious bracket tags inside logs from breaking output.

## Phase 3 Safeguards
12. **No arbitrary AI shell execution**: `ActionType` is a closed allowlist (`set_json_config_key`, `set_env_config_key`, `create_directory`, `manual_action`, plus explicitly blocked `RESTRICTED_*` types). There is zero `shell=True` anywhere in the codebase.
13. **Prompt-injection isolation**: Log evidence is checked for injection patterns, redacted, truncated, and tagged `[UNTRUSTED_LOG_DATA]` before reaching any advisory provider.
14. **Approval integrity & policy modes**: Default mode is `approval`. Every approved plan carries a SHA-256 `plan_hash` that is revalidated immediately before execution to catch post-approval tampering. `RESTRICTED` actions and unauthorized target paths are blocked unconditionally.
15. **Independent verification & safe rollback**: Failed verification stops execution, restores the `0600` backup (or removes only a newly created empty directory), and verifies restored SHA-256 integrity.
16. **Audit trail**: Remediation outcomes, decisions, risk levels, and targets are appended to `audit.jsonl` (`0600`) and stored in SQLite (`remediations`, `approvals`, `verifications`).

## Honest Limitations (Phases 1–4)
- Regex-based secret redaction and prompt-injection pattern detection reduce risk, but **cannot guarantee** catching every novel, encoded, or obfuscated secret or injection string.
- No cloud AI API client is wired by default in Phases 1–4; `AIProvider` defines the safe contract for future provider plugins.
- Automated remediation intentionally covers only safe, typed, reversible local operations (`set_json_config_key`, `create_directory`, and explicit approval-gated `docker_restart_container`, `compose_restart_service`, `compose_rebuild_service`) — destructive Docker operations (`rm`, `rmi`, `prune`, arbitrary `exec`/shell) remain blocked unconditionally.
- File permissions protect against other local OS users, not against a compromised user account or root on the same host.
- Detecting a CLI binary (e.g., `docker`) does not confirm permission to use its daemon; `pradi docker status` checks daemon accessibility explicitly.
