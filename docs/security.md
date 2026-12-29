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

## Honest Limitations (Phases 1 & 2)
- Regex-based secret redaction reduces accidental secret exposure, but **cannot guarantee** that every custom or obfuscated credential format is detected. Always review outputs before sharing externally.
- AI prompt-injection isolation, remediation policy allowlists, approval prompts, backups, verification, and rollback belong to **Phase 3**.
- File permissions protect against other local OS users, not against a compromised user account or root on the same host.
- Detecting a CLI binary (e.g., `docker`) does not confirm permission to use its daemon.
