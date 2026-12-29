# Command Reference (Phase 1)

## `pradi --help`
Displays top-level help and registered commands.

## `pradi version`
Prints the PRADI version, Python version, and Linux distribution.
- `--json`: emit structured JSON output.

## `pradi status`
Read-only environment snapshot covering:
- Operating system, kernel, architecture, user/privilege, SSH session status
- CPU, memory, disk, and active network interfaces (no MAC addresses collected)
- DevOps utility detection (`git`, `python3`, `docker`, `kubectl`, `systemctl`, `journalctl`) with conservative access notes
- Configuration and SQLite database health
- Local-only AI provider readiness (zero network requests)
- Connector registry summary (planned future integrations)
- `--json`: emit structured JSON output.

## `pradi scan`
Evaluates system health against configured warning/critical thresholds and expected utilities.
Distinguishes confirmed conditions from warnings/advisories and persists results to SQLite unless `--no-save` is passed.
- `--no-save`: run without writing to SQLite.
- `--json`: emit structured JSON output.
- Exit codes: `0` when no confirmed critical finding exists; `1` when a critical finding is detected.

## `pradi config`
Inspects and updates local validated JSON configuration (`0600` permissions):
- `pradi config` / `pradi config show [--json]`
- `pradi config path`
- `pradi config init [--force]`
- `pradi config get <section.key>`
- `pradi config set <section.key> <value>` (validates types, rejects threshold inversions, and blocks storing raw API keys)

## `pradi history`
Queries locally persisted scan and incident records from SQLite:
- `--type all|scans|incidents`
- `--limit <n>`
- `--severity INFO|WARNING|CRITICAL`
- `--search <text>` (filters incidents by title, category, or source)
- `--scan-id SCAN-0001` (shows detailed findings for one scan)
- `--json`

## Error Exit Codes
| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | General error or confirmed critical scan finding |
| `2` | Configuration or invalid option error |
| `3` | SQLite storage error |
| `4` | Privacy or permission boundary violation |
| `5` | Diagnostic execution error |
| `6` | Connector registration/execution error |
| `130` | Interrupted by user (`Ctrl+C`) |
