# Command Reference (Phases 1–4)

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

## `pradi logs` *(Phase 2)*
Collects, redacts secrets from, and normalizes logs from an explicitly chosen authorized source:
- `--file`, `-f <path>`: read trailing lines from a single file (never scans directories recursively)
- `--text <text>`: inspect pasted log text
- `--system` + optional `--unit <name>`: read recent `journalctl` entries when permitted
- `--last`, `-n <count>`: number of trailing lines to retain
- `--json`: emit structured JSON output
- Also accepts piped standard input automatically when no source flag is provided.

## `pradi diagnose [target]` *(Phase 2)*
Analyzes logs, redacts potential secrets, classifies and groups repeated errors across 14 categories, separates warnings from errors, and stores diagnosed error groups as incidents (`PRADI-0001`, ...) in SQLite unless `--no-save` is passed.
- `target`: optional file path, or `-` to read from stdin (e.g., `docker logs my-container 2>&1 | pradi diagnose -`)
- `--file`, `-f <path>`, `--text <text>`, `--system`, `--unit <name>`, `--last <n>`, `--no-save`, `--json`
- Always read-only: explicitly reports `"No system modifications have been performed."`

## `pradi fix` *(Phase 3)*
Generates a hybrid diagnosis and structured remediation plan for a recorded incident, enforces risk/path/mode policies, asks for explicit approval (`[Y] Approve / [N] Reject / [P] Preview / [D] Details`), creates a `0600` backup when applicable, executes only typed allowlisted operations, verifies actual resulting state, rolls back safely if verification fails, and records outcome + audit entry.
- `--incident`, `-i <PRADI-XXXX>` (required)
- `--config-file <path> --key <dotted.key> --value <val>` (targeted `MEDIUM`-risk JSON config fix)
- `--create-dir <path>` (`LOW`-risk missing directory creation)
- `--dry-run` (display plan & policy decision without modifying anything)
- `--yes` (approve the exact plan non-interactively; still policy- and hash-checked)

## `pradi verify` *(Phase 3)*
Verifies actual target state independently against expected config values or displays a recorded remediation verification entry:
- `--config-file <path> --key <key> --expected <value>`
- `--action-id <ACT-XXXX>`

## `pradi history` *(Enhanced in Phase 3)*
Now also supports `--type remediations` alongside `all`, `scans`, and `incidents`.

## `pradi docker` *(Phase 4)*
- `pradi docker status [--json]` — Check Docker CLI, Compose plugin, and daemon accessibility/permissions.
- `pradi docker ps [--all/--running] [--json]` — List containers with state, health, restart count, exit code, and ports.
- `pradi docker inspect <container> [--json]` — Inspect a single container's state, mounts, networks, resource usage, and env key names (values hidden).
- `pradi docker logs <container> [--last N] [--diagnose] [--no-save] [--json]` — Collect, redact, and optionally diagnose container stdout/stderr via Phase 2/3.

## `pradi compose` *(Phase 4)*
- `pradi compose status [--json]` — Check Docker Compose availability and list Compose projects.
- `pradi compose ps [-p <project>] [-f <file>] [--json]` — List Compose services with state, health, restarts, exit code, and ports.
- `pradi compose logs <service> [-p <project>] [-f <file>] [--last N] [--json]` — Collect and redact logs for a single Compose service.
- `pradi compose diagnose [-p <project>] [-f <file>] [--last N] [--no-save] [--json]` — Diagnose Compose service failures, dependency issues, and logs.

## `pradi fix` *(Phase 3 + Phase 4 Docker/Compose)*
Now also supports explicit approval-gated container/service actions:
- `--docker-restart <container>` (`MEDIUM` risk; always requires approval)
- `--compose-restart <service> [-p <project>] [-f <file>]` (`MEDIUM` risk; always requires approval)
- `--compose-rebuild <service> [-p <project>] [-f <file>]` (`HIGH` risk; always requires approval)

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
