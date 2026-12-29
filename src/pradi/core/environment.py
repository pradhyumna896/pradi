"""Environment inspection and safe DevOps utility detection."""

from __future__ import annotations

import getpass
import os
import platform
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path

from pradi.core.config import AISettings, PrivacySettings
from pradi.core.models import AIStatus, EnvironmentInfo, ToolStatus

# Fixed safe argument lists for version probes. Never uses shell=True.
TOOL_DEFINITIONS: dict[str, tuple[str, list[str]]] = {
    "git": ("git", ["--version"]),
    "python3": ("python3", ["--version"]),
    "docker": ("docker", ["--version"]),
    "kubectl": ("kubectl", ["version", "--client"]),
    "systemctl": ("systemctl", ["--version"]),
    "journalctl": ("journalctl", ["--version"]),
}


def parse_os_release(path: Path = Path("/etc/os-release")) -> tuple[str, str]:
    """Read Linux distribution name and version safely from /etc/os-release."""
    if not path.exists():
        return platform.system(), platform.release()

    values: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, val = stripped.split("=", 1)
            values[key.strip()] = val.strip().strip('"').strip("'")
    except OSError:
        return platform.system(), platform.release()

    distro_name = values.get("PRETTY_NAME") or values.get("NAME") or platform.system()
    distro_version = values.get("VERSION_ID") or values.get("VERSION_CODENAME") or "unknown"
    return distro_name, distro_version


def detect_environment(*, include_hostname: bool = True) -> EnvironmentInfo:
    """Collect minimal host OS, runtime, and SSH session context."""
    distro_name, distro_version = parse_os_release()
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USER", "unknown")

    is_ssh = any(bool(os.environ.get(var)) for var in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"))

    return EnvironmentInfo(
        os_name=platform.system(),
        distro_name=distro_name,
        distro_version=distro_version,
        kernel=platform.release(),
        architecture=platform.machine(),
        hostname=platform.node() if include_hostname else None,
        python_version=platform.python_version(),
        user=user,
        is_root=(os.geteuid() == 0) if hasattr(os, "geteuid") else False,
        shell=os.environ.get("SHELL", "unknown"),
        is_ssh_session=is_ssh,
        working_directory=os.getcwd(),
    )


def _probe_version(
    binary_path: str, args: list[str], timeout: float = 3.0
) -> tuple[str | None, str]:
    """Run a fixed read-only version command without invoking a shell."""
    try:
        result = subprocess.run(
            [binary_path, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "Version probe timed out."
    except OSError as exc:
        return None, f"Unable to execute binary: {exc}"

    output = (result.stdout or result.stderr or "").strip()
    first_line = output.splitlines()[0].strip() if output else ""
    if result.returncode == 0 and first_line:
        return first_line, ""
    if first_line:
        return first_line, f"Exited with code {result.returncode}."
    return None, f"Exited with code {result.returncode}."


def _assess_tool_access(name: str, is_available: bool) -> tuple[bool, str]:
    """Assess conservative access notes without assuming elevated privileges."""
    if not is_available:
        return False, "Not installed or not on PATH."

    if name == "docker":
        sock = Path("/var/run/docker.sock")
        if sock.exists() and os.access(sock, os.R_OK | os.W_OK):
            return True, "CLI found; Docker socket appears accessible."
        return False, "CLI found; daemon socket not verified or permission required."

    if name in {"systemctl", "journalctl"}:
        if Path("/run/systemd/system").exists():
            return (
                True,
                "CLI found; systemd runtime detected (operations still require permission).",
            )
        return False, "CLI found; systemd runtime not active or inaccessible."

    return True, "CLI available in current PATH."


def detect_tool(name: str) -> ToolStatus:
    """Detect a single CLI utility, its version, and conservative access notes."""
    binary, args = TOOL_DEFINITIONS.get(name, (name, ["--version"]))
    found_path = shutil.which(binary)
    if not found_path:
        return ToolStatus(
            name=name,
            binary=binary,
            available=False,
            accessible=False,
            note="Not installed or not found on PATH.",
        )

    version_str, probe_note = _probe_version(found_path, args)
    accessible, access_note = _assess_tool_access(name, True)
    combined_note = f"{access_note} {probe_note}".strip()
    return ToolStatus(
        name=name,
        binary=binary,
        available=True,
        version=version_str,
        path=found_path,
        accessible=accessible,
        note=combined_note,
    )


def detect_tools(tool_names: Iterable[str] | None = None) -> list[ToolStatus]:
    """Detect all requested DevOps utilities without failing on missing tools."""
    names = list(tool_names) if tool_names is not None else list(TOOL_DEFINITIONS.keys())
    return [detect_tool(name) for name in names]


def check_ai_status(ai_settings: AISettings, privacy_settings: PrivacySettings) -> AIStatus:
    """Inspect local AI provider configuration without making any network calls."""
    provider = ai_settings.provider.lower()
    api_key_present = bool(os.environ.get(ai_settings.api_key_env_var))

    if provider == "none":
        return AIStatus(
            configured=False,
            provider=provider,
            model=ai_settings.model,
            local_only=privacy_settings.local_only,
            external_allowed=ai_settings.allow_external,
            api_key_present=api_key_present,
            status_message="No AI provider configured (local rule-based diagnostics active).",
        )

    if provider == "local":
        return AIStatus(
            configured=True,
            provider=provider,
            model=ai_settings.model,
            local_only=privacy_settings.local_only,
            external_allowed=False,
            api_key_present=False,
            status_message="Local AI provider configured (not active until Phase 3).",
        )

    if privacy_settings.local_only or not ai_settings.allow_external:
        return AIStatus(
            configured=True,
            provider=provider,
            model=ai_settings.model,
            local_only=privacy_settings.local_only,
            external_allowed=ai_settings.allow_external,
            api_key_present=api_key_present,
            status_message=(
                f"External provider '{provider}' blocked by local-only/consent policy "
                "(active in Phase 3 only)."
            ),
        )

    if not api_key_present:
        return AIStatus(
            configured=False,
            provider=provider,
            model=ai_settings.model,
            local_only=privacy_settings.local_only,
            external_allowed=ai_settings.allow_external,
            api_key_present=False,
            status_message=(
                f"Provider '{provider}' selected, but env var "
                f"'{ai_settings.api_key_env_var}' is not set."
            ),
        )

    return AIStatus(
        configured=True,
        provider=provider,
        model=ai_settings.model,
        local_only=privacy_settings.local_only,
        external_allowed=ai_settings.allow_external,
        api_key_present=True,
        status_message=(
            f"Provider '{provider}' credentials detected (no requests made in Phase 1)."
        ),
    )
