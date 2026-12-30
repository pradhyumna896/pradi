"""Recoverable backup creation and safe verified rollback helpers."""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

from pradi.remediation.models import ActionType, RemediationPlan, RollbackResult


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_backup(target_file: Path, backup_root: Path, action_id: str) -> Path:
    """Create an owner-only (0600) recoverable copy of target_file before modifying it."""
    dest_dir = backup_root / action_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_root, 0o700)
    os.chmod(dest_dir, 0o700)

    backup_path = dest_dir / f"{target_file.name}.bak"
    shutil.copy2(target_file, backup_path)
    os.chmod(backup_path, 0o600)
    return backup_path


def perform_rollback(
    plan: RemediationPlan,
    *,
    backup_path: Path | None,
    created_directory: bool = False,
) -> RollbackResult:
    """Restore previous target state safely and verify the restored file digest."""
    if plan.action_type == ActionType.CREATE_DIRECTORY:
        if not created_directory:
            return RollbackResult(
                attempted=False,
                succeeded=False,
                message="Directory already existed before remediation; left untouched.",
            )
        target = Path(plan.target_resource)
        try:
            if target.exists() and target.is_dir() and not any(target.iterdir()):
                target.rmdir()
                return RollbackResult(
                    attempted=True,
                    succeeded=True,
                    verified_restored=not target.exists(),
                    message=f"Removed newly created empty directory '{target}'.",
                )
            return RollbackResult(
                attempted=True,
                succeeded=False,
                message=f"Directory '{target}' is non-empty or missing; manual review needed.",
            )
        except OSError as exc:
            return RollbackResult(
                attempted=True,
                succeeded=False,
                message=f"Rollback failed removing directory '{target}': {exc}",
            )

    if backup_path is None or not backup_path.exists():
        return RollbackResult(
            attempted=False,
            succeeded=False,
            message="No recoverable backup available for rollback.",
        )

    target = Path(plan.target_resource)
    try:
        expected_hash = sha256_file(backup_path)
        shutil.copy2(backup_path, target)
        restored_hash = sha256_file(target)
        verified = expected_hash == restored_hash
        return RollbackResult(
            attempted=True,
            succeeded=verified,
            verified_restored=verified,
            backup_path=str(backup_path),
            message=(
                f"Restored '{target}' from '{backup_path}' and verified SHA-256 integrity."
                if verified
                else f"Restored '{target}' from backup, but SHA-256 verification did not match."
            ),
        )
    except OSError as exc:
        return RollbackResult(
            attempted=True,
            succeeded=False,
            backup_path=str(backup_path),
            message=f"Rollback failed restoring '{target}': {exc}",
        )
