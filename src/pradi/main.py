"""Executable entry point for the PRADI CLI."""

from __future__ import annotations

import os
import sys

from pradi.cli import app, err_console, render_error
from pradi.core.exceptions import PradiError


def run() -> None:
    """Run the PRADI CLI with safe user-facing error handling."""
    try:
        app()
    except PradiError as exc:
        render_error(exc)
        sys.exit(exc.exit_code)
    except KeyboardInterrupt:
        err_console.print("\n[yellow]Interrupted by user.[/yellow]")
        sys.exit(130)
    except Exception as exc:
        if os.environ.get("PRADI_DEBUG") == "1":
            raise
        err_console.print(
            f"[bold red]Unexpected error:[/bold red] {exc}\n"
            "[dim]Set PRADI_DEBUG=1 if you need diagnostic traceback details.[/dim]"
        )
        sys.exit(1)


if __name__ == "__main__":
    run()
