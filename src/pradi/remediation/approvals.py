"""Interactive approval workflow supporting Approve, Reject, Preview, and Details."""

from __future__ import annotations

from collections.abc import Callable

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from pradi.remediation.models import ApprovalDecision, RemediationPlan

PromptFn = Callable[[str], str]


def render_plan_summary(plan: RemediationPlan, console: Console) -> None:
    """Show the exact proposed remediation clearly before asking for approval."""
    text = Text()
    text.append(f"Incident: {plan.incident_id}  |  Action ID: {plan.action_id}\n", style="bold")
    text.append(f"Cause: {plan.identified_cause}\n")
    text.append(f"Target: {plan.target_resource}\n", style="cyan")
    text.append(f"Proposed change: {plan.exact_change}\n", style="bold")
    text.append(
        f"Risk: {plan.risk_level.value}\n",
        style="yellow" if plan.risk_level.value != "RESTRICTED" else "bold red",
    )
    text.append(f"Expected outcome: {plan.expected_outcome}\n")
    backup_note = (
        "Create recoverable backup before change." if plan.backup_required else "Not required."
    )
    text.append(f"Backup: {backup_note}\n")
    text.append(f"Verification: {'; '.join(plan.verification_steps) or 'N/A'}\n")
    text.append(f"Rollback: {plan.rollback_procedure}\n")
    text.append(f"Plan Hash: {plan.plan_hash[:16]}...", style="dim")
    console.print(Panel(text, title="PROPOSED REMEDIATION", border_style="yellow"))


def render_plan_details(plan: RemediationPlan, console: Console) -> None:
    """Print full preconditions, permissions, and impact details."""
    text = Text()
    text.append("Action type: ", style="bold")
    text.append(f"{plan.action_type.value}\n")
    text.append("Required permissions: ", style="bold")
    text.append(f"{', '.join(plan.required_permissions) or 'none'}\n")
    text.append("Preconditions:\n", style="bold")
    for item in plan.preconditions:
        text.append(f"  - {item}\n")
    text.append("Potential impact: ", style="bold")
    text.append(f"{plan.potential_impact}\n")
    text.append("Full SHA-256 plan hash: ", style="bold")
    text.append(plan.plan_hash)
    console.print(Panel(text, title="REMEDIATION DETAILS", border_style="cyan"))


def request_user_approval(
    plan: RemediationPlan,
    *,
    console: Console | None = None,
    prompt_fn: PromptFn | None = None,
) -> ApprovalDecision:
    """Prompt the user with [Y] Approve, [N] Reject, [P] Preview, [D] Details."""
    active_console = console or Console()
    ask: PromptFn = prompt_fn or input

    render_plan_summary(plan, active_console)

    while True:
        choice = (
            ask(
                "Do you approve this exact remediation? "
                "[Y] Approve / [N] Reject / [P] Preview / [D] Details: "
            )
            .strip()
            .lower()
        )
        if choice in {"y", "yes"}:
            return ApprovalDecision.APPROVED
        if choice in {"n", "no"}:
            return ApprovalDecision.REJECTED
        if choice in {"p", "preview"}:
            preview = plan.preview_diff or plan.exact_change
            active_console.print(Panel(Text(preview), title="CHANGE PREVIEW", border_style="blue"))
            continue
        if choice in {"d", "details"}:
            render_plan_details(plan, active_console)
            continue
        active_console.print("[yellow]Please enter Y, N, P, or D.[/yellow]")
