from __future__ import annotations

from typing import Any

from agent.core.redaction import strip_ansi_control
from agent.core.targets import format_candidate_table


def rich_available() -> bool:
    try:
        import rich  # noqa: F401
    except ImportError:
        return False
    return True


def print_candidate_selection(candidates: list[Any]) -> bool:
    try:
        from rich.console import Console
        from rich.table import Table
    except ImportError:
        return False

    console = Console()
    table = Table(title="Target Candidates", show_lines=False)
    table.add_column("#", justify="right", style="cyan", no_wrap=True)
    table.add_column("Host", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("Ports")
    table.add_column("Services")
    table.add_column("Reasons")
    for index, candidate in enumerate(candidates, start=1):
        ports = ",".join(str(port) for port in getattr(candidate, "open_ports", []) or []) or "-"
        services = ",".join(str(item) for item in getattr(candidate, "services", []) or []) or "-"
        reasons = "; ".join(str(item) for item in (getattr(candidate, "reasons", []) or [])[:4])
        console_reasons = reasons or "-"
        console_host = str(getattr(candidate, "host", ""))
        hostname = str(getattr(candidate, "hostname", "") or "")
        if hostname:
            console_host += f"\n[dim]{hostname}[/dim]"
        table.add_row(
            str(index),
            console_host,
            str(getattr(candidate, "score", 0)),
            ports,
            services,
            console_reasons,
        )
    console.print(table)
    return True


def print_live_event(event_type: str, payload: dict[str, Any]) -> bool:
    try:
        from rich.console import Console
        from rich.markup import escape
    except ImportError:
        return False

    console = Console()
    def clean(value: Any, *, limit: int = 180) -> str:
        return escape(strip_ansi_control(str(value or "").replace("\n", " ")[:limit]))

    if event_type == "llm_step_started":
        budget_turn = payload.get("budget_turn_count") or payload.get("llm_turn_count")
        total_turn = payload.get("total_llm_turn_count") or payload.get("llm_turn_count")
        console.print(
            f"[bold cyan]agent[/bold cyan] turn={budget_turn}/{payload.get('max_llm_turns')} "
            f"total={total_turn} "
            f"event={payload.get('step_index')} "
            f"phase={payload.get('phase')} remaining={payload.get('remaining_steps')}"
        )
        return True
    if event_type == "tool_policy":
        decision = str(payload.get("decision") or "")
        style = "green" if decision == "allow" else "yellow" if decision == "require_confirmation" else "red"
        console.print(
            f"[bold cyan]policy[/bold cyan] {payload.get('tool_id')} "
            f"[{style}]{decision or 'unknown'}[/{style}] risk={payload.get('risk_level')}"
        )
        return True
    if event_type == "tool_feedback":
        status = str(payload.get("status") or "")
        style = "green" if status in {"success", "dry_run"} else "red"
        summary = clean(payload.get("summary"))
        console.print(
            f"[bold cyan]feedback[/bold cyan] {payload.get('tool_id')} "
            f"[{style}]{status or 'unknown'}[/{style}] {summary}".rstrip()
        )
        return True
    if event_type == "human_gate_required":
        console.print(f"[bold yellow]human gate[/bold yellow] {payload.get('tool_id')} {clean(payload.get('reasons'))}")
        return True
    if event_type == "human_gate_recorded":
        console.print(
            f"[bold yellow]gate recorded[/bold yellow] {payload.get('tool_id')} "
            f"confirmed={payload.get('confirmed')} risk={payload.get('risk_level')}"
        )
        return True
    if event_type == "target_candidates":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        console.print(f"[bold cyan]candidates[/bold cyan] {len(candidates)} candidate(s) ready")
        return True
    if event_type == "target_selected":
        console.print(f"[bold green]target selected[/bold green] {payload.get('target')}")
        return True
    if event_type == "checkpoint_written":
        console.print(
            f"[bold magenta]checkpoint[/bold magenta] {payload.get('event')} "
            f"phase={payload.get('phase')} step={payload.get('step_index')}"
        )
        return True
    if event_type == "llm_control":
        console.print(
            f"[bold cyan]control[/bold cyan] {payload.get('action')} "
            f"phase={payload.get('phase')} reason={clean(payload.get('reason'))}"
        )
        return True
    if event_type == "critic_completed":
        console.print(
            f"[bold cyan]critic[/bold cyan] {payload.get('action')} "
            f"status={payload.get('assessment', {}).get('status', 'unknown')}"
        )
        return True
    if event_type == "run_completed":
        console.print(f"[bold green]run completed[/bold green] {payload.get('run_id')} {payload.get('phase')}")
        return True
    return False


def print_plain_candidates(candidates: list[Any]) -> None:
    print(format_candidate_table(candidates))
