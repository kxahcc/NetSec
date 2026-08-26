from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent.core.render import (
    render_decision_context_json,
    render_run_dashboard,
    render_session_recap,
    render_session_replay,
    render_session_trace,
)
from agent.core.run_state import RunState
from agent.storage.session import SessionStore


class TextualUnavailable(RuntimeError):
    pass


def textual_available() -> bool:
    try:
        import textual  # noqa: F401
    except ImportError:
        return False
    return True


def run_textual_browser(output_root: str | Path, run_id: str | None = None) -> None:
    if not textual_available():
        raise TextualUnavailable("Textual is not installed. Install it with: python -m pip install textual")

    from textual.app import App, ComposeResult
    from textual.containers import Horizontal, Vertical
    from textual.widgets import Footer, Header, ListItem, ListView, Static

    output_root = Path(output_root)

    class RunBrowser(App):
        CSS = """
        Screen {
            layout: vertical;
        }
        #main {
            height: 1fr;
        }
        #sidebar {
            width: 34;
            border: solid $accent;
        }
        #detail {
            width: 1fr;
            border: solid $accent;
            padding: 1 2;
        }
        #status_bar {
            height: auto;
            border: solid $secondary;
            padding: 0 1;
        }
        .section-title {
            text-style: bold;
            margin-bottom: 1;
        }
        .muted {
            color: $text-muted;
        }
        """

        BINDINGS = [
            ("q", "quit", "Quit"),
            ("r", "refresh", "Refresh"),
            ("1", "show_dashboard", "Dashboard"),
            ("2", "show_replay", "Replay"),
            ("3", "show_metasploit", "Metasploit"),
            ("4", "show_recap", "Recap"),
            ("5", "show_context", "Context"),
            ("6", "show_session", "Session"),
            ("7", "show_checkpoints", "Checkpoints"),
            ("8", "show_transcript", "Transcript"),
            ("9", "show_trace", "Trace"),
            ("0", "show_skills", "Skills"),
            ("up", "previous_run", "Prev Run"),
            ("down", "next_run", "Next Run"),
        ]

        def __init__(self) -> None:
            super().__init__()
            self.selected_run_id = run_id or ""
            self.view_mode = "dashboard"
            self._runs: list[str] = []

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            with Horizontal(id="main"):
                yield ListView(id="runs")
                with Vertical(id="detail"):
                    yield Static("Select a run.", id="detail_text")
                    yield Static("", id="status_bar")
            yield Footer()

        def on_mount(self) -> None:
            self.set_interval(3.0, self._auto_refresh)
            self._load_runs()
            if not self.selected_run_id and self._runs:
                self.selected_run_id = self._runs[0]
            if self.selected_run_id:
                self._select_run_in_list()
                self._render_detail()

        def _auto_refresh(self) -> None:
            self._load_runs()
            self._render_detail()

        def action_refresh(self) -> None:
            self._auto_refresh()

        def action_show_dashboard(self) -> None:
            self.view_mode = "dashboard"
            self._render_detail()

        def action_show_replay(self) -> None:
            self.view_mode = "replay"
            self._render_detail()

        def action_show_metasploit(self) -> None:
            self.view_mode = "metasploit"
            self._render_detail()

        def action_show_recap(self) -> None:
            self.view_mode = "recap"
            self._render_detail()

        def action_show_context(self) -> None:
            self.view_mode = "context"
            self._render_detail()

        def action_show_session(self) -> None:
            self.view_mode = "session"
            self._render_detail()

        def action_show_checkpoints(self) -> None:
            self.view_mode = "checkpoints"
            self._render_detail()

        def action_show_transcript(self) -> None:
            self.view_mode = "transcript"
            self._render_detail()

        def action_show_trace(self) -> None:
            self.view_mode = "trace"
            self._render_detail()

        def action_show_skills(self) -> None:
            self.view_mode = "skills"
            self._render_detail()

        def action_previous_run(self) -> None:
            if not self._runs:
                return
            if not self.selected_run_id:
                self.selected_run_id = self._runs[0]
            else:
                index = self._runs.index(self.selected_run_id) if self.selected_run_id in self._runs else 0
                self.selected_run_id = self._runs[max(0, index - 1)]
            self._select_run_in_list()
            self._render_detail()

        def action_next_run(self) -> None:
            if not self._runs:
                return
            if not self.selected_run_id:
                self.selected_run_id = self._runs[0]
            else:
                index = self._runs.index(self.selected_run_id) if self.selected_run_id in self._runs else 0
                self.selected_run_id = self._runs[min(len(self._runs) - 1, index + 1)]
            self._select_run_in_list()
            self._render_detail()

        def on_list_view_selected(self, event: ListView.Selected) -> None:
            self.selected_run_id = str(event.item.name or "")
            self._render_detail()

        def _load_runs(self) -> None:
            runs = self.query_one("#runs", ListView)
            runs.clear()
            self._runs = []
            if not output_root.exists():
                return
            for path in sorted((item for item in output_root.iterdir() if item.is_dir()), reverse=True)[:80]:
                self._runs.append(path.name)
                label = _run_label(path)
                runs.append(ListItem(Static(label), name=path.name))
            if not self.selected_run_id and self._runs:
                self.selected_run_id = self._runs[0]
            self._select_run_in_list()

        def _select_run_in_list(self) -> None:
            runs = self.query_one("#runs", ListView)
            if not self.selected_run_id or self.selected_run_id not in self._runs:
                return
            index = self._runs.index(self.selected_run_id)
            if 0 <= index < len(runs.children):
                try:
                    runs.index = index
                except Exception:  # noqa: BLE001 - best-effort selection sync in the TUI.
                    pass

        def _render_detail(self) -> None:
            detail = self.query_one("#detail_text", Static)
            status = self.query_one("#status_bar", Static)
            if not self.selected_run_id:
                detail.update("Select a run.")
                status.update("No run selected.")
                return
            run_dir = output_root / self.selected_run_id
            try:
                detail.update(_render_mode(output_root, run_dir, self.selected_run_id, self.view_mode))
                status.update(_status_line(run_dir, self.selected_run_id, self.view_mode))
            except Exception as exc:  # noqa: BLE001 - UI should show operator-readable errors.
                detail.update(f"Cannot render run {self.selected_run_id}: {exc}")
                status.update(f"Error: {exc}")

    RunBrowser().run()


def _render_mode(output_root: Path, run_dir: Path, run_id: str, mode: str) -> str:
    session = SessionStore.open_existing(run_dir, run_id)
    session_index: dict[str, Any] | None = session.load_session_index() if session.has_session_data() else None
    state_path = run_dir / "run-state.json"
    state = RunState.from_dict(json.loads(state_path.read_text(encoding="utf-8"))) if state_path.exists() else None
    summary = session.build_replay_summary(limit=20) if session.has_session_data() else {}

    if mode == "metasploit":
        return _json_or_text(session.load_metasploit_state() or {}, "No Metasploit state.")
    if mode == "recap":
        return render_session_recap(session.load_recap() if session.has_session_data() else None)
    if mode == "replay":
        if not session.has_session_data():
            return "No session data."
        return render_session_replay(session.build_replay_summary(limit=20))
    if mode == "trace":
        if not session.has_session_data():
            return "No session data."
        return render_session_trace(summary)
    if mode == "session":
        return _json_or_text(session.load_session_index(), "No session index.")
    if mode == "checkpoints":
        return _json_or_text(session.list_checkpoint_summaries(), "No checkpoints.")
    if mode == "transcript":
        return _json_or_text(session.load_transcript()[-40:], "No transcript.")
    if mode == "context":
        if state is None:
            return "No run-state.json."
        registry = session.load_tool_registry()
        scope_snapshot = session.load_scope()
        if registry is None or scope_snapshot is None:
            return "No tool registry or scope snapshot."
        context_snapshot = session.load_context_snapshot()
        if context_snapshot is not None:
            return json.dumps(context_snapshot, ensure_ascii=False, indent=2)
        if state.intent.target_input_type == "bounded_discovery" and state.intent.authorized_scope:
            from agent.core.targets import scope_for_authorized_cidr

            scope = scope_for_authorized_cidr(scope_snapshot, state.intent.authorized_scope)
        else:
            from agent.core.targets import scope_for_direct_target

            target = state.intent.target or state.intent.selected_target or state.selected_target or ""
            scope = scope_for_direct_target(scope_snapshot, target)
        return render_decision_context_json(
            state,
            scope,
            registry,
            max_steps=state.step_budget,
            session_index=session_index,
            kali_shell_state=session.load_kali_shell_state() if session.has_session_data() else None,
        )
    if mode == "skills":
        from agent.core.skills import load_skill_memory

        skills_root = output_root / "skills"
        if not skills_root.exists():
            return "No skills directory."
        skills = load_skill_memory(skills_root=skills_root, state=state, max_skills=10)
        if not skills:
            return "No skills found."
        lines = ["NetSec Agent Skills", "=" * 20]
        for skill in skills:
            lines.append(f"- {skill.get('name', 'unknown')} score={skill.get('score', 0)} source={skill.get('source_run_id', '')}")
            summary = str(skill.get("summary") or "").strip()
            if summary:
                lines.append(f"  {summary}")
            preview = str(skill.get("guidance_preview") or "").strip()
            if preview:
                lines.append(f"  {preview[:180]}")
        return "\n".join(lines) + "\n"

    if state is None:
        if not summary:
            return "No run-state.json."
        return render_session_trace(summary)

    dashboard = render_run_dashboard(
        state,
        session_index=session_index,
        checkpoint_count=len(session.list_checkpoints()) if session.has_session_data() else 0,
        snapshot_ok=session.verify_snapshots().get("ok") if session.has_session_data() else None,
    )
    if not summary:
        return dashboard
    trace = render_session_trace(summary)
    return "\n".join(
        [
            dashboard.rstrip(),
            "",
            "Latest Trace",
            "------------",
            trace.rstrip(),
        ]
    ) + "\n"


def _json_or_text(payload: Any, empty_text: str) -> str:
    if payload in (None, {}, []):
        return empty_text
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _status_line(run_dir: Path, run_id: str, mode: str) -> str:
    session = SessionStore.open_existing(run_dir, run_id)
    index = session.load_session_index() if session.has_session_data() else {}
    parts = [
        f"Run: {run_id}",
        f"Phase: {index.get('latest_phase') or 'unknown'}",
        f"Turns: {index.get('turn_count', 0)}",
        f"Checkpoints: {index.get('checkpoint_count', 0)}",
        f"View: {mode}",
        f"Resume: {bool(index.get('resume_ready', False))}",
    ]
    return " | ".join(parts)


def _run_label(run_dir: Path) -> str:
    session = SessionStore.open_existing(run_dir, run_dir.name)
    index = session.load_session_index() if session.has_session_data() else {}
    phase = str(index.get("latest_phase") or "unknown")
    target = str(index.get("selected_target") or "-")
    turns = int(index.get("turn_count", 0) or 0)
    checkpoints = int(index.get("checkpoint_count", 0) or 0)
    gates = int(index.get("gate_count", 0) or 0)
    resume_ready = "ready" if index.get("resume_ready", False) else "wait"
    return f"{run_dir.name} | {phase} | {target} | t={turns} c={checkpoints} g={gates} {resume_ready}"
