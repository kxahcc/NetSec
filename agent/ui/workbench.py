from __future__ import annotations

import json
import queue
import threading
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from agent.core.config import apply_runtime_environment, load_app_config
from agent.core.orchestrator import RunOrchestrator, _normalize_operator_choice_text
from agent.core.render import (
    render_decision_context_json,
    render_run_dashboard,
    render_session_recap,
    render_session_replay,
    render_session_trace,
)
from agent.core.run_state import RunState
from agent.core.skills import load_skill_by_name, load_skill_memory, search_skills
from agent.core.targets import candidate_dicts, scope_for_authorized_cidr, scope_for_direct_target
from agent.integrations.skills import export_run_skill
from agent.storage.session import SessionStore


@dataclass
class LaunchSpec:
    action: str = "new"
    provider: str = ""
    model: str = ""
    base_url: str = ""
    api_path: str = ""
    auth_env: str = ""
    mode: str = "safe_mode"
    target_mode: str = "target"
    target: str = ""
    manifest: str = ""
    authorized_scope: str = ""
    selected_target: str = ""
    attack_surface_focus: str = ""
    interactive_attack_surface: bool = False
    attack_surface_choice: str = ""
    control_strategy: str = ""
    interactive_control_strategy: bool = False
    control_strategy_choice: str = ""
    l4_command: str = ""
    interactive_l4_command: bool = False
    l4_command_choice: str = ""
    impact_goal: str = ""
    interactive_impact_goal: bool = False
    impact_goal_choice: str = ""
    checkpoint: str = ""
    max_steps: str = ""
    execute: bool = False
    confirmed: bool = False
    interactive_target: bool = True
    interactive_gates: bool = True
    live: bool = True
    rich: bool = True
    skill_query: str = ""
    skill_name: str = ""
    candidate_choice: str = ""
    checkpoint_choice: str = ""
    export_skill_name: str = ""
    export_skill_include_raw: bool = False


@dataclass
class ActiveTask:
    kind: str = "idle"
    status: str = "idle"
    run_id: str = ""
    label: str = ""
    error: str = ""


@dataclass
class GateRequest:
    gate_id: str
    payload: dict[str, Any]
    approved: bool | None = None
    event: threading.Event = field(default_factory=threading.Event)


@dataclass
class TargetSelectionRequest:
    request_id: str
    candidates: list[dict[str, Any]]
    selected_host: str = ""
    event: threading.Event = field(default_factory=threading.Event)


@dataclass
class SkillSelectionRequest:
    request_id: str
    results: list[dict[str, Any]]
    selected_name: str = ""


@dataclass
class CheckpointSelectionRequest:
    request_id: str
    checkpoints: list[dict[str, Any]]
    selected_checkpoint: str = ""


@dataclass
class OperatorSelectionRequest:
    request_id: str
    kind: str
    candidates: list[dict[str, Any]]
    selected_choice: str = ""
    event: threading.Event = field(default_factory=threading.Event)


class TextualUnavailable(RuntimeError):
    pass


def textual_available() -> bool:
    try:
        import textual  # noqa: F401
    except ImportError:
        return False
    return True


def run_textual_workbench(config_path: str | Path, tools_path: str | Path, output_root: str | Path, run_id: str | None = None) -> None:
    if not textual_available():
        raise TextualUnavailable("Textual is not installed. Install it with: python -m pip install textual")

    from textual.app import App, ComposeResult
    from textual.containers import Horizontal, Vertical, VerticalScroll
    from textual.widgets import Button, Checkbox, Footer, Header, Input, ListItem, ListView, RichLog, Static, TabPane, TabbedContent

    config_path = Path(config_path)
    tools_path = Path(tools_path)
    output_root = Path(output_root)
    config = load_app_config(config_path)

    class WorkbenchApp(App):
        CSS = """
        Screen {
            layout: vertical;
        }
        #main {
            height: 1fr;
        }
        #sidebar {
            width: 42;
            border: solid $accent;
            padding: 1;
        }
        #sidebar_scroll {
            height: 1fr;
        }
        #right {
            width: 1fr;
            border: solid $accent;
            padding: 1;
        }
        #detail_log {
            height: 3fr;
            border: solid $secondary;
        }
        #live_log {
            height: 2fr;
            border: solid $success;
        }
        #task_status, #gate_status, #footer_status {
            height: auto;
            color: $text-muted;
            padding: 0 1;
        }
        .section-title {
            text-style: bold;
            margin: 1 0 0 0;
        }
        .form-label {
            color: $text-muted;
            height: auto;
            margin-top: 1;
        }
        .small-note {
            color: $text-muted;
            height: auto;
            margin-top: 1;
        }
        """

        BINDINGS = [
            ("q", "quit", "Quit"),
            ("r", "refresh", "Refresh"),
            ("j", "select_next_run", "Next Run"),
            ("k", "select_previous_run", "Previous Run"),
            ("l", "load_recommended_skill", "Load Recommended"),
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
        ]

        def __init__(self) -> None:
            super().__init__()
            self.selected_run_id = run_id or ""
            self.view_mode = "dashboard"
            self._runs: list[str] = []
            self._event_queue: "queue.Queue[tuple[str, dict[str, Any]]]" = queue.Queue()
            self._task = ActiveTask()
            self._pending_gate: GateRequest | None = None
            self._pending_target_selection: TargetSelectionRequest | None = None
            self._pending_skill_selection: SkillSelectionRequest | None = None
            self._pending_checkpoint_selection: CheckpointSelectionRequest | None = None
            self._pending_operator_selection: OperatorSelectionRequest | None = None
            self._interactive_target_selection = False
            self._active_launch_spec: LaunchSpec | None = None
            self._live_lines: list[str] = []
            self._refresh_counter = 0
            self._last_detail_signature = ""
            self._launch_defaults = LaunchSpec(
                provider=config.llm.provider,
                model=config.llm.model,
                base_url=config.llm.base_url,
                api_path=config.llm.api_path,
                auth_env=config.llm.auth_env,
                mode=config.run.mode,
                target=_first_allowed_host(config),
                manifest=str(config.lab.manifest or ""),
                authorized_scope=_first_allowed_host(config),
                attack_surface_focus=config.run.attack_surface_focus or "",
                interactive_attack_surface=config.run.interactive_attack_surface_selection,
                control_strategy=config.run.control_strategy or "",
                interactive_control_strategy=config.run.interactive_control_strategy_selection,
                l4_command=config.run.l4_command or "",
                interactive_l4_command=config.run.interactive_l4_command_selection,
                impact_goal=config.run.impact_goal or "",
                interactive_impact_goal=config.run.interactive_impact_goal_selection,
            )

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            with Horizontal(id="main"):
                with VerticalScroll(id="sidebar"):
                    with TabbedContent(initial="tab-runs"):
                        with TabPane("Runs", id="tab-runs"):
                            yield Static("Runs", classes="section-title")
                            yield ListView(id="runs")
                            with Horizontal():
                                yield Button("Refresh", id="refresh")
                                yield Button("Resume Selected", id="resume_selected")
                            with Horizontal():
                                yield Button("List Checkpoints", id="list_checkpoints")
                                yield Button("Select Checkpoint", id="select_checkpoint")
                            yield Static("Checkpoint Choice", classes="form-label")
                            yield Input(placeholder="1 or checkpoint-0001", id="checkpoint_choice")
                            yield Static("Checkpoint", classes="form-label")
                            yield Input(value=self._launch_defaults.checkpoint, id="checkpoint")
                            yield Static("", id="task_status")
                        with TabPane("Launch", id="tab-launch"):
                            yield Static("Launch", classes="section-title")
                            yield Static("Action", classes="form-label")
                            yield Input(value=self._launch_defaults.action, id="action")
                            yield Static("Provider", classes="form-label")
                            yield Input(value=self._launch_defaults.provider, id="provider")
                            yield Static("Model", classes="form-label")
                            yield Input(value=self._launch_defaults.model, id="model")
                            yield Static("Base URL", classes="form-label")
                            yield Input(value=self._launch_defaults.base_url, id="base_url")
                            yield Static("API Path", classes="form-label")
                            yield Input(value=self._launch_defaults.api_path, id="api_path")
                            yield Static("Auth Env", classes="form-label")
                            yield Input(value=self._launch_defaults.auth_env, id="auth_env")
                            yield Static("Mode", classes="form-label")
                            yield Input(value=self._launch_defaults.mode, id="mode")
                            yield Static("LLM Turn Budget", classes="form-label")
                            yield Input(value=self._launch_defaults.max_steps, id="max_steps")
                            with Horizontal():
                                yield Checkbox("Execute", value=self._launch_defaults.execute, id="execute")
                                yield Checkbox("Confirmed", value=self._launch_defaults.confirmed, id="confirmed")
                            with Horizontal():
                                yield Checkbox("Live", value=self._launch_defaults.live, id="live")
                                yield Checkbox("Rich", value=self._launch_defaults.rich, id="rich")
                            yield Button("Launch", id="launch", variant="primary")
                        with TabPane("Target", id="tab-target"):
                            yield Static("Target", classes="section-title")
                            yield Static("Target Mode", classes="form-label")
                            yield Input(value=self._launch_defaults.target_mode, id="target_mode")
                            yield Static("Target", classes="form-label")
                            yield Input(value=self._launch_defaults.target, id="target")
                            yield Static("Manifest", classes="form-label")
                            yield Input(value=self._launch_defaults.manifest, id="manifest")
                            yield Static("Authorized Scope", classes="form-label")
                            yield Input(value=self._launch_defaults.authorized_scope, id="authorized_scope")
                            yield Static("Selected Target", classes="form-label")
                            yield Input(value=self._launch_defaults.selected_target, id="selected_target")
                            yield Static("Attack Surface Focus", classes="form-label")
                            yield Input(value=self._launch_defaults.attack_surface_focus, placeholder="tcp:8080 / log4j / CVE-2021-44228", id="attack_surface_focus")
                            yield Static("Attack Surface Choice", classes="form-label")
                            yield Input(value=self._launch_defaults.attack_surface_choice, placeholder="1 / CVE / service / path id", id="attack_surface_choice")
                            yield Static("Post-Primitive Direction", classes="form-label")
                            yield Input(value=self._launch_defaults.control_strategy, placeholder="feedback_session_first / command_primitive_then_impact", id="control_strategy")
                            yield Static("Post-Primitive Direction Choice", classes="form-label")
                            yield Input(value=self._launch_defaults.control_strategy_choice, placeholder="1 / direction id", id="control_strategy_choice")
                            yield Static("L4 Command", classes="form-label")
                            yield Input(value=self._launch_defaults.l4_command, placeholder="whoami / hostname / custom target command", id="l4_command")
                            yield Static("L4 Command Choice", classes="form-label")
                            yield Input(value=self._launch_defaults.l4_command_choice, placeholder="1 / command id / exact command", id="l4_command_choice")
                            yield Static("Impact Goal", classes="form-label")
                            yield Input(value=self._launch_defaults.impact_goal, placeholder="stop_selected_service / custom: open calc.exe", id="impact_goal")
                            yield Static("Impact Goal Choice", classes="form-label")
                            yield Input(value=self._launch_defaults.impact_goal_choice, placeholder="1 / goal id / custom objective", id="impact_goal_choice")
                            yield Static("Candidate Choice", classes="form-label")
                            yield Input(placeholder="1 or 192.168.78.130", id="candidate_choice")
                            with Horizontal():
                                yield Checkbox("Interactive target", value=self._launch_defaults.interactive_target, id="interactive_target")
                                yield Checkbox("Interactive gates", value=self._launch_defaults.interactive_gates, id="interactive_gates")
                            with Horizontal():
                                yield Checkbox("Interactive attack surface", value=self._launch_defaults.interactive_attack_surface, id="interactive_attack_surface")
                                yield Checkbox("Interactive post-primitive direction", value=self._launch_defaults.interactive_control_strategy, id="interactive_control_strategy")
                            with Horizontal():
                                yield Checkbox("Interactive L4 command", value=self._launch_defaults.interactive_l4_command, id="interactive_l4_command")
                                yield Checkbox("Interactive impact goal", value=self._launch_defaults.interactive_impact_goal, id="interactive_impact_goal")
                            with Horizontal():
                                yield Button("Confirm Operator Choice", id="confirm_operator_choice")
                            with Horizontal():
                                yield Button("Choose Candidate", id="choose_candidate")
                                yield Button("Confirm Candidate", id="confirm_candidate")
                        with TabPane("Skills", id="tab-skills"):
                            yield Static("Skills", classes="section-title")
                            yield Static("Query", classes="form-label")
                            yield Input(placeholder="service / product / CVE", id="skill_query")
                            yield Static("Skill Name", classes="form-label")
                            yield Input(placeholder="example-skill", id="skill_name")
                            yield Static("Skill Choice", classes="form-label")
                            yield Input(placeholder="1 or exact name", id="skill_choice")
                            with Horizontal():
                                yield Button("Search Skills", id="search_skills")
                                yield Button("Select Skill", id="select_skill")
                            with Horizontal():
                                yield Button("Load Skill", id="load_skill")
                                yield Button("Load Recommended", id="load_recommended_skill")
                            yield Static("Export Skill Name", classes="form-label")
                            yield Input(placeholder="example-skill", id="export_skill_name")
                            yield Checkbox("Include raw run path", value=False, id="export_skill_include_raw")
                            yield Button("Export Skill", id="export_skill")
                        with TabPane("Gates", id="tab-gates"):
                            yield Static("Human Gates", classes="section-title")
                            yield Static("", id="gate_status")
                            with Horizontal():
                                yield Button("Approve Gate", id="approve_gate", variant="success")
                                yield Button("Deny Gate", id="deny_gate", variant="error")
                with Vertical(id="right"):
                    yield Static("", id="detail_title")
                    yield RichLog(id="detail_log", wrap=True, highlight=False, markup=False)
                    yield Static("", id="live_title")
                    yield RichLog(id="live_log", wrap=True, highlight=False, markup=False)
                    yield Static("", id="footer_status")
            yield Footer()

        def on_mount(self) -> None:
            self.set_interval(0.5, self._tick)
            self._refresh_runs()
            if not self.selected_run_id and self._runs:
                self.selected_run_id = self._runs[0]
            self._render_all()

        def action_refresh(self) -> None:
            self._refresh_runs()
            self._render_all()

        def action_select_next_run(self) -> None:
            self._shift_selected_run(1)

        def action_select_previous_run(self) -> None:
            self._shift_selected_run(-1)

        def action_load_recommended_skill(self) -> None:
            self._load_recommended_skill()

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

        def on_list_view_selected(self, event: ListView.Selected) -> None:
            self.selected_run_id = str(event.item.name or "")
            self._render_detail()

        def on_button_pressed(self, event: Button.Pressed) -> None:
            button_id = str(event.button.id or "")
            if button_id == "launch":
                self._start_launch_from_form()
                return
            if button_id == "resume_selected":
                self._resume_selected_run()
                return
            if button_id == "search_skills":
                self._search_skills()
                return
            if button_id == "select_skill":
                self._choose_skill()
                return
            if button_id == "load_skill":
                self._load_skill()
                return
            if button_id == "load_recommended_skill":
                self._load_recommended_skill()
                return
            if button_id == "export_skill":
                self._export_skill()
                return
            if button_id == "refresh":
                self.action_refresh()
                return
            if button_id == "list_checkpoints":
                self._list_checkpoints()
                return
            if button_id == "select_checkpoint":
                self._choose_checkpoint()
                return
            if button_id == "choose_candidate":
                self._choose_candidate()
                return
            if button_id == "confirm_candidate":
                self._confirm_candidate_selection()
                return
            if button_id == "confirm_operator_choice":
                self._confirm_operator_selection()
                return
            if button_id == "approve_gate":
                self._resolve_pending_gate(True)
                return
            if button_id == "deny_gate":
                self._resolve_pending_gate(False)

        def _tick(self) -> None:
            self._refresh_counter += 1
            self._drain_events()
            if self._task.status == "running":
                self._update_task_status()
            if self._refresh_counter % 8 == 0:
                self._refresh_runs()
            if self._refresh_counter % 4 == 0:
                self._render_detail()

        def _drain_events(self) -> None:
            while True:
                try:
                    event_type, payload = self._event_queue.get_nowait()
                except queue.Empty:
                    break
                self._handle_event(event_type, payload)

        def _handle_event(self, event_type: str, payload: dict[str, Any]) -> None:
            if event_type == "human_gate_required":
                gate_id = str(payload.get("gate_id") or "")
                if self._pending_gate and (not gate_id or self._pending_gate.gate_id == gate_id):
                    self._pending_gate.payload = dict(payload)
                else:
                    self._pending_gate = GateRequest(gate_id=gate_id or str(uuid.uuid4()), payload=dict(payload))
                self._append_live(f"[gate] {payload.get('tool_id')} requires confirmation")
                self._update_gate_status()
                return
            if event_type == "human_gate_recorded":
                self._append_live(f"[gate] {payload.get('tool_id')} confirmed={payload.get('confirmed')}")
                self._update_gate_status()
                return
            if event_type == "run_started":
                run_id = str(payload.get("run_id") or "")
                if run_id:
                    self.selected_run_id = run_id
                self._task.run_id = run_id
                self._task.kind = "new"
                self._task.status = "running"
                self._task.label = f"run {run_id or 'pending'}"
                self._append_live(f"[run] started {run_id or 'pending'}")
                self._refresh_runs()
                self._render_detail()
                return
            if event_type == "run_resumed":
                run_id = str(payload.get("run_id") or self.selected_run_id or "")
                if run_id:
                    self.selected_run_id = run_id
                self._task.run_id = run_id
                self._task.kind = "resume"
                self._task.status = "running"
                self._task.label = f"resume {run_id or 'pending'}"
                if payload.get("forked"):
                    self._append_live(
                        f"[run] forked {run_id or 'pending'} from {payload.get('source_run_id') or 'source run'}"
                    )
                else:
                    self._append_live(f"[run] resumed {run_id or 'pending'}")
                self._refresh_runs()
                self._render_detail()
                return
            if event_type == "target_candidates":
                candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
                request_id = str(payload.get("request_id") or "")
                if self._pending_target_selection and (not request_id or self._pending_target_selection.request_id == request_id):
                    self._pending_target_selection.candidates = [dict(item) for item in candidates if isinstance(item, dict)]
                else:
                    self._pending_target_selection = TargetSelectionRequest(
                        request_id=request_id or str(uuid.uuid4()),
                        candidates=[dict(item) for item in candidates if isinstance(item, dict)],
                    )
                self._append_live(f"[target] {len(self._pending_target_selection.candidates)} candidate(s) ready for selection")
                self._update_task_status()
                self._update_gate_status()
                return
            if event_type == "target_selected":
                selected = str(payload.get("target") or "")
                if selected:
                    self._set_input("selected_target", selected)
                    self._set_input("candidate_choice", selected)
                if self._pending_target_selection:
                    self._pending_target_selection.selected_host = selected
                    self._pending_target_selection.event.set()
                    self._pending_target_selection = None
                self._append_live(_format_live_event(event_type, payload))
                self._update_task_status()
                self._update_gate_status()
                if self.selected_run_id:
                    self._render_detail()
                return
            if event_type.endswith("_selection_required") and event_type in {
                "attack_surface_selection_required",
                "control_strategy_selection_required",
                "l4_command_selection_required",
                "impact_goal_selection_required",
            }:
                candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
                request_id = str(payload.get("request_id") or "")
                kind = event_type.replace("_selection_required", "")
                if (
                    self._pending_operator_selection
                    and self._pending_operator_selection.kind == kind
                    and (not request_id or self._pending_operator_selection.request_id == request_id)
                ):
                    self._pending_operator_selection.candidates = [
                        dict(item) for item in candidates if isinstance(item, dict)
                    ]
                else:
                    self._pending_operator_selection = OperatorSelectionRequest(
                        request_id=request_id or str(uuid.uuid4()),
                        kind=kind,
                        candidates=[dict(item) for item in candidates if isinstance(item, dict)],
                    )
                self._append_live(f"[operator] {kind} selection required candidates={len(self._pending_operator_selection.candidates)}")
                self._show_operator_selection(self._pending_operator_selection)
                self._update_task_status()
                self._update_gate_status()
                return
            if event_type in {"attack_surface_focus_selected", "control_strategy_selected", "l4_command_selected", "impact_goal_selected"}:
                if self._pending_operator_selection:
                    self._pending_operator_selection.event.set()
                    self._pending_operator_selection = None
                self._append_live(_format_live_event(event_type, payload))
                self._update_task_status()
                self._update_gate_status()
                if self.selected_run_id:
                    self._render_detail()
                return
            if event_type == "checkpoint_selected":
                selected = str(payload.get("checkpoint") or "")
                if selected:
                    self._set_input("checkpoint", selected)
                    self._set_input("checkpoint_choice", selected)
                if self._pending_checkpoint_selection:
                    self._pending_checkpoint_selection.selected_checkpoint = selected
                self._append_live(_format_live_event(event_type, payload))
                self._update_task_status()
                if self.selected_run_id:
                    self._render_detail()
                return
            if event_type == "run_completed":
                run_id = str(payload.get("run_id") or self.selected_run_id or "")
                if run_id:
                    self.selected_run_id = run_id
                self._task.status = "idle"
                self._task.label = f"completed {run_id or ''}".strip()
                self._append_live(f"[run] completed {run_id or 'unknown'}")
                self._refresh_runs()
                self._render_detail()
                return
            if event_type in {
                "target_candidates",
                "llm_step_started",
                "llm_step_completed",
                "tool_policy",
                "tool_execution_started",
                "tool_feedback",
                "llm_control",
                "critic_completed",
                "checkpoint_written",
                "checkpoint_selected",
                "attack_surface_selection_branch",
                "control_strategy_selection_branch",
                "l4_command_selection_branch",
                "impact_goal_selection_branch",
                "attack_surface_focus_deferred",
            }:
                self._append_live(_format_live_event(event_type, payload))
                if self._task.status == "running":
                    self._update_task_status()
                if self.selected_run_id:
                    self._render_detail()
                return
            if event_type == "task_failed":
                self._task.status = "failed"
                self._task.error = str(payload.get("error") or "unknown error")
                self._append_live(f"[task] failed: {self._task.error}")
                self._update_task_status()
                return
            self._append_live(f"[{event_type}] {json.dumps(payload, ensure_ascii=False, default=str)[:200]}")

        def _append_live(self, line: str) -> None:
            self._live_lines.append(line)
            self._live_lines = self._live_lines[-250:]
            log = self.query_one("#live_log", RichLog)
            _rich_log_write(log, line)

        def _clear_log(self, selector: str) -> Any:
            log = self.query_one(selector, RichLog)
            log.clear()
            return log

        def _render_all(self) -> None:
            self._update_task_status()
            self._update_gate_status()
            self._render_detail()
            self._render_live_history()
            self._render_footer()

        def _render_live_history(self) -> None:
            log = self._clear_log("#live_log")
            if not self._live_lines:
                _rich_log_write(log, "Live events will appear here while a task is running.")
                return
            for line in self._live_lines[-120:]:
                _rich_log_write(log, line)

        def _render_footer(self) -> None:
            footer = self.query_one("#footer_status", Static)
            footer.update(
                f"Selected run: {self.selected_run_id or '-'} | View: {self.view_mode} | "
                f"Task: {self._task.status} {self._task.label or ''}".strip()
            )

        def _update_task_status(self) -> None:
            status = self.query_one("#task_status", Static)
            target_selection_note = ""
            if self._pending_target_selection:
                target_selection_note = f" | candidates={len(self._pending_target_selection.candidates)}"
            if self._pending_operator_selection:
                target_selection_note += f" | operator={self._pending_operator_selection.kind}:{len(self._pending_operator_selection.candidates)}"
            if self._task.status == "running":
                status.update(f"Active task: {self._task.label or 'running'} | run_id={self._task.run_id or 'pending'}{target_selection_note}")
                return
            if self._task.status == "failed":
                status.update(f"Task failed: {self._task.error}{target_selection_note}")
                return
            if self._task.label:
                status.update(f"Last task: {self._task.label}{target_selection_note}")
            else:
                status.update(f"No active task.{target_selection_note}")

        def _update_gate_status(self) -> None:
            status = self.query_one("#gate_status", Static)
            bits: list[str] = []
            if self._pending_gate:
                payload = self._pending_gate.payload
                bits.append(
                    f"gate={payload.get('tool_id') or payload.get('action') or 'unknown'} "
                    f"risk={payload.get('risk_level') or 'unknown'}"
                )
            if self._pending_target_selection:
                bits.append(f"target-selection={len(self._pending_target_selection.candidates)} candidates")
            if self._pending_operator_selection:
                bits.append(
                    f"{self._pending_operator_selection.kind}-selection={len(self._pending_operator_selection.candidates)} candidates"
                )
            if not bits:
                status.update("No pending human gate.")
                return
            status.update(" | ".join(bits))

        def _render_detail(self) -> None:
            log = self._clear_log("#detail_log")
            if not self.selected_run_id:
                _rich_log_write(log, "Select a run or launch a new task.")
                self.query_one("#detail_title", Static).update("No run selected")
                return
            try:
                text = _render_mode(output_root, self.selected_run_id, self.view_mode, config_path=config_path, tools_path=tools_path)
            except Exception as exc:  # noqa: BLE001 - UI should remain readable under errors.
                text = f"Cannot render run {self.selected_run_id}: {exc}"
            self.query_one("#detail_title", Static).update(f"Run: {self.selected_run_id} | View: {self.view_mode}")
            for line in text.rstrip().splitlines():
                _rich_log_write(log, line)

        def _refresh_runs(self) -> None:
            runs = self.query_one("#runs", ListView)
            runs.clear()
            self._runs = []
            if not output_root.exists():
                return
            for path in sorted((item for item in output_root.iterdir() if item.is_dir()), reverse=True)[:100]:
                self._runs.append(path.name)
                runs.append(ListItem(Static(_run_label(path)), name=path.name))
            if self.selected_run_id not in self._runs and self._runs:
                self.selected_run_id = self._runs[0]
            self._select_run_in_list()

        def _select_run_in_list(self) -> None:
            runs = self.query_one("#runs", ListView)
            if not self.selected_run_id or self.selected_run_id not in self._runs:
                return
            index = self._runs.index(self.selected_run_id)
            try:
                runs.index = index
            except Exception:  # noqa: BLE001 - best-effort widget sync in the TUI.
                pass

        def _get_input(self, name: str, default: str = "") -> str:
            widget = self.query_one(f"#{name}", Input)
            value = str(widget.value or "").strip()
            return value or default

        def _get_checkbox(self, name: str, default: bool = False) -> bool:
            widget = self.query_one(f"#{name}", Checkbox)
            return bool(widget.value if widget.value is not None else default)

        def _read_launch_spec(self) -> LaunchSpec:
            return LaunchSpec(
                action=self._get_input("action", self._launch_defaults.action),
                provider=self._get_input("provider", self._launch_defaults.provider),
                model=self._get_input("model", self._launch_defaults.model),
                base_url=self._get_input("base_url", self._launch_defaults.base_url),
                api_path=self._get_input("api_path", self._launch_defaults.api_path),
                auth_env=self._get_input("auth_env", self._launch_defaults.auth_env),
                mode=self._get_input("mode", self._launch_defaults.mode),
                target_mode=self._get_input("target_mode", self._launch_defaults.target_mode),
                target=self._get_input("target", self._launch_defaults.target),
                manifest=self._get_input("manifest", self._launch_defaults.manifest),
                authorized_scope=self._get_input("authorized_scope", self._launch_defaults.authorized_scope),
                selected_target=self._get_input("selected_target", self._launch_defaults.selected_target),
                attack_surface_focus=self._get_input("attack_surface_focus", self._launch_defaults.attack_surface_focus),
                interactive_attack_surface=self._get_checkbox("interactive_attack_surface", self._launch_defaults.interactive_attack_surface),
                attack_surface_choice=self._get_input("attack_surface_choice", self._launch_defaults.attack_surface_choice),
                control_strategy=self._get_input("control_strategy", self._launch_defaults.control_strategy),
                interactive_control_strategy=self._get_checkbox("interactive_control_strategy", self._launch_defaults.interactive_control_strategy),
                control_strategy_choice=self._get_input("control_strategy_choice", self._launch_defaults.control_strategy_choice),
                l4_command=self._get_input("l4_command", self._launch_defaults.l4_command),
                interactive_l4_command=self._get_checkbox("interactive_l4_command", self._launch_defaults.interactive_l4_command),
                l4_command_choice=self._get_input("l4_command_choice", self._launch_defaults.l4_command_choice),
                impact_goal=self._get_input("impact_goal", self._launch_defaults.impact_goal),
                interactive_impact_goal=self._get_checkbox("interactive_impact_goal", self._launch_defaults.interactive_impact_goal),
                impact_goal_choice=self._get_input("impact_goal_choice", self._launch_defaults.impact_goal_choice),
                candidate_choice=self._get_input("candidate_choice", ""),
                checkpoint_choice=self._get_input("checkpoint_choice", ""),
                checkpoint=self._get_input("checkpoint", self._launch_defaults.checkpoint),
                max_steps=self._get_input("max_steps", self._launch_defaults.max_steps),
                execute=self._get_checkbox("execute", self._launch_defaults.execute),
                confirmed=self._get_checkbox("confirmed", self._launch_defaults.confirmed),
                interactive_target=self._get_checkbox("interactive_target", self._launch_defaults.interactive_target),
                interactive_gates=self._get_checkbox("interactive_gates", self._launch_defaults.interactive_gates),
                live=self._get_checkbox("live", self._launch_defaults.live),
                rich=self._get_checkbox("rich", self._launch_defaults.rich),
                skill_query=self._get_input("skill_query", ""),
                skill_name=self._get_input("skill_name", ""),
                export_skill_name=self._get_input("export_skill_name", ""),
                export_skill_include_raw=self._get_checkbox("export_skill_include_raw", False),
            )

        def _start_launch_from_form(self) -> None:
            if self._task.status == "running":
                self._append_live("[task] another task is already running")
                return
            spec = self._read_launch_spec()
            self._start_task(spec)

        def _shift_selected_run(self, delta: int) -> None:
            if not self._runs:
                self._append_live("[run] no runs available")
                return
            if self.selected_run_id in self._runs:
                index = self._runs.index(self.selected_run_id)
            else:
                index = 0
            index = max(0, min(len(self._runs) - 1, index + delta))
            self.selected_run_id = self._runs[index]
            self._select_run_in_list()
            self._append_live(f"[run] selected {self.selected_run_id}")
            self._render_detail()

        def _resume_selected_run(self) -> None:
            if self._task.status == "running":
                self._append_live("[task] another task is already running")
                return
            if not self.selected_run_id:
                self._append_live("[task] no run selected to resume")
                return
            spec = self._read_launch_spec()
            spec.action = "resume"
            self._start_task(spec)

        def _choose_candidate(self) -> None:
            if self._task.status == "running" and not self._pending_target_selection:
                self._append_live("[target] wait for current task to finish")
                return
            if self._pending_target_selection and self._pending_target_selection.candidates:
                self._show_candidate_selection(self._pending_target_selection.candidates)
                return
            self._append_live("[target] no live candidate set yet; launch discovery first")

        def _confirm_candidate_selection(self) -> None:
            pending = self._pending_target_selection
            if not pending or not pending.candidates:
                self._append_live("[target] no candidate list is ready yet")
                return
            choice = self._get_input("candidate_choice", self._get_input("selected_target", ""))
            try:
                selected = _resolve_target_candidate_choice(choice, pending.candidates)
            except ValueError as exc:
                self._append_live(f"[target] {exc}")
                return
            pending.selected_host = selected
            self._set_input("selected_target", selected)
            self._set_input("candidate_choice", selected)
            pending.event.set()
            self._append_live(f"[target] confirmed {selected}")
            self._update_task_status()
            self._update_gate_status()

        def _confirm_operator_selection(self) -> None:
            pending = self._pending_operator_selection
            if not pending or not pending.candidates:
                self._append_live("[operator] no operator decision is pending")
                return
            choice_field = {
                "attack_surface": "attack_surface_choice",
                "control_strategy": "control_strategy_choice",
                "l4_command": "l4_command_choice",
                "impact_goal": "impact_goal_choice",
            }.get(pending.kind, "")
            choice = self._get_input(choice_field, "") if choice_field else ""
            if not choice and len(pending.candidates) == 1:
                choice = "1"
            if not choice:
                self._append_live(f"[operator] enter a {pending.kind} choice first")
                return
            if not _operator_choice_matches(choice, pending.candidates):
                self._append_live(f"[operator] choice {choice!r} is not in the current {pending.kind} candidate list")
                return
            pending.selected_choice = choice
            pending.event.set()
            self._append_live(f"[operator] confirmed {pending.kind} choice={choice}")
            self._pending_operator_selection = None
            self._update_task_status()
            self._update_gate_status()

        def _list_checkpoints(self) -> None:
            if not self.selected_run_id:
                self._append_live("[checkpoint] select a run first")
                return
            session = self._load_selected_session()
            if session is None:
                self._append_live("[checkpoint] no session data for selected run")
                return
            checkpoints = session.list_checkpoint_summaries()
            self._pending_checkpoint_selection = CheckpointSelectionRequest(
                request_id=str(uuid.uuid4()),
                checkpoints=[dict(item) for item in checkpoints],
            )
            self._set_input("checkpoint_choice", "")
            self.view_mode = "checkpoints"
            log = self.query_one("#detail_log", RichLog)
            log.clear()
            _rich_log_write(log, "Checkpoint List")
            _rich_log_write(log, "---------------")
            if not checkpoints:
                _rich_log_write(log, "No checkpoints found for this run.")
            for item in checkpoints:
                _rich_log_write(
                    log,
                    f"- {item.get('checkpoint_id')} phase={item.get('phase')} step={item.get('step_index')} event={item.get('event')}",
                )
            _rich_log_write(log, "")
            _rich_log_write(log, "Use Checkpoint Choice + Select Checkpoint to pick one for resume.")
            self._render_footer()

        def _choose_checkpoint(self) -> None:
            pending = self._pending_checkpoint_selection
            if not pending or not pending.checkpoints:
                self._append_live("[checkpoint] no checkpoint list is ready yet")
                return
            choice = self._get_input("checkpoint_choice", self._get_input("checkpoint", ""))
            try:
                selected = _resolve_checkpoint_choice(choice, pending.checkpoints)
            except ValueError as exc:
                self._append_live(f"[checkpoint] {exc}")
                return
            pending.selected_checkpoint = selected
            self._set_input("checkpoint", selected)
            self._set_input("checkpoint_choice", selected)
            self._append_live(f"[checkpoint] selected {selected}")
            self._render_detail()

        def _show_candidate_selection(self, candidates: list[dict[str, Any]]) -> None:
            log = self.query_one("#detail_log", RichLog)
            log.clear()
            _rich_log_write(log, "Target Candidates")
            _rich_log_write(log, "=================")
            for item in candidates[:20]:
                _rich_log_write(
                    log,
                    f"- {item.get('host')} score={item.get('score')} ports={','.join(str(port) for port in item.get('open_ports', []) or []) or '-'}",
                )
                reasons = item.get("reasons") if isinstance(item.get("reasons"), list) else []
                if reasons:
                    _rich_log_write(log, f"  reasons: {'; '.join(str(reason) for reason in reasons[:4])}")
            _rich_log_write(log, "")
            _rich_log_write(log, "Use Candidate Choice + Confirm Candidate to close the discovery loop.")
            self.view_mode = "dashboard"

        def _show_operator_selection(self, request: OperatorSelectionRequest) -> None:
            log = self.query_one("#detail_log", RichLog)
            log.clear()
            heading = f"Operator Decision: {request.kind}"
            _rich_log_write(log, heading)
            _rich_log_write(log, "=" * len(heading))
            for index, item in enumerate(request.candidates[:20], start=1):
                choice_index = item.get("choice_index") or index
                label = item.get("label") or item.get("title") or item.get("service") or item.get("id") or "candidate"
                parts = [
                    f"{choice_index}. {label}",
                    f"id={item.get('id')}" if item.get("id") else "",
                    f"service={item.get('service')}" if item.get("service") else "",
                    f"cve={item.get('cve')}" if item.get("cve") else "",
                    f"target={item.get('target')}" if item.get("target") else "",
                ]
                _rich_log_write(log, " | ".join(part for part in parts if part))
                for key in ("summary", "guidance", "risk_note", "status", "next_goal"):
                    value = str(item.get(key) or "").strip()
                    if value:
                        _rich_log_write(log, f"  {key}: {value[:240]}")
            _rich_log_write(log, "")
            _rich_log_write(log, "Fill the matching Choice field in Target tab and click Confirm Operator Choice.")
            self.view_mode = "dashboard"

        def _search_skills(self) -> None:
            query = self._get_input("skill_query", "")
            state = self._load_selected_state()
            results = search_skills(query=query, skills_root=self._skills_root(), state=state, max_results=8)
            self._pending_skill_selection = SkillSelectionRequest(
                request_id=str(uuid.uuid4()),
                results=[dict(item) for item in results],
            )
            self._set_input("skill_choice", "")
            self.view_mode = "skills"
            self._clear_log("#detail_log")
            log = self.query_one("#detail_log", RichLog)
            _rich_log_write(log, "Skill Search")
            _rich_log_write(log, "------------")
            if not results:
                _rich_log_write(log, "No skills found.")
            for item in results:
                _rich_log_write(log, f"- {item.get('name')} score={item.get('score')} source={item.get('source_run_id')}")
                preview = str(item.get("summary") or "").strip()
                if preview:
                    _rich_log_write(log, f"  {preview}")
            _rich_log_write(log, "")
            _rich_log_write(log, "Use Skill Choice + Select Skill to confirm one result, then Load Skill.")
            self._render_footer()

        def _choose_skill(self) -> None:
            pending = self._pending_skill_selection
            if not pending or not pending.results:
                recommendations = self._current_skill_recommendations()
                if not recommendations:
                    self._append_live("[skill] no search results or recommendations are ready yet")
                    return
                pending = self._pending_skill_selection = SkillSelectionRequest(
                    request_id=str(uuid.uuid4()),
                    results=[dict(item) for item in recommendations],
                )
            choice = self._get_input("skill_choice", self._get_input("skill_name", ""))
            try:
                selected = _resolve_skill_choice(choice, pending.results)
            except ValueError as exc:
                self._append_live(f"[skill] {exc}")
                return
            pending.selected_name = selected
            self._set_input("skill_name", selected)
            self._set_input("skill_choice", selected)
            self._append_live(f"[skill] selected {selected}")
            self._render_detail()

        def _load_skill(self) -> None:
            pending = self._pending_skill_selection
            name = self._get_input("skill_name", "")
            if pending and pending.selected_name and not name:
                name = pending.selected_name
            if not name:
                name = _top_recommended_skill_name(self._current_skill_recommendations())
                if name:
                    self._append_live(f"[skill] using top recommended skill {name}")
            if not name:
                self._append_live("[skill] enter a skill name first or load a recommendation")
                return
            state = self._load_selected_state()
            self._show_loaded_skill(load_skill_by_name(name=name, skills_root=self._skills_root(), state=state), heading="Skill Load")

        def _load_recommended_skill(self) -> None:
            recommendations = self._current_skill_recommendations()
            name = _top_recommended_skill_name(recommendations)
            if not name:
                self._append_live("[skill] no recommendation is available for this run")
                return
            self._set_input("skill_name", name)
            self._set_input("skill_choice", name)
            self._pending_skill_selection = SkillSelectionRequest(
                request_id=str(uuid.uuid4()),
                results=[dict(item) for item in recommendations],
                selected_name=name,
            )
            state = self._load_selected_state()
            loaded = load_skill_by_name(name=name, skills_root=self._skills_root(), state=state)
            self._show_loaded_skill(loaded, heading="Recommended Skill")

        def _export_skill(self) -> None:
            if not self.selected_run_id:
                self._append_live("[skill] select a run first")
                return
            name = self._get_input("export_skill_name", "")
            if not name:
                name = self.selected_run_id
            run_dir = output_root / self.selected_run_id
            try:
                skill_dir = export_run_skill(
                    run_dir=run_dir,
                    run_id=self.selected_run_id,
                    output_dir=self._skills_root(),
                    name=name,
                    include_raw=self._get_checkbox("export_skill_include_raw", False),
                )
            except Exception as exc:  # noqa: BLE001 - UI should keep operator-readable errors.
                self._append_live(f"[skill] export failed: {exc}")
                return
            self._set_input("export_skill_name", skill_dir.name)
            self._append_live(f"[skill] exported {skill_dir.name}")
            self.view_mode = "skills"
            self._render_detail()

        def _show_loaded_skill(self, loaded: dict[str, Any], *, heading: str) -> None:
            self.view_mode = "skills"
            log = self.query_one("#detail_log", RichLog)
            log.clear()
            for line in (
                heading,
                "-" * len(heading),
                f"Name: {loaded.get('name')}",
                f"Path: {loaded.get('path')}",
                f"Mode: {loaded.get('mode')}",
                f"Source run: {loaded.get('source_run_id')}",
                f"Score: {loaded.get('score')}",
                "",
                str(loaded.get("guidance") or "").strip(),
            ):
                if line:
                    _rich_log_write(log, line)
            self._render_footer()

        def _current_skill_recommendations(self) -> list[dict[str, Any]]:
            state = self._load_selected_state()
            session = self._load_selected_session()
            session_index = session.load_session_index() if session is not None else {}
            return _current_skill_recommendations(state, session_index)

        def _load_selected_state(self) -> RunState | None:
            if not self.selected_run_id:
                return None
            run_dir = output_root / self.selected_run_id
            state_path = run_dir / "run-state.json"
            if not state_path.exists():
                return None
            return RunState.from_dict(json.loads(state_path.read_text(encoding="utf-8")))

        def _load_selected_session(self) -> SessionStore | None:
            if not self.selected_run_id:
                return None
            run_dir = output_root / self.selected_run_id
            if not run_dir.exists():
                return None
            session = SessionStore.open_existing(run_dir, self.selected_run_id)
            return session if session.has_session_data() else None

        def _skills_root(self) -> Path:
            return _skills_root(output_root)

        def _set_input(self, name: str, value: str) -> None:
            try:
                widget = self.query_one(f"#{name}", Input)
            except Exception:  # noqa: BLE001 - widget may not exist yet; skip best-effort sync.
                return
            try:
                widget.value = value
            except Exception:  # noqa: BLE001 - best-effort widget sync in the TUI.
                pass

        def _start_task(self, spec: LaunchSpec) -> None:
            self._task = ActiveTask(kind=spec.action, status="running", label=f"{spec.action} task")
            self._interactive_target_selection = spec.interactive_target
            self._active_launch_spec = spec
            self._render_footer()
            self._update_task_status()

            def worker() -> None:
                try:
                    app_config = load_app_config(config_path)
                    apply_runtime_environment(app_config)
                    llm_config = _apply_llm_overrides(app_config, spec)
                    run_config = _apply_run_overrides(app_config, spec)
                    _override_runtime_env(spec)
                    orchestrator = RunOrchestrator(
                        config_path=str(config_path),
                        tools_path=str(tools_path),
                        execute=spec.execute,
                        confirmed=spec.confirmed,
                        planner="deepseek",
                        llm_config=llm_config,
                        run_config=run_config,
                        run_id=self.selected_run_id if spec.action == "resume" else None,
                        event_sink=self._enqueue_event,
                        confirmation_callback=self._gate_confirmation_callback if spec.interactive_gates else None,
                        attack_surface_selector=(
                            self._attack_surface_selection_callback
                            if spec.interactive_attack_surface
                            else None
                        ),
                        attack_surface_focus=spec.attack_surface_focus or None,
                        control_strategy_selector=(
                            self._control_strategy_selection_callback
                            if spec.interactive_control_strategy
                            else None
                        ),
                        control_strategy=spec.control_strategy or None,
                        l4_command_selector=(
                            self._l4_command_selection_callback
                            if spec.interactive_l4_command
                            else None
                        ),
                        l4_command=spec.l4_command or None,
                        impact_goal_selector=(
                            self._impact_goal_selection_callback
                            if spec.interactive_impact_goal
                            else None
                        ),
                        impact_goal=spec.impact_goal or None,
                    )
                    if spec.live:
                        self._enqueue_event(
                            "task_started",
                            {
                                "action": spec.action,
                                "provider": llm_config.provider,
                                "model": llm_config.model,
                                "mode": run_config.mode,
                            },
                        )
                    if spec.action == "resume":
                        state = orchestrator.resume(checkpoint=spec.checkpoint or None, max_steps=_parse_max_steps(spec.max_steps))
                    else:
                        target_kwargs = _launch_target_kwargs(spec)
                        if spec.interactive_target and spec.target_mode == "authorized_scope":
                            target_kwargs["target_selector"] = self._target_selection_callback
                        state = orchestrator.run(max_steps=_parse_max_steps(spec.max_steps), **target_kwargs)
                    self._enqueue_event("run_completed", {"run_id": state.run_id, "phase": state.phase, "run_dir": str(orchestrator.store.run_dir)})
                except Exception as exc:  # noqa: BLE001 - background task should report readable failures.
                    self._enqueue_event("task_failed", {"error": str(exc), "action": spec.action})
                finally:
                    self._interactive_target_selection = False
                    self._active_launch_spec = None

            threading.Thread(target=worker, daemon=True).start()

        def _enqueue_event(self, event_type: str, payload: dict[str, Any]) -> None:
            self._event_queue.put((event_type, dict(payload)))

        def _gate_confirmation_callback(self, payload: dict[str, Any]) -> bool:
            gate_id = str(uuid.uuid4())
            request = GateRequest(gate_id=gate_id, payload={**dict(payload), "gate_id": gate_id})
            self._pending_gate = request
            self._enqueue_event("human_gate_required", request.payload)
            self.call_from_thread(self._update_gate_status)
            request.event.wait()
            return bool(request.approved)

        def _target_selection_callback(self, candidates: list[Any]) -> str:
            request = self._pending_target_selection
            if request is None or not request.candidates:
                request = TargetSelectionRequest(
                    request_id=str(uuid.uuid4()),
                    candidates=[dict(item) for item in candidate_dicts(candidates)],
                )
                self._pending_target_selection = request
                self._enqueue_event(
                    "target_candidates",
                    {
                        "request_id": request.request_id,
                        "candidates": list(request.candidates),
                        "awaiting_selection": True,
                    },
                )
            elif not request.candidates:
                request.candidates = [dict(item) for item in candidate_dicts(candidates)]
            self.call_from_thread(self._update_task_status)
            self.call_from_thread(self._update_gate_status)
            request.event.wait()
            selected = str(request.selected_host or "").strip()
            if not selected:
                raise ValueError("Target selection was not confirmed.")
            return selected

        def _attack_surface_selection_callback(self, candidates: list[dict[str, Any]]) -> str:
            return self._operator_selection_callback("attack_surface", candidates)

        def _control_strategy_selection_callback(self, candidates: list[dict[str, Any]]) -> str:
            return self._operator_selection_callback("control_strategy", candidates)

        def _l4_command_selection_callback(self, candidates: list[dict[str, Any]]) -> str:
            return self._operator_selection_callback("l4_command", candidates)

        def _impact_goal_selection_callback(self, candidates: list[dict[str, Any]]) -> str:
            return self._operator_selection_callback("impact_goal", candidates)

        def _operator_selection_callback(self, kind: str, candidates: list[dict[str, Any]]) -> str:
            spec = self._active_launch_spec
            preset = ""
            if spec is not None:
                preset = str(getattr(spec, f"{kind}_choice", "") or "").strip()
            if preset:
                return preset
            request = self._pending_operator_selection
            if request is None or request.kind != kind:
                request = OperatorSelectionRequest(
                    request_id=str(uuid.uuid4()),
                    kind=kind,
                    candidates=[dict(item) for item in candidates if isinstance(item, dict)],
                )
                self._pending_operator_selection = request
                self._enqueue_event(
                    f"{kind}_selection_required",
                    {
                        "request_id": request.request_id,
                        "candidates": list(request.candidates),
                        "awaiting_selection": True,
                    },
                )
            else:
                request.candidates = [dict(item) for item in candidates if isinstance(item, dict)]
            self.call_from_thread(self._update_task_status)
            self.call_from_thread(self._update_gate_status)
            request.event.wait()
            selected = str(request.selected_choice or "").strip()
            if not selected:
                raise ValueError(f"{kind} selection was not confirmed.")
            return selected

        def _resolve_pending_gate(self, approved: bool) -> None:
            if not self._pending_gate:
                self._append_live("[gate] no pending gate")
                return
            self._pending_gate.approved = approved
            self._pending_gate.event.set()
            gate_id = self._pending_gate.gate_id
            self._append_live(f"[gate] {gate_id} {'approved' if approved else 'denied'}")
            self._pending_gate = None
            self._update_gate_status()

    WorkbenchApp().run()


def _render_mode(output_root: Path, run_id: str, mode: str, *, config_path: Path, tools_path: Path) -> str:
    session = SessionStore.open_existing(output_root / run_id, run_id)
    state_path = output_root / run_id / "run-state.json"
    state = RunState.from_dict(json.loads(state_path.read_text(encoding="utf-8"))) if state_path.exists() else None
    session_index: dict[str, Any] | None = session.load_session_index() if session.has_session_data() else None
    summary = session.build_replay_summary(limit=20) if session.has_session_data() else {}

    if mode == "metasploit":
        return _json_or_text(session.load_metasploit_state() or {}, "No Metasploit state.")
    if mode == "recap":
        return render_session_recap(session.load_recap() if session.has_session_data() else None)
    if mode == "replay":
        if not session.has_session_data():
            return "No session data."
        return render_session_replay(summary)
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
            scope = scope_for_authorized_cidr(scope_snapshot, state.intent.authorized_scope)
        else:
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
        skills_root = output_root / "skills"
        if not skills_root.exists():
            return "No skills directory."
        skills = load_skill_memory(skills_root=skills_root, state=state, max_skills=10)
        if not skills:
            return "No skills found."
        lines = ["NetSec Agent Skills", "=" * 20]
        for skill in skills:
            lines.append(f"- {skill.get('name', 'unknown')} score={skill.get('score', 0)} source={skill.get('source_run_id', '')}")
            summary_text = str(skill.get("summary") or "").strip()
            if summary_text:
                lines.append(f"  {summary_text}")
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
        replay_summary=summary,
    )
    if not summary:
        return dashboard
    trace = render_session_trace(summary)
    return "\n".join([dashboard.rstrip(), "", "Latest Trace", "------------", trace.rstrip()]) + "\n"


def _json_or_text(payload: Any, empty_text: str) -> str:
    if payload in (None, {}, []):
        return empty_text
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _skills_root(output_root: Path) -> Path:
    sibling = output_root.parent / "skills"
    return sibling if sibling.exists() else output_root / "skills"


def _first_allowed_host(config: Any) -> str:
    return config.scope.allowed_hosts[0] if config.scope.allowed_hosts else ""


def _parse_max_steps(value: str) -> int | None:
    value = str(value or "").strip()
    if not value:
        return None
    try:
        parsed = int(value)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


def _apply_llm_overrides(app_config: Any, spec: LaunchSpec):
    payload = asdict(app_config.llm)
    mapping = {
        "provider": spec.provider,
        "model": spec.model,
        "base_url": spec.base_url,
        "api_path": spec.api_path,
        "auth_env": spec.auth_env,
    }
    for field_name, value in mapping.items():
        if value:
            payload[field_name] = value
    return type(app_config.llm)(**payload)


def _apply_run_overrides(app_config: Any, spec: LaunchSpec):
    payload = asdict(app_config.run)
    if spec.mode:
        payload["mode"] = spec.mode
    if spec.interactive_attack_surface:
        payload["interactive_attack_surface_selection"] = True
    if spec.attack_surface_focus:
        payload["attack_surface_focus"] = spec.attack_surface_focus
    if spec.interactive_control_strategy:
        payload["interactive_control_strategy_selection"] = True
    if spec.control_strategy:
        payload["control_strategy"] = spec.control_strategy
    if spec.interactive_l4_command:
        payload["interactive_l4_command_selection"] = True
    if spec.l4_command:
        payload["l4_command"] = spec.l4_command
    if spec.interactive_impact_goal:
        payload["interactive_impact_goal_selection"] = True
    if spec.impact_goal:
        payload["impact_goal"] = spec.impact_goal
    return type(app_config.run)(**payload)


def _override_runtime_env(spec: LaunchSpec) -> None:
    import os

    mapping = {
        "msf_adapter": "NETSEC_MSF_ADAPTER",
        "msf_host": "MSF_RPC_HOST",
        "msf_port": "MSF_RPC_PORT",
        "msf_user": "MSF_RPC_USER",
        "msf_pass": "MSF_RPC_PASS",
        "msf_workspace": "MSF_WORKSPACE",
    }
    for attr, env_name in mapping.items():
        value = getattr(spec, attr, "")
        if value not in ("", None):
            os.environ[env_name] = str(value)


def _launch_target_kwargs(spec: LaunchSpec) -> dict[str, Any]:
    target_mode = str(spec.target_mode or "target").strip()
    if target_mode == "manifest":
        return {
            "manifest": spec.manifest or None,
            "selected_target": spec.selected_target or None,
        }
    if target_mode == "authorized_scope":
        return {
            "authorized_scope": spec.authorized_scope or None,
            "selected_target": spec.selected_target or None,
        }
    return {
        "target": spec.target or None,
        "selected_target": spec.selected_target or spec.target or None,
    }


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


def _format_live_event(event_type: str, payload: dict[str, Any]) -> str:
    if event_type == "target_candidates":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[target] {len(candidates)} candidate(s) discovered"
    if event_type == "target_selected":
        return f"[target] selected {payload.get('target')} confirmed={payload.get('confirmed')}"
    if event_type == "attack_surface_selection_required":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[operator] attack_surface selection required candidates={len(candidates)}"
    if event_type == "attack_surface_selection_branch":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[operator] attack_surface branch checkpoint candidates={len(candidates)} phase={payload.get('phase')}"
    if event_type == "attack_surface_focus_selected":
        focus = payload.get("focus") if isinstance(payload.get("focus"), dict) else {}
        return f"[operator] attack_surface selected service={focus.get('service') or '-'} cve={focus.get('cve') or '-'}"
    if event_type == "attack_surface_focus_deferred":
        return f"[operator] focus deferred tool={payload.get('tool_id')} service={payload.get('service') or '-'}"
    if event_type == "control_strategy_selection_required":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[operator] post_primitive_direction selection required candidates={len(candidates)}"
    if event_type == "control_strategy_selection_branch":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[operator] post_primitive_direction branch checkpoint candidates={len(candidates)} phase={payload.get('phase')}"
    if event_type == "control_strategy_selected":
        strategy = payload.get("strategy") if isinstance(payload.get("strategy"), dict) else {}
        return f"[operator] post_primitive_direction selected id={strategy.get('id') or '-'} label={strategy.get('label') or '-'}"
    if event_type == "l4_command_selection_required":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[operator] l4_command selection required candidates={len(candidates)}"
    if event_type == "l4_command_selection_branch":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[operator] l4_command branch checkpoint candidates={len(candidates)} phase={payload.get('phase')}"
    if event_type == "l4_command_selected":
        command = payload.get("command") if isinstance(payload.get("command"), dict) else {}
        return f"[operator] l4_command selected command={command.get('command') or command.get('objective') or '-'}"
    if event_type == "impact_goal_selection_required":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[operator] impact_goal selection required candidates={len(candidates)}"
    if event_type == "impact_goal_selection_branch":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        return f"[operator] impact_goal branch checkpoint candidates={len(candidates)} phase={payload.get('phase')}"
    if event_type == "impact_goal_selected":
        goal = payload.get("goal") if isinstance(payload.get("goal"), dict) else {}
        return f"[operator] impact_goal selected id={goal.get('id') or '-'} label={goal.get('label') or '-'}"
    if event_type == "llm_step_started":
        budget_turn = payload.get("budget_turn_count") or payload.get("llm_turn_count")
        total_turn = payload.get("total_llm_turn_count") or payload.get("llm_turn_count")
        return (
            f"[llm] turn={budget_turn}/{payload.get('max_llm_turns')} total={total_turn} "
            f"step={payload.get('step_index')} phase={payload.get('phase')}"
        )
    if event_type == "llm_step_completed":
        return f"[llm] tool_calls={payload.get('tool_call_count', 0)} phase={payload.get('phase')}"
    if event_type == "tool_policy":
        reasons = payload.get("reasons") if isinstance(payload.get("reasons"), list) else []
        return f"[policy] {payload.get('tool_id')} {payload.get('decision')} risk={payload.get('risk_level')} {'; '.join(str(item) for item in reasons[:2])}"
    if event_type == "tool_execution_started":
        return f"[tool] start {payload.get('tool_id')} execute={payload.get('execute')}"
    if event_type == "tool_feedback":
        summary = str(payload.get("summary") or "").replace("\n", " ")[:160]
        return f"[tool] {payload.get('tool_id')} status={payload.get('status')} failure={payload.get('failure_category') or 'none'} {summary}".rstrip()
    if event_type == "llm_control":
        return f"[control] {payload.get('action')} phase={payload.get('phase')} {payload.get('reason') or ''}".rstrip()
    if event_type == "critic_completed":
        assessment = payload.get("assessment") if isinstance(payload.get("assessment"), dict) else {}
        return f"[critic] {payload.get('action')} status={assessment.get('status')} reason={assessment.get('reason') or ''}".rstrip()
    if event_type == "checkpoint_written":
        return f"[checkpoint] {payload.get('event')} step={payload.get('step_index')} phase={payload.get('phase')}"
    return f"[{event_type}] {json.dumps(payload, ensure_ascii=False, default=str)[:180]}"


def _rich_log_write(log: Any, text: str) -> None:
    if hasattr(log, "write"):
        try:
            log.write(text)
            return
        except Exception:  # noqa: BLE001 - best-effort log write; caller falls back to write_line.
            pass
    if hasattr(log, "write_line"):
        log.write_line(text)
        return
    log.write(text)


def _resolve_target_candidate_choice(choice: str, candidates: list[dict[str, Any]]) -> str:
    value = str(choice or "").strip()
    if not value:
        if len(candidates) == 1:
            return str(candidates[0].get("host") or "").strip()
        raise ValueError("enter a candidate index or host")
    if value.isdigit():
        index = int(value) - 1
        if index < 0 or index >= len(candidates):
            raise ValueError("candidate index out of range")
        host = str(candidates[index].get("host") or "").strip()
        if not host:
            raise ValueError("selected candidate has no host value")
        return host
    for item in candidates:
        host = str(item.get("host") or "").strip()
        hostname = str(item.get("hostname") or "").strip()
        if value == host or (hostname and value == hostname):
            return host
    raise ValueError(f"candidate {value!r} not found")


def _resolve_skill_choice(choice: str, results: list[dict[str, Any]]) -> str:
    value = str(choice or "").strip()
    if not value:
        if len(results) == 1:
            return str(results[0].get("name") or "").strip()
        raise ValueError("enter a skill index or name")
    if value.isdigit():
        index = int(value) - 1
        if index < 0 or index >= len(results):
            raise ValueError("skill index out of range")
        name = str(results[index].get("name") or "").strip()
        if not name:
            raise ValueError("selected skill has no name value")
        return name
    for item in results:
        name = str(item.get("name") or "").strip()
        path = str(item.get("path") or "").strip()
        if value == name or value == path:
            return name
    raise ValueError(f"skill {value!r} not found")


def _resolve_checkpoint_choice(choice: str, checkpoints: list[dict[str, Any]]) -> str:
    value = str(choice or "").strip()
    if not value:
        if len(checkpoints) == 1:
            return str(checkpoints[0].get("checkpoint_id") or "").strip()
        raise ValueError("enter a checkpoint index or id")
    if value.isdigit():
        index = int(value) - 1
        if index < 0 or index >= len(checkpoints):
            raise ValueError("checkpoint index out of range")
        checkpoint_id = str(checkpoints[index].get("checkpoint_id") or "").strip()
        if not checkpoint_id:
            raise ValueError("selected checkpoint has no checkpoint_id")
        return checkpoint_id
    for item in checkpoints:
        checkpoint_id = str(item.get("checkpoint_id") or "").strip()
        checkpoint_path = str(item.get("checkpoint_path") or "").strip()
        if value == checkpoint_id or value == checkpoint_path or value.endswith(f"/{checkpoint_id}.json"):
            return checkpoint_id
    if value == "latest.json" and checkpoints:
        return str(checkpoints[-1].get("checkpoint_id") or "").strip()
    raise ValueError(f"checkpoint {value!r} not found")


def _operator_choice_matches(choice: str, candidates: list[dict[str, Any]]) -> bool:
    value = _normalize_operator_choice_text(choice)
    if not value:
        return False
    if any(str(item.get("objective_kind") or "") == "operator_l4_command" for item in candidates):
        return True
    if value.isdigit():
        index = int(value)
        return 1 <= index <= len(candidates) or any(str(item.get("choice_index") or "") == value for item in candidates)
    lowered = value.lower()
    for item in candidates:
        haystack = " ".join(
            str(item.get(key) or "")
            for key in (
                "id",
                "focus_id",
                "strategy_id",
                "goal_id",
                "label",
                "summary",
                "guidance",
                "service",
                "title",
                "cve",
                "target",
                "status",
                "next_goal",
            )
        ).lower()
        if lowered in haystack:
            return True
    return False


def _current_skill_recommendations(state: RunState | None, session_index: dict[str, Any] | None) -> list[dict[str, Any]]:
    combined: dict[str, dict[str, Any]] = {}
    session_index = session_index or {}
    if state and state.recommended_skills:
        for item in state.recommended_skills:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            combined[name] = dict(item)
    if isinstance(session_index.get("recommended_skills"), list):
        for item in session_index.get("recommended_skills", []):
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            existing = combined.get(name)
            if existing is None or int(item.get("score") or 0) > int(existing.get("score") or 0):
                combined[name] = dict(item)
    recommendations = list(combined.values())
    recommendations.sort(
        key=lambda item: (
            int(item.get("score") or 0),
            str(item.get("source_run_id") or ""),
            str(item.get("name") or ""),
        ),
        reverse=True,
    )
    return recommendations


def _top_recommended_skill_name(recommendations: list[dict[str, Any]]) -> str:
    if not recommendations:
        return ""
    top = recommendations[0]
    name = str(top.get("name") or "").strip()
    if name:
        return name
    for item in recommendations[1:]:
        name = str(item.get("name") or "").strip()
        if name:
            return name
    return ""
