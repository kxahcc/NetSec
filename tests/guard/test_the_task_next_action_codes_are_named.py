"""A task's next step is a code the console phrases, not a sentence the platform writes.

`AgentRuntimeTask.next_action` used to carry platform-authored English prose ("Schedule this
task when dependencies, scope, and resource budget are ready.").  The console rendered that
string verbatim, so a Chinese screen showed English, and the same field also carries the
*model's* own next step -- which must stay exactly as the model wrote it, because it is the
record of what the model decided.  Two kinds of value in one field is what made the console's
substring rules necessary and always incomplete (ledger C.150, domain D1).

The platform's own values are codes now.  This guard reads the literals the task producers
assign to `next_action` -- as a constructor argument, a module fallback constant, a table the
Host-run helper returns, and a task-update dict -- and fails when one is neither a code nor named
in the console vocabulary: a code with no phrase would reach the operator as the code itself.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
#: The whole package is migrated, so the package is the unit: any file that writes this field
#: must write a code.  A prose literal anywhere under here is the defect this guard exists for.
PRODUCER_PACKAGE = REPO_ROOT / "services" / "api" / "netsec_control_plane"


def _producer_files() -> tuple[Path, ...]:
    return tuple(
        sorted(
            path
            for path in PRODUCER_PACKAGE.rglob("*.py")
            if not path.name.startswith("test_")
        )
    )
#: Functions that write the field into a task update dict: ``{"next_action": <value>}``.
UPDATE_PRODUCERS = (
    (
        REPO_ROOT / "services" / "api" / "netsec_control_plane" / "app.py",
        "_cancel_host_runtime_tasks",
    ),
    (
        REPO_ROOT / "services" / "api" / "netsec_control_plane" / "app.py",
        "_cancel_superseded_stage1_tasks",
    ),
    (
        REPO_ROOT / "services" / "api" / "netsec_control_plane" / "agent_worker_daemon.py",
        "_watch_undrivable_closure_tasks",
    ),
    (
        REPO_ROOT / "services" / "api" / "netsec_control_plane" / "agent_framework_bridge.py",
        "_task_specs_for_graph_node",
    ),
)
CONSOLE_TABLES = (
    REPO_ROOT / "apps" / "web" / "src" / "product" / "task-messages.ts",
    REPO_ROOT / "apps" / "web" / "src" / "product" / "flow-messages.ts",
    # The Host node ids and the two non-node Host states share this vocabulary; the console
    # merges all three tables into the one next-action renderer.
    REPO_ROOT / "apps" / "web" / "src" / "product" / "host-node-actions.ts",
    # Session control (pause / continue / fork / cancel / retry / pool) publishes codes into the
    # same renderer too.
    REPO_ROOT / "apps" / "web" / "src" / "product" / "run-vocabulary.ts",
)
#: The one renderer every next-action surface reads, which also names the flow's stage:step codes.
SHARED_RENDERER = (
    REPO_ROOT / "apps" / "web" / "src" / "components" / "agent-conversation-labels.ts"
)
FIELD = "next_action"
#: A module constant whose name ends like this carries a fallback code the producers use.
CONSTANT_SUFFIX = "_NEXT_ACTION"
#: ...and one that ends like this is a small mode -> code table for the same field.
CONSTANT_TABLE_SUFFIX = "_NEXT_ACTIONS"
#: Producers that still compose this field's value as an English sentence.
#:
#: The guard reads the *returns* of every function whose name names the field, because a helper
#: that composes a sentence hands it straight to the record and no literal at a call site shows
#: it: the first pass of this work declared the package free of prose while four such helpers
#: still narrated, and the list took four rounds to empty.  It stays as an empty ratchet -- a new
#: narrating helper fails the guard, and an entry that stops being needed fails it too.
STILL_NARRATING: frozenset[str] = frozenset()
#: The shape a platform-authored value has: a lowercase identifier, never a sentence.  A code may
#: carry a step after a colon (`web-surface:probe`): that is one code, not a code plus a value.
CODE = re.compile(r"^[a-z][a-z0-9_-]*(?::[a-z0-9_]+)*$")
PROSE = re.compile(r"[A-Za-z][A-Za-z'-]*(?:\s+[A-Za-z][A-Za-z'-]*){3,}")


def _literal_next_actions(path: Path) -> list[str]:
    """Every *literal* value assigned to the field (dynamic expressions are skipped)."""

    tree = ast.parse(path.read_text(encoding="utf-8"))
    values: list[str] = []
    for node in ast.walk(tree):
        candidates: list[ast.AST] = []
        if isinstance(node, ast.keyword) and node.arg == FIELD:
            candidates.append(node.value)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and target.attr == FIELD:
                    candidates.append(node.value)
                elif isinstance(target, ast.Name) and (
                    target.id == FIELD or target.id.endswith("_next_action")
                ):
                    candidates.append(node.value)
                elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
                    if target.slice.value == FIELD:
                        candidates.append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == FIELD and node.value is not None:
                candidates.append(node.value)
        elif isinstance(node, ast.Dict):
            # A task-update payload carries the field as a dict entry; at file level that is the
            # same output point as a constructor argument.
            for key, value in zip(node.keys, node.values, strict=False):
                if isinstance(key, ast.Constant) and key.value == FIELD:
                    candidates.append(value)
        for candidate in candidates:
            values.extend(_value_constants(candidate))
    # Pydantic field defaults (`next_action: str = ""`) are not published values.
    return [value for value in values if value]


def _constant_next_actions(path: Path) -> list[str]:
    """Module constants the producers read for this field.

    ``DEFAULT_TASK_NEXT_ACTION`` is one fallback code; ``_BRANCH_NEXT_ACTIONS`` is a small
    mode -> code table (fork / retry / resume).  Both are output points the guard must read.
    """

    tree = ast.parse(path.read_text(encoding="utf-8"))
    values: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
        elif isinstance(node, ast.AnnAssign):
            target = node.target
        else:
            continue
        if not isinstance(target, ast.Name) or not target.id.endswith(CONSTANT_SUFFIX):
            if not isinstance(target, ast.Name) or not target.id.endswith(CONSTANT_TABLE_SUFFIX):
                continue
            if isinstance(node.value, ast.Dict):
                for value in node.value.values:
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        if value.value:
                            values.append(value.value)
            continue
        value = node.value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            values.append(value.value)
    return values


def _function_next_actions(path: Path) -> list[str]:
    """The values every function whose name names this field returns.

    A helper's sentence never appears at the call site, so the returns are the only place the
    guard can see it.  A ``code:detail`` return contributes its head; the detail is a value, not
    vocabulary.

    The helpers still on the ratchet are read by their own test instead: their sentences are
    counted there, and reading them here too would report the same debt twice.
    """

    tree = ast.parse(path.read_text(encoding="utf-8"))
    heads: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if FIELD not in node.name or node.name in STILL_NARRATING:
            continue
        heads.extend(value for value in _returned_values(node) if value != RUN_LANGUAGE)
    return heads


#: A helper that returns ``_localized(envelope, zh, en)`` chooses the run's own language by
#: construction.  Its two strings are one fact twice, and neither is a code: the marker keeps it
#: out of the published-code set while still counting as a sentence the guard can see.
RUN_LANGUAGE = "<the run's own language>"


def _returned_values(node: ast.AST) -> list[str]:
    """What a function's ``return`` statements can be: a code head, or the run's own sentence.

    ``code:detail`` contributes its head -- the detail is a value, not vocabulary.  A call to
    ``_localized`` contributes the marker instead of its arguments, because those arguments are
    the same fact in two languages rather than two published values.
    """

    values: list[str] = []
    for child in ast.walk(node):
        if not isinstance(child, ast.Return) or child.value is None:
            continue
        values.extend(_value_shapes(child.value))
    # A helper may keep its steps in a table of conditions and messages, returning ``message()``:
    # the return statement is then a call with no literal, and the values live in the lambdas.
    for child in ast.walk(node):
        if isinstance(child, ast.Lambda):
            values.extend(_value_shapes(child.body))
    return values


def _value_shapes(node: ast.AST) -> list[str]:
    """The values one return expression can produce.

    A static two-part string is one code the console keys whole (`web-surface:probe`); an
    interpolated one is `code:<value>`, so only its head is vocabulary -- which is why the
    f-string is read part by part instead of walking into its constants.
    """

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value] if node.value else []
    if isinstance(node, ast.JoinedStr):
        head = next(
            (
                part.value
                for part in node.values
                if isinstance(part, ast.Constant) and isinstance(part.value, str) and part.value
            ),
            "",
        )
        return [head.split(":")[0]] if head else []
    if isinstance(node, ast.Call):
        return [RUN_LANGUAGE] if ast.unparse(node.func).endswith("_localized") else []
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return [value for element in node.elts for value in _value_shapes(element)]
    if isinstance(node, ast.IfExp):
        return _value_shapes(node.body) + _value_shapes(node.orelse)
    if isinstance(node, ast.BoolOp):
        return [value for item in node.values for value in _value_shapes(item)]
    # Any other call is a value the guard does not model.  Reading its literals would pick up
    # the fields' own names out of the dict it is handed, so it contributes nothing.
    return []


def _narrating_helpers() -> list[str]:
    """Every producer helper whose name names the field and whose returns are sentences."""

    narrating: list[str] = []
    for path in _producer_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if FIELD not in node.name:
                continue
            if any(value == RUN_LANGUAGE or not CODE.match(value) for value in _returned_values(node)):
                narrating.append(node.name)
    return sorted(narrating)


def _update_field_codes(path: Path, function: str) -> list[str]:
    """Literals a function writes into the field: a task-update dict or a spec's keyword arg.

    The lifecycle writers build ``{"next_action": ...}`` payloads, while the framework bridge
    passes ``next_action=...`` to the task-spec constructor.  Both are the same output point.
    Only the constants that can *be* the value count: a conditional's branches do, its test
    (``"manual_review" in state.risk_mode``) does not -- that is a comparison, not a next step.
    """

    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != function:
            continue
        codes: list[str] = []
        for child in ast.walk(node):
            if isinstance(child, ast.keyword) and child.arg == FIELD:
                codes.extend(_value_constants(child.value))
            if not isinstance(child, ast.Dict):
                continue
            for key, value in zip(child.keys, child.values, strict=False):
                if not isinstance(key, ast.Constant) or key.value != FIELD:
                    continue
                codes.extend(_value_constants(value))
        return codes
    raise AssertionError(f"{path.name}::{function} moved; update this guard with it")


def _value_constants(node: ast.AST) -> list[str]:
    """The codes a value can be: branches, not conditions; an f-string contributes its head.

    An f-string value is ``code:detail`` -- the head must be a code and the tail is a fact the
    words may use.  Its literal fragments are not values on their own.  A local
    ``{mode: code}.get(mode)`` table is another branch expression: every value is publishable.
    """

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value] if node.value else []
    if isinstance(node, ast.IfExp):
        return _value_constants(node.body) + _value_constants(node.orelse)
    if isinstance(node, ast.BoolOp):
        found: list[str] = []
        for item in node.values:
            found.extend(_value_constants(item))
        return found
    if isinstance(node, ast.JoinedStr):
        head = next(
            (
                part.value
                for part in node.values
                if isinstance(part, ast.Constant) and isinstance(part.value, str) and part.value
            ),
            "",
        )
        # Something must come before the first interpolation, or there is no code to read.
        if not head.strip():
            return ["<f-string with no leading code>"]
        return [head.split(":")[0].strip() or "<f-string with no leading code>"]
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and isinstance(node.func.value, ast.Dict)
    ):
        return [
            value
            for item in node.func.value.values
            for value in _value_constants(item)
        ]
    return []


def _update_codes() -> set[str]:
    codes: set[str] = set()
    for path, function in UPDATE_PRODUCERS:
        codes |= set(_update_field_codes(path, function))
    return codes


def _assigned_codes() -> set[str]:
    codes: set[str] = set()
    for path in _producer_files():
        codes |= set(_literal_next_actions(path))
        codes |= set(_constant_next_actions(path))
        codes |= set(_function_next_actions(path))
    return codes | _update_codes()


def _prose_offenders() -> list[str]:
    offenders: list[str] = []
    for path in _producer_files():
        values = _literal_next_actions(path) + _constant_next_actions(path)
        offenders.extend(value for value in values if not CODE.match(value))
        offenders.extend(head for head in _function_next_actions(path) if not CODE.match(head))
    offenders.extend(code for code in _update_codes() if not CODE.match(code))
    return sorted(offenders)


#: A vocabulary entry: a two-space-indented `code: "phrase.key"` inside a table.
_ENTRY = re.compile(r"^  ([a-z0-9_]+): \"", re.M)


def _table_codes(path: Path) -> set[str]:
    return set(_ENTRY.findall(path.read_text(encoding="utf-8")))


def _named_codes() -> set[str]:
    codes: set[str] = set()
    for path in CONSOLE_TABLES:
        codes |= _table_codes(path)
    # The stage:step codes the console names in its own map (`web-surface:probe`), which the
    # shared vocabulary tables do not carry.
    codes |= set(
        re.findall(
            r'"([a-z][a-z0-9_-]*:[a-z0-9_]+)"\s*:',
            SHARED_RENDERER.read_text(encoding="utf-8"),
        )
    )
    return codes


def test_the_task_producers_publish_codes_not_sentences() -> None:
    offenders = _prose_offenders()
    assert offenders == [], (
        "these next_action values are sentences, not codes: " + "; ".join(offenders)
    )


def test_no_next_action_helper_composes_a_sentence() -> None:
    """A helper's sentence never shows at a call site, so the returns are read directly.

    The first pass of this work measured the field's *literal* values and reported the package
    free of prose while helpers still composed sentences for it.  The ratchet above is what is
    left; an entry that starts publishing codes fails here too, so the list can only shrink.
    """

    narrating = set(_narrating_helpers())
    unexpected = sorted(narrating - STILL_NARRATING)
    assert unexpected == [], (
        "these helpers compose a next step as an English sentence: " + ", ".join(unexpected)
    )
    cleared = sorted(STILL_NARRATING - narrating)
    assert cleared == [], (
        "these helpers publish codes now, so drop them from STILL_NARRATING: "
        + ", ".join(cleared)
    )


def test_every_published_code_is_named() -> None:
    published = _assigned_codes()
    assert len(published) >= 10, f"read only {len(published)} code(s); the guard is vacuous"
    missing = sorted(published - _named_codes())
    assert missing == [], (
        "a task's next_action can publish these codes and the console has no phrase for them: "
        + ", ".join(missing)
    )


def test_the_task_table_has_no_orphan_codes() -> None:
    """A phrase nothing publishes is a second source for a fact that no longer exists."""

    named = _table_codes(CONSOLE_TABLES[0])
    assert named, "the task vocabulary is empty; the guard is vacuous"
    orphans = sorted(named - _assigned_codes())
    assert orphans == [], (
        "product/task-messages.ts names codes no producer publishes: " + ", ".join(orphans)
    )


def test_the_guard_is_not_vacuous() -> None:
    published = _assigned_codes()
    assert "continue_current_phase" in published
    assert "continue_current_phase" in _named_codes()
    # ...and the prose detector really does flag the shape this replaced.
    assert PROSE.search("Schedule this task when dependencies, scope and budget are ready.")

#: The sentences the field still receives through ``_localized(envelope, zh, en)``.
#:
#: Those sites hand the call to ``next_action``, so the call site shows a name and the sentence
#: hides inside it -- the reason a scan for prose literals reported this field clean while a
#: quarter of its writers still narrated.  The set is closed in both directions: a new sentence
#: fails, and a sentence that stops being written must be deleted, so converting a site is
#: visible in this file.
RUN_LANGUAGE_NEXT_ACTIONS = frozenset(
    {
        "Approve a higher run budget in the conversation, or close the run with a report from current findings.",
        "Approve or reject the pending tool action in the Agent conversation.",
        "Ask the model for an explicit verdict on those refs (reading the evidence first), then decide promotion.",
        "Attach bounded probe tool evidence and attempted alternatives per refuted channel, or state the next tool/params/session/method change for unresolved channels, then retry.",
        "Bind exact callback/readback/before-after evidence, then ask Evidence Judge to re-evaluate.",
        "Bind exact output/callback/readback/template evidence, then ask Evidence Judge to re-evaluate.",
        "Continue the Host proof-loop and emit structured proof refs only after target-bound evidence is available.",
        "Continue the LLM tool loop with compact observations.",
        "Emit a verdict for every channel: confirmed (proof ref + bound evidence), refuted (refuted_refs + negative evidence), or downgrade_to_evidence_only:<channel-id>:reason=<why>; do not skip any channel.",
        "Emit one judgement per pending channel: channel_id (or channel), class, status (accepted/needs_evidence/refuted/inconclusive), evidence (target-bound ids), and one reason. When the evidence is thin, say needs_evidence and name what is missing.",
        "Emit only the attack_paths JSON contract (path_id/title/chain/validation_sequence).",
        "Emit only the validation_results JSON contract (verdict/evidence_ref_ids).",
        "Enter steering guidance in the conversation and continue; it will be included in the next Worker context.",
        "Later nodes continue from the bootstrapped candidate assets.",
        "Later nodes continue validation from the recorded candidate findings without operator intervention.",
        "Later nodes continue validation from the registered attack channels without operator intervention.",
        "Later nodes may continue validation from the recorded surface facts and candidate findings.",
        "Later nodes may supplement ownership conclusions when evidence is sufficient.",
        "Narrow the task context or explicitly raise the role's per-task token budget before retrying.",
        "Narrow the task context or raise the per-task budget before retrying.",
        "Narrow the tool scope, use shorter timeouts, or split the work into smaller tasks before continuing.",
        "Node completed as degraded; proceed to evidence judge and reporting. Unproven L4/L5 items are recorded truthfully in the report.",
        "Raise this project's budget and continue the session, or narrow the work.",
        "Reflect with L3 evidence, Knowledge/Skill context and emit explicit PoC/tool/helper strategy refs.",
        "Regenerate and emit eval_report (verdict/evidence_refs/threshold_met/repair_hint).",
        "Rename skill_draft.name with the distilled- prefix and retry.",
        "Respawn a more focused subagent or raise its TTL budget to continue.",
        "Retry the Distiller with evidence/tool/checkpoint refs and emit the Skill output contract.",
        "Retry the independent review with explicit evidence trace, redaction and generalization checks.",
        "Review the mode_change_request rationale and scope; approve to switch manual_review/open_mode and continue, or reject so the Agent uses a lower-risk alternative.",
        "Review the model output format or raise the output budget before retrying.",
        "Review the recorded tool observations and failure cause; adjust steering and continue, raise the task turn budget, or create a focused retry branch.",
        "Review the renewed tool gate or retry after restoring the durable task state.",
        "Route to Host repair reflection with the Evidence Judge downgrade/needs-evidence feedback and bind exact target-side evidence before retrying promotion.",
        "The Agent automatically continues this node with existing observations.",
        "The next claim retries with a contract-correction instruction; escalation happens when the **same failure repeats** (no progress) or the backstop of {} attempts / the total turn budget is reached.",
        "Continue in the conversation or adjust steering and retry.",
        "Process the inbox messages and continue the current objective.",
        "The task is cancelled; create a new task/branch to continue.",
        "The task failed; respawn a more focused subagent or raise its budget to continue.",
        "The next claim continues this task from the retained observations.",
        "Worker stopped; the task is retained for recovery.",
        "The next segment disables tools and only emits the node output contract.",
        "The task is woken automatically when a message arrives; the Agent will process its inbox and continue.",
        "refuted must cite a bounded probe tool evidence_ref plus attempted_alternatives; unresolved must carry repair_actions.",
    }
)


def _english_arms(node: ast.AST) -> set[str]:
    """Every sentence the English arm of ``_localized(envelope, zh, en)`` can be.

    The arm is often a chain of conditional expressions (one sentence per interrupted state), so
    it is walked rather than read: reading it as one value produced a ``{}`` that was an artifact
    of the reader, and six real sentences went unrecorded.
    """

    if not isinstance(node, ast.Call) or not ast.unparse(node.func).endswith("_localized"):
        return set()
    english = (
        node.args[2]
        if len(node.args) >= 3
        else next((item.value for item in node.keywords if item.arg == "en"), None)
    )
    return _arm_texts(english) if english is not None else set()


def _arm_texts(node: ast.AST) -> set[str]:
    if node is None:
        return set()
    if isinstance(node, ast.IfExp):
        return _arm_texts(node.body) | _arm_texts(node.orelse)
    if isinstance(node, ast.BoolOp):
        found: set[str] = set()
        for item in node.values:
            found |= _arm_texts(item)
        return found
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        found = set()
        for element in node.elts:
            found |= _arm_texts(element)
        return found
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        text = " ".join(node.value.split())
        return {text} if text else set()
    if isinstance(node, ast.JoinedStr):
        text = ""
        for part in node.values:
            text += (
                part.value
                if isinstance(part, ast.Constant) and isinstance(part.value, str)
                else "{}"
            )
        text = " ".join(text.split())
        return {text} if text else set()
    return set()


def _run_language_sentences(path: Path) -> set[str]:
    """Every sentence this file hands to the field through ``_localized``."""

    tree = ast.parse(path.read_text(encoding="utf-8"))
    arms_by_name: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        arms = _english_arms(node.value)
        if not arms:
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                arms_by_name.setdefault(target.id, set()).update(arms)

    sentences: set[str] = set()
    for node in ast.walk(tree):
        value: ast.AST | None = None
        if isinstance(node, ast.keyword) and node.arg == FIELD:
            value = node.value
        elif isinstance(node, ast.Dict):
            value = next(
                (
                    item
                    for key, item in zip(node.keys, node.values)
                    if isinstance(key, ast.Constant) and key.value == FIELD
                ),
                None,
            )
        elif isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Attribute) and target.attr == FIELD for target in node.targets
        ):
            value = node.value
        if value is None:
            continue
        arms = _english_arms(value)
        if arms:
            sentences |= arms
        elif isinstance(value, ast.Name) and value.id in arms_by_name:
            sentences |= arms_by_name[value.id]
    return sentences


#: The console's own table for those sentences, which is what says them to the operator.
SENTENCE_TABLE = REPO_ROOT / "apps" / "web" / "src" / "product" / "next-action-sentences.ts"
#: A value built entirely from interpolations has no words to phrase.
NO_WORDS = "{}"


def _console_sentence_keys() -> set[str]:
    source = SENTENCE_TABLE.read_text(encoding="utf-8")
    # Only the first export: the second one holds the sentences older runs recorded, which no
    # producer writes any more -- reading it here would make every one of them look stale.
    source = source[: source.index("LEGACY_NEXT_ACTION_SENTENCE_KEYS")]
    return {
        match.group(1).replace('\\"', '"')
        for match in re.finditer(r'^\s*"((?:\\.|[^"\\])+)"\s*:', source, re.M)
    }


def test_every_run_language_sentence_has_a_console_phrase() -> None:
    """The producers keep their sentence (the model reads the field back); the console owes the
    operator the words.  A sentence with no phrase would be shown as raw English under a Chinese
    heading, which is the thing this whole line of work is removing."""

    found = {
        " ".join(sentence.split()).lower()
        for path in _producer_files()
        for sentence in _run_language_sentences(path)
        if sentence.strip() != NO_WORDS
    }
    table = _console_sentence_keys()
    assert len(table) >= 30, f"read only {len(table)} sentence(s) from the console table"
    missing = sorted(found - table)
    assert missing == [], (
        "these sentences reach the operator with no phrase in the console's table: "
        + " | ".join(missing)
    )
    stale = sorted(table - found)
    assert stale == [], (
        "the console's table names sentences no producer writes any more: " + " | ".join(stale)
    )


def test_no_new_run_language_sentence_reaches_the_field() -> None:
    """A platform sentence in the run's own language is still a sentence the console must read.

    The console cannot tell it apart from the model's own next step, so it either guesses (the
    substring table this work is removing) or shows English under a Chinese heading.  Publishing
    a code is what lets the console say the words in the operator's language; the sentences below
    are the sites that have not been converted yet, and the list can only shrink.
    """

    found: set[str] = set()
    for path in _producer_files():
        found |= _run_language_sentences(path)
    assert len(RUN_LANGUAGE_NEXT_ACTIONS) >= 20, "the recorded set is empty; the guard is vacuous"
    unexpected = sorted(found - RUN_LANGUAGE_NEXT_ACTIONS)
    assert unexpected == [], (
        "these sentences reach a task's next step through _localized; publish a code instead: "
        + " | ".join(unexpected)
    )
    cleared = sorted(RUN_LANGUAGE_NEXT_ACTIONS - found)
    assert cleared == [], (
        "these sentences are no longer written, so drop them from RUN_LANGUAGE_NEXT_ACTIONS: "
        + " | ".join(cleared)
    )
