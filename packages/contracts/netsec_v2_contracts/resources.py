"""The runtime resource address space, stated once.

``resource_read`` used to describe its own address space in three different
places and three different dialects: the control-plane reader resolved
``netsec://`` routes (some inline, some through an injected loader), the Agent
tool schema said only "netsec:// URI or a relative path", and the envelope that
produced an artifact called it a bare relative path.  The comment in the tool
descriptor claimed "a wrong URI returns the list in its error" -- it did not, so
the model guessed ``netsec://context`` / ``netsec://evidence`` and spent turns on
URIs that were never routes (the same failure the comment was written about).

Everything that names the address space reads it from here:

* the Agent-side tool schema (``agent/integrations/mcp.py``) builds its ``uri``
  description from :func:`resource_uri_documentation`;
* the control-plane reader (``services/control_plane/.../resource_reader.py``) answers an
  unknown route with :func:`supported_uri_hint`, so a wrong guess teaches;
* the audit reading counts how often a read resolved, and names why not.

Routes are the platform's own vocabulary, not target knowledge: adding one here
is what makes it discoverable, and nothing here says anything about a target.
"""

from __future__ import annotations

#: ``netsec://<route>`` routes the control-plane reader answers by itself.
READER_RESOURCE_ROUTES: tuple[tuple[str, str], ...] = (
    ("current-context", "the run's current decision context (compact state)"),
    ("current-session", "the session snapshot without engagement-wide sections"),
    ("agent-context", "alias of current-context"),
    ("tool-result-envelope", "one ToolResultEnvelope by id: netsec://tool-result-envelope/<envelope_id>"),
    ("tool-result-envelopes", "alias of tool-result-envelope"),
    ("event", "one recorded event by id: netsec://event/<event_id>"),
    ("events", "alias of event"),
    ("evidence", "one recorded evidence reference: netsec://evidence/<evidence_id>"),
    ("evidence-ref", "alias of evidence"),
    ("assets", "engagement assets; netsec://assets/<asset_id> for one"),
    ("asset", "alias of assets"),
    ("context", "one runtime task's context: netsec://context/<task_id>"),
    ("artifacts", "a workspace artifact by relative path: netsec://artifacts/<path>"),
    ("artifact", "alias of artifacts"),
)

#: Routes answered by the control-plane's injected virtual-resource loader.
LOADER_RESOURCE_ROUTES: tuple[tuple[str, str], ...] = (
    ("tool-inventory", "Kali tool inventory and adapter coverage"),
    ("tool-registration-templates", "reviewed adapter registration templates"),
    ("skills", "runtime skills; netsec://skills/<name>/SKILL.md for one file"),
    ("knowledge", "knowledge catalog and cited hits"),
    ("run-index", "recent run directories and session metadata"),
    (
        "mcp",
        "external MCP resources; netsec://mcp/<server_id> lists one catalog and "
        "netsec://mcp/<server_id>/<urlencoded resource uri> reads one resource",
    ),
)

#: Local (non-URI) forms the same reader accepts, in the order it tries them.
PATH_URI_FORMS: tuple[tuple[str, str], ...] = (
    ("artifacts/runs/<run_id>/...", "workspace-relative path, exactly as the envelope reports it"),
    ("netsec://artifacts/<path>", "the same artifact addressed through the virtual route"),
    ("file:/absolute/path", "absolute path with or without the file: scheme"),
)

RESOURCE_ROUTE_NAMES: frozenset[str] = frozenset(
    name for name, _description in (*READER_RESOURCE_ROUTES, *LOADER_RESOURCE_ROUTES)
)


def resource_uri_documentation() -> str:
    """One sentence for the tool schema: what a ``uri`` may look like."""

    def _canonical(rows: tuple[tuple[str, str], ...]) -> str:
        return ", ".join(name for name, description in rows if not description.startswith("alias of"))

    reader = _canonical(READER_RESOURCE_ROUTES)
    loader = _canonical(LOADER_RESOURCE_ROUTES)
    return (
        "Accepted: netsec://<route> (virtual: "
        + reader
        + "; catalog: "
        + loader
        + "), or "
        + "; ".join(f"{form} ({why})" for form, why in PATH_URI_FORMS)
        + ". A wrong route returns this list."
    )


def supported_uri_hint() -> tuple[str, ...]:
    """One bounded line per route, for the error path of an unknown URI.

    A wrong URI has to teach the address space: guessing cost turns in r11/r21
    (``netsec://context``, ``netsec://evidence``, ``netsec://artifacts/`` with no
    path) and the answer was only "unsupported netsec resource uri".
    """

    lines = ["supported netsec:// routes (route -- what it returns):"]
    lines.extend(f"netsec://{name} -- {description}" for name, description in READER_RESOURCE_ROUTES)
    lines.extend(f"netsec://{name} -- {description}" for name, description in LOADER_RESOURCE_ROUTES)
    lines.append(
        "local artifact forms: " + ", ".join(form for form, _ in PATH_URI_FORMS)
    )
    return tuple(lines)


def classify_resource_uri(uri: str) -> str:
    """Which form a ``uri`` is written in (for the read audit, not for routing).

    The reader accepts three forms and the model has been seen using a fourth
    (``netsec://context``: a plausible route that never existed).  Counting the
    forms separately is what turns "reads failed" into "reads failed *because the
    model keeps guessing a route*", which is the actionable half.
    """

    from urllib.parse import urlparse

    text = str(uri or "").strip()
    if not text:
        return "empty"
    parsed = urlparse(text)
    if parsed.scheme == "netsec":
        if parsed.netloc in {"artifacts", "artifact"}:
            return "netsec-artifact"
        if parsed.netloc in RESOURCE_ROUTE_NAMES:
            return "netsec-route"
        return "netsec-unknown-route"
    if parsed.scheme == "file":
        return "file"
    if parsed.scheme and not (len(parsed.scheme) == 1 and ":" in text[:3]):
        return "unknown-scheme"
    if text.startswith(("/", "\\")) or (len(text) > 2 and text[1] == ":"):
        return "absolute-path"
    return "relative-path"


def resource_read_rule() -> str:
    """One sentence that stops the payload's own keys being read as addresses.

    r21's four unresolvable reads were all ``netsec://<key you can see in the
    payload>`` (``context_refs``, ``node_output_contract``, ``task/context_refs``,
    ``scope/...``): the harness hands the model keys, and says elsewhere "read by
    URI", so the model builds one.  The keys are not addresses -- the object that
    carries a deferred thing also carries its URI.
    """

    return (
        "提示里的键名（如 context_refs / node_output_contract）**不是**资源地址；"
        "可读地址只有 netsec://<route>（清单见 resource_read 的 uri 参数说明，或故意写错一次让它回给你）。"
        "要读某个延迟对象，就用它自带的那条 URI（例如 netsec://tool-result-envelope/<envelope_id>）。"
    )
