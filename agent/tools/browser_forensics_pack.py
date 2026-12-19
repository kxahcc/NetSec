from __future__ import annotations

import sqlite3
import tempfile
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_int,
    bounded_text,
    descriptor,
    safe_url,
    workspace_path,
)
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired
from agent.runtime.sqlite_snapshot import snapshot_sqlite_database


BROWSER_DB_LIMIT = 256 * 1024 * 1024
HISTORY_SCAN_LIMIT = 50000
RECENT_LIMIT = 200
DOWNLOAD_LIMIT = 500
COOKIE_HOST_SCAN_LIMIT = 20000
SEARCH_TERM_LIMIT = 200
_CHROMIUM_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _quote_identifier(value: str) -> str:
    return '"' + str(value).replace('"', '""') + '"'


def _tables(connection: sqlite3.Connection) -> set[str]:
    return {
        str(row[0])
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table','view')"
        )
    }


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {
        str(row[1])
        for row in connection.execute(f"PRAGMA table_info({_quote_identifier(table)})")
    }


def _fetch_rows(
    connection: sqlite3.Connection,
    table: str,
    requested: list[str],
    *,
    order_by: str = "",
    limit: int,
) -> list[sqlite3.Row]:
    available = _columns(connection, table)
    selected = [name for name in requested if name in available]
    if not selected:
        return []
    columns = ", ".join(_quote_identifier(name) for name in selected)
    order = (
        f" ORDER BY {_quote_identifier(order_by)} DESC"
        if order_by and order_by in available
        else ""
    )
    return connection.execute(
        f"SELECT {columns} FROM {_quote_identifier(table)}{order} LIMIT ?",
        (max(1, int(limit)),),
    ).fetchall()


def _row(row: sqlite3.Row, name: str, default: Any = None) -> Any:
    return row[name] if name in row.keys() else default


def _timestamp(value: Any, epoch: datetime) -> str:
    if value is None or isinstance(value, bool):
        return ""
    try:
        number = int(value)
        if number <= 0:
            return ""
        return (epoch + timedelta(microseconds=number)).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError):
        return ""


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").casefold()
    except ValueError:
        return ""


def _safe_history_url(raw: Any) -> str:
    return safe_url(raw, 4096)[:2048]


def _summary_from_urls(urls: list[str]) -> tuple[dict[str, int], bool]:
    counts: Counter[str] = Counter()
    for index, raw in enumerate(urls[:HISTORY_SCAN_LIMIT]):
        if index % 1024 == 0:
            raise_if_deadline_expired()
        host = _host(raw)
        if host:
            counts[host] += 1
    return (
        dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:128]),
        len(counts) > 128,
    )


def _cookie_summary(
    connection: sqlite3.Connection,
    table: str,
    host_column: str,
) -> tuple[int, dict[str, int], bool]:
    if table not in _tables(connection) or host_column not in _columns(connection, table):
        return 0, {}, False
    total = int(connection.execute(f"SELECT COUNT(*) FROM {_quote_identifier(table)}").fetchone()[0])
    rows = connection.execute(
        f"SELECT {_quote_identifier(host_column)} FROM {_quote_identifier(table)} LIMIT ?",
        (COOKIE_HOST_SCAN_LIMIT + 1,),
    ).fetchall()
    counts = Counter(
        bounded_text(row[0], 256).casefold()
        for row in rows[:COOKIE_HOST_SCAN_LIMIT]
        if bounded_text(row[0], 256)
    )
    return (
        total,
        dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:128]),
        len(rows) > COOKIE_HOST_SCAN_LIMIT or len(counts) > 128,
    )


def _chromium_history(connection: sqlite3.Connection, *, limit: int) -> dict[str, Any]:
    rows = _fetch_rows(
        connection,
        "urls",
        ["url", "title", "visit_count", "last_visit_time"],
        order_by="last_visit_time",
        limit=HISTORY_SCAN_LIMIT + 1,
    )
    scan_truncated = len(rows) > HISTORY_SCAN_LIMIT
    scan_rows = rows[:HISTORY_SCAN_LIMIT]
    urls = [str(_row(row, "url", "") or "") for row in scan_rows]
    top_hosts, host_truncated = _summary_from_urls(urls)
    tables = _tables(connection)
    return {
        "epoch": "chromium_1601_microseconds",
        "total_urls": int(connection.execute("SELECT COUNT(*) FROM urls").fetchone()[0]),
        "scanned_urls": len(urls),
        "total_visits": int(connection.execute("SELECT COUNT(*) FROM visits").fetchone()[0]),
        "recent": [
            {
                "url": _safe_history_url(_row(row, "url", "")),
                "title": bounded_text(_row(row, "title", ""), 512),
                "visit_count": int(_row(row, "visit_count", 0) or 0),
                "last_visit": _timestamp(_row(row, "last_visit_time"), _CHROMIUM_EPOCH),
            }
            for row in rows[:limit]
        ],
        "top_hosts": top_hosts,
        "truncated": bool(scan_truncated or host_truncated or "visits" not in tables),
    }


def _firefox_history(connection: sqlite3.Connection, *, limit: int) -> dict[str, Any]:
    rows = _fetch_rows(
        connection,
        "moz_places",
        ["url", "title", "visit_count", "last_visit_date"],
        order_by="last_visit_date",
        limit=HISTORY_SCAN_LIMIT + 1,
    )
    scan_truncated = len(rows) > HISTORY_SCAN_LIMIT
    scan_rows = rows[:HISTORY_SCAN_LIMIT]
    urls = [str(_row(row, "url", "") or "") for row in scan_rows]
    top_hosts, host_truncated = _summary_from_urls(urls)
    return {
        "epoch": "unix_microseconds",
        "total_urls": int(connection.execute("SELECT COUNT(*) FROM moz_places").fetchone()[0]),
        "scanned_urls": len(urls),
        "total_visits": int(connection.execute("SELECT COUNT(*) FROM moz_historyvisits").fetchone()[0])
        if "moz_historyvisits" in _tables(connection)
        else 0,
        "recent": [
            {
                "url": _safe_history_url(_row(row, "url", "")),
                "title": bounded_text(_row(row, "title", ""), 512),
                "visit_count": int(_row(row, "visit_count", 0) or 0),
                "last_visit": _timestamp(_row(row, "last_visit_date"), _UNIX_EPOCH),
            }
            for row in rows[:limit]
        ],
        "top_hosts": top_hosts,
        "truncated": bool(scan_truncated or host_truncated),
    }


def _chromium_downloads(
    connection: sqlite3.Connection,
    *,
    limit: int,
) -> tuple[list[dict[str, Any]], bool]:
    tables = _tables(connection)
    if "downloads" not in tables:
        return [], False
    rows = _fetch_rows(
        connection,
        "downloads",
        ["id", "current_path", "target_path", "start_time", "end_time", "received_bytes", "total_bytes", "state", "danger_type", "mime_type", "tab_url", "tab_referrer_url"],
        order_by="start_time",
        limit=limit + 1,
    )
    truncated = len(rows) > limit
    rows = rows[:limit]
    chains: dict[int, list[str]] = {}
    selected_ids = [int(_row(row, "id", 0) or 0) for row in rows]
    if "downloads_url_chains" in tables and {
        "id", "chain_index", "url"
    } <= _columns(connection, "downloads_url_chains"):
        if selected_ids:
            chain_limit = max(1, min(limit * 4, 2000))
            placeholders = ",".join("?" for _ in selected_ids)
            chain_rows = connection.execute(
                "SELECT id, chain_index, url FROM downloads_url_chains "
                f"WHERE id IN ({placeholders}) ORDER BY id, chain_index LIMIT ?",
                (*selected_ids, chain_limit + 1),
            ).fetchall()
            if len(chain_rows) > chain_limit:
                truncated = True
                chain_rows = chain_rows[:chain_limit]
            for row in chain_rows:
                chains.setdefault(int(row["id"]), []).append(_safe_history_url(row["url"]))
    output = [
        {
            "id": int(_row(row, "id", 0) or 0),
            "current_path": bounded_text(_row(row, "current_path", ""), 512),
            "target_path": bounded_text(_row(row, "target_path", ""), 512),
            "mime_type": bounded_text(_row(row, "mime_type", ""), 128),
            "tab_url": _safe_history_url(_row(row, "tab_url", "")),
            "tab_referrer_url": _safe_history_url(_row(row, "tab_referrer_url", "")),
            "url_chain": chains.get(int(_row(row, "id", 0) or 0), []),
            "received_bytes": int(_row(row, "received_bytes", 0) or 0),
            "total_bytes": int(_row(row, "total_bytes", 0) or 0),
            "state": int(_row(row, "state", 0) or 0),
            "danger_type": int(_row(row, "danger_type", 0) or 0),
            "start_time": _timestamp(_row(row, "start_time"), _CHROMIUM_EPOCH),
            "end_time": _timestamp(_row(row, "end_time"), _CHROMIUM_EPOCH),
        }
        for row in rows
    ]
    return output, truncated


def _firefox_downloads(
    connection: sqlite3.Connection,
    *,
    limit: int,
) -> tuple[list[dict[str, Any]], bool]:
    tables = _tables(connection)
    if "moz_downloads" in tables:
        rows = _fetch_rows(
            connection,
            "moz_downloads",
            ["id", "source", "target", "startTime", "endTime", "state", "currBytes", "maxBytes"],
            order_by="startTime",
            limit=limit + 1,
        )
        truncated = len(rows) > limit
        rows = rows[:limit]
        return [
            {
                "id": int(_row(row, "id", 0) or 0),
                "source_url": _safe_history_url(_row(row, "source", "")),
                "target_path": bounded_text(_row(row, "target", ""), 512),
                "state": int(_row(row, "state", 0) or 0),
                "received_bytes": int(_row(row, "currBytes", 0) or 0),
                "total_bytes": int(_row(row, "maxBytes", 0) or 0),
                "start_time": _timestamp(_row(row, "startTime"), _UNIX_EPOCH),
                "end_time": _timestamp(_row(row, "endTime"), _UNIX_EPOCH),
            }
            for row in rows
        ], truncated
    if "moz_annos" not in tables or "moz_places" not in tables:
        return [], False
    required_anno_columns = {"place_id", "anno_attribute", "content", "dateAdded"}
    if not required_anno_columns <= _columns(connection, "moz_annos"):
        return [], False
    if "url" not in _columns(connection, "moz_places"):
        return [], False
    rows = connection.execute(
        "SELECT p.url AS page_url, a.anno_attribute AS attribute, a.content AS content "
        "FROM moz_annos a JOIN moz_places p ON p.id = a.place_id "
        "WHERE a.anno_attribute IN ('downloads/destinationFileURI', 'downloads/metaData') "
        "ORDER BY a.dateAdded DESC LIMIT ?",
        (limit + 1,),
    ).fetchall()
    truncated = len(rows) > limit
    rows = rows[:limit]
    output: list[dict[str, Any]] = []
    for row in rows:
        attribute = str(row["attribute"] or "")
        content = bounded_text(row["content"], 2048)
        destination = ""
        if attribute == "downloads/destinationFileURI" and content.startswith("file://"):
            try:
                destination = unquote(urlsplit(content).path)
            except ValueError:
                destination = ""
        output.append(
            {
                "source_url": _safe_history_url(row["page_url"]),
                "attribute": bounded_text(attribute, 128),
                "destination_path": destination[:512],
                "metadata_present": bool(content) if attribute.endswith("/metaData") else None,
            }
        )
    return output, truncated


def _search_terms(
    connection: sqlite3.Connection,
    table: str,
    column: str,
) -> tuple[list[str], bool]:
    if table not in _tables(connection) or column not in _columns(connection, table):
        return [], False
    rows = connection.execute(
        f"SELECT {_quote_identifier(column)} FROM {_quote_identifier(table)} LIMIT ?",
        (SEARCH_TERM_LIMIT + 1,),
    ).fetchall()
    truncated = len(rows) > SEARCH_TERM_LIMIT
    projected = [
        bounded_text(row[0], 256)
        for row in rows[:SEARCH_TERM_LIMIT]
        if bounded_text(row[0], 256)
    ]
    return projected, truncated


def inspect_browser_history(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    path = workspace_path(workspace, arguments.get("path"), required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError("browser history path must be a workspace file")
    limit = bounded_int(arguments, "limit", default=50, minimum=1, maximum=RECENT_LIMIT)
    source = f"workspace:{path.relative_to(workspace.resolve()).as_posix()}"
    with tempfile.TemporaryDirectory(prefix="netsec-browser-") as temporary:
        copied, sidecars = snapshot_sqlite_database(
            path, Path(temporary), workspace, file_limit=BROWSER_DB_LIMIT
        )
        connection = sqlite3.connect(copied, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            tables = _tables(connection)
            if {"urls", "visits"} <= tables:
                browser = "chromium"
                history = _chromium_history(connection, limit=limit)
                downloads, downloads_truncated = _chromium_downloads(
                    connection,
                    limit=DOWNLOAD_LIMIT,
                )
                cookie_count, cookie_hosts, cookie_truncated = _cookie_summary(connection, "cookies", "host_key")
                login_count = int(connection.execute("SELECT COUNT(*) FROM logins").fetchone()[0]) if "logins" in tables else 0
                terms, terms_truncated = _search_terms(
                    connection,
                    "keyword_search_terms",
                    "term",
                )
            elif "moz_places" in tables:
                browser = "firefox"
                history = _firefox_history(connection, limit=limit)
                downloads, downloads_truncated = _firefox_downloads(
                    connection,
                    limit=DOWNLOAD_LIMIT,
                )
                cookie_count, cookie_hosts, cookie_truncated = _cookie_summary(connection, "moz_cookies", "host")
                login_count = 0
                terms = []
                terms_truncated = False
            else:
                raise CapabilityArgumentError(
                    "SQLite database is not a recognized Chromium or Firefox history schema"
                )
        except sqlite3.Error as exc:
            raise CapabilityArgumentError(
                "SQLite browser history database could not be inspected"
            ) from exc
        finally:
            connection.close()
    return {
        "kind": "forensics_browser_history",
        "status": "ok",
        "summary": (
            f"{browser} history database contains {history['total_urls']} URL(s), "
            f"{history['total_visits']} visit(s) and {len(downloads)} download row(s)"
        ),
        "payload": {
            "source": source,
            "browser": browser,
            "read_copy_sidecars": sidecars,
            "history": history,
            "downloads": downloads,
            "cookie_record_count": cookie_count,
            "cookie_host_counts": cookie_hosts,
            "login_record_count": login_count,
            "search_terms": terms,
            "limits": {"recent": limit, "history_scan": HISTORY_SCAN_LIMIT, "downloads": DOWNLOAD_LIMIT, "cookie_host_scan": COOKIE_HOST_SCAN_LIMIT},
            "truncated": bool(
                history["truncated"]
                or downloads_truncated
                or cookie_truncated
                or terms_truncated
            ),
        },
    }


def build_browser_forensics_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_browser_history(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="forensics-browser",
            domains=("forensics", "browser", "history", "sqlite"),
            description="Read-only Chromium and Firefox history/download forensics on consistent SQLite snapshots.",
            capabilities=(
                descriptor(
                    "forensics.browser.history.inspect",
                    ("forensics", "browser", "history", "sqlite"),
                    "Inspect Chromium or Firefox history SQLite through a consistent snapshot, reporting bounded history/download/cookie-domain/search metadata without secret values.",
                    input_schema={
                        "path": {"type": "string", "required": True},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": RECENT_LIMIT},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "forensics.browser.history.inspect": {CapabilityProviderKind.PYTHON_RUNTIME: handler},
        },
    )
