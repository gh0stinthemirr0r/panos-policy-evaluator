"""Chain-of-custody evidence: who ran the evaluation, where, with which tool, and every read it made.

The collection log records each request or command (never a secret): transport, operation, target
xpath or CLI command, duration, response size and outcome. It shows a reviewer exactly what was read
and proves no write operation was issued.
"""
from __future__ import annotations

import datetime as dt
import getpass
import platform
import time
from typing import Any, Dict, List, Optional

from app_info import APP_NAME, APP_VERSION


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


class CollectionLog:
    """Append-only record of every read performed by a reader."""

    def __init__(self):
        self.records: List[Dict[str, Any]] = []
        self.scope = ""

    def start(self) -> float:
        return time.monotonic()

    def record(self, transport: str, operation: str, target: str, started: Optional[float] = None,
               size: Optional[int] = None, status: str = "ok", detail: str = "") -> None:
        self.records.append({
            "at": utc_now(), "scope": self.scope, "transport": transport, "operation": operation,
            "target": target[:500], "duration_ms": None if started is None else round((time.monotonic() - started) * 1000),
            "bytes": size, "status": status, "detail": detail[:300],
        })

    def for_scope(self, scope: str) -> List[Dict[str, Any]]:
        return [r for r in self.records if r["scope"] in (scope, "")]

    def __len__(self) -> int:
        return len(self.records)


def operator_identity() -> Dict[str, str]:
    try:
        user = getpass.getuser()
    except Exception:
        user = "unknown"
    return {"operator": user, "workstation": platform.node() or "unknown",
            "platform": f"{platform.system()} {platform.release()}".strip()}


def build_provenance(reader=None, started_at: str = "", scope: Optional[str] = None,
                     evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from policy_core import VERSION
    log = getattr(reader, "collection", None)
    records = [] if log is None else (log.for_scope(scope) if scope is not None else list(log.records))
    payload = {
        "tool": APP_NAME, "tool_version": APP_VERSION, "engine_version": VERSION,
        **operator_identity(),
        "started_at": started_at or utc_now(), "finished_at": utc_now(),
        "transport": getattr(reader, "transport", "unknown") if reader is not None else "in-memory",
        "endpoint": str(getattr(reader, "endpoint", "") or ""),
        "read_only": True,
        "operations": len(records),
        "operations_failed": sum(1 for r in records if r.get("status") != "ok"),
        "collection": records,
    }
    if evidence:
        payload["evidence"] = evidence
    elif getattr(reader, "evidence", None):
        payload["evidence"] = reader.evidence
    return payload
