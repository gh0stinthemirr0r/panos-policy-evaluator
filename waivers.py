"""Accepted-risk register: documented, time-boxed acceptance of findings and hygiene items.

A waiver never hides a finding. It records who accepted the risk, why, under which change ticket and
until when. Waived items stay in every report (marked with the waiver id), are excluded from CI
thresholds (`--fail-on`), and produce a risk-adjusted hygiene score next to the raw score. Expired
waivers stop applying automatically and are reported; revoked waivers are kept for the audit trail.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import json
import os
import tempfile
import uuid
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, List, Optional

from provenance import operator_identity

WAIVERS_FILE = "waivers.json"
SCHEMA_VERSION = 1
MAX_TERM_DAYS = 1095


def _today() -> dt.date:
    return dt.date.today()


def parse_date(text: str) -> Optional[dt.date]:
    try:
        return dt.date.fromisoformat(str(text).strip()[:10])
    except ValueError:
        return None


@dataclass
class Waiver:
    justification: str
    owner: str
    expires: str                      # YYYY-MM-DD
    approved_by: str = ""
    ticket: str = ""
    item_id: str = ""                 # exact finding / hygiene item id (most precise)
    rule: str = ""                    # rule name or glob, e.g. "TEMP-*"
    scope: str = ""                   # scope glob, e.g. "vsys1/local" or "DG-*/pre"
    code: str = ""                    # hygiene code or finding category (glob), e.g. "SEC00*" or "Broad allow"
    source: str = ""                  # restrict to results whose source contains this text (host name)
    notes: str = ""
    id: str = field(default_factory=lambda: "W-" + uuid.uuid4().hex[:8].upper())
    created: str = field(default_factory=lambda: _today().isoformat())
    created_by: str = field(default_factory=lambda: operator_identity()["operator"])
    revoked: str = ""
    revoked_by: str = ""

    def validate(self, today: Optional[dt.date] = None) -> "Waiver":
        for name in ("justification", "owner", "approved_by", "ticket", "item_id", "rule", "scope", "code", "source", "notes"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise ValueError(f"Waiver {name} must be text")
            if any(ord(c) < 32 and c not in "\t\n" for c in value):
                raise ValueError(f"Waiver {name} contains control characters")
            setattr(self, name, value.strip())
        if len(self.justification) < 10:
            raise ValueError("A waiver needs a justification of at least 10 characters")
        if not self.owner:
            raise ValueError("A waiver needs an accountable owner")
        if not (self.item_id or self.rule or self.code):
            raise ValueError("A waiver must target a finding id, a rule or a code/category")
        if self.rule in {"*", "?"} and not (self.item_id or self.code):
            raise ValueError("A waiver for every rule must also name a code or category")
        expires = parse_date(self.expires)
        if expires is None:
            raise ValueError("Waiver expiry must be a date (YYYY-MM-DD)")
        created = parse_date(self.created) or (today or _today())
        if (expires - created).days > MAX_TERM_DAYS:
            raise ValueError(f"Waivers may last at most {MAX_TERM_DAYS} days; renew them instead")
        self.expires = expires.isoformat()
        return self

    def status(self, today: Optional[dt.date] = None) -> str:
        if self.revoked:
            return "revoked"
        expires = parse_date(self.expires)
        return "expired" if expires is None or expires < (today or _today()) else "active"

    def days_left(self, today: Optional[dt.date] = None) -> Optional[int]:
        expires = parse_date(self.expires)
        return None if expires is None else (expires - (today or _today())).days

    def target_label(self) -> str:
        parts = []
        if self.item_id:
            parts.append(f"item {self.item_id}")
        if self.rule:
            parts.append(f"rule {self.rule}")
        if self.code:
            parts.append(f"code {self.code}")
        if self.scope:
            parts.append(f"scope {self.scope}")
        if self.source:
            parts.append(f"source ~ {self.source}")
        return " · ".join(parts)

    def matches(self, item, code: str, source: str = "") -> bool:
        if self.item_id and self.item_id != item.id:
            return False
        if self.rule and not fnmatch.fnmatchcase(item.rule, self.rule):
            return False
        if self.scope and not fnmatch.fnmatchcase(item.scope, self.scope):
            return False
        if self.code and not fnmatch.fnmatchcase(code.casefold(), self.code.casefold()):
            return False
        if self.source and self.source.casefold() not in (source or "").casefold():
            return False
        return True


def waiver_for(item, kind: str, today: Optional[dt.date] = None, **overrides) -> Waiver:
    """A waiver pre-filled for one finding ('finding') or hygiene item ('hygiene')."""
    code = item.code if kind == "hygiene" else item.category
    defaults = dict(justification="", owner="", expires=((today or _today()) + dt.timedelta(days=90)).isoformat(),
                    item_id=item.id, rule=item.rule, scope=item.scope, code=code)
    defaults.update(overrides)
    return Waiver(**defaults)


class WaiverRegister:
    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self.waivers: List[Waiver] = []
        self.warnings: List[str] = []

    # ----- persistence -----
    def load(self) -> "WaiverRegister":
        self.waivers, self.warnings = [], []
        if self.path is None or not self.path.is_file():
            return self
        try:
            data = json.loads(self.path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"Risk register {self.path.name} is not valid JSON: {exc}") from None
        if not isinstance(data, dict) or not isinstance(data.get("waivers"), list):
            raise ValueError("Risk register must be an object with a 'waivers' list")
        known = {f.name for f in fields(Waiver)}
        for index, item in enumerate(data["waivers"], 1):
            if not isinstance(item, dict):
                raise ValueError(f"Waiver #{index} must be an object")
            try:
                waiver = Waiver(**{k: v for k, v in item.items() if k in known}).validate()
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Waiver #{index} ({item.get('id', 'no id')}): {exc}") from None
            unknown = sorted(set(item) - known)
            if unknown:
                self.warnings.append(f"Waiver {waiver.id}: unknown fields ignored ({', '.join(unknown)})")
            self.waivers.append(waiver)
        ids = [w.id for w in self.waivers]
        if len(ids) != len(set(ids)):
            raise ValueError("Risk register contains duplicate waiver ids")
        return self

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"schema_version": SCHEMA_VERSION, "waivers": [asdict(w) for w in self.waivers]}
        fd, temporary = tempfile.mkstemp(prefix=".waivers-", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(payload, stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.remove(temporary)

    # ----- mutations -----
    def get(self, waiver_id: str) -> Waiver:
        for waiver in self.waivers:
            if waiver.id == waiver_id:
                return waiver
        raise KeyError(f"Unknown waiver: {waiver_id}")

    def add(self, waiver: Waiver) -> Waiver:
        waiver.validate()
        while any(w.id == waiver.id for w in self.waivers):
            waiver.id = "W-" + uuid.uuid4().hex[:8].upper()
        self.waivers.append(waiver)
        return waiver

    def update(self, waiver: Waiver) -> Waiver:
        waiver.validate()
        for index, existing in enumerate(self.waivers):
            if existing.id == waiver.id:
                self.waivers[index] = waiver
                return waiver
        raise KeyError(f"Unknown waiver: {waiver.id}")

    def revoke(self, waiver_id: str, by: str = "") -> Waiver:
        waiver = self.get(waiver_id)
        waiver.revoked = _today().isoformat()
        waiver.revoked_by = by or operator_identity()["operator"]
        return waiver

    # ----- application -----
    def counts(self, today: Optional[dt.date] = None) -> Dict[str, int]:
        counts = {"active": 0, "expired": 0, "revoked": 0}
        for waiver in self.waivers:
            counts[waiver.status(today)] += 1
        return counts

    def expiring(self, within_days: int = 30, today: Optional[dt.date] = None) -> List[Waiver]:
        return [w for w in self.waivers if w.status(today) == "active" and (w.days_left(today) or 0) <= within_days]

    def apply(self, result, hygiene_config=None, today: Optional[dt.date] = None) -> Dict[str, Any]:
        """Mark waived findings and hygiene items on `result`; returns (and stores) the applied summary."""
        today = today or _today()
        source = (result.metadata or {}).get("source", "")
        active = [w for w in self.waivers if w.status(today) == "active"]
        expired = [w for w in self.waivers if w.status(today) == "expired"]
        applied: Dict[str, int] = {}
        expired_hits: Dict[str, int] = {}
        report = getattr(result, "hygiene", None)
        groups = [("finding", f, f.category) for f in result.findings]
        if report is not None:
            groups += [("hygiene", i, i.code) for i in report.items]
        for _, item, code in groups:
            item.waiver = ""
            for waiver in active:
                if waiver.matches(item, code, source):
                    item.waiver = waiver.id
                    applied[waiver.id] = applied.get(waiver.id, 0) + 1
                    break
            else:
                for waiver in expired:
                    if waiver.matches(item, code, source):
                        expired_hits[waiver.id] = expired_hits.get(waiver.id, 0) + 1
                        break
        notes = [f"Waiver {wid} expired on {self.get(wid).expires}; {count} item(s) are active again."
                 for wid, count in sorted(expired_hits.items())]
        summary: Dict[str, Any] = {
            "register": str(self.path) if self.path else "",
            "evaluated_on": today.isoformat(),
            **self.counts(today),
            "applied": applied,
            "expired_matches": expired_hits,
            "waived_findings": sum(1 for f in result.findings if f.waiver),
            "waived_hygiene": sum(1 for i in report.items if i.waiver) if report is not None else 0,
            "waivers": [asdict(self.get(wid)) | {"matched": count} for wid, count in sorted(applied.items())],
            "notes": notes,
        }
        if report is not None:
            import hygiene as hygiene_module
            config, _ = hygiene_module.validate_config(hygiene_config) if hygiene_config is not None else (
                hygiene_module.default_config(), [])
            remaining = [i for i in report.items if not i.waiver]
            adjusted = hygiene_module.compute_scores(remaining, result.rules, result.shadows, report.usage_coverage, config)
            summary["adjusted_scores"] = adjusted
            summary["adjusted_grade"] = hygiene_module.grade_for(adjusted.get("overall"))
            result.metadata["hygiene_score_adjusted"] = adjusted.get("overall")
        result.metadata["waived_findings"] = summary["waived_findings"]
        result.metadata["waived_hygiene"] = summary["waived_hygiene"]
        result.warnings[:] = [w for w in result.warnings if not (w.startswith("Waiver W-") and " expired on " in w)]
        result.warnings.extend(notes)
        result.waivers = summary
        return summary


def load_register(path) -> WaiverRegister:
    return WaiverRegister(path).load()
