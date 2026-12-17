"""Portable match sets for only the object references used by this scope's rules.

Keep the guaranteed part of partially known groups separate from completeness.
No original configuration, unused objects, group definitions or dynamic filters
are required to replay a trace or to detect changes behind an unchanged name.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from netspace import IntervalSet, KeyedSpace, NameSpace, SERVICE_PROTOCOLS
from objects import StoreResolver

FIELDS = ("source", "destination", "application", "service")


def _encode(space, exact):
    values = []
    if isinstance(space, NameSpace):
        values = sorted(space.names)
    elif isinstance(space, KeyedSpace):
        for key, intervals in sorted(space.parts.items()):
            for lo, hi in intervals.spans:
                if key in (4, 6):
                    ip = ipaddress.IPv4Address if key == 4 else ipaddress.IPv6Address
                    lo, hi = str(ip(lo)), str(ip(hi))
                values.append([key, lo, hi])
    return {"exact": exact, "values": values}


def snapshot_data(result):
    if result.objects is None:
        return None
    scopes = {}
    for rule in result.rules:
        fields = scopes.setdefault(rule.scope, {})
        resolver = result.resolver(rule.scope)
        for field in FIELDS:
            tokens = fields.setdefault(field, {})
            for token in getattr(rule, field):
                if token != "any" and token not in tokens:
                    tokens[token] = _encode(*resolver.resolve(field, token))
    return {"version": 1, "scopes": scopes}


def write_snapshot(result, folder):
    data = snapshot_data(result)
    if data is not None:
        with (Path(folder) / "resolution.json").open("w", encoding="utf-8") as stream:
            json.dump(data, stream, sort_keys=True, ensure_ascii=False, indent=2)


def _require(condition):
    if not condition:
        raise ValueError("invalid match set")


def _name(value):
    _require(isinstance(value, str) and bool(value))
    return value


def _decode(field, data):
    exact, values = data["exact"], data["values"]
    _require(type(exact) is bool and isinstance(values, list) and (values or not exact))
    if not values:
        return None, False
    if field == "application":
        return NameSpace(_name(x) for x in values), exact
    parts = {}
    for interval in values:
        _require(isinstance(interval, list) and len(interval) == 3)
        key, lo, hi = interval
        if field == "service":
            _require(key in SERVICE_PROTOCOLS and type(lo) is type(hi) is int and 0 <= lo <= hi <= 65535)
        else:
            _require(type(key) is int and key in (4, 6))
            ip = ipaddress.IPv4Address if key == 4 else ipaddress.IPv6Address
            lo, hi = int(ip(_name(lo))), int(ip(_name(hi)))
            _require(lo <= hi)
        parts.setdefault(key, []).append((lo, hi))
    return KeyedSpace({k: IntervalSet(v) for k, v in parts.items()}), exact


class _Resolver(StoreResolver):
    def __init__(self, values):
        super().__init__([])
        self.values = values

    def resolve(self, field_name, token):
        return self.values.get((field_name, token), (None, False))


class Snapshot:
    def __init__(self, scopes):
        self.scopes = scopes
        self.empty = _Resolver({})

    def resolver(self, scope):
        return self.scopes.get(scope, self.empty)


def load_snapshot(data):
    if data is None:
        return None
    try:
        _require(type(data["version"]) is int and data["version"] == 1)
        scopes = {}
        for scope, fields in data["scopes"].items():
            values = {}
            for field, tokens in fields.items():
                _require(field in FIELDS)
                for token, entry in tokens.items():
                    values[field, _name(token)] = _decode(field, entry)
            scopes[_name(scope)] = _Resolver(values)
        return Snapshot(scopes)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid resolution.json: {exc}") from None


def changed_references(old, new, before, after):
    """Compare named values used in both versions of a rule, including partial resolution."""
    if old is None or new is None:
        return []
    left, right = old.resolver(before["scope"]), new.resolver(after["scope"])
    changes = []
    for field in FIELDS:
        for token in sorted(set(before.get(field, ())) & set(after.get(field, ())) - {"any"}):
            if left.resolve(field, token) != right.resolve(field, token):
                changes.append({"field": f"resolved {field} · {token}",
                                "before": left.describe(field, token), "after": right.describe(field, token),
                                "before_set": _encode(*left.resolve(field, token)),
                                "after_set": _encode(*right.resolve(field, token))})
    return changes
