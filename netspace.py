"""Exact set arithmetic for addresses, ports and names used by the coverage (shadow/merge) analysis.

Every match dimension of a rule is described by a `FieldInfo`:

* ``tokens``     the literal values on the rule (object names, IP literals, application names);
* ``lower``      a *guaranteed* subset of what the rule matches on that dimension (sound for the
                 covering, earlier rule: it matches at least this much);
* ``exact``      the union of the values whose complete match set is known;
* ``unresolved`` values whose complete match set is unknown (FQDN, dynamic groups, EDLs,
                 unknown names). They can only be covered by the *same* literal on the earlier rule.

A later rule is covered on a dimension when every unresolved value appears literally on the earlier
rule and every exactly known value is contained in the earlier rule's guaranteed set. Unknown data
therefore never creates a shadow or merge conclusion; it can only suppress one.
"""
from __future__ import annotations

import ipaddress
from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, FrozenSet, Iterable, Optional, Tuple

ADDRESS_FIELDS = frozenset({"source", "destination"})
ZONE_FIELDS = frozenset({"fromzone", "tozone"})
# Dimensions where two fully known values can be proven disjoint (no packet can match both).
DISJOINT_FIELDS = frozenset({"source", "destination", "service"})
SERVICE_PROTOCOLS = ("tcp", "udp", "sctp")


class IntervalSet:
    """Immutable, merged set of inclusive integer intervals."""

    __slots__ = ("spans", "starts")

    def __init__(self, spans: Iterable[Tuple[int, int]] = ()):
        merged: list = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1] + 1:
                if end > merged[-1][1]:
                    merged[-1][1] = end
            else:
                merged.append([start, end])
        self.spans = tuple((s, e) for s, e in merged)
        self.starts = tuple(s for s, _ in self.spans)

    def __bool__(self) -> bool:
        return bool(self.spans)

    def __eq__(self, other) -> bool:
        return isinstance(other, IntervalSet) and self.spans == other.spans

    def __hash__(self) -> int:
        return hash(self.spans)

    def __repr__(self) -> str:
        return f"IntervalSet({list(self.spans)})"

    def union(self, other: "IntervalSet") -> "IntervalSet":
        if not other.spans:
            return self
        if not self.spans:
            return other
        return IntervalSet(self.spans + other.spans)

    def contains(self, other: "IntervalSet") -> bool:
        spans, starts = self.spans, self.starts
        if len(spans) == 1:
            low, high = spans[0]
            return all(low <= start and end <= high for start, end in other.spans)
        for start, end in other.spans:
            index = bisect_right(starts, start) - 1
            if index < 0 or spans[index][1] < end:
                return False
        return True

    def overlaps(self, other: "IntervalSet") -> bool:
        a, b, i, j = self.spans, other.spans, 0, 0
        while i < len(a) and j < len(b):
            if a[i][1] < b[j][0]:
                i += 1
            elif b[j][1] < a[i][0]:
                j += 1
            else:
                return True
        return False

    def size(self) -> int:
        return sum(e - s + 1 for s, e in self.spans)


class KeyedSpace:
    """Interval sets keyed by IP version (4/6) or protocol (tcp/udp/sctp)."""

    __slots__ = ("parts",)

    def __init__(self, parts: Optional[Dict[object, IntervalSet]] = None):
        self.parts = {k: v for k, v in (parts or {}).items() if v}

    def __bool__(self) -> bool:
        return bool(self.parts)

    def __eq__(self, other) -> bool:
        return isinstance(other, KeyedSpace) and self.parts == other.parts

    def __hash__(self) -> int:
        return hash(tuple(sorted((str(k), v) for k, v in self.parts.items())))

    def __repr__(self) -> str:
        return f"KeyedSpace({self.parts})"

    def union(self, other: "KeyedSpace") -> "KeyedSpace":
        if not other.parts:
            return self
        if not self.parts:
            return other
        parts = dict(self.parts)
        for key, value in other.parts.items():
            parts[key] = parts[key].union(value) if key in parts else value
        return KeyedSpace(parts)

    def contains(self, other: "KeyedSpace") -> bool:
        parts = self.parts
        for key, value in other.parts.items():
            mine = parts.get(key)
            if mine is None or not mine.contains(value):
                return False
        return True

    def overlaps(self, other: "KeyedSpace") -> bool:
        return any(key in self.parts and self.parts[key].overlaps(value) for key, value in other.parts.items())


class NameSpace:
    """A set of literal names (applications)."""

    __slots__ = ("names",)

    def __init__(self, names: Iterable[str] = ()):
        self.names = frozenset(names)

    def __bool__(self) -> bool:
        return bool(self.names)

    def __eq__(self, other) -> bool:
        return isinstance(other, NameSpace) and self.names == other.names

    def __hash__(self) -> int:
        return hash(self.names)

    def __repr__(self) -> str:
        return f"NameSpace({sorted(self.names)})"

    def union(self, other: "NameSpace") -> "NameSpace":
        if not other.names:
            return self
        if not self.names:
            return other
        return NameSpace(self.names | other.names)

    def contains(self, other: "NameSpace") -> bool:
        return other.names <= self.names

    def overlaps(self, other: "NameSpace") -> bool:
        return bool(self.names & other.names)


EMPTY_KEYED = KeyedSpace()
EMPTY_NAMES = NameSpace()
FULL_IPV4 = KeyedSpace({4: IntervalSet([(0, 2 ** 32 - 1)])})
FULL_IPV6 = KeyedSpace({6: IntervalSet([(0, 2 ** 128 - 1)])})


def empty_space(field: str):
    return EMPTY_NAMES if field == "application" else EMPTY_KEYED


@lru_cache(maxsize=65536)
def parse_address_literal(text: str) -> Optional[KeyedSpace]:
    """IPv4/IPv6 address, CIDR network or `a-b` range; None for names and malformed text."""
    value = (text or "").strip()
    if not value or value.lower() == "any":
        return None
    if "-" in value:
        left, _, right = value.partition("-")
        try:
            first, last = ipaddress.ip_address(left.strip()), ipaddress.ip_address(right.strip())
        except ValueError:
            return None
        if first.version != last.version or int(first) > int(last):
            return None
        return KeyedSpace({first.version: IntervalSet([(int(first), int(last))])})
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    return KeyedSpace({network.version: IntervalSet([(int(network.network_address), int(network.broadcast_address))])})


@lru_cache(maxsize=16384)
def parse_ports(spec: str) -> Optional[IntervalSet]:
    """PAN-OS port list such as `80,443,8000-8080`; None when malformed."""
    spans = []
    for part in (spec or "").split(","):
        part = part.strip()
        low, separator, high = part.partition("-")
        low, high = low.strip(), high.strip()
        if not low.isdigit() or (separator and not high.isdigit()):
            return None
        first, last = int(low), int(high) if separator else int(low)
        if not 0 <= first <= last <= 65535:
            return None
        spans.append((first, last))
    return IntervalSet(spans) if spans else None


def port_space(protocol: str, spec: str) -> Optional[KeyedSpace]:
    ports = parse_ports(spec)
    if protocol not in SERVICE_PROTOCOLS or ports is None:
        return None
    return KeyedSpace({protocol: ports})


class LiteralResolver:
    """Default resolver without an object database: IP literals only (names stay literal identities)."""

    fields = ADDRESS_FIELDS
    name = "literal"

    def resolve(self, field: str, token: str):
        if field in ADDRESS_FIELDS:
            space = parse_address_literal(token)
            return (space, True) if space is not None else (None, False)
        return None, False


LITERAL_RESOLVER = LiteralResolver()


@dataclass(frozen=True)
class FieldInfo:
    tokens: FrozenSet[str]
    is_any: bool
    lower: object = None          # guaranteed match set, or None when the dimension is not resolvable
    unresolved: FrozenSet[str] = frozenset()
    exact: object = None          # union of fully known values

    @property
    def resolvable(self) -> bool:
        return self.lower is not None


def field_info(field: str, values: FrozenSet[str], resolver=LITERAL_RESOLVER) -> FieldInfo:
    is_any = "any" in values
    if is_any or resolver is None or field not in resolver.fields:
        return FieldInfo(values, is_any)
    lower = exact = empty_space(field)
    unresolved = []
    for token in values:
        space, complete = resolver.resolve(field, token)
        if space is not None:
            lower = lower.union(space)
        if complete and space is not None:
            exact = exact.union(space)
        else:
            unresolved.append(token)
    return FieldInfo(values, False, lower, frozenset(unresolved), exact)


def field_covers(earlier: FieldInfo, later: FieldInfo) -> bool:
    """True only when every value the later rule can match on this dimension is provably matched by the earlier rule."""
    if earlier.is_any:
        return True
    if later.is_any:
        return False
    if later.tokens <= earlier.tokens:
        return True
    if earlier.lower is None or later.lower is None:
        return False
    if not later.unresolved <= earlier.tokens:
        return False
    return earlier.lower.contains(later.exact)


def fields_may_overlap(a: FieldInfo, b: FieldInfo, field: str) -> bool:
    """False only when no packet can match both values on this dimension."""
    if a.is_any or b.is_any or (a.tokens & b.tokens):
        return True
    if field in ZONE_FIELDS:
        return False
    if field in DISJOINT_FIELDS and a.lower is not None and b.lower is not None:
        if a.unresolved or b.unresolved:
            return True
        return a.exact.overlaps(b.exact)
    return True


def is_effectively_any(info: FieldInfo) -> bool:
    """An address dimension whose guaranteed match set is a whole IPv4 or IPv6 address space."""
    if info.is_any or info.lower is None or not isinstance(info.lower, KeyedSpace):
        return False
    return info.lower.contains(FULL_IPV4) or info.lower.contains(FULL_IPV6)
