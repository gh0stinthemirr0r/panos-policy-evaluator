"""Deterministic, conservative policy analysis. No device write operations."""
from __future__ import annotations
import csv
import datetime as dt
import hashlib
import ipaddress
import json
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Tuple, Optional

from netspace import LITERAL_RESOLVER, field_covers, field_info, fields_may_overlap

VERSION = "4.1.0"
SCHEMA_VERSION = 3


def clean_text(value):
    return str("" if value is None else value).replace("[Disabled]", "").strip()


def parse_list(value):
    text = clean_text(value)
    return sorted(set(x.strip() for x in re.split(r"[;,]", text) if x.strip())) or ["any"]


def parse_bool(value, default=None):
    text = clean_text(value).lower()
    if not text or text in {"-", "unknown"}:
        return default
    if text in {"yes", "true", "1", "enabled"}:
        return True
    if text in {"no", "false", "0", "disabled"}:
        return False
    raise ValueError(f"Invalid boolean value: {text}")


def parse_hits(value):
    text = clean_text(value).replace(",", "")
    if not text or text.lower() in {"-", "n/a", "nan", "unknown"}:
        return None
    if not re.fullmatch(r"\d+(?:\.0+)?", text):
        raise ValueError("Hit count must be a nonnegative integer or blank")
    return int(text.split(".")[0])

@dataclass
class RuleLike:
    name: str
    position: int
    action: str
    fromzone: List[str]
    tozone: List[str]
    source: List[str]
    destination: List[str]
    application: List[str]
    service: List[str]
    source_user: List[str]
    url_category: List[str]
    schedule: Optional[str]
    log_setting: Optional[str]
    log_start: Optional[bool]
    log_end: Optional[bool]
    profile_setting: Any
    disabled: bool
    negate_source: bool
    negate_destination: bool
    location: Optional[str]  # pre/post for Panorama, or None
    hits_total: Optional[int] = None
    last_hit: Optional[str] = None
    counter_since: Optional[str] = None
    first_hit: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    rule_type: str = "universal"
    source_device: List[str] = field(default_factory=lambda: ["any"])
    destination_device: List[str] = field(default_factory=lambda: ["any"])
    scope: str = "import"
    description: str = ""
    uuid: str = ""
    incomplete_fields: List[str] = field(default_factory=list)
    extra_qualifiers: Dict[str, Any] = field(default_factory=dict)
    created: str = ""
    modified: str = ""

    def to_row(self) -> Dict[str, Any]:
        return {
            "Position": self.position,
            "Name": self.name,
            "Tags": "; ".join(sorted(self.tags)),
            "Type": getattr(self, 'rule_type', 'universal'),
            "Source Zone": ", ".join(self.fromzone),
            "Source Address": ", ".join(self.source),
            "Source User": ", ".join(self.source_user),
            "Source Device": "; ".join(self.source_device),
            "Destination Zone": ", ".join(self.tozone),
            "Destination Address": ", ".join(self.destination),
            "Destination Device": "; ".join(self.destination_device),
            "Application": ", ".join(self.application),
            "Service": ", ".join(self.service),
            "Action": self.action,
            "Profile": str(self.profile_setting or ""),
            "Options": self.log_setting or "",
            "Rule Usage Hit Count": self.hits_total,
            "Rule Usage Last Hit": self.last_hit or "",
            "Rule Usage First Hit": self.first_hit or "",
            "Rule Usage Apps Seen": getattr(self, 'apps_seen', ''),
            "Days With No New Apps": getattr(self, 'days_no_new_apps', ''),
            "Modified": self.modified,
            "Created": self.created,
            # Additional fields for compatibility
            "FromZones": ", ".join(self.fromzone),
            "ToZones": ", ".join(self.tozone),
            "Source": ", ".join(self.source),
            "Destination": ", ".join(self.destination),
            "Applications": ", ".join(self.application),
            "Services": ", ".join(self.service),
            "Users": ", ".join(self.source_user),
            "URLCategories": ", ".join(self.url_category),
            "Schedule": self.schedule or "",
            "Profiles": str(self.profile_setting or ""),
            "LogSetting": self.log_setting or "",
            "LogStart": self.log_start,
            "LogEnd": self.log_end,
            "Disabled": self.disabled,
            "NegateSrc": self.negate_source,
            "NegateDst": self.negate_destination,
            "NegateSource": self.negate_source,
            "NegateDestination": self.negate_destination,
            "PrePost": self.location or "",
            "Hits": self.hits_total,
            "LastHit": self.last_hit or "",
            "CounterSince": self.counter_since or "",
            "Scope": self.scope,
            "Location": self.location or "",
            "Description": self.description,
            "UUID": self.uuid,
            "Incomplete Fields": "; ".join(self.incomplete_fields),
            "Extra Qualifiers": json.dumps(self.extra_qualifiers, sort_keys=True),
        }

    def non_broadening_fingerprint(self) -> Tuple[str, Dict[str, Any]]:
        key = {
            "action": self.action,
            "from": tuple(sorted(self.fromzone)),
            "to": tuple(sorted(self.tozone)),
            "users": tuple(sorted(self.source_user)),
            "urlcat": tuple(sorted(self.url_category)),
            "schedule": self.schedule,
            "profiles": json.dumps(self.profile_setting, sort_keys=True),
            "log_setting": self.log_setting,
            "log_start": bool(self.log_start),
            "log_end": bool(self.log_end),
            "disabled": bool(self.disabled),
            "neg_src": bool(self.negate_source),
            "neg_dst": bool(self.negate_destination),
            "prepost": self.location or "",
        }
        fp = hashlib.sha1(repr(key).encode()).hexdigest()
        return fp, key


@dataclass
class Proposal:
    proposed_name: str
    source_rules: List[str]
    positions: List[int]
    apps_union: List[str]
    services_union: List[str]
    sources_union: List[str]
    destinations_union: List[str]
    order_sensitive: bool
    order_reason: str
    confidence: str
    recommendation: str
    notes: str = ""
    scope: str = ""

    def to_row(self) -> Dict[str, Any]:
        return {
            "ProposedName": self.proposed_name,
            "SourceRules": ", ".join(self.source_rules),
            "Positions": ", ".join(map(str, sorted(self.positions))),
            "ApplicationsUnion": ", ".join(self.apps_union),
            "ServicesUnion": ", ".join(self.services_union),
            "SourcesUnion": ", ".join(self.sources_union),
            "DestinationsUnion": ", ".join(self.destinations_union),
            "OrderSensitive": self.order_sensitive,
            "OrderReason": self.order_reason,
            "Confidence": self.confidence,
            "Recommendation": self.recommendation,
            "Notes": self.notes,
        }


@dataclass
class ShadowFinding:
    shadowed_rule: str
    shadowed_position: int
    shadowing_rule: str
    shadowing_position: int
    reason: str
    recommendation: str
    scope: str = ""

    def to_row(self) -> Dict[str, Any]:
        return {
            "ShadowedRule": self.shadowed_rule,
            "Scope": self.scope,
            "ShadowedPos": self.shadowed_position,
            "ShadowingRule": self.shadowing_rule,
            "ShadowingPos": self.shadowing_position,
            "Reason": self.reason,
            "Recommendation": self.recommendation,
        }


class CSVReader:
    """Validate an entire export before analysis; never silently skip a rule."""
    REQUIRED = {"Name", "Action", "Source Zone", "Destination Zone", "Source Address",
                "Destination Address", "Application", "Service"}
    OPTIONAL_MATCH = {"URLCategories", "Schedule", "NegateSource", "NegateDestination",
                      "Source User", "Source Device", "Destination Device", "Type"}

    transport = "csv"

    def __init__(self, csv_file_path):
        self.csv_file_path = csv_file_path
        self.warnings = []
        self.rules = []
        self.evidence = None
        self.endpoint = str(csv_file_path)
        from provenance import CollectionLog
        self.collection = CollectionLog()

    def _record_evidence(self):
        path = Path(self.csv_file_path)
        data = path.read_bytes()
        self.evidence = {"file": path.name, "path": str(path.resolve()), "bytes": len(data),
                         "sha256": hashlib.sha256(data).hexdigest()}
        self.collection.record("csv", "read CSV export", path.name, size=len(data), detail=f"sha256={self.evidence['sha256']}")

    def fetch_rules(self):
        self.warnings = []
        try:
            self._record_evidence()
        except OSError:
            pass
        rules, errors, identities, positions = [], [], set(), set()
        with open(self.csv_file_path, encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            headers = [h.strip() for h in (reader.fieldnames or [])]
            if len(headers) != len(set(headers)):
                raise ValueError("CSV has duplicate column names")
            missing = self.REQUIRED - set(headers)
            if missing:
                raise ValueError("Missing required CSV columns: " + ", ".join(sorted(missing)))
            reader.fieldnames = headers
            unknown = sorted(self.OPTIONAL_MATCH - set(headers))
            if unknown:
                self.warnings.append("CSV omits match qualifiers: " + ", ".join(unknown) +
                                     ". Shadow/merge conclusions are suppressed for incomplete rules.")
            for line, row in enumerate(reader, 2):
                if not any(row.values()):
                    continue
                try:
                    if None in row or any(v is None for v in row.values()):
                        raise ValueError("Row has a different number of fields than the header")
                    get = lambda key, default="": clean_text(row.get(key, default))
                    name = get("Name")
                    if not name:
                        raise ValueError("Rule name is empty")
                    empty = sorted(key for key in self.REQUIRED if not get(key))
                    if empty:
                        raise ValueError("Required fields are blank: " + ", ".join(empty))
                    action = get("Action").lower()
                    if action not in {"allow", "deny", "drop", "reset-client", "reset-server", "reset-both"}:
                        raise ValueError(f"Unsupported action: {action}")
                    scope, location = get("Scope", "import"), get("Location")
                    identity = (scope, location, name)
                    position = int(get("Position") or get("") or str(len(rules) + 1))
                    if position < 1 or (scope, location, position) in positions:
                        raise ValueError("Rule positions must be positive and unique within a scope")
                    if identity in identities:
                        raise ValueError("Duplicate rule name within the same scope")
                    rule = RuleLike(
                        name=name, position=position, action=action,
                        fromzone=parse_list(get("Source Zone")), tozone=parse_list(get("Destination Zone")),
                        source=parse_list(get("Source Address")), destination=parse_list(get("Destination Address")),
                        application=parse_list(get("Application")), service=parse_list(get("Service")),
                        source_user=parse_list(get("Source User", "any")),
                        url_category=parse_list(get("URLCategories")), schedule=get("Schedule") or None,
                        log_setting=get("LogSetting") or None,
                        log_start=parse_bool(get("LogStart")), log_end=parse_bool(get("LogEnd")),
                        profile_setting=get("Profile") or None,
                        disabled=parse_bool(get("Disabled"), False) or "[Disabled]" in row["Name"],
                        negate_source=parse_bool(get("NegateSource"), False),
                        negate_destination=parse_bool(get("NegateDestination"), False),
                        location=location or None, hits_total=parse_hits(get("Rule Usage Hit Count")),
                        last_hit=get("Rule Usage Last Hit") or None, counter_since=get("CounterSince") or None,
                        first_hit=get("Rule Usage First Hit") or None,
                        tags=[t for t in parse_list(get("Tags")) if t.lower() != "none"] if get("Tags") else [],
                        created=get("Created"), modified=get("Modified"),
                        source_device=parse_list(get("Source Device")),
                        destination_device=parse_list(get("Destination Device")),
                        rule_type=get("Type", "universal").lower(), scope=scope,
                        description=get("Description"), uuid=get("UUID"),
                        incomplete_fields=sorted(set(unknown + [x.strip() for x in get("Incomplete Fields").split(";") if x.strip()])),
                        extra_qualifiers=json.loads(get("Extra Qualifiers") or "{}"),
                    )
                    if not isinstance(rule.extra_qualifiers, dict):
                        raise ValueError("Extra Qualifiers must be a JSON object")
                    options = get("Options").lower()
                    if rule.log_end is None and "session end" in options:
                        rule.log_end = True
                    if rule.log_start is None and "session start" in options:
                        rule.log_start = True
                    # Negated display values must never become ordinary address tokens.
                    if "[Negate]" in row["Source Address"] or "[Negate]" in row["Destination Address"]:
                        rule.incomplete_fields.append("Negated display addresses")
                    rules.append(rule)
                    identities.add(identity)
                    positions.add((scope, location, position))
                except (ValueError, TypeError) as exc:
                    errors.append(f"Row {line}: {exc}")
        if errors:
            raise ValueError("CSV validation failed; no partial analysis performed.\n" + "\n".join(errors[:20]) +
                             (f"\n... {len(errors) - 20} more errors" if len(errors) > 20 else ""))
        self.rules = sorted(rules, key=lambda r: (r.scope, r.location or "", r.position))
        return self.rules

    def fetch_hit_counts(self, vsys=None):
        return {}


MATCH_FIELDS = ("fromzone", "tozone", "source", "destination", "application", "service",
                "source_user", "url_category", "source_device", "destination_device")
MERGE_FIELDS = ("source", "destination", "application", "service")
# Cheap, selective dimensions first; address containment last.
COVER_ORDER = ("fromzone", "tozone", "application", "service", "source_user", "url_category",
               "source_device", "destination_device", "source", "destination")
RESOLVABLE_FIELDS = ("source", "destination", "service", "application")


def tokens(values):
    if isinstance(values, str):
        values = parse_list(values)
    return frozenset(values or ["any"])


@lru_cache(maxsize=65536)
def network(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def covers_values(a, b, address=False):
    """True when every value of `b` is provably matched by `a` (union containment for IP literals)."""
    name = "source" if address else "literal"
    return field_covers(field_info(name, tokens(a)), field_info(name, tokens(b)))


def possibly_overlaps(a, b, field_name):
    # Zone labels are atomic. Objects, App-ID, users and services may expand or overlap.
    return fields_may_overlap(field_info(field_name, tokens(a)), field_info(field_name, tokens(b)), field_name)


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    rule: str
    position: int
    scope: str
    evidence: str
    recommendation: str
    confidence: str = "High"
    waiver: str = ""


class AnalysisCancelled(Exception):
    pass


class Analyzer:
    """Scope-preserving first-match analysis.

    Rules are grouped by (scope, rulebase location). Each rule's match dimensions are normalized once
    (`netspace.FieldInfo`), earlier rules are indexed by zone so a later rule is only compared with
    rules that can cover its zones, and the shadow pass runs once for findings and shadows alike.
    """

    def __init__(self, rules, hit_counts=None, cancel=None, objects=None):
        self.rules = sorted(rules, key=lambda r: (r.scope, r.location or "", r.position))
        self.cancel = cancel
        self.objects = objects
        self._shadows = None
        self._merges = None
        self._cover = None
        self._info_cache: Dict[Any, Any] = {}
        self._rule_info: Dict[Tuple[int, str], Any] = {}
        self._behaviors: Dict[int, Any] = {}
        self._profiles: Dict[int, Any] = {}
        self._groups: Dict[Tuple[str, Any], List[int]] = defaultdict(list)
        for index, r in enumerate(self.rules):
            self._groups[(r.scope, r.location)].append(index)
        self._index_of = {id(r): index for index, r in enumerate(self.rules)}
        identities = [(r.scope, r.location, r.name) for r in self.rules]
        positions = [(r.scope, r.location, r.position) for r in self.rules]
        if len(identities) != len(set(identities)) or len(positions) != len(set(positions)):
            raise ValueError("Rule identities and positions must be unique within each scope")
        single_scope = len({(x.scope, x.location) for x in self.rules}) == 1
        for r in self.rules:
            hit = (hit_counts or {}).get((r.scope, r.location, r.name))
            if hit is None and single_scope:
                hit = (hit_counts or {}).get(r.name)
            if hit is not None:
                r.hits_total = hit.get("total")
                r.last_hit = hit.get("last")
                r.counter_since = hit.get("since")
                r.first_hit = hit.get("first")
                r.created = hit.get("created") or r.created
                r.modified = hit.get("modified") or r.modified

    def checkpoint(self):
        if self.cancel is not None and self.cancel.is_set():
            raise AnalysisCancelled("Analysis cancelled")

    def build_dataframe(self):
        import pandas as pd
        return pd.DataFrame([r.to_row() for r in self.rules])

    @staticmethod
    def same_scope(a, b):
        return (a.scope, a.location) == (b.scope, b.location)

    @staticmethod
    def behavior(r):
        return (r.action, json.dumps(r.profile_setting, sort_keys=True), r.log_setting,
                r.log_start, r.log_end, r.rule_type, r.schedule,
                json.dumps(r.extra_qualifiers, sort_keys=True))

    # ----- normalized match dimensions -----
    def resolver(self, scope):
        return self.objects.resolver(scope) if self.objects is not None else LITERAL_RESOLVER

    def _info(self, scope, name, values):
        key = (scope if self.objects is not None else "", name, values)
        info = self._info_cache.get(key)
        if info is None:
            info = self._info_cache[key] = field_info(name, values, self.resolver(scope))
        return info

    def field(self, index, name):
        """Normalized FieldInfo for one rule dimension (cached)."""
        key = (index, name)
        info = self._rule_info.get(key)
        if info is None:
            rule = self.rules[index]
            info = self._rule_info[key] = self._info(rule.scope, name, tokens(getattr(rule, name)))
        return info

    def _behavior_of(self, index):
        if index not in self._behaviors:
            self._behaviors[index] = self.behavior(self.rules[index])
        return self._behaviors[index]

    @staticmethod
    def _eligible(r):
        return not (r.disabled or r.incomplete_fields or r.negate_source or r.negate_destination)

    def _profile(self, index):
        """(qualifier gate, FieldInfo tuple in COVER_ORDER) for one rule, computed once."""
        profile = self._profiles.get(index)
        if profile is None:
            r = self.rules[index]
            gate = (json.dumps(r.extra_qualifiers, sort_keys=True), r.rule_type, r.schedule or "")
            profile = self._profiles[index] = (gate, tuple(self.field(index, name) for name in COVER_ORDER))
        return profile

    def _covers_index(self, ai, bi, skip_zones=False):
        (extra_a, type_a, schedule_a), fields_a = self._profile(ai)
        (extra_b, type_b, schedule_b), fields_b = self._profile(bi)
        if extra_a != extra_b or (type_a != "universal" and type_a != type_b) or (schedule_a and schedule_a != schedule_b):
            return False
        for position in range(2 if skip_zones else 0, len(fields_a)):
            earlier, later = fields_a[position], fields_b[position]
            if earlier.is_any:
                continue
            if later.is_any:
                return False
            if later.tokens <= earlier.tokens:
                continue
            if not field_covers(earlier, later):
                return False
        return True

    def _covers(self, a, b):
        if (not self.same_scope(a, b) or not self._eligible(a) or not self._eligible(b)):
            return False
        ai, bi = self._index_of.get(id(a)), self._index_of.get(id(b))
        if ai is None or bi is None:
            return False
        return self._covers_index(ai, bi)

    # Dimensions whose coverage is set inclusion over names (zones, literal values, resolved
    # application names) are indexed: an earlier rule can only cover a later one if it carries
    # every key the later rule requires, or 'any'.
    INDEXED_FIELDS = ("fromzone", "tozone", "application", "service")

    @staticmethod
    def _offered_keys(info):
        keys = {("t", value) for value in info.tokens}
        if info.lower is not None and hasattr(info.lower, "names"):
            keys.update(("n", name) for name in info.lower.names)
        return keys

    @staticmethod
    def _required_keys(info):
        """Keys an earlier rule must offer to cover `info`; None when the dimension is interval-based."""
        if info.lower is None:
            return {("t", value) for value in info.tokens}
        if hasattr(info.exact, "names"):
            return {("t", value) for value in info.unresolved} | {("n", name) for name in info.exact.names}
        return None

    def _candidates(self, info, any_set, postings):
        if info.is_any:
            return set(any_set)
        required = self._required_keys(info)
        if required is None:
            return None
        result = None
        for key in required:
            posting = postings.get(key)
            if not posting:
                return set(any_set)
            result = set(posting) if result is None else result & posting
            if not result:
                return set(any_set)
        return (result or set()) | any_set

    def _cover_map(self):
        """later rule index -> first earlier rule index (lowest position) that fully covers it."""
        if self._cover is not None:
            return self._cover
        cover = {}
        for indices in self._groups.values():
            indexes = {name: (set(), defaultdict(set)) for name in self.INDEXED_FIELDS}
            for later in indices:
                self.checkpoint()
                if not self._eligible(self.rules[later]):
                    continue
                candidates = None
                for name in self.INDEXED_FIELDS:
                    found = self._candidates(self.field(later, name), *indexes[name])
                    if found is None:
                        continue
                    candidates = found if candidates is None else candidates & found
                    if not candidates:
                        break
                if candidates:
                    # Candidates already satisfy zone coverage (zones are atomic literals).
                    for earlier in sorted(candidates):
                        if self._covers_index(earlier, later, skip_zones=True):
                            cover[later] = earlier
                            break
                for name in self.INDEXED_FIELDS:
                    info, (any_set, postings) = self.field(later, name), indexes[name]
                    if info.is_any:
                        any_set.add(later)
                    else:
                        for key in self._offered_keys(info):
                            postings[key].add(later)
        self._cover = cover
        return cover

    def find_shadowed_rules(self):
        if self._shadows is not None:
            return self._shadows
        cover = self._cover_map()
        findings = []
        for index, later in enumerate(self.rules):
            if index not in cover:
                continue
            earlier = self.rules[cover[index]]
            conflict = earlier.action != later.action
            findings.append(ShadowFinding(later.name, later.position, earlier.name, earlier.position,
                "Earlier rule fully covers the match; " + ("actions conflict" if conflict else "same action"),
                "Review rule order and intended access; the later rule cannot match within this scope.",
                f"{later.scope}/{later.location or 'local'}"))
        self._shadows = findings
        return findings

    def propose_merges(self):
        if self._merges is not None:
            return self._merges
        proposals, seen = [], set()
        positions = {key: [self.rules[i].position for i in indices] for key, indices in self._groups.items()}
        mergeable = [i for i, r in enumerate(self.rules)
                     if not (r.disabled or r.incomplete_fields or r.negate_source or r.negate_destination
                             or r.extra_qualifiers or r.log_start is None or r.log_end is None)]
        # Equal qualifiers plus at most ONE varying dimension avoids Cartesian broadening.
        for varying in MERGE_FIELDS:
            buckets = defaultdict(list)
            for i in mergeable:
                r = self.rules[i]
                key = (r.scope, r.location, self._behavior_of(i),
                       tuple((f, tuple(sorted(self.field(i, f).tokens))) for f in MATCH_FIELDS if f != varying))
                buckets[key].append(i)
            self.checkpoint()
            for indices in buckets.values():
                self.checkpoint()
                if len(indices) < 2:
                    continue
                group = [self.rules[i] for i in indices]
                identity = tuple((r.scope, r.location, r.position) for r in group)
                if identity in seen:
                    continue
                seen.add(identity)
                merged = {f: sorted(set().union(*(self.field(i, f).tokens for i in indices))) for f in MATCH_FIELDS}
                merged = {f: (["any"] if "any" in v else v) for f, v in merged.items()}
                if "application-default" in merged["service"] and len(merged["service"]) > 1:
                    continue
                first, last = group[0], group[-1]
                scope_key = (first.scope, first.location)
                merged_info = {f: self._info(first.scope, f, frozenset(merged[f])) for f in MATCH_FIELDS}
                members = {r.position for r in group}
                low = bisect_right(positions[scope_key], first.position)
                high = bisect_left(positions[scope_key], last.position)
                blockers = []
                for j in self._groups[scope_key][low:high]:
                    r = self.rules[j]
                    if r.disabled or r.position in members:
                        continue
                    if (r.incomplete_fields or r.negate_source or r.negate_destination or
                            all(fields_may_overlap(self.field(j, f), merged_info[f], f) for f in MATCH_FIELDS)):
                        blockers.append(f"{r.name} (position {r.position})")
                sensitive = bool(blockers)
                proposals.append(Proposal(
                    proposed_name=("merge_" + group[0].name)[:63], source_rules=[r.name for r in group],
                    positions=[r.position for r in group], apps_union=merged["application"],
                    services_union=merged["service"], sources_union=merged["source"], destinations_union=merged["destination"],
                    order_sensitive=sensitive, order_reason="Possible intervening matches: " + ", ".join(blockers) if blockers else "",
                    confidence="Low" if sensitive else "High",
                    recommendation="Review intervening rule behavior before consolidation." if sensitive else
                                   "Single-dimension consolidation candidate; validate on the complete effective policy.",
                    notes=f"Varying dimension: {varying}.", scope=f"{group[0].scope}/{group[0].location or 'local'}"))
        self._merges = proposals
        return proposals

    def unused_rules_zero_hits(self):
        return [r for r in self.rules if not r.disabled and r.hits_total == 0]

    def findings(self):
        result = []
        def add(r, category, severity, evidence, recommendation, confidence="High"):
            identity = f"{r.scope}|{r.location}|{r.name}|{category}"
            result.append(Finding(hashlib.sha256(identity.encode()).hexdigest()[:16], severity, category,
                                  r.name, r.position, f"{r.scope}/{r.location or 'local'}", evidence, recommendation, confidence))
        for r in self.rules:
            self.checkpoint()
            if r.disabled:
                add(r, "Disabled rule", "Info", "Rule is disabled and excluded from reachability and merge analysis.",
                    "Confirm ownership and retention requirements before removal.")
                continue
            if r.incomplete_fields:
                add(r, "Incomplete policy data", "Medium", "Missing/unsupported qualifiers: " + ", ".join(r.incomplete_fields),
                    "Use a complete running XML API snapshot to evaluate shadowing and consolidation.")
            if r.hits_total is None:
                add(r, "Unknown usage", "Info", "No valid hit counter is available.", "Collect counters over a representative business cycle.")
            elif r.hits_total == 0:
                add(r, "Zero observed hits", "Low", "Counter reports 0; reset time: " + (r.counter_since or "unknown"),
                    "Verify counter resets, observation period, seasonal use and rule owner before changing the rule.")
            if r.negate_source or r.negate_destination or r.extra_qualifiers:
                add(r, "Advanced qualifiers", "Info", "Negation or additional match/behavior settings require manual validation.",
                    "Review these qualifiers against the effective device policy.")
            if r.action == "allow":
                broad = [f for f in ("source", "destination", "application", "service") if "any" in tokens(getattr(r, f))]
                if broad:
                    add(r, "Broad allow", "High" if len(broad) >= 3 else "Medium", "Unrestricted dimensions: " + ", ".join(broad),
                        "Confirm business intent and restrict addresses, applications and services where practical.")
                if not r.profile_setting or str(r.profile_setting).lower() in {"none", "-", "nan"}:
                    add(r, "No security profile", "Medium", "No security profile is recorded in the snapshot.",
                        "Verify threat inspection and attach appropriate security profiles.", "Medium")
                if r.log_end is False:
                    add(r, "Session end logging disabled", "Medium", "Log at session end is explicitly disabled.",
                        "Enable session end logging where appropriate for monitoring and investigations.")
                elif r.log_end is None:
                    add(r, "Logging unknown", "Info", "Session end logging could not be determined.", "Verify logging on the device.")
        # Use the scope-preserving rule iteration rather than names alone.
        cover = self._cover_map()
        for index, later in enumerate(self.rules):
            if index not in cover:
                continue
            earlier_index = cover[index]
            earlier = self.rules[earlier_index]
            conflict = earlier.action != later.action
            identical = (all(self.field(earlier_index, f).tokens == self.field(index, f).tokens for f in MATCH_FIELDS)
                         and self._behavior_of(earlier_index) == self._behavior_of(index))
            category = "Action conflict" if conflict else "Duplicate rule" if identical else "Shadowed rule"
            add(later, category, "High" if conflict else "Medium",
                f"Earlier rule '{earlier.name}' at position {earlier.position} covers this rule ({earlier.action} vs {later.action}).",
                "Review intended access and rule order in the complete effective policy before changes.")
        rank = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
        return sorted(result, key=lambda f: (rank[f.severity], f.scope, f.position, f.category))

    def resolution_summary(self) -> Dict[str, Any]:
        """How rule values were interpreted: literal identities only, or resolved through the object database."""
        if self.objects is None:
            return {"mode": "literal",
                    "detail": "No object database: object names are compared as literal identities; IP literals, "
                              "CIDR networks and ranges are expanded."}
        references = resolved = 0
        unresolved: Counter = Counter()
        for index in range(len(self.rules)):
            for name in RESOLVABLE_FIELDS:
                info = self.field(index, name)
                if info.is_any:
                    continue
                for value in info.tokens:
                    references += 1
                    if value in info.unresolved and value != "application-default":
                        unresolved[value] += 1
                    else:
                        resolved += 1
        scopes = sorted({r.scope for r in self.rules})
        summary = self.objects.summary(scopes[0] if len(scopes) == 1 else None)
        return {"mode": "objects", **summary, "references": references, "resolved": resolved,
                "unresolved": sum(unresolved.values()),
                "unresolved_examples": [name for name, _ in unresolved.most_common(15)],
                "detail": "Address, service and application objects and groups are resolved through the scope, "
                          "ancestor device groups and shared. FQDN, dynamic groups, filters and EDLs stay literal."}


@dataclass
class AnalysisResult:
    rules: list
    findings: list
    shadows: list
    merges: list
    metadata: dict
    warnings: list
    hygiene: Any = None
    provenance: Optional[dict] = None   # operator, workstation, tool and collection log (chain of custody)
    changes: Optional[dict] = None      # drift against a baseline audit bundle (compare.py)
    waivers: Optional[dict] = None      # accepted-risk register applied to this result (waivers.py)
    objects: Any = None                 # Live ObjectStore or saved per-reference match sets

    def resolver(self, scope):
        return self.objects.resolver(scope) if self.objects is not None else LITERAL_RESOLVER


SCOPE_NOTE_LITERAL = ("Conclusions apply only within each supplied scope and rulebase. Inherited rules, default rules, "
                      "App-ID dependencies and object expansion are not resolved.")
SCOPE_NOTE_OBJECTS = ("Conclusions apply only within each supplied scope and rulebase. Address, service and application "
                      "objects are resolved; inherited rules, default rules, App-ID dependencies and dynamic objects are not.")


def analyze(rules, hits=None, source="CSV", warnings=None, cancel=None, hygiene_config=None, hygiene=True,
            objects=None, provenance=None):
    analyzer = Analyzer(rules, hits, cancel, objects)
    findings = analyzer.findings()
    shadows = analyzer.find_shadowed_rules()
    snapshot = json.dumps([asdict(r) for r in analyzer.rules], sort_keys=True, separators=(",", ":"))
    report = None
    if hygiene:
        from hygiene import run_hygiene
        report = run_hygiene(analyzer.rules, shadows, hygiene_config, cancel, objects=objects)
    metadata = {
        "schema_version": SCHEMA_VERSION, "engine_version": VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(), "source": source,
        "snapshot_sha256": hashlib.sha256(snapshot.encode()).hexdigest(),
        "rule_count": len(rules), "finding_count": len(findings),
        "known_counters": sum(r.hits_total is not None for r in rules),
        "scope_note": SCOPE_NOTE_OBJECTS if objects is not None else SCOPE_NOTE_LITERAL,
        "object_resolution": analyzer.resolution_summary(),
    }
    if objects is not None:
        metadata["objects_sha256"] = objects.fingerprint()
    if report is not None:
        metadata.update({"hygiene_score": report.scores.get("overall"), "hygiene_grade": report.grade,
                         "hygiene_issue_count": report.counts["total"]})
    return AnalysisResult(analyzer.rules, findings, shadows, analyzer.propose_merges(), metadata,
                          list(warnings or []) + (report.warnings if report else []), report,
                          provenance=provenance, objects=objects)


def spreadsheet_safe(value):
    if isinstance(value, (list, dict, tuple)):
        value = json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
        return "'" + value
    return value


def render_html_report(result):
    """Standalone, dependency-free report. Every value is escaped."""
    from report_html import render_html_report as render
    return render(result)


def export_bundle(result, directory, pdf=False):
    """Publish a unique, complete audit bundle using a staging directory (optionally with the executive PDF)."""
    import os
    import shutil
    import tempfile
    destination = Path(directory)
    destination.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".panos-staging-", dir=destination))
    final = destination / ("panos_" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    try:
        report = getattr(result, "hygiene", None)
        payload = {"metadata": result.metadata, "warnings": result.warnings,
                   "rules": [asdict(r) for r in result.rules], "findings": [asdict(f) for f in result.findings],
                   "shadows": [asdict(s) for s in result.shadows], "merges": [asdict(m) for m in result.merges]}
        (staging / "analysis.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        from resolution_snapshot import write_snapshot
        from review_queue import write_review_csv
        write_snapshot(result, staging)
        write_review_csv(result, staging / "review_queue.csv")
        tables = [
            ("rules.csv", [r.to_row() for r in result.rules], list(result.rules[0].to_row()) if result.rules else ["Name", "Action"]),
            ("findings.csv", payload["findings"], list(Finding.__dataclass_fields__)),
            ("merges.csv", payload["merges"], list(Proposal.__dataclass_fields__)),
        ]
        if report is not None:
            from hygiene import HygieneItem, TagEntry
            hygiene_payload = report.to_dict()
            (staging / "hygiene.json").write_text(json.dumps(hygiene_payload, indent=2, ensure_ascii=False), encoding="utf-8")
            (staging / "hygiene_summary.json").write_text(
                json.dumps(report.summary(result.metadata["source"]), indent=2, ensure_ascii=False), encoding="utf-8")
            tables += [("hygiene.csv", hygiene_payload["items"], list(HygieneItem.__dataclass_fields__)),
                       ("tags.csv", hygiene_payload["tags"], list(TagEntry.__dataclass_fields__))]
        for filename, rows, fields in tables:
            with (staging / filename).open("w", encoding="utf-8-sig", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=fields)
                writer.writeheader()
                writer.writerows({k: spreadsheet_safe(v) for k, v in row.items()} for row in rows)
        provenance = getattr(result, "provenance", None)
        if not provenance:
            from provenance import build_provenance
            provenance = build_provenance(None, result.metadata.get("generated_at", ""))
        (staging / "provenance.json").write_text(json.dumps(provenance, indent=2, ensure_ascii=False, default=str),
                                                 encoding="utf-8")
        if getattr(result, "changes", None):
            from compare import write_changes
            write_changes(result.changes, staging)
        if getattr(result, "waivers", None):
            (staging / "waivers_applied.json").write_text(json.dumps(result.waivers, indent=2, ensure_ascii=False, default=str),
                                                          encoding="utf-8")
        from ci_formats import write_sarif
        write_sarif([result], staging / "results.sarif")
        (staging / "report.html").write_text(render_html_report(result), encoding="utf-8")
        if pdf:
            from pdf_report import write_result_pdf
            write_result_pdf(result, staging / "executive_summary.pdf")
        from integrity import sha256_file
        manifest = {p.name: sha256_file(p) for p in sorted(staging.iterdir())}
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        os.replace(staging, final)
        return final
    except Exception:
        shutil.rmtree(staging)
        raise
