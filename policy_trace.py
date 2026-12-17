"""Offline first-match traces and repeatable expectations over one supplied rulebase.

Only a known mismatch eliminates a candidate. An unknown condition on an earlier
rule prevents a later match from becoming a verdict. No implicit rules are added.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Literal

from netspace import LITERAL_RESOLVER, SERVICE_PROTOCOLS, NameSpace, parse_address_literal, port_space
from policy_core import AnalysisResult, RuleLike


_ACTIONS = {"allow", "deny", "drop", "reset-client", "reset-server", "reset-both"}
_MAX_CASES = 1000
_MAX_BYTES = 4 * 1024 * 1024


def _text(label, value, optional=False):
    if not isinstance(value, str) or (not optional and not value):
        raise ValueError(f"{label} must be {'a' if optional else 'a nonempty'} string")
    if len(value) > 512 or value != value.strip() or not value.isprintable():
        raise ValueError(f"{label} must be trimmed, printable text up to 512 characters")


@dataclass(frozen=True)
class Flow:
    """Concrete endpoints and service. Blank optional attributes are unknown."""

    fromzone: str
    tozone: str
    source: str
    destination: str
    protocol: str
    port: int
    application: str = ""
    source_user: str = ""
    url_category: str = ""
    source_device: str = ""
    destination_device: str = ""

    def __post_init__(self):
        for key in ("fromzone", "tozone", "application", "source_user", "url_category",
                    "source_device", "destination_device"):
            value = getattr(self, key)
            _text(key, value, optional=key not in ("fromzone", "tozone"))
            if value.lower() in ("any", "*"):
                raise ValueError(f"Provide one concrete {key} value")
        versions = set()
        for key in ("source", "destination"):
            value = getattr(self, key)
            _text(key, value)
            try:
                if "%" in value:
                    raise ValueError
                versions.add(ipaddress.ip_address(value).version)
            except ValueError:
                raise ValueError(f"{key} must be one IPv4 or IPv6 address") from None
        if len(versions) != 1:
            raise ValueError("Source and destination must use the same IP version")
        if self.protocol not in SERVICE_PROTOCOLS:
            raise ValueError("protocol must be tcp, udp or sctp")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Destination port must be an integer from 1 to 65535")


@dataclass(frozen=True)
class Step:
    position: int
    rule: str
    action: str
    status: Literal["match", "miss", "possible", "disabled", "excluded"]
    reason: str


@dataclass(frozen=True)
class Trace:
    scope: str
    rulebase: str
    flow: Flow
    exclude: str
    status: Literal["match", "uncertain", "no-match"]
    action: str
    rule: str
    position: int | None
    summary: str
    steps: tuple[Step, ...]


def rulebases(result: AnalysisResult) -> list[tuple[str, str]]:
    """Nonempty rulebases, preserving scope names and showing pre before post."""
    keys = {(r.scope, r.location or "local") for r in result.rules}
    return sorted(keys, key=lambda k: (k[0], {"local": 0, "pre": 1, "post": 2}.get(k[1], 3), k[1]))


def _shown(tokens):
    return ", ".join(tokens[:3]) + (f" (+{len(tokens) - 3})" if len(tokens) > 3 else "")


def _contains(resolver, field, tokens, point, actual, negated):
    """Return (yes/no/unknown, explanation) for a concrete point in a union.

    A hit in a partially resolved object's known subset is sufficient. A miss
    is conclusive only if all members are resolved, including under negation.
    """
    label = field.capitalize()
    if not tokens:
        return None, f"{label} values are missing"
    if "any" in tokens:
        return (False, f"{label} excluded by negated any") if negated else (True, f"{label} any")
    if point is None:
        return None, f"Supply {field} to check {_shown(tokens)}"
    unknown = []
    for token in tokens:
        space, complete = resolver.resolve(field, token)
        # In literal mode a name might represent a group. A different name
        # alone cannot rule it out when no application catalog is available.
        equal_app = field == "application" and field not in resolver.fields and token == actual
        if equal_app or (space is not None and space.contains(point)):
            if negated:
                return False, f"{label} {actual} excluded by {token}"
            return True, f"{label} {actual}" + (f" via {token}" if token != actual else "")
        if not complete or space is None:
            unknown.append(token)
    if unknown:
        if field == "service" and "application-default" in unknown:
            return None, f"Service {_shown(unknown)} needs App-ID port data for {actual}"
        return None, f"{label} {_shown(unknown)} unresolved for {actual}"
    if negated:
        return True, f"{label} {actual} outside excluded {_shown(tokens)}"
    return False, f"{label} {actual} outside {_shown(tokens)}"


_EMPTY = frozenset()
_ZONES = (("Source zone", "fromzone", {"sourcezone", "fromzone"}),
          ("Destination zone", "tozone", {"destinationzone", "tozone"}))
_TYPE = {"type", "ruletype"}
_MISSING = {
    "source": {"source", "sourceaddress", "negatesource", "negatesrc", "negateddisplayaddresses"},
    "destination": {"destination", "destinationaddress", "negatedestination", "negatedst", "negateddisplayaddresses"},
    "application": {"application", "applications"},
    "service": {"service", "services"},
}
_IDENTITIES = (("source_user", "User"), ("url_category", "URL category"),
               ("source_device", "Source device"), ("destination_device", "Destination device"))


def _evaluate(rule: RuleLike, flow: Flow, resolver, probes, exclude: str):
    if exclude and rule.name == exclude:
        return "excluded", "Skipped for this comparison only."
    missing = _EMPTY
    if rule.incomplete_fields:
        missing = {re.sub("[^a-z]", "", key.lower()) for key in rule.incomplete_fields}
    if rule.disabled and "disabled" not in missing:
        return "disabled", "Disabled in this policy."
    unknown, evidence = [], []
    if missing:
        unknown.append("Incomplete fields include " + ", ".join(rule.incomplete_fields))

    # Intrazone rules use the source zone only. A missing rule type cannot
    # prove a same-zone destination mismatch.
    kind = rule.rule_type if missing.isdisjoint(_TYPE) else ""
    same_zone = flow.fromzone == flow.tozone
    if kind == "intrazone" and not same_zone:
        return "miss", "Intrazone requires the same source and destination zone."
    if kind == "interzone" and same_zone:
        return "miss", "Interzone requires two different zones."
    if kind not in {"universal", "intrazone", "interzone"} and missing.isdisjoint(_TYPE):
        unknown.append("Unsupported or missing rule type" + (f" {kind}" if kind else ""))
    for label, field, aliases in _ZONES:
        if field == "tozone" and same_zone and kind != "universal":
            continue
        if not missing.isdisjoint(aliases):
            continue
        allowed, actual = getattr(rule, field), getattr(flow, field)
        if not allowed:
            unknown.append(f"{label} values are missing")
        elif "any" not in allowed and actual not in allowed:
            return "miss", f"{label} {actual} outside {_shown(allowed)}"
    evidence.append(f"{kind or 'Zones'} {flow.fromzone} to {flow.tozone}")

    for field, point, actual in probes:
        # If a CSV omitted the negate column, interpreting the address as
        # positive could incorrectly eliminate an earlier candidate.
        if not missing.isdisjoint(_MISSING[field]):
            continue
        negated = getattr(rule, "negate_" + field, False)
        hit, detail = _contains(resolver, field, getattr(rule, field), point, actual, negated)
        if hit is False:
            return "miss", detail
        (evidence if hit else unknown).append(detail)

    for field, label in _IDENTITIES:
        allowed = getattr(rule, field)
        if "any" in allowed:
            continue
        actual = getattr(flow, field)
        if not actual:
            unknown.append(f"{label} needed for {_shown(allowed)}")
        elif actual in allowed:
            evidence.append(f"{label} {actual}")
        else:
            # A user can belong to several groups, a device can match
            # several HIP profiles, and a URL can have several categories.
            unknown.append(f"{label} {actual} membership in {_shown(allowed)} unverified")
    if rule.schedule:
        unknown.append(f"Schedule {rule.schedule} requires runtime state")
    if rule.extra_qualifiers:
        unknown.append("Unsupported qualifiers include " + ", ".join(sorted(rule.extra_qualifiers)))
    if rule.action not in _ACTIONS:
        unknown.append("Unsupported rule action")
    if unknown:
        return "possible", " · ".join(unknown)
    return "match", " · ".join(evidence)


def _batch_masks(rules, resolver, flows):
    """Skip only *known* misses in large suites. Bit i represents rules[i].

    For each complete, single-valued constraint mark the runs of sorted probes
    it contains. Two endpoint toggles cover a whole interval regardless of its
    size. A resolver's intervals are merged, so the runs cannot overlap.
    Leave uncertain, incomplete and multi-valued tests to the normal evaluator.
    """
    all_rules = (1 << len(rules)) - 1
    masks = dict.fromkeys(flows, all_rules)
    for field in ("fromzone", "tozone", "source", "destination", "service", "application"):
        if not any(masks.values()):
            break
        zone = field in ("fromzone", "tozone")
        if not zone and field not in resolver.fields:
            continue
        names = zone or field == "application"
        if names:
            probes = {flow: getattr(flow, field) for flow in masks}
        elif field == "service":
            probes = {flow: (flow.protocol, flow.port) for flow in masks}
        else:
            addresses = {flow: ipaddress.ip_address(getattr(flow, field)) for flow in masks}
            probes = {flow: (ip.version, int(ip)) for flow, ip in addresses.items()}
        points = sorted(set(probes.values()))
        hits = dict.fromkeys(points, 0)
        switches = [0] * (len(points) + 1)
        active = all_rules
        for i, rule in enumerate(rules):
            values = getattr(rule, field)
            if rule.incomplete_fields or len(values) != 1 or values[0] == "any":
                continue
            if field == "tozone" and rule.rule_type != "universal":
                continue  # Intrazone ignores the destination zone.
            if not zone:
                space, complete = resolver.resolve(field, values[0])
                if space is None or not complete:
                    continue
            bit = 1 << i
            if not getattr(rule, "negate_" + field, False):
                active ^= bit
            if names:
                labels = values if zone else space.names
                for label in labels:
                    if label in hits:
                        hits[label] |= bit
            else:
                for key, intervals in space.parts.items():
                    for low, high in intervals.spans:
                        switches[bisect_left(points, (key, low))] ^= bit
                        switches[bisect_right(points, (key, high))] ^= bit
        for i, point in enumerate(points):
            active ^= switches[i]
            hits[point] |= active
        for flow, point in probes.items():
            if point:  # An absent application can never rule out a candidate.
                masks[flow] &= hits[point]
    return masks


def _selected_rules(rules, mask):
    if mask is None:
        yield from rules
        return
    while mask:
        first = mask & -mask
        yield rules[first.bit_length() - 1]
        mask ^= first


class _Policy:
    """Validate and order a selected rulebase once, including for batch runs."""

    def __init__(self, result, scope, rulebase, flows=()):
        _text("scope", scope)
        _text("rulebase", rulebase)
        rules = [r for r in result.rules if r.scope == scope and (r.location or "local") == rulebase]
        if not rules:
            raise ValueError(f"No rules supplied for {scope}/{rulebase}")
        if len({r.location for r in rules}) > 1:
            raise ValueError(f"Ambiguous local rulebases in {scope}")
        if any(not r.name or r.position < 1 for r in rules):
            raise ValueError(f"Missing rule name or invalid position in {scope}/{rulebase}")
        if len({r.position for r in rules}) != len(rules) or len({r.name for r in rules}) != len(rules):
            raise ValueError(f"Duplicate position or rule name in {scope}/{rulebase}")
        self.scope = scope
        self.rulebase = rulebase
        self.rules = sorted(rules, key=lambda rule: rule.position)
        self.resolver = result.resolver(scope) or LITERAL_RESOLVER
        self.masks = (_batch_masks(self.rules, self.resolver, flows)
                      if len(flows) >= 16 and len(rules) >= 256 else {})

    def trace(self, flow, exclude="", *, keep_steps=True):
        if not isinstance(flow, Flow):
            raise ValueError("A Flow is required")
        _text("exclude", exclude, optional=True)
        if exclude and not any(r.name == exclude for r in self.rules):
            raise ValueError(f"Unknown rule {exclude} in {self.scope}/{self.rulebase}")
        probes = (
            ("source", parse_address_literal(flow.source), flow.source),
            ("destination", parse_address_literal(flow.destination), flow.destination),
            ("application", NameSpace([flow.application]) if flow.application else None, flow.application),
            ("service", port_space(flow.protocol, str(flow.port)), f"{flow.protocol}/{flow.port}"),
        )
        steps = []
        first_possible = match = None
        for rule in _selected_rules(self.rules, None if keep_steps else self.masks.get(flow)):
            status, reason = _evaluate(rule, flow, self.resolver, probes, exclude)
            if not keep_steps and status not in {"match", "possible"}:
                continue
            step = Step(rule.position, rule.name, rule.action, status, reason)
            if keep_steps:
                steps.append(step)
            if status == "possible" and first_possible is None:
                first_possible = step
                # An expectation cannot pass once the first winner is
                # uncertain. Only interactive traces need the later fallback.
                if not keep_steps:
                    break
            if status == "match":
                match = step
                break

        args = self.scope, self.rulebase, flow, exclude
        if first_possible:
            summary = f"#{first_possible.position} {first_possible.rule} could match. {first_possible.reason}."
            if match:
                summary += f" If prior candidates miss, #{match.position} {match.rule} would {match.action}."
            return Trace(*args, "uncertain", "", "", None, summary, tuple(steps))
        if match:
            summary = f"First match is #{match.position} {match.rule} ({match.action})."
            return Trace(*args, "match", match.action, match.rule, match.position, summary, tuple(steps))
        return Trace(*args, "no-match", "", "", None,
                     "No supplied rule matches. Default and inherited policies are outside this trace.", tuple(steps))


def trace_flow(result: AnalysisResult, flow: Flow, scope: str, rulebase: str = "local", exclude: str = "") -> Trace:
    """Trace up to the first definite match. Exclusion skips one exact name without changing any rule."""
    return _Policy(result, scope, rulebase).trace(flow, exclude)


@dataclass(frozen=True)
class Scenario:
    name: str
    scope: str
    rulebase: str
    flow: Flow
    expect_action: str
    expect_rule: str = ""

    def __post_init__(self):
        for key in ("name", "scope", "rulebase", "expect_action", "expect_rule"):
            _text(key, getattr(self, key), optional=key == "expect_rule")
        if not isinstance(self.flow, Flow):
            raise ValueError("Each case needs a flow")
        if self.expect_action == "no-match":
            if self.expect_rule:
                raise ValueError("A no-match case cannot specify expect_rule")
        elif self.expect_action not in _ACTIONS:
            raise ValueError(f"Unsupported expect_action {self.expect_action}")


@dataclass(frozen=True)
class Check:
    name: str
    scope: str
    rulebase: str
    expect_action: str
    expect_rule: str
    status: Literal["pass", "fail", "uncertain", "error"]
    action: str
    rule: str
    reason: str


def _cases(scenarios):
    cases = list(scenarios)
    if not 1 <= len(cases) <= _MAX_CASES:
        raise ValueError(f"A test suite must contain 1 to {_MAX_CASES} cases")
    names = set()
    for case in cases:
        if not isinstance(case, Scenario):
            raise ValueError("Each test must be a Scenario")
        if case.name in names:
            raise ValueError(f"Duplicate case name {case.name}")
        names.add(case.name)
    return cases


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON field {key}")
        obj[key] = value
    return obj


def load_suite(path) -> list[Scenario]:
    """Validate the whole versioned suite before running any case."""
    with Path(path).open("rb") as stream:
        data = stream.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError("Test suite exceeds 4 MiB")
    try:
        suite = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_object)
    except RecursionError:
        raise ValueError("Test suite is nested too deeply") from None
    if not isinstance(suite, dict) or set(suite) != {"version", "cases"}:
        raise ValueError("A test suite must contain only version and cases")
    if type(suite["version"]) is not int or suite["version"] != 1:
        raise ValueError("Expected test suite version 1")
    if not isinstance(suite["cases"], list) or len(suite["cases"]) > _MAX_CASES:
        raise ValueError(f"cases must be a list of up to {_MAX_CASES} tests")
    cases = []
    for index, entry in enumerate(suite["cases"], 1):
        if not isinstance(entry, dict) or not isinstance(entry.get("flow"), dict):
            raise ValueError(f"Case {index} must contain a flow object")
        try:
            entry["flow"] = Flow(**entry["flow"])
            cases.append(Scenario(**entry))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Case {index} is invalid. {exc}") from None
    return _cases(cases)


def save_suite(path, scenarios: Iterable[Scenario]) -> None:
    """Atomically save a suite. Simulated rule exclusions cannot enter regression cases."""
    cases = []
    for case in _cases(scenarios):
        row = asdict(case)
        row["flow"] = {key: value for key, value in row["flow"].items() if value != ""}
        if not row["expect_rule"]:
            del row["expect_rule"]
        cases.append(row)
    payload = {"version": 1, "cases": cases}
    data = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(data) > _MAX_BYTES:
        data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(data) > _MAX_BYTES:
        raise ValueError("Test suite exceeds 4 MiB")
    path = Path(path)
    temp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".suite-", delete=False)
    try:
        with temp:
            temp.write(data)
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def run_suite(results: Iterable[AnalysisResult], scenarios: Iterable[Scenario]) -> list[Check]:
    """Evaluate each case once, refusing to pick among multiple matching sources."""
    cases = _cases(scenarios)
    sources = defaultdict(list)
    for result in results:
        for key in rulebases(result):
            sources[key].append(result)
    flows = defaultdict(set)
    for case in cases:
        flows[case.scope, case.rulebase].add(case.flow)
    policies, checks = {}, []
    for case in cases:
        key = case.scope, case.rulebase
        fields = case.name, case.scope, case.rulebase, case.expect_action, case.expect_rule
        try:
            if not sources[key]:
                raise ValueError(f"No rules supplied for {case.scope}/{case.rulebase}")
            if len(sources[key]) > 1:
                raise ValueError(f"Multiple sources supply {case.scope}/{case.rulebase}")
            if key not in policies:
                policies[key] = _Policy(sources[key][0], *key, flows[key])
            trace = policies[key].trace(case.flow, keep_steps=False)
        except ValueError as exc:
            checks.append(Check(*fields, "error", "", "", str(exc)))
            continue
        action = "no-match" if trace.status == "no-match" else trace.action
        if trace.status == "uncertain":
            status = "uncertain"
        elif action == case.expect_action and (not case.expect_rule or trace.rule == case.expect_rule):
            status = "pass"
        else:
            status = "fail"
        checks.append(Check(*fields, status, action, trace.rule, trace.summary))
    return checks
