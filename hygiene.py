"""Policy hygiene: usage lifecycle, lint, lifecycle, compliance, tag catalog, density and health scoring.

Ported from the CNTRL Policy Hygiene engine and adapted to this evaluator's conservative rules:
unknown counters are never treated as cold, missing dates are never guessed, and every
recommendation is a review prompt for a human owner, never an automatic change.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from netspace import LITERAL_RESOLVER, field_info, is_effectively_any
from policy_core import MATCH_FIELDS, AnalysisCancelled, tokens

HYGIENE_VERSION = "1.1.0"
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}
ANALYSES = ("usage", "lint", "lifecycle", "compliance")
PENALTY = {"Critical": 25.0, "High": 10.0, "Medium": 4.0, "Low": 1.5, "Info": 0.0}

DEFAULT_CONFIG: Dict[str, Any] = {
    "usage": {
        "enabled": True,
        "disable_days": 45,
        "delete_days": 90,
        "warning_days": 30,
        "exclude_tags": ["permanent", "never-delete", "compliance", "baseline"],
        "exclude_name_re": r"^(GLOBAL|BASELINE|EMERGENCY|COMPLIANCE)-",
        "exclude_actions": [],
        "min_rule_age_days": 14,
        "low_hit_threshold": 10,
        "detect_zero_day_rules": True,
        "min_observation_days": 30,
    },
    "lint": {
        "enabled": True,
        "name_regex": r"^[A-Za-z0-9][A-Za-z0-9 ._:\-]{2,62}$",
        "require_description": True,
        "allow_any_service_tags": ["any-service-approved"],
        "forbid_any_src_on_allow": True,
        "forbid_any_dst_on_allow": True,
        "forbid_any_app_on_allow": True,
        "forbid_any_service_on_allow": True,
        "forbid_any_zone_pair_on_allow": True,
        "forbid_effective_any_on_allow": True,
        "warn_no_profile_on_allow": True,
        "warn_no_logging_on_allow": True,
        "warn_disabled_rules": True,
        "max_sources_per_rule": 100,
        "max_destinations_per_rule": 100,
        "max_applications_per_rule": 50,
        "detect_duplicates": True,
        "detect_contradictions": True,
    },
    "lifecycle": {
        "enabled": True,
        "require_owner_tag": True,
        "require_ticket_reference": False,
        "require_expiration_on_temp": True,
        "temp_tag_patterns": [r"(?i)^temp[-_]?", r"(?i)[-_]temp$", r"(?i)^temporary", r"(?i)^tmp[-_]?"],
        "test_tag_patterns": [r"(?i)^test[-_]?", r"(?i)[-_]test$", r"(?i)^testing", r"(?i)^debug[-_]?", r"(?i)^poc[-_]?"],
        "protected_tag_patterns": [r"(?i)^do[-_]?not[-_]?delete", r"(?i)^permanent", r"(?i)^baseline", r"(?i)^compliance"],
        "scan_rule_names": True,
        "name_temp_pattern": r"(?i)(^|[\s_\-])(temp|tmp|temporary)([\s_\-]|$)",
        "name_test_pattern": r"(?i)(^|[\s_\-])(test|testing|poc|debug)([\s_\-]|$)",
        "owner_tag_pattern": r"(?i)^owner[-_:]",
        "ticket_tag_pattern": r"(?i)^(ticket|jira|issue|cr|chg|change|inc|req)[-_:#]",
        "expiration_tag_pattern": r"(?i)^(exp|expire|expires|expiration)[-_:]",
        "temp_rule_stale_days": 30,
        "test_rule_stale_days": 14,
        "expiring_warning_days": 14,
        "age_review_days": 365,
        "disabled_review_days": 90,
    },
    "compliance": {
        "enabled": True,
        "enable_pci_dss": True,
        "enable_hipaa": True,
        "enable_nist": True,
        "enable_cis": True,
        "enable_sox": False,
        "untrusted_zone_keywords": ["untrust", "outside", "internet", "wan", "public", "external", "guest"],
        "pci_zone_keywords": ["pci", "cardholder", "cde"],
        "phi_zone_keywords": ["phi", "hipaa", "ehr", "clinical", "medical"],
        "sensitive_services": ["ssh", "telnet", "rdp", "ms-rdp", "smb", "ms-ds-smb", "netbios", "vnc", "snmp",
                               "ldap", "mssql", "mysql", "oracle", "postgres", "winrm", "tcp-22", "tcp-23",
                               "tcp-445", "tcp-1433", "tcp-3306", "tcp-3389", "tcp-5900"],
    },
    "scoring": {
        "weights": {"shadow": 0.20, "usage": 0.15, "lint": 0.20, "lifecycle": 0.15, "compliance": 0.15, "security": 0.15},
    },
}

CODE_TITLES = {
    "USE001": "Never hit since creation", "USE002": "Zero hits in counter window", "USE003": "Dead rule (long cold)",
    "USE004": "Stale rule", "USE005": "Entering cold period", "USE006": "Low activity",
    "NAME001": "Naming convention", "DOC001": "Missing description",
    "SEC001": "Allow with any source", "SEC002": "Allow with any destination", "SEC003": "Allow with any service",
    "SEC004": "Allow with any application", "SEC005": "Allow between any zones", "SEC006": "Allow without security profile",
    "SEC007": "Allow with effectively-any address object",
    "LOG001": "Allow without logging", "CFG001": "Disabled rule", "PERF001": "Too many sources",
    "PERF002": "Too many destinations", "PERF003": "Too many applications", "DUP001": "Duplicate match criteria",
    "CON001": "Contradicting actions",
    "LIF001": "Temporary rule", "LIF002": "Test rule", "LIF003": "Temporary rule without expiration",
    "LIF004": "Expired rule", "LIF005": "Expiring rule", "LIF006": "Unreadable expiration tag", "LIF007": "No owner tag",
    "LIF008": "No ticket reference", "LIF009": "Aged rule with zero hits", "LIF010": "Long-disabled rule",
    "PCI-1.3.1": "Any source into cardholder zone", "PCI-1.4.2": "Untrusted inbound to cardholder zone",
    "HIPAA-164.312(e)(1)": "Untrusted inbound to PHI zone", "HIPAA-164.312(b)": "PHI flow without logging",
    "NIST-AC-4": "Untrusted flow to any destination", "NIST-SI-3": "Untrusted flow without threat inspection",
    "NIST-AU-12": "Allow with logging disabled", "NIST-CM-7": "Unrestricted application and service",
    "CIS-MGMT": "Sensitive service from untrusted zone", "CIS-SVC": "Any service from untrusted zone",
    "SOX-ITGC": "Rule lacks change reference",
}


@dataclass
class HygieneItem:
    id: str
    analysis: str
    code: str
    title: str
    severity: str
    category: str
    rule: str
    position: int
    scope: str
    message: str
    recommendation: str
    confidence: str = "High"
    evidence: str = ""
    framework: str = ""
    control: str = ""
    waiver: str = ""


@dataclass
class TagEntry:
    tag: str
    classification: str
    frequency: int
    enabled_rules: int
    disabled_rules: int
    rules: List[str]
    suggested_action: str
    reason: str


@dataclass
class HygieneReport:
    version: str
    generated_at: str
    config_sha256: str
    items: List[HygieneItem]
    tags: List[TagEntry]
    scores: Dict[str, Optional[float]]
    grade: str
    severity_breakdown: Dict[str, int]
    counts: Dict[str, int]
    density: Dict[str, Any]
    top_issues: List[Dict[str, Any]]
    usage_coverage: Dict[str, int]
    warnings: List[str] = field(default_factory=list)
    trend: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def summary(self, source: str = "") -> Dict[str, Any]:
        return {"source": source, "generated_at": self.generated_at, "scores": self.scores, "grade": self.grade,
                "counts": self.counts, "severity_breakdown": self.severity_breakdown}


# -----------------------------
# Configuration
# -----------------------------
def default_config() -> Dict[str, Any]:
    return copy.deepcopy(DEFAULT_CONFIG)


def validate_config(data: Optional[Dict[str, Any]]) -> tuple:
    """Merge a user configuration over the defaults. Returns (config, warnings); raises ValueError."""
    config, warnings = default_config(), []
    if data is None:
        return config, warnings
    if not isinstance(data, dict):
        raise ValueError("Hygiene configuration must be a JSON object")
    for section, values in data.items():
        if section not in config:
            warnings.append(f"Unknown hygiene section ignored: {section}")
            continue
        if not isinstance(values, dict):
            raise ValueError(f"Hygiene section '{section}' must be an object")
        for key, value in values.items():
            if key not in config[section]:
                warnings.append(f"Unknown hygiene setting ignored: {section}.{key}")
                continue
            expected = config[section][key]
            if isinstance(expected, bool):
                if not isinstance(value, bool):
                    raise ValueError(f"{section}.{key} must be true or false")
            elif isinstance(expected, (int, float)):
                if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                    raise ValueError(f"{section}.{key} must be a nonnegative number")
            elif isinstance(expected, str):
                if not isinstance(value, str):
                    raise ValueError(f"{section}.{key} must be text")
            elif isinstance(expected, list):
                if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                    raise ValueError(f"{section}.{key} must be a list of text values")
            elif isinstance(expected, dict):
                if not isinstance(value, dict) or not all(isinstance(v, (int, float)) and v >= 0 for v in value.values()):
                    raise ValueError(f"{section}.{key} must map names to nonnegative numbers")
                value = {**expected, **{k: v for k, v in value.items() if k in expected}}
            config[section][key] = value
    patterns = [("usage", "exclude_name_re")] + [("lint", "name_regex")] + [
        ("lifecycle", key) for key in ("name_temp_pattern", "name_test_pattern", "owner_tag_pattern",
                                       "ticket_tag_pattern", "expiration_tag_pattern")]
    for section, key in patterns:
        _compile(config[section][key], f"{section}.{key}")
    for key in ("temp_tag_patterns", "test_tag_patterns", "protected_tag_patterns"):
        for pattern in config["lifecycle"][key]:
            _compile(pattern, f"lifecycle.{key}")
    return config, warnings


def _compile(pattern: str, label: str):
    try:
        return re.compile(pattern) if pattern else None
    except re.error as exc:
        raise ValueError(f"Invalid regular expression in {label}: {exc}") from None


def load_config(path) -> tuple:
    if path is None or not Path(path).is_file():
        return validate_config(None)
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except ValueError as exc:
        raise ValueError(f"Hygiene configuration is not valid JSON: {exc}") from None
    return validate_config(data)


def save_config(path, config: Dict[str, Any]) -> None:
    import os
    import tempfile
    validate_config(config)
    folder = os.path.dirname(os.path.abspath(path))
    fd, temporary = tempfile.mkstemp(prefix=".hygiene-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(config, stream, indent=2)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)


# -----------------------------
# Helpers
# -----------------------------
_DATE_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%Y/%m/%d",
                 "%m/%d/%Y %H:%M:%S", "%m/%d/%Y", "%m-%d-%Y", "%Y%m%d", "%a %b %d %H:%M:%S %Y")


def parse_timestamp(value) -> Optional[dt.datetime]:
    """PAN-OS epoch seconds, GUI export dates or ISO text; zero/blank/dash means unknown."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"-", "n/a", "none", "never", "unknown", "0"}:
        return None
    if re.fullmatch(r"\d{9,11}", text):
        return dt.datetime.fromtimestamp(int(text), dt.timezone.utc)
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        pass
    for fmt in _DATE_FORMATS:
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def _days(now: dt.datetime, value) -> Optional[int]:
    moment = parse_timestamp(value)
    return None if moment is None else max(0, (now - moment).days)


def _downgrade(severity: str) -> str:
    return SEVERITY_ORDER[min(len(SEVERITY_ORDER) - 1, SEVERITY_RANK[severity] + 1)]


def _is_any(values) -> bool:
    return "any" in tokens(values)


def _scope(rule) -> str:
    return f"{rule.scope}/{rule.location or 'local'}"


def _real_tags(rule) -> List[str]:
    return [t for t in rule.tags if t and t.lower() != "none"]


@lru_cache(maxsize=256)
def _keyword_pattern(keywords: tuple):
    words = [re.escape(k.lower()) for k in keywords if k]
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(words) + r")(?![a-z0-9])") if words else None


def _word_match(values, keywords) -> List[str]:
    """Whole-word, case-insensitive keyword match ('cde' matches 'CDE-Zone', not 'cDesktops')."""
    pattern = _keyword_pattern(tuple(keywords))
    if pattern is None:
        return []
    return [value for value in values if pattern.search(value.lower())]


class _Collector:
    def __init__(self):
        self.items: List[HygieneItem] = []
        self._seen = set()

    def add(self, analysis, code, severity, category, rule, message, recommendation, confidence="High",
            evidence="", framework="", control=""):
        identity = f"{rule.scope}|{rule.location}|{rule.name}|{code}"
        if identity in self._seen:
            return
        self._seen.add(identity)
        self.items.append(HygieneItem(hashlib.sha256(identity.encode()).hexdigest()[:16], analysis, code,
                                      CODE_TITLES.get(code, code), severity, category, rule.name, rule.position,
                                      _scope(rule), message, recommendation, confidence, evidence, framework, control))


class _Patterns:
    def __init__(self, config):
        life = config["lifecycle"]
        self.exclude_name = _compile(config["usage"]["exclude_name_re"], "usage.exclude_name_re")
        self.name = _compile(config["lint"]["name_regex"], "lint.name_regex")
        self.temp = [re.compile(p) for p in life["temp_tag_patterns"]]
        self.test = [re.compile(p) for p in life["test_tag_patterns"]]
        self.protected = [re.compile(p) for p in life["protected_tag_patterns"]]
        self.name_temp = _compile(life["name_temp_pattern"], "lifecycle.name_temp_pattern")
        self.name_test = _compile(life["name_test_pattern"], "lifecycle.name_test_pattern")
        self.owner = _compile(life["owner_tag_pattern"], "lifecycle.owner_tag_pattern")
        self.ticket = _compile(life["ticket_tag_pattern"], "lifecycle.ticket_tag_pattern")
        self.expiration = _compile(life["expiration_tag_pattern"], "lifecycle.expiration_tag_pattern")

    @staticmethod
    def any_match(patterns, values) -> bool:
        return any(p.search(v) for p in patterns for v in values)

    def classify_tag(self, tag: str) -> str:
        if self.any_match(self.temp, [tag]):
            return "TEMP"
        if self.any_match(self.test, [tag]):
            return "TEST"
        if self.owner and self.owner.search(tag):
            return "OWNER"
        if self.ticket and self.ticket.search(tag):
            return "TICKET"
        if self.expiration and self.expiration.search(tag):
            return "EXPIRATION"
        if self.any_match(self.protected, [tag]):
            return "PROTECTED"
        return "STANDARD"

    def expiration_of(self, tags):
        """Returns (date or None, raw tag or None)."""
        for tag in tags:
            match = self.expiration.search(tag) if self.expiration else None
            if match:
                return parse_timestamp(tag[match.end():].strip()), tag
        return None, None


# -----------------------------
# Analyses
# -----------------------------
def _analyze_usage(rules, config, patterns, now, out: _Collector, coverage, checkpoint):
    cfg = config["usage"]
    for rule in rules:
        checkpoint()
        if rule.disabled:
            continue
        if rule.hits_total is None:
            coverage["unknown"] += 1
            continue
        coverage["known"] += 1
        tags = _real_tags(rule)
        excluded = (rule.action in cfg["exclude_actions"]
                    or any(ex.lower() in tag.lower() for ex in cfg["exclude_tags"] for tag in tags)
                    or (patterns.exclude_name and patterns.exclude_name.search(rule.name))
                    or patterns.any_match(patterns.protected, tags))
        if excluded:
            coverage["protected"] += 1
            continue
        age = _days(now, rule.created)
        if age is not None and age < cfg["min_rule_age_days"]:
            coverage["recent"] += 1
            continue
        window = _days(now, rule.counter_since)
        short = window is not None and window < cfg["min_observation_days"]
        note = f" Counter window is only {window} days." if short else ""
        cold = _days(now, rule.last_hit)
        before = len(out.items)

        def add(code, severity, message, recommendation, confidence):
            if short:
                severity, confidence = _downgrade(severity), "Low"
            out.add("usage", code, severity, "Usage", rule, message + note, recommendation, confidence,
                    f"hits={rule.hits_total}; last_hit={rule.last_hit or 'none'}; counter_since={rule.counter_since or 'unknown'}; created={rule.created or 'unknown'}")

        if rule.hits_total == 0 and cold is None:
            if cfg["detect_zero_day_rules"] and age is not None:
                add("USE001", "High", f"Rule has never been hit since creation {age} days ago.",
                    "Confirm with the rule owner whether the access is still required; disable after sign-off.", "Medium")
            else:
                add("USE002", "Medium", "Counter reports zero hits and no last-hit time.",
                    "Verify counter resets and seasonal use before disabling.", "Medium")
        elif cold is not None:
            if cold >= cfg["delete_days"]:
                add("USE003", "High", f"No hits for {cold} days (removal review threshold {cfg['delete_days']}).",
                    "Candidate for removal after owner review and a disable-first observation period.", "High")
            elif cold >= cfg["disable_days"]:
                add("USE004", "Medium", f"No hits for {cold} days (disable review threshold {cfg['disable_days']}).",
                    "Candidate to disable after owner review.", "High")
            elif cold >= cfg["warning_days"]:
                add("USE005", "Info", f"No hits for {cold} days; entering the cold period.",
                    "Monitor; no action required yet.", "Medium")
        if len(out.items) == before and 0 < rule.hits_total <= cfg["low_hit_threshold"]:
            add("USE006", "Low", f"Very low hit count: {rule.hits_total} total.",
                "Review whether a narrower or temporary rule is more appropriate.", "Medium")


def _analyze_lint(rules, config, patterns, out: _Collector, warnings, checkpoint, resolver_for=None):
    cfg = config["lint"]
    resolver_for = resolver_for or (lambda scope: LITERAL_RESOLVER)
    has_descriptions = any(r.description for r in rules)
    if cfg["require_description"] and rules and not has_descriptions:
        warnings.append("No rule descriptions present in the source; description lint skipped (the export may omit them).")
    signatures = defaultdict(list)
    for rule in rules:
        checkpoint()
        if patterns.name and not patterns.name.search(rule.name):
            out.add("lint", "NAME001", "Low", "Naming", rule, f"Rule name '{rule.name}' does not match the naming convention.",
                    f"Rename to match: {cfg['name_regex']}", evidence=rule.name)
        if rule.disabled:
            if cfg["warn_disabled_rules"]:
                out.add("lint", "CFG001", "Low", "Configuration", rule, "Rule is disabled.",
                        "Re-enable or retire the rule after confirming ownership and retention requirements.")
            continue
        if cfg["require_description"] and has_descriptions and not rule.description.strip():
            out.add("lint", "DOC001", "Info", "Documentation", rule, "Rule has no description.",
                    "Document business intent, owner and change reference.")
        if rule.action == "allow":
            tags = _real_tags(rule)
            if cfg["forbid_any_src_on_allow"] and not rule.negate_source and _is_any(rule.source):
                out.add("lint", "SEC001", "High", "Security", rule, "Allow rule uses 'any' source address.",
                        "Restrict the source to specific addresses or address groups.", evidence="source=any")
            if cfg["forbid_any_dst_on_allow"] and not rule.negate_destination and _is_any(rule.destination):
                out.add("lint", "SEC002", "High", "Security", rule, "Allow rule uses 'any' destination address.",
                        "Restrict the destination to specific addresses or address groups.", evidence="destination=any")
            if cfg["forbid_any_service_on_allow"] and _is_any(rule.service):
                exempt = any(ex.lower() in tag.lower() for ex in cfg["allow_any_service_tags"] for tag in tags)
                if not exempt:
                    out.add("lint", "SEC003", "High", "Security", rule, "Allow rule uses 'any' service (all ports and protocols).",
                            "Use application-default or explicit service objects.", evidence="service=any")
            if cfg["forbid_any_app_on_allow"] and _is_any(rule.application):
                out.add("lint", "SEC004", "High", "Security", rule, "Allow rule uses 'any' application; App-ID enforcement is bypassed.",
                        "Specify applications or application groups.", evidence="application=any")
            if cfg["forbid_effective_any_on_allow"]:
                resolver = resolver_for(rule.scope)
                hidden = []
                for name, values, negated in (("source", rule.source, rule.negate_source),
                                              ("destination", rule.destination, rule.negate_destination)):
                    if negated or _is_any(values):
                        continue
                    if is_effectively_any(field_info(name, tokens(values), resolver)):
                        hidden.append(f"{name} {', '.join(sorted(values))}")
                if hidden:
                    out.add("lint", "SEC007", "High", "Security", rule,
                            "Allow rule's " + " and ".join(hidden) + " resolves to an entire IPv4 or IPv6 address space.",
                            "Replace the object with the specific networks the business need requires; an object "
                            "covering 0.0.0.0/0 or ::/0 is 'any' under another name.", evidence="; ".join(hidden))
            if cfg["forbid_any_zone_pair_on_allow"] and _is_any(rule.fromzone) and _is_any(rule.tozone):
                out.add("lint", "SEC005", "Medium", "Security", rule, "Allow rule matches any source zone to any destination zone.",
                        "Scope the rule to specific zone pairs.")
            if cfg["warn_no_profile_on_allow"] and (not rule.profile_setting or str(rule.profile_setting).strip().lower() in {"none", "-", "nan"}):
                out.add("lint", "SEC006", "Medium", "Security", rule, "Allow rule has no security profile recorded.",
                        "Attach a security profile group (antivirus, anti-spyware, vulnerability, URL, file blocking, WildFire).")
            if cfg["warn_no_logging_on_allow"] and rule.log_end is False and rule.log_start is not True:
                out.add("lint", "LOG001", "Medium", "Logging", rule, "Allow rule does not log at session start or end.",
                        "Enable Log at Session End and a log forwarding profile.")
        for code, values, limit_key, label in (("PERF001", rule.source, "max_sources_per_rule", "sources"),
                                               ("PERF002", rule.destination, "max_destinations_per_rule", "destinations"),
                                               ("PERF003", rule.application, "max_applications_per_rule", "applications")):
            limit = cfg[limit_key]
            if limit and len(values) > limit:
                out.add("lint", code, "Low", "Performance", rule, f"Rule references {len(values)} {label} (limit {limit}).",
                        "Consolidate members into a group object.")
        signature = tuple((f, tuple(sorted(tokens(getattr(rule, f))))) for f in MATCH_FIELDS) + (
            rule.negate_source, rule.negate_destination, rule.rule_type, rule.schedule or "")
        signatures[(rule.scope, rule.location, signature)].append(rule)
    for members in signatures.values():
        if len(members) < 2:
            continue
        members = sorted(members, key=lambda r: r.position)
        first = members[0]
        for later in members[1:]:
            if later.action != first.action and cfg["detect_contradictions"]:
                out.add("lint", "CON001", "High", "Contradiction", later,
                        f"Recorded match fields are identical to '{first.name}' (position {first.position}) but the action differs ({first.action} vs {later.action}).",
                        "Determine the intended action and remove the contradicting rule after review.",
                        confidence="Medium", evidence="Qualifiers absent from the source may still differ.")
            elif later.action == first.action and cfg["detect_duplicates"]:
                out.add("lint", "DUP001", "Medium", "Duplicate", later,
                        f"Recorded match fields and action are identical to '{first.name}' (position {first.position}).",
                        "Consolidate after confirming profiles, logging and ownership.",
                        confidence="Medium", evidence="Qualifiers absent from the source may still differ.")


def _analyze_lifecycle(rules, config, patterns, now, out: _Collector, checkpoint):
    cfg = config["lifecycle"]
    usage_enabled = config["usage"]["enabled"]
    for rule in rules:
        checkpoint()
        tags = _real_tags(rule)
        age = _days(now, rule.created)
        if rule.disabled:
            since = _days(now, rule.modified)
            if since is not None and since >= cfg["disabled_review_days"]:
                out.add("lifecycle", "LIF010", "Low", "Lifecycle", rule, f"Rule has been disabled and unmodified for {since} days.",
                        "Retire the rule if it is no longer required.", evidence=f"modified={rule.modified}")
            continue
        protected = patterns.any_match(patterns.protected, tags)
        temp_tags = [t for t in tags if patterns.any_match(patterns.temp, [t])]
        test_tags = [t for t in tags if patterns.any_match(patterns.test, [t])]
        temp = bool(temp_tags) or bool(cfg["scan_rule_names"] and patterns.name_temp and patterns.name_temp.search(rule.name))
        test = bool(test_tags) or bool(cfg["scan_rule_names"] and patterns.name_test and patterns.name_test.search(rule.name))

        def marker(matched):
            return "tags=" + "; ".join(matched) if matched else f"rule name '{rule.name}' matches the naming pattern"
        traffic = "usage unknown" if rule.hits_total is None else f"{rule.hits_total} hits recorded"
        if temp and not protected:
            limit = max(1, cfg["temp_rule_stale_days"])
            if age is None:
                severity, message = "Medium", "Temporary rule; creation date unknown."
            elif age > limit * 3:
                severity, message = "Critical", f"Temporary rule is {age} days old ({age // limit}x the {limit}-day threshold)."
            elif age > limit * 2:
                severity, message = "High", f"Temporary rule is {age} days old; it should have been removed."
            elif age > limit:
                severity, message = "Medium", f"Temporary rule is {age} days old; past the {limit}-day threshold."
            else:
                severity, message = "Low", f"Temporary rule is {age} days old; stale in {limit - age} days."
            out.add("lifecycle", "LIF001", severity, "Lifecycle", rule, f"{message} ({traffic})",
                    "Confirm the temporary need has ended and retire the rule.", evidence=marker(temp_tags))
        if test and not protected:
            limit = max(1, cfg["test_rule_stale_days"])
            if age is None:
                severity, message = "Medium", "Test rule; creation date unknown."
            elif age > limit * 2:
                severity, message = "High", f"Test rule is {age} days old."
            elif age > limit:
                severity, message = "Medium", f"Test rule is {age} days old; past the {limit}-day threshold."
            else:
                severity, message = "Low", f"Test rule is {age} days old."
            out.add("lifecycle", "LIF002", severity, "Lifecycle", rule, f"{message} ({traffic})",
                    "Remove test access once testing is complete.", evidence=marker(test_tags))
        expires, raw = patterns.expiration_of(tags)
        if raw and expires is None:
            out.add("lifecycle", "LIF006", "Low", "Lifecycle", rule, f"Expiration tag '{raw}' has no recognizable date.",
                    "Use an ISO date, for example exp:2026-12-31.")
        elif expires is not None:
            remaining = (expires - now).days
            if remaining < 0:
                out.add("lifecycle", "LIF004", "High", "Lifecycle", rule, f"Rule expired {-remaining} days ago ({expires.date()}); {traffic}.",
                        "Retire the rule or renew the expiration with an approved change.", evidence=raw)
            elif remaining <= cfg["expiring_warning_days"]:
                out.add("lifecycle", "LIF005", "Medium", "Lifecycle", rule, f"Rule expires in {remaining} days ({expires.date()}).",
                        "Plan retirement or renewal.", evidence=raw)
        elif temp and cfg["require_expiration_on_temp"] and not protected:
            out.add("lifecycle", "LIF003", "Medium", "Lifecycle", rule, "Temporary rule has no expiration tag.",
                    "Add an expiration tag such as exp:YYYY-MM-DD.")
        if cfg["require_owner_tag"] and not (patterns.owner and any(patterns.owner.search(t) for t in tags)):
            out.add("lifecycle", "LIF007", "Low", "Ownership", rule, "Rule has no owner tag.",
                    "Tag an accountable owner, for example owner:network-team.")
        if cfg["require_ticket_reference"] and not (patterns.ticket and any(patterns.ticket.search(t) for t in tags)):
            out.add("lifecycle", "LIF008", "Low", "Ownership", rule, "Rule has no change or ticket reference tag.",
                    "Tag the approving change, for example chg:CHG0012345.")
        # Usage hygiene already scores zero-hit rules; only report here when it is switched off.
        if not usage_enabled and age is not None and age >= cfg["age_review_days"] and rule.hits_total == 0 and not protected:
            out.add("lifecycle", "LIF009", "High", "Lifecycle", rule, f"Rule is {age} days old and the counter reports zero hits.",
                    "Recertify the business need with the owner.", confidence="Medium")


def _analyze_compliance(rules, config, out: _Collector, checkpoint):
    cfg = config["compliance"]
    untrusted_kw, pci_kw, phi_kw = cfg["untrusted_zone_keywords"], cfg["pci_zone_keywords"], cfg["phi_zone_keywords"]
    for rule in rules:
        checkpoint()
        if rule.disabled or rule.action != "allow":
            continue
        from_any, to_zones = _is_any(rule.fromzone), sorted(tokens(rule.tozone))
        untrusted = ["any"] if from_any else _word_match(rule.fromzone, untrusted_kw)
        no_profile = not rule.profile_setting or str(rule.profile_setting).strip().lower() in {"none", "-", "nan"}
        zones = f"from={', '.join(rule.fromzone)}; to={', '.join(rule.tozone)}"

        def add(framework, code, severity, message, remediation, confidence="Medium"):
            out.add("compliance", code, severity, framework, rule, message, remediation, confidence, zones,
                    framework, code.split("-", 1)[1])

        if cfg["enable_pci_dss"]:
            pci = _word_match(to_zones, pci_kw)
            if pci and not rule.negate_source and _is_any(rule.source):
                add("PCI DSS v4.0", "PCI-1.3.1", "Critical", f"Allow rule permits any source into cardholder zone {', '.join(pci)}.",
                    "Restrict inbound CDE traffic to the specific authorized sources.")
            if pci and untrusted:
                add("PCI DSS v4.0", "PCI-1.4.2", "Critical", f"Allow rule permits untrusted zone {', '.join(untrusted)} directly into cardholder zone {', '.join(pci)}.",
                    "Terminate untrusted traffic in a DMZ or proxy before the CDE.")
        if cfg["enable_hipaa"]:
            phi = _word_match(to_zones, phi_kw)
            if phi and untrusted:
                add("HIPAA Security Rule", "HIPAA-164.312(e)(1)", "Critical", f"Untrusted zone {', '.join(untrusted)} is allowed into PHI zone {', '.join(phi)}.",
                    "Restrict and encrypt access to PHI systems through approved gateways.")
            if phi and rule.log_end is False and rule.log_start is not True:
                add("HIPAA Security Rule", "HIPAA-164.312(b)", "High", "Allow rule into a PHI zone does not generate traffic logs.",
                    "Enable session-end logging and forward logs to the audit repository.")
        if cfg["enable_nist"]:
            if untrusted and not rule.negate_destination and _is_any(rule.destination):
                add("NIST SP 800-53", "NIST-AC-4", "High", "Untrusted-zone allow rule reaches any destination address.",
                    "Enforce information flow to specific destinations.")
            if untrusted and no_profile:
                add("NIST SP 800-53", "NIST-SI-3", "High", "Untrusted-zone allow rule has no security profile for malicious code protection.",
                    "Attach threat prevention profiles to rules accepting untrusted traffic.")
            if rule.log_end is False and rule.log_start is not True:
                add("NIST SP 800-53", "NIST-AU-12", "Medium", "Allow rule does not generate audit records.",
                    "Enable session-end logging.")
            if _is_any(rule.application) and _is_any(rule.service):
                add("NIST SP 800-53", "NIST-CM-7", "Medium", "Allow rule permits any application on any service.",
                    "Apply least functionality with explicit applications and application-default service.")
        if cfg["enable_cis"] and untrusted:
            sensitive = _word_match(list(rule.application) + list(rule.service), cfg["sensitive_services"])
            if sensitive:
                add("CIS Benchmark (heuristic)", "CIS-MGMT", "High", f"Sensitive service {', '.join(sorted(set(sensitive)))} is allowed from untrusted zone {', '.join(untrusted)}.",
                    "Restrict management and file-sharing services to trusted administrative sources or VPN.")
            if _is_any(rule.service):
                add("CIS Benchmark (heuristic)", "CIS-SVC", "High", "Service 'any' is allowed from an untrusted zone.",
                    "Use application-default or explicit services for inbound rules.")
        if cfg["enable_sox"]:
            ticket = re.compile(config["lifecycle"]["ticket_tag_pattern"])
            if not any(ticket.search(t) for t in _real_tags(rule)):
                add("SOX ITGC", "SOX-ITGC", "Low", "Allow rule has no change-management reference tag.",
                    "Tag each rule with its approved change record.", confidence="High")


def _tag_catalog(rules, patterns, now) -> List[TagEntry]:
    usage = defaultdict(lambda: {"rules": [], "enabled": 0, "disabled": 0})
    for rule in rules:
        for tag in _real_tags(rule):
            entry = usage[tag]
            entry["rules"].append(rule.name)
            entry["disabled" if rule.disabled else "enabled"] += 1
    normalized = defaultdict(list)
    for tag in usage:
        normalized[re.sub(r"[\s_\-.:]+", "", tag.lower())].append(tag)
    catalog = []
    for tag, entry in usage.items():
        classification = patterns.classify_tag(tag)
        frequency = len(entry["rules"])
        variants = [t for t in normalized[re.sub(r"[\s_\-.:]+", "", tag.lower())] if t != tag]
        if variants:
            canonical = max([tag] + variants, key=lambda t: (len(usage[t]["rules"]), t))
            action, reason = ("Keep", f"Canonical spelling for variants: {', '.join(variants)}") if canonical == tag else \
                ("Consolidate", f"Spelling variant of '{canonical}'")
        elif classification == "EXPIRATION":
            expires, _ = patterns.expiration_of([tag])
            action, reason = ("Review", "Expiration date has passed") if expires and expires < now else ("Keep", "Expiration marker")
        elif entry["enabled"] == 0:
            action, reason = "Review", "Used only by disabled rules"
        elif classification in {"TEMP", "TEST"}:
            action, reason = "Review", f"{classification.title()} marker on {entry['enabled']} enabled rule(s)"
        elif frequency == 1 and classification == "STANDARD":
            action, reason = "Review", "Single-use tag; confirm it belongs in the taxonomy"
        else:
            action, reason = "Keep", "In use"
        catalog.append(TagEntry(tag, classification, frequency, entry["enabled"], entry["disabled"],
                                sorted(entry["rules"]), action, reason))
    return sorted(catalog, key=lambda t: (-t.frequency, t.tag.lower()))


def _score(items, rule_count) -> float:
    per_rule = defaultdict(float)
    for item in items:
        per_rule[(item.scope, item.rule)] += PENALTY[item.severity]
    burden = sum(min(25.0, value) for value in per_rule.values()) / max(1, rule_count)
    return round(max(0.0, 100.0 - burden * 4.0), 1)


def grade_for(score: Optional[float]) -> str:
    if score is None:
        return "N/A"
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"


def _density(rules, items, shadows, scores) -> Dict[str, Any]:
    enabled = [r for r in rules if not r.disabled]
    addresses, services, apps = set(), set(), set()
    address_refs = service_refs = 0
    conditions = []
    for rule in enabled:
        srcdst = [v for v in list(rule.source) + list(rule.destination) if v != "any"]
        svc = [v for v in rule.service if v not in {"any", "application-default"}]
        addresses.update(srcdst)
        services.update(svc)
        apps.update(v for v in rule.application if v != "any")
        address_refs += len(srcdst)
        service_refs += len(svc)
        conditions.append(sum(len([v for v in tokens(getattr(rule, f)) if v != "any"]) for f in MATCH_FIELDS))
    known = [r for r in enabled if r.hits_total is not None]
    zero = [r for r in known if r.hits_total == 0]
    lint_rules = {(i.scope, i.rule) for i in items if i.analysis == "lint"}
    count = max(1, len(enabled))
    avg_conditions = round(sum(conditions) / count, 2) if conditions else 0.0
    debt = None if scores.get("overall") is None else round(100.0 - scores["overall"], 1)
    recommendations = []
    security = sum(1 for i in items if i.category == "Security")
    if security:
        recommendations.append(f"Tighten {security} overly permissive allow-rule attributes (any source/destination/application/service).")
    if zero:
        recommendations.append(f"Recertify {len(zero)} enabled rules with zero observed hits.")
    if shadows:
        recommendations.append(f"Resolve {len(shadows)} shadowed or duplicate rules.")
    temps = sum(1 for i in items if i.code in {"LIF001", "LIF002", "LIF004"})
    if temps:
        recommendations.append(f"Retire or renew {temps} temporary, test or expired rules.")
    owners = sum(1 for i in items if i.code == "LIF007")
    if owners:
        recommendations.append(f"Assign owners to {owners} rules.")
    return {
        "total_rules": len(rules), "enabled_rules": len(enabled), "disabled_rules": len(rules) - len(enabled),
        "unique_address_objects": len(addresses), "total_address_references": address_refs,
        "unique_service_objects": len(services), "total_service_references": service_refs,
        "unique_applications": len(apps),
        "object_reuse_ratio": round(address_refs / len(addresses), 2) if addresses else 0.0,
        "zero_hit_ratio": round(len(zero) / len(known), 3) if known else None,
        "overlap_density": round(len(shadows) / count, 3),
        "lint_violation_rate": round(len(lint_rules) / count, 3),
        "avg_conditions_per_rule": avg_conditions,
        "max_conditions_per_rule": max(conditions) if conditions else 0,
        "disabled_ratio": round((len(rules) - len(enabled)) / max(1, len(rules)), 3),
        "complexity_index": round(avg_conditions * (1 + (len(rules) - len(enabled)) / max(1, len(rules))), 2),
        "security_debt_score": debt,
        "security_debt_grade": grade_for(scores.get("overall")),
        "top_recommendations": recommendations,
    }


def _top_issues(items) -> List[Dict[str, Any]]:
    groups = defaultdict(list)
    for item in items:
        if item.severity != "Info":
            groups[(item.analysis, item.code)].append(item)
    issues = []
    for (analysis, code), members in groups.items():
        severity = min((m.severity for m in members), key=SEVERITY_RANK.get)
        issues.append({"analysis": analysis, "code": code, "title": CODE_TITLES.get(code, code), "severity": severity,
                       "count": len(members), "example_rule": members[0].rule})
    return sorted(issues, key=lambda i: (SEVERITY_RANK[i["severity"]], -i["count"], i["code"]))[:15]


def compute_scores(items, rules, shadows, coverage, config) -> Dict[str, Optional[float]]:
    """Per-dimension and weighted overall health scores for a set of hygiene items (validated config)."""
    enabled = sum(1 for r in rules if not r.disabled)
    complete = sum(1 for r in rules if not r.disabled and not r.incomplete_fields)
    by = defaultdict(list)
    for item in items:
        by[item.analysis].append(item)
    scores: Dict[str, Optional[float]] = {
        "shadow": round(max(0.0, 100.0 - len(shadows or []) / max(1, complete) * 100.0), 1) if complete or not enabled else None,
        "usage": _score(by["usage"], coverage["known"]) if coverage.get("known") else None,
        "lint": _score([i for i in by["lint"] if i.category != "Security"], len(rules)),
        "lifecycle": _score(by["lifecycle"], len(rules)),
        "compliance": _score(by["compliance"], enabled),
        "security": _score([i for i in by["lint"] if i.category == "Security"], enabled),
    }
    if not config["usage"]["enabled"]:
        scores["usage"] = None
    for name in ("lint", "lifecycle", "compliance"):
        if not config[name]["enabled"]:
            scores[name] = None
    if not config["lint"]["enabled"]:
        scores["security"] = None
    weights = config["scoring"]["weights"]
    available = {k: v for k, v in scores.items() if v is not None and weights.get(k, 0) > 0}
    total_weight = sum(weights[k] for k in available)
    scores["overall"] = round(sum(v * weights[k] for k, v in available.items()) / total_weight, 1) if total_weight else None
    return scores


def run_hygiene(rules, shadows=None, config=None, cancel=None, now=None, objects=None) -> HygieneReport:
    config, warnings = validate_config(config) if config is not None else (default_config(), [])
    now = now or dt.datetime.now(dt.timezone.utc)
    shadows = shadows or []

    def checkpoint():
        if cancel is not None and cancel.is_set():
            raise AnalysisCancelled("Analysis cancelled")

    patterns = _Patterns(config)
    out = _Collector()
    coverage = {"known": 0, "unknown": 0, "protected": 0, "recent": 0}
    if config["usage"]["enabled"]:
        _analyze_usage(rules, config, patterns, now, out, coverage, checkpoint)
    if config["lint"]["enabled"]:
        _analyze_lint(rules, config, patterns, out, warnings, checkpoint,
                      (lambda scope: objects.resolver(scope)) if objects is not None else None)
    if config["lifecycle"]["enabled"]:
        _analyze_lifecycle(rules, config, patterns, now, out, checkpoint)
    if config["compliance"]["enabled"]:
        _analyze_compliance(rules, config, out, checkpoint)
    if rules and not any(r.created for r in rules):
        warnings.append("No rule creation dates present; age-based usage and lifecycle checks are limited.")
    if coverage["unknown"] and not coverage["known"]:
        warnings.append("No hit counters available; usage hygiene is not scored.")

    items = sorted(out.items, key=lambda i: (SEVERITY_RANK[i.severity], i.analysis, i.scope, i.position, i.code))
    by = defaultdict(list)
    for item in items:
        by[item.analysis].append(item)
    if any(not r.disabled for r in rules) and not any(not r.disabled and not r.incomplete_fields for r in rules):
        warnings.append("Shadow analysis was suppressed for incomplete data; the shadow score is not rated.")
    scores = compute_scores(items, rules, shadows, coverage, config)
    breakdown = {s: sum(1 for i in items if i.severity == s) for s in SEVERITY_ORDER}
    counts = {a: len(by[a]) for a in ANALYSES}
    counts["total"] = len(items)
    return HygieneReport(
        version=HYGIENE_VERSION, generated_at=now.isoformat(),
        config_sha256=hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest(),
        items=items, tags=_tag_catalog(rules, patterns, now), scores=scores, grade=grade_for(scores["overall"]),
        severity_breakdown=breakdown, counts=counts, density=_density(rules, items, shadows, scores),
        top_issues=_top_issues(items), usage_coverage=coverage, warnings=warnings)


# -----------------------------
# Trend against earlier audit bundles
# -----------------------------
def find_previous_summary(output_dir, source: str) -> Optional[Dict[str, Any]]:
    folder = Path(output_dir) if output_dir else None
    if folder is None or not folder.is_dir():
        return None
    best = None
    candidates = list(folder.glob("panos_*/hygiene_summary.json")) + list(folder.glob("panos_estate_*/*/hygiene_summary.json"))
    for candidate in candidates:
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("source") == source and (
                best is None or str(data.get("generated_at", "")) > str(best.get("generated_at", ""))):
            best = data
    return best


def compute_trend(report: HygieneReport, previous: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not previous or not isinstance(previous.get("scores"), dict):
        return None
    before, after = previous["scores"].get("overall"), report.scores.get("overall")
    delta = None if before is None or after is None else round(after - before, 1)
    counts = previous.get("counts") or {}
    return {
        "previous_run": previous.get("generated_at", ""),
        "overall_delta": delta,
        "deltas": {k: report.counts.get(k, 0) - int(counts.get(k, 0)) for k in list(ANALYSES) + ["total"]},
        "direction": "unknown" if delta is None else "improving" if delta >= 1 else "degrading" if delta <= -1 else "stable",
    }


def attach_trend(result, output_dir) -> None:
    report = getattr(result, "hygiene", None)
    if report is not None:
        report.trend = compute_trend(report, find_previous_summary(output_dir, result.metadata.get("source", "")))
