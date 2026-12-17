"""Bounded HTTPS XML API client. Only key generation, running-config reads and a short
allowlist of read-only operational commands exist; there is no code path that writes."""
from __future__ import annotations

import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from objects import OBJECT_CONTAINERS, ObjectNamespace, container_from_response, parse_dg_parents
from policy_core import RuleLike, AnalysisCancelled, parse_bool, parse_hits
from provenance import CollectionLog

MAX_RESPONSE_BYTES = 32 * 1024 * 1024
DEVICE_ROOT = "/config/devices/entry[@name='localhost.localdomain']"
SCOPE_NOTE = "Selected running rulebase only; inherited, shared, pushed and default rules are not combined into an effective policy."
PANORAMA_COUNTER_NOTE = "Panorama counters are not aggregated across managed firewalls; usage remains unknown."
SYSTEM_INFO_FIELDS = ("hostname", "ip-address", "model", "serial", "sw-version", "family", "app-version",
                      "threat-version", "av-version", "wildfire-version", "uptime", "multi-vsys", "system-mode",
                      "vm-mode", "operational-mode", "devicename")


class APIError(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise APIError("API redirects are refused. Use the management endpoint directly.")


def normalize_endpoint(value):
    value = value.strip()
    parsed = urllib.parse.urlsplit(value if "://" in value else "https://" + value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in {"", "/", "/api", "/api/"}):
        raise ValueError("Use an HTTPS management hostname or URL without credentials, query parameters or a custom path.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid management port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid management port")
    return urllib.parse.urlunsplit(("https", parsed.netloc, "/api/", "", ""))


def xpath_literal(value):
    if not value.strip() or any(ord(c) < 32 for c in value):
        raise ValueError("Scope name must be nonempty and contain no control characters")
    if "'" not in value:
        return "'" + value + "'"
    if '"' not in value:
        return '"' + value + '"'
    return "concat(" + ",\"'\",".join("'" + part + "'" for part in value.split("'")) + ")"


def rulebase_xpath(scope, rulebase):
    """Running-config xpath of one Security rulebase: firewall VSYS, Panorama device group or Panorama shared."""
    if rulebase not in {"local", "pre", "post"}:
        raise ValueError("Rulebase must be local, pre or post")
    if rulebase == "local":
        if scope == "shared":
            raise ValueError("The shared scope has pre and post rulebases only")
        return f"{DEVICE_ROOT}/vsys/entry[@name={xpath_literal(scope)}]/rulebase/security/rules"
    if scope == "shared":
        return f"/config/shared/{rulebase}-rulebase/security/rules"
    return f"{DEVICE_ROOT}/device-group/entry[@name={xpath_literal(scope)}]/{rulebase}-rulebase/security/rules"


def _validate_timeout(timeout):
    if not 1 <= float(timeout) <= 300:
        raise ValueError("Timeout must be between 1 and 300 seconds")
    return float(timeout)


def build_opener(ca_file=None):
    context = ssl.create_default_context(cafile=ca_file or None)
    return context, urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))


def post_xml(opener, endpoint, parameters, headers, timeout, cancel, action="read", redact=(), stats=None):
    """POST form parameters, enforce size/DTD limits and bounded retries, return the success root."""
    request = urllib.request.Request(endpoint, data=urllib.parse.urlencode(parameters).encode(),
                                     headers={**headers, "Content-Type": "application/x-www-form-urlencoded"})
    for attempt in range(3):
        if cancel.is_set():
            raise AnalysisCancelled("Analysis cancelled")
        if stats is not None:
            stats["attempts"] = attempt + 1
        try:
            with opener.open(request, timeout=timeout) as response:
                content = response.read(MAX_RESPONSE_BYTES + 1)
            if stats is not None:
                stats["bytes"] = len(content)
            if len(content) > MAX_RESPONSE_BYTES:
                raise APIError("API response exceeds the 32 MiB safety limit; select a smaller policy scope")
            if b"\x00" in content or b"<!DOCTYPE" in content.upper() or b"<!ENTITY" in content.upper():
                raise APIError("DTD/entity declarations are not accepted in API responses")
            root = ET.fromstring(content)
            if root.tag != "response" or root.get("status") != "success":
                code = root.get("code", "unknown")
                if action == "keygen":
                    raise APIError(f"PAN-OS rejected key generation (code {code}); verify the username, password and XML API role permissions")
                raise APIError(f"PAN-OS rejected the read request (code {code}); verify scope and API permissions")
            return root
        except urllib.error.HTTPError as exc:
            if exc.code in {429, 502, 503, 504} and attempt < 2:
                if cancel.wait(0.5 * 2 ** attempt):
                    raise AnalysisCancelled("Analysis cancelled")
                continue
            if action == "keygen" and exc.code in {401, 403}:
                raise APIError("Authentication failed; verify the username and password") from None
            raise APIError(f"Management API returned HTTP {exc.code}; verify endpoint and read permissions") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise APIError("Unable to reach management API; check DNS, connectivity, timeout and trusted CA certificate") from None
        except ET.ParseError:
            raise APIError("Management API returned malformed XML") from None


def generate_api_key(api_url, username, password, ca_file=None, timeout=30, cancel=None):
    """Exchange administrator credentials for an API key (type=keygen).

    Credentials travel only in the TLS-protected POST body, never in the URL. Neither the password
    nor the returned key is written anywhere or included in error messages.
    """
    endpoint = normalize_endpoint(api_url)
    if not username.strip() or any(ord(c) < 32 for c in username):
        raise ValueError("Username is required and cannot contain control characters")
    if not password or any(ord(c) < 32 and c not in "\t" for c in password):
        raise ValueError("Password is required and cannot contain control characters")
    _, opener = build_opener(ca_file)
    try:
        root = post_xml(opener, endpoint, {"type": "keygen", "user": username.strip(), "password": password}, {},
                        _validate_timeout(timeout), cancel or threading.Event(), action="keygen")
    except APIError as exc:
        message = str(exc)
        for secret in (password, username):
            if secret:
                message = message.replace(secret, "[redacted]")
        raise APIError(message) from None
    key = (root.findtext("./result/key") or "").strip()
    if not key:
        raise APIError("Key generation succeeded but no key was returned")
    return key


def parse_rule_entries(root, scope, location):
    if root.tag == "rules":
        entries = root.findall("./entry")
    elif root.tag == "response":
        entries = root.findall("./result/rules/entry")
        if not entries:
            entries = root.findall("./result/security/rules/entry")
    else:
        raise APIError("Unexpected configuration response structure")
    rules = []
    known = {"from", "to", "source", "destination", "application", "service", "source-user", "category",
             "schedule", "log-setting", "log-start", "log-end", "profile-setting", "disabled", "negate-source",
             "negate-destination", "tag", "rule-type", "source-hip", "destination-hip", "description", "target"}
    for position, entry in enumerate(entries, 1):
        name, action = entry.get("name"), entry.findtext("action")
        if not name or action not in {"allow", "deny", "drop", "reset-client", "reset-server", "reset-both"}:
            raise APIError(f"Invalid rule name or action at position {position}")
        members = lambda tag: [n.text for n in entry.findall(f"{tag}/member") if n.text] or ["any"]
        profile = entry.find("profile-setting")
        extra = {node.tag: ET.tostring(node, encoding="unicode") for node in entry if node.tag not in known | {"action"}}
        # Target can constrain Panorama applicability; preserve it as a qualifier.
        target = entry.find("target")
        if target is not None:
            extra["target"] = ET.tostring(target, encoding="unicode")
        rules.append(RuleLike(
            name=name, position=position, action=action, fromzone=members("from"), tozone=members("to"),
            source=members("source"), destination=members("destination"), application=members("application"),
            service=members("service") if entry.find("service") is not None else ["application-default"],
            source_user=members("source-user"), url_category=members("category"),
            schedule=entry.findtext("schedule"), log_setting=entry.findtext("log-setting"),
            log_start=parse_bool(entry.findtext("log-start")), log_end=parse_bool(entry.findtext("log-end")),
            profile_setting=ET.tostring(profile, encoding="unicode") if profile is not None and len(profile) else None,
            disabled=parse_bool(entry.findtext("disabled"), False),
            negate_source=parse_bool(entry.findtext("negate-source"), False),
            negate_destination=parse_bool(entry.findtext("negate-destination"), False), location=location,
            tags=[n.text for n in entry.findall("tag/member") if n.text],
            rule_type=entry.findtext("rule-type") or "universal", source_device=members("source-hip"),
            destination_device=members("destination-hip"), scope=scope,
            description=entry.findtext("description") or "", uuid=entry.get("uuid", ""), extra_qualifiers=extra,
        ))
    if not entries and root.tag == "response":
        result = root.find("result")
        if result is None or (len(result) and result.find("rules") is None and result.find("security/rules") is None):
            raise APIError("Unexpected policy response; the requested rules could not be identified")
    return rules


def device_type_of(info):
    model = info.get("model", "").lower()
    panorama = ("panorama" in model or bool(re.match(r"^m-\d+", model))
                or info.get("system-mode", "").lower() in {"panorama", "management-only", "log-collector"})
    return "panorama" if panorama else "firewall"


def parse_system_info(root):
    system = root.find("./result/system")
    if system is None:
        raise APIError("Unexpected system information response")
    info = {name: (system.findtext(name) or "").strip() for name in SYSTEM_INFO_FIELDS if system.find(name) is not None}
    info["device_type"] = device_type_of(info)
    return info


def parse_scope_names(root):
    result = root.find("result")
    if result is None:
        raise APIError("Unexpected scope discovery response")
    containers = [result] + [child for child in result if child.tag in {"vsys", "device-group"}]
    names = []
    for container in containers:
        for entry in container.findall("entry"):
            name = entry.get("name")
            if name and name not in names:
                names.append(name)
    return names


def hit_count_command(vsys):
    xpath_literal(vsys)
    show = ET.Element("show")
    names = ET.SubElement(ET.SubElement(ET.SubElement(show, "rule-hit-count"), "vsys"), "vsys-name")
    entry = ET.SubElement(names, "entry", {"name": vsys})
    security = ET.SubElement(ET.SubElement(entry, "rule-base"), "entry", {"name": "security"})
    ET.SubElement(ET.SubElement(security, "rules"), "all")
    return ET.tostring(show, encoding="unicode")


def parse_hit_counts(root, vsys):
    counts = {}
    for scope_entry in root.findall("./result/rule-hit-count/vsys/entry"):
        if scope_entry.get("name") != vsys:
            continue
        for base_entry in scope_entry.findall("./rule-base/entry"):
            if base_entry.get("name") != "security":
                continue
            for node in base_entry.findall("./rules/entry"):
                if node.find("hit-count") is None or not node.get("name"):
                    continue
                counts[node.get("name")] = {"total": parse_hits(node.findtext("hit-count")),
                    "last": node.findtext("last-hit-timestamp") or node.findtext("last-hit-time"),
                    "since": node.findtext("last-reset-timestamp"), "first": node.findtext("first-hit-timestamp"),
                    "created": node.findtext("rule-creation-timestamp") or "",
                    "modified": node.findtext("rule-modification-timestamp") or ""}
    return counts


def object_base_xpath(scope, device_type):
    """Running-config xpath of the node holding a scope's objects: shared, a VSYS or a device group."""
    if scope == "shared":
        return "/config/shared"
    container = "device-group" if device_type == "panorama" else "vsys"
    return f"{DEVICE_ROOT}/{container}/entry[@name={xpath_literal(scope)}]"


DG_HIERARCHY_XPATHS = ("/config/readonly/devices/entry[@name='localhost.localdomain']/device-group",
                       "/config/readonly/dg-meta-data/dg-info")


def describe_operation(parameters):
    """Collection-log label for a request; never includes credentials."""
    kind = parameters.get("type")
    if kind == "config":
        return f"config {parameters.get('action')}", parameters.get("xpath", "")
    if kind == "op":
        try:
            node = ET.fromstring(parameters.get("cmd", ""))
        except ET.ParseError:
            return "op", "(unparsable command)"
        words = []
        while node is not None:
            words.append(node.tag + (f" {node.get('name')}" if node.get("name") else ""))
            node = node[0] if len(node) else None
        return "op", " ".join(words)
    return kind or "request", ""


def is_read_only(parameters):
    kind = parameters.get("type")
    if kind == "config":
        return parameters.get("action") in {"show", "get"} and set(parameters) <= {"type", "action", "xpath"}
    if kind == "op":
        try:
            command = ET.fromstring(parameters.get("cmd", ""))
        except ET.ParseError:
            return False
        if command.tag != "show" or len(command) != 1:
            return False
        child = command[0]
        if child.tag == "rule-hit-count":
            return True
        return child.tag == "system" and len(child) == 1 and child[0].tag == "info" and len(child[0]) == 0
    return False


class PanOSReader:
    transport = "api"

    def __init__(self, api_url, api_key, vsys="vsys1", rulebase="local", ca_file=None, timeout=30, cancel=None):
        self.endpoint = normalize_endpoint(api_url)
        if not api_key.strip() or any(ord(c) < 32 for c in api_key):
            raise ValueError("API key is required and cannot contain control characters")
        if rulebase not in {"local", "pre", "post"}:
            raise ValueError("Rulebase must be local, pre or post")
        self.timeout = _validate_timeout(timeout)
        xpath_literal(vsys)
        self._api_key = api_key.strip()
        self.vsys, self.rulebase = vsys, rulebase
        self.available_vsys = [vsys]
        self.cancel = cancel or threading.Event()
        self.warnings = []
        self.collection = CollectionLog()
        self.context, self.opener = build_opener(ca_file)

    def _request(self, parameters):
        # Defense in depth: no write actions and no arbitrary operational commands.
        if not is_read_only(parameters):
            raise APIError("Only running configuration, system information and rule hit-count reads are permitted")
        operation, target = describe_operation(parameters)
        stats, started = {}, self.collection.start()
        try:
            root = post_xml(self.opener, self.endpoint, parameters, {"X-PAN-KEY": self._api_key}, self.timeout,
                            self.cancel, stats=stats)
        except AnalysisCancelled:
            self.collection.record("api", operation, target, started, stats.get("bytes"), "cancelled")
            raise
        except APIError as exc:
            self.collection.record("api", operation, target, started, stats.get("bytes"), "error", str(exc))
            raise
        detail = f"{stats['attempts']} attempts" if stats.get("attempts", 1) > 1 else ""
        self.collection.record("api", operation, target, started, stats.get("bytes"), "ok", detail)
        return root

    def close(self):
        pass

    def fetch_rules_for(self, scope, rulebase):
        root = self._request({"type": "config", "action": "show", "xpath": rulebase_xpath(scope, rulebase)})
        return parse_rule_entries(root, scope, rulebase)

    def fetch_rules(self):
        rules = self.fetch_rules_for(self.vsys, self.rulebase)
        if SCOPE_NOTE not in self.warnings:
            self.warnings.append(SCOPE_NOTE)
        return rules

    def fetch_system_info(self):
        return parse_system_info(self._request({"type": "op", "cmd": "<show><system><info/></system></show>"}))

    def discover_scopes(self, device_type=None):
        """List VSYS names (firewall) or device-group names (Panorama)."""
        device_type = device_type or self.fetch_system_info()["device_type"]
        container = "device-group" if device_type == "panorama" else "vsys"
        try:
            root = self._request({"type": "config", "action": "get", "xpath": f"{DEVICE_ROOT}/{container}/entry/@name"})
            names = parse_scope_names(root)
        except APIError:
            names = []
        if not names:
            names = parse_scope_names(self._request({"type": "config", "action": "show", "xpath": f"{DEVICE_ROOT}/{container}"}))
        return names

    def test_connection(self):
        """Authenticated round trip: system info plus a read of the selected rulebase."""
        started = time.monotonic()
        info = self.fetch_system_info()
        latency = round((time.monotonic() - started) * 1000)
        rules = self.fetch_rules()
        notes = []
        if info["device_type"] == "panorama" and self.rulebase == "local":
            notes.append("Device reports Panorama; select the pre or post rulebase and a device group.")
        if info["device_type"] == "firewall" and self.rulebase != "local":
            notes.append("Device reports a firewall; select the local rulebase and a VSYS.")
        return {"latency_ms": latency, "device": info, "rule_count": len(rules), "notes": notes}

    def fetch_hit_counts_for(self, scope, rulebase):
        if rulebase != "local":
            if PANORAMA_COUNTER_NOTE not in self.warnings:
                self.warnings.append(PANORAMA_COUNTER_NOTE)
            return {}
        try:
            counts = parse_hit_counts(self._request({"type": "op", "cmd": hit_count_command(scope)}), scope)
            if not counts:
                self.warnings.append(f"No rule hit counters returned for {scope}; usage remains unknown.")
            return counts
        except (APIError, ValueError) as exc:
            self.warnings.append(f"Counters unavailable: {exc}. Usage remains unknown.")
            return {}

    def fetch_hit_counts(self, vsys=None):
        if vsys is not None and vsys != self.vsys:
            raise ValueError("Counter scope must match the selected policy scope")
        return self.fetch_hit_counts_for(self.vsys, self.rulebase)

    def fetch_object_namespace(self, scope, device_type="firewall"):
        """Address, service and application objects of one namespace (one read-only config read per container)."""
        base = object_base_xpath(scope, device_type)
        namespace, failed = ObjectNamespace(scope), []
        for tag in OBJECT_CONTAINERS:
            try:
                root = self._request({"type": "config", "action": "show", "xpath": f"{base}/{tag}"})
            except APIError:
                failed.append(tag)
                continue
            namespace.merge_container(tag, container_from_response(root, tag))
        if len(failed) == len(OBJECT_CONTAINERS):
            raise APIError(f"no object container could be read for {scope}")
        if failed:
            self.warnings.append(f"Objects for {scope}: could not read {', '.join(failed)}; those object types are "
                                 f"compared as literal identities.")
        return namespace

    def fetch_dg_parents(self):
        """Panorama device-group parents from the read-only section of the running configuration."""
        last = None
        for xpath in DG_HIERARCHY_XPATHS:
            try:
                parents = parse_dg_parents(self._request({"type": "config", "action": "show", "xpath": xpath}))
            except APIError as exc:
                last = exc
                continue
            if parents:
                return parents
        if last is not None:
            raise last
        return {}
