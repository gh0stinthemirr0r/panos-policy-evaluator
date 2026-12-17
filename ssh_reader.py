"""Read-only SSH CLI fallback for pulling Security policy when an XML API key is not available.

The session sends only a fixed allowlist of commands: three per-session CLI display settings
(pager off and XML output formats, which change no configuration) and `show` commands built
from validated scope names. Host keys are pinned by SHA-256 fingerprint; an unknown or changed
key aborts the connection before any credential is sent.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import socket
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional

from objects import OBJECT_CONTAINERS, ObjectNamespace, container_from_response, parse_dg_parents
from panos_reader import (APIError, MAX_RESPONSE_BYTES, PANORAMA_COUNTER_NOTE, SCOPE_NOTE, SYSTEM_INFO_FIELDS,
                          device_type_of, parse_hit_counts, parse_rule_entries)
from policy_core import AnalysisCancelled
from provenance import CollectionLog

SAFE_SCOPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,62}$")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[=>]")
PROMPT_LINE = re.compile(r"^[^\n<>]*@[^\n<>]*[>#]\s*$")
CLI_ERROR = re.compile(r"(?im)^\s*(invalid syntax|unknown command|server error|error:|validation error)")
NO_SUCH_NODE = re.compile(r"(?i)no such node")
XML_START = re.compile(r"<(response|result|security|rules|system|rule-hit-count|devicegroups|vsys|device-group|entry|"
                       r"address|address-group|service|service-group|application-group|application-filter|readonly|"
                       r"dg-meta-data|dg-info)[\s>/]")
SETUP_COMMANDS = ("set cli pager off", "set cli config-output-format xml", "set cli op-command-xml-output on")
ALLOWED_COMMANDS = tuple(re.compile(pattern) for pattern in (
    r"^set cli pager off$",
    r"^set cli config-output-format xml$",
    r"^set cli op-command-xml-output on$",
    r"^show system info$",
    r"^show devicegroups$",
    r'^show config running xpath "[A-Za-z0-9 ._\-/\[\]@=\']+"$',
    r"^show rule-hit-count vsys vsys-name [A-Za-z0-9._\-]+ rule-base security rules all$",
))
NO_KEY_NOTE = "No XML API key was available; policy was read over the SSH CLI fallback."


class SSHError(RuntimeError):
    pass


class EmptyNode(SSHError):
    pass


class HostKeyUnknown(SSHError):
    def __init__(self, fingerprint: str, key_type: str):
        super().__init__(f"SSH host key is not trusted yet ({key_type} {fingerprint}); verify the fingerprint "
                         f"with the device administrator, then trust it before connecting")
        self.fingerprint, self.key_type = fingerprint, key_type


class HostKeyMismatch(SSHError):
    def __init__(self, fingerprint: str, key_type: str):
        super().__init__(f"SSH host key CHANGED ({key_type} {fingerprint}) and does not match the pinned fingerprint. "
                         f"The connection was refused; confirm the change with the device administrator before re-trusting")
        self.fingerprint, self.key_type = fingerprint, key_type


def ssh_hostname(host: str) -> str:
    text = (host or "").strip()
    parsed = urllib.parse.urlsplit(text if "://" in text else "https://" + text)
    if not parsed.hostname or parsed.username or parsed.password or any(ord(c) < 32 for c in text):
        raise ValueError("SSH requires a management hostname or IP address")
    return parsed.hostname


def check_scope(scope: str) -> str:
    if scope != "shared" and not SAFE_SCOPE.match(scope or ""):
        raise ValueError(f"Scope name '{scope}' cannot be used over SSH (letters, digits, space, '.', '_' and '-' only)")
    return scope


def host_key_fingerprint(key) -> str:
    """OpenSSH-style SHA256 fingerprint of a public host key."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")


def cli_object_xpath(scope: str, device_type: str, container: str, absolute: bool = False) -> str:
    if container not in OBJECT_CONTAINERS:
        raise ValueError("Unknown object container")
    check_scope(scope)
    if scope == "shared":
        path = f"shared/{container}"
    else:
        kind = "device-group" if device_type == "panorama" else "vsys"
        path = f"devices/entry[@name='localhost.localdomain']/{kind}/entry[@name='{scope}']/{container}"
    return "/config/" + path if absolute else path


def cli_rulebase_xpath(scope: str, rulebase: str, absolute: bool = False) -> str:
    check_scope(scope)
    if rulebase == "local":
        if scope == "shared":
            raise ValueError("The shared scope has pre and post rulebases only")
        path = f"devices/entry[@name='localhost.localdomain']/vsys/entry[@name='{scope}']/rulebase/security"
    elif rulebase in {"pre", "post"}:
        path = (f"shared/{rulebase}-rulebase/security" if scope == "shared" else
                f"devices/entry[@name='localhost.localdomain']/device-group/entry[@name='{scope}']/{rulebase}-rulebase/security")
    else:
        raise ValueError("Rulebase must be local, pre or post")
    return "/config/" + path if absolute else path


def clean_output(text: str) -> str:
    return ANSI.sub("", text).replace("\r", "")


def cli_error(output: str) -> str:
    match = CLI_ERROR.search(clean_output(output))
    if not match:
        return ""
    line_end = output.find("\n", match.start())
    return clean_output(output)[match.start(): None if line_end < 0 else line_end].strip()[:200]


def extract_xml(output: str) -> Optional[ET.Element]:
    text = clean_output(output)
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise SSHError("DTD/entity declarations are not accepted in CLI output")
    match = XML_START.search(text)
    if not match:
        return None
    fragment = text[match.start(): text.rfind(">") + 1]
    for candidate in (fragment, "<cli-output>" + fragment + "</cli-output>"):
        try:
            return ET.fromstring(candidate)
        except ET.ParseError:
            continue
    raise SSHError("Device returned malformed XML over SSH")


def rules_from_output(output: str, scope: str, location: str):
    root = extract_xml(output)
    if root is None:
        error = cli_error(output)
        if error:
            raise SSHError(f"Device CLI rejected the policy read: {error}")
        if NO_SUCH_NODE.search(output):
            raise EmptyNode("No such node")
        return []
    if root.tag == "response" and root.get("status", "success") != "success":
        raise SSHError(f"Device CLI rejected the policy read (code {root.get('code', 'unknown')})")
    security = next(root.iter("security"), None)
    rules = security.find("rules") if security is not None else next(root.iter("rules"), None)
    if rules is None:
        return []
    return parse_rule_entries(rules, scope, location)


def system_info_from_output(output: str) -> Dict[str, str]:
    info: Dict[str, str] = {}
    root = extract_xml(output)
    system = None if root is None else (root if root.tag == "system" else next(root.iter("system"), None))
    if system is not None:
        info = {child.tag: (child.text or "").strip() for child in system if child.tag in SYSTEM_INFO_FIELDS}
    else:
        for line in clean_output(output).split("\n"):
            key, separator, value = line.partition(":")
            if separator and key.strip() in SYSTEM_INFO_FIELDS:
                info[key.strip()] = value.strip()
    if not info:
        raise SSHError("Could not read system information over SSH")
    info["device_type"] = device_type_of(info)
    return info


def hit_counts_from_output(output: str, vsys: str):
    root = extract_xml(output)
    node = None if root is None else (root if root.tag == "rule-hit-count" else next(root.iter("rule-hit-count"), None))
    if node is None:
        return None
    response = ET.Element("response")
    ET.SubElement(response, "result").append(node)
    return parse_hit_counts(response, vsys)


def scope_names_from_output(output: str, container: str) -> List[str]:
    root = extract_xml(output)
    if root is None:
        return []
    parent = root if root.tag == container else next(root.iter(container), None)
    names: List[str] = []
    for entry in ([] if parent is None else parent.findall("entry")):
        name = entry.get("name")
        if name and name not in names:
            names.append(name)
    return names


def fetch_host_key(host: str, port: int = 22, timeout: float = 15):
    """Negotiate SSH key exchange only (no authentication) and return (fingerprint, key type)."""
    import paramiko
    hostname = ssh_hostname(host)
    try:
        sock = socket.create_connection((hostname, int(port)), timeout=timeout)
    except OSError:
        raise SSHError(f"Unable to reach SSH on {hostname}:{port}; check connectivity and the management profile") from None
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        return host_key_fingerprint(key), key.get_name()
    except (paramiko.SSHException, OSError, EOFError) as exc:
        raise SSHError(f"SSH negotiation with {hostname}:{port} failed ({exc.__class__.__name__})") from None
    finally:
        transport.close()


class ParamikoCLISession:
    """Interactive PAN-OS CLI shell over paramiko with host-key pinning and prompt detection."""

    def __init__(self, hostname: str, port: int, username: str, password: str = "", key_file: str = "",
                 fingerprint: str = "", timeout: float = 30.0, cancel: Optional[threading.Event] = None):
        import paramiko
        self.timeout, self.cancel = timeout, cancel or threading.Event()
        self.channel = None
        try:
            sock = socket.create_connection((hostname, port), timeout=timeout)
        except OSError:
            raise SSHError(f"Unable to reach SSH on {hostname}:{port}; check connectivity and the management profile") from None
        self.transport = paramiko.Transport(sock)
        try:
            self.transport.banner_timeout = timeout
            self.transport.start_client(timeout=timeout)
            key = self.transport.get_remote_server_key()
            actual = host_key_fingerprint(key)
            if not fingerprint:
                raise HostKeyUnknown(actual, key.get_name())
            if not hmac.compare_digest(actual, fingerprint.strip()):
                raise HostKeyMismatch(actual, key.get_name())
            self._authenticate(paramiko, username, password, key_file)
            self.channel = self.transport.open_session(timeout=timeout)
            self.channel.get_pty(term="vt100", width=4096, height=2000)
            self.channel.invoke_shell()
            self._read_until_prompt()
        except (SSHError, AnalysisCancelled):
            self.close()
            raise
        except paramiko.AuthenticationException:
            self.close()
            raise SSHError("SSH authentication failed; verify the username and password or private key") from None
        except (paramiko.SSHException, OSError, EOFError) as exc:
            self.close()
            raise SSHError(f"SSH session failed ({exc.__class__.__name__})") from None

    def _authenticate(self, paramiko, username, password, key_file):
        if key_file:
            try:
                private_key = paramiko.PKey.from_path(key_file, passphrase=password or None)
            except (OSError, ValueError, paramiko.SSHException) as exc:
                raise SSHError(f"Cannot load the SSH private key ({exc.__class__.__name__})") from None
            self.transport.auth_publickey(username, private_key)
            return
        try:
            self.transport.auth_password(username, password)
        except paramiko.BadAuthenticationType as exc:
            if "keyboard-interactive" not in exc.allowed_types:
                raise
            self.transport.auth_interactive(username, lambda title, instructions, prompts: [password for _ in prompts])

    def _read_until_prompt(self) -> str:
        buffer = bytearray()
        last_data = time.monotonic()
        while True:
            if self.cancel.is_set():
                raise AnalysisCancelled("Analysis cancelled")
            if self.channel.recv_ready():
                chunk = self.channel.recv(65536)
                if not chunk:
                    raise SSHError("SSH session closed by the device")
                buffer.extend(chunk)
                if len(buffer) > MAX_RESPONSE_BYTES:
                    raise SSHError("CLI output exceeds the 32 MiB safety limit; select a smaller scope")
                last_data = time.monotonic()
                continue
            tail = clean_output(bytes(buffer[-512:]).decode("utf-8", "replace")).rstrip("\n").split("\n")[-1]
            if PROMPT_LINE.match(tail) and time.monotonic() - last_data >= 0.25:
                return clean_output(buffer.decode("utf-8", "replace"))
            if self.channel.closed or self.channel.exit_status_ready():
                raise SSHError("SSH session closed by the device")
            if time.monotonic() - last_data > self.timeout:
                raise SSHError("Timed out waiting for the device CLI prompt")
            time.sleep(0.03)

    def run(self, command: str) -> str:
        self.channel.sendall((command + "\n").encode("utf-8"))
        lines = self._read_until_prompt().split("\n")
        for index, line in enumerate(lines[:5]):
            if command in line:
                lines = lines[index + 1:]
                break
        while lines and (not lines[-1].strip() or PROMPT_LINE.match(lines[-1])):
            lines.pop()
        return "\n".join(lines)

    def close(self):
        for resource in (self.channel, getattr(self, "transport", None)):
            try:
                if resource is not None:
                    resource.close()
            except Exception:
                pass


class SSHPolicyReader:
    transport = "ssh"

    def __init__(self, host, username, password="", key_file="", port=22, fingerprint="", vsys="vsys1",
                 rulebase="local", timeout=30, cancel=None, session_factory=None):
        self.hostname = ssh_hostname(host)
        try:
            self.port = int(port)
        except (TypeError, ValueError):
            raise ValueError("SSH port must be a number") from None
        if not 1 <= self.port <= 65535:
            raise ValueError("SSH port must be between 1 and 65535")
        if not str(username).strip() or any(ord(c) < 32 for c in username):
            raise ValueError("SSH username is required and cannot contain control characters")
        if not password and not key_file:
            raise ValueError("An SSH password or private key file is required")
        if rulebase not in {"local", "pre", "post"}:
            raise ValueError("Rulebase must be local, pre or post")
        if not 1 <= float(timeout) <= 300:
            raise ValueError("Timeout must be between 1 and 300 seconds")
        check_scope(vsys)
        self.username = username.strip()
        self.vsys, self.rulebase = vsys, rulebase
        self.timeout = float(timeout)
        self.cancel = cancel or threading.Event()
        self.warnings: List[str] = []
        self.collection = CollectionLog()
        self.endpoint = f"ssh://{self.hostname}:{self.port}"
        self.xml_operational = False
        self._session = None
        self._factory = session_factory or (lambda: ParamikoCLISession(
            self.hostname, self.port, self.username, password, key_file, fingerprint, self.timeout, self.cancel))

    @staticmethod
    def _check(command: str) -> None:
        if "\n" in command or "\r" in command or not any(p.match(command) for p in ALLOWED_COMMANDS):
            raise SSHError("Only read-only show commands are permitted over SSH")

    def _cli(self):
        if self._session is None:
            started = self.collection.start()
            try:
                session = self._factory()
            except Exception as exc:
                self.collection.record("ssh", "login", self.endpoint, started, status="error", detail=str(exc))
                raise
            self.collection.record("ssh", "login", f"{self.username}@{self.endpoint}", started)
            try:
                for command in SETUP_COMMANDS:
                    self._check(command)
                    started = self.collection.start()
                    output = session.run(command)
                    self.collection.record("ssh", "cli (session display setting)", command, started, len(output))
                    if command.endswith("op-command-xml-output on"):
                        self.xml_operational = not cli_error(output)
            except Exception:
                session.close()
                raise
            self._session = session
        return self._session

    def _run(self, command: str) -> str:
        self._check(command)
        if self.cancel.is_set():
            raise AnalysisCancelled("Analysis cancelled")
        session = self._cli()
        started = self.collection.start()
        try:
            output = session.run(command)
        except Exception as exc:
            self.collection.record("ssh", "cli", command, started, status="error", detail=str(exc))
            raise
        self.collection.record("ssh", "cli", command, started, len(output), "error" if cli_error(output) else "ok",
                               cli_error(output))
        return output

    def close(self):
        if self._session is not None:
            self._session.close()
            self._session = None

    def fetch_system_info(self):
        return system_info_from_output(self._run("show system info"))

    def fetch_rules_for(self, scope, rulebase):
        last_error: Optional[SSHError] = None
        empty = 0
        for absolute in (False, True):
            output = self._run(f'show config running xpath "{cli_rulebase_xpath(scope, rulebase, absolute)}"')
            try:
                return rules_from_output(output, scope, rulebase)
            except EmptyNode:
                empty += 1
            except SSHError as exc:
                last_error = exc
        if empty and last_error is None:
            self.warnings.append(f"CLI reported no {rulebase} rulebase node for {scope}; treated as empty. Verify on the device.")
            return []
        raise last_error

    def fetch_rules(self):
        rules = self.fetch_rules_for(self.vsys, self.rulebase)
        if SCOPE_NOTE not in self.warnings:
            self.warnings.append(SCOPE_NOTE)
        return rules

    def fetch_hit_counts_for(self, scope, rulebase):
        if rulebase != "local":
            if PANORAMA_COUNTER_NOTE not in self.warnings:
                self.warnings.append(PANORAMA_COUNTER_NOTE)
            return {}
        try:
            check_scope(scope)
            if not re.fullmatch(r"[A-Za-z0-9._\-]+", scope):
                raise ValueError("VSYS name is not supported for CLI counters")
            counts = hit_counts_from_output(
                self._run(f"show rule-hit-count vsys vsys-name {scope} rule-base security rules all"), scope)
        except (SSHError, ValueError) as exc:
            self.warnings.append(f"Counters unavailable over SSH for {scope}: {exc}. Usage remains unknown.")
            return {}
        if counts is None:
            self.warnings.append(f"The CLI did not return XML rule counters for {scope}; usage remains unknown.")
            return {}
        if not counts:
            self.warnings.append(f"No rule hit counters returned for {scope}; usage remains unknown.")
        return counts

    def fetch_hit_counts(self, vsys=None):
        if vsys is not None and vsys != self.vsys:
            raise ValueError("Counter scope must match the selected policy scope")
        return self.fetch_hit_counts_for(self.vsys, self.rulebase)

    def fetch_object_namespace(self, scope, device_type="firewall"):
        """Objects of one namespace over `show config running xpath` (relative path first, then absolute)."""
        namespace, failed = ObjectNamespace(scope), []
        for container in OBJECT_CONTAINERS:
            error = None
            for absolute in (False, True):
                output = self._run(f'show config running xpath "{cli_object_xpath(scope, device_type, container, absolute)}"')
                try:
                    root = extract_xml(output)
                except SSHError as exc:
                    error = exc
                    continue
                if root is None:
                    if NO_SUCH_NODE.search(output) or not cli_error(output):
                        error = None
                        break
                    error = SSHError(cli_error(output))
                    continue
                namespace.merge_container(container, container_from_response(root, container))
                error = None
                break
            if error is not None:
                failed.append(container)
        if len(failed) == len(OBJECT_CONTAINERS):
            raise SSHError(f"no object container could be read for {scope}")
        if failed:
            self.warnings.append(f"Objects for {scope}: could not read {', '.join(failed)} over SSH; those object types "
                                 f"are compared as literal identities.")
        return namespace

    def fetch_dg_parents(self):
        for xpath in ("readonly/devices/entry[@name='localhost.localdomain']/device-group",
                      "/config/readonly/devices/entry[@name='localhost.localdomain']/device-group",
                      "readonly/dg-meta-data/dg-info"):
            root = extract_xml(self._run(f'show config running xpath "{xpath}"'))
            parents = parse_dg_parents(root) if root is not None else {}
            if parents:
                return parents
        return {}

    def discover_scopes(self, device_type=None):
        device_type = device_type or self.fetch_system_info()["device_type"]
        self._cli()
        if device_type == "panorama" and self.xml_operational:
            names = scope_names_from_output(self._run("show devicegroups"), "devicegroups")
            if names:
                return names
        container = "device-group" if device_type == "panorama" else "vsys"
        for absolute in (False, True):
            xpath = ("/config/" if absolute else "") + f"devices/entry[@name='localhost.localdomain']/{container}"
            names = scope_names_from_output(self._run(f'show config running xpath "{xpath}"'), container)
            if names:
                return names
        return []

    def test_connection(self):
        started = time.monotonic()
        info = self.fetch_system_info()
        latency = round((time.monotonic() - started) * 1000)
        notes = []
        mismatch = (info["device_type"] == "panorama") == (self.rulebase == "local")
        if mismatch:
            notes.append("Device reports Panorama; select the pre or post rulebase and a device group."
                          if info["device_type"] == "panorama" else
                          "Device reports a firewall; select the local rulebase and a VSYS.")
        rule_count = 0 if mismatch else len(self.fetch_rules())
        return {"latency_ms": latency, "device": info, "rule_count": rule_count, "notes": notes, "transport": "ssh"}


class FallbackReader:
    """Read over the XML API; if an API call fails, continue the whole run over SSH."""

    def __init__(self, primary, fallback_factory=None):
        self.active = primary
        self._fallback_factory = fallback_factory
        self.fell_back = False
        self.warnings = primary.warnings
        self.collection = getattr(primary, "collection", None)
        if self.collection is None:
            self.collection = primary.collection = CollectionLog()

    @property
    def transport(self):
        return "ssh" if self.fell_back else getattr(self.active, "transport", "api")

    @property
    def endpoint(self):
        return self.active.endpoint

    def _call(self, name, *args, **kwargs):
        try:
            return getattr(self.active, name)(*args, **kwargs)
        except APIError as exc:
            if self.fell_back or self._fallback_factory is None:
                raise
            secondary = self._fallback_factory()
            secondary.warnings = self.warnings
            secondary.collection = self.collection
            self.warnings.append(f"XML API unavailable ({exc}); continued over the SSH CLI fallback.")
            self.active, self.fell_back = secondary, True
            return getattr(secondary, name)(*args, **kwargs)

    def fetch_system_info(self):
        return self._call("fetch_system_info")

    def discover_scopes(self, device_type=None):
        return self._call("discover_scopes", device_type)

    def fetch_rules(self):
        return self._call("fetch_rules")

    def fetch_rules_for(self, scope, rulebase):
        return self._call("fetch_rules_for", scope, rulebase)

    def fetch_hit_counts(self, vsys=None):
        return self._call("fetch_hit_counts", vsys)

    def fetch_hit_counts_for(self, scope, rulebase):
        return self._call("fetch_hit_counts_for", scope, rulebase)

    def test_connection(self):
        return self._call("test_connection")

    def fetch_object_namespace(self, scope, device_type="firewall"):
        return self._call("fetch_object_namespace", scope, device_type)

    def fetch_dg_parents(self):
        return self._call("fetch_dg_parents")

    def close(self):
        close = getattr(self.active, "close", None)
        if close:
            close()
