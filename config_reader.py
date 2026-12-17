"""Offline reader for a PAN-OS configuration file (firewall or Panorama, running or saved snapshot).

Accepts the XML exported from Device > Setup > Operations ("Export named configuration snapshot"),
`show config running` output saved from the CLI or API, or a Panorama configuration. Every VSYS or
device group (plus Panorama shared) becomes its own scope, address/service/application objects and
the device-group hierarchy are read for object-aware analysis, and the file's SHA-256 is recorded as
evidence. Configuration files carry no hit counters, so usage remains unknown.
"""
from __future__ import annotations

import hashlib
import re
import threading
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional

from objects import ObjectNamespace, parse_dg_parents
from panos_reader import parse_rule_entries
from policy_core import AnalysisCancelled
from provenance import CollectionLog

MAX_CONFIG_BYTES = 512 * 1024 * 1024
NO_COUNTERS_NOTE = "Configuration files contain no rule hit counters; usage remains unknown."
DECLARATION = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


class ConfigFileError(ValueError):
    pass


def _entry(container: Optional[ET.Element], name: str) -> Optional[ET.Element]:
    if container is None:
        return None
    for entry in container.findall("entry"):
        if entry.get("name") == name:
            return entry
    return None


class ConfigXMLReader:
    """Implements the reader interface used by `estate.analyze_estate` from a configuration file."""

    transport = "config"
    origin = "configuration file"

    def __init__(self, path, cancel: Optional[threading.Event] = None):
        self.path = Path(path)
        self.cancel = cancel or threading.Event()
        self.warnings: List[str] = []
        self.collection = CollectionLog()
        started = self.collection.start()
        try:
            size = self.path.stat().st_size
        except OSError as exc:
            raise ConfigFileError(f"Cannot read the configuration file: {exc.strerror or exc}") from None
        if size > MAX_CONFIG_BYTES:
            raise ConfigFileError("Configuration file exceeds the 512 MiB safety limit")
        data = self.path.read_bytes()
        if DECLARATION.search(data):
            raise ConfigFileError("DTD/entity declarations are not accepted in configuration files")
        try:
            root = ET.fromstring(data)
        except ET.ParseError as exc:
            raise ConfigFileError(f"The configuration file is not well-formed XML ({exc})") from None
        if root.tag == "response":
            root = root.find("./result/config")
            if root is None:
                raise ConfigFileError("The API/CLI response does not contain a <config> element")
        if root.tag != "config":
            raise ConfigFileError("Not a PAN-OS configuration: the root element must be <config>")
        entries = root.findall("./devices/entry")
        self.device = next((e for e in entries if e.get("name") == "localhost.localdomain"), entries[0] if entries else None)
        if self.device is None:
            raise ConfigFileError("The configuration has no devices/entry element")
        self.root = root
        self.sha256 = hashlib.sha256(data).hexdigest()
        self.size = len(data)
        if self.device.find("device-group") is not None:
            self.device_type = "panorama"
        elif self.device.find("vsys") is not None:
            self.device_type = "firewall"
        else:
            self.device_type = "panorama" if root.find("panorama") is not None else "firewall"
        self.endpoint = str(self.path)
        self.evidence = {"file": self.path.name, "path": str(self.path.resolve()), "bytes": self.size,
                         "sha256": self.sha256, "config_version": root.get("detail-version") or root.get("version") or ""}
        self.collection.record("config", "read configuration file", self.path.name, started, self.size,
                               detail=f"sha256={self.sha256}")

    # ----- reader interface -----
    def _checkpoint(self):
        if self.cancel.is_set():
            raise AnalysisCancelled("Analysis cancelled")

    def close(self):
        pass

    def fetch_system_info(self) -> Dict[str, str]:
        hostname = (self.device.findtext("deviceconfig/system/hostname") or "").strip()
        return {"hostname": hostname or self.path.stem, "model": "configuration file",
                "sw-version": self.root.get("detail-version") or self.root.get("version") or "",
                "device_type": self.device_type, "source-file": self.path.name, "sha256": self.sha256}

    def discover_scopes(self, device_type: Optional[str] = None) -> List[str]:
        container = "device-group" if (device_type or self.device_type) == "panorama" else "vsys"
        names: List[str] = []
        for entry in self.device.findall(f"{container}/entry"):
            name = entry.get("name")
            if name and name not in names:
                names.append(name)
        return names

    def _rules_element(self, scope: str, rulebase: str) -> Optional[ET.Element]:
        if rulebase not in {"local", "pre", "post"}:
            raise ValueError("Rulebase must be local, pre or post")
        if rulebase == "local":
            if scope == "shared":
                raise ValueError("The shared scope has pre and post rulebases only")
            entry = _entry(self.device.find("vsys"), scope)
            if entry is None:
                raise ConfigFileError(f"VSYS '{scope}' is not in the configuration file")
            return entry.find("rulebase/security/rules")
        if scope == "shared":
            return self.root.find(f"shared/{rulebase}-rulebase/security/rules")
        entry = _entry(self.device.find("device-group"), scope)
        if entry is None:
            raise ConfigFileError(f"Device group '{scope}' is not in the configuration file")
        return entry.find(f"{rulebase}-rulebase/security/rules")

    def fetch_rules_for(self, scope: str, rulebase: str):
        self._checkpoint()
        started = self.collection.start()
        element = self._rules_element(scope, rulebase)
        rules = [] if element is None else parse_rule_entries(element, scope, rulebase)
        self.collection.record("config", "parse rulebase", f"{scope}/{rulebase}", started,
                               detail=f"{len(rules)} rules")
        return rules

    def fetch_hit_counts_for(self, scope: str, rulebase: str):
        self.warnings.append(NO_COUNTERS_NOTE)
        return {}

    def fetch_object_namespace(self, scope: str, device_type: Optional[str] = None) -> ObjectNamespace:
        self._checkpoint()
        started = self.collection.start()
        if scope == "shared":
            element = self.root.find("shared")
        else:
            container = "device-group" if (device_type or self.device_type) == "panorama" else "vsys"
            element = _entry(self.device.find(container), scope)
        namespace = ObjectNamespace.from_element(scope, element)
        self.collection.record("config", "parse objects", scope, started, detail=f"{len(namespace)} objects")
        return namespace

    def fetch_dg_parents(self) -> Dict[str, str]:
        return parse_dg_parents(self.root)

    # Single-scope compatibility (CSV-style callers)
    def fetch_rules(self):
        scopes = self.discover_scopes()
        if not scopes:
            return []
        return self.fetch_rules_for(scopes[0], "local" if self.device_type == "firewall" else "pre")

    def fetch_hit_counts(self, vsys=None):
        return self.fetch_hit_counts_for("", "local")
