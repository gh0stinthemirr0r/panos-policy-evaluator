"""PAN-OS object database: address objects and groups, services and service groups, application
groups and filters, organised by namespace (shared, VSYS or Panorama device group).

Resolution follows PAN-OS lookup order — the rule's own VSYS or device group, then ancestor device
groups, then shared — and a group's members are resolved from the namespace that defines the group.
Anything whose match set depends on run-time state (FQDN, dynamic address groups, application
filters, wildcard masks, services with source ports) is reported as *not exactly known*, so it can
never create a shadow or merge conclusion on its own.
"""
from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from netspace import EMPTY_KEYED, EMPTY_NAMES, NameSpace, parse_address_literal, port_space

OBJECT_CONTAINERS = ("address", "address-group", "service", "service-group", "application-group", "application-filter")
# PAN-OS predefined service objects (used only when no configured object of the same name exists).
PREDEFINED_SERVICES = {"service-http": ("tcp", "80,8080"), "service-https": ("tcp", "443")}
MAX_DEPTH = 24


@dataclass
class AddressObject:
    name: str
    kind: str            # ip-netmask, ip-range, ip-wildcard, fqdn
    value: str
    tags: List[str] = field(default_factory=list)
    description: str = ""


@dataclass
class AddressGroup:
    name: str
    members: List[str] = field(default_factory=list)
    dynamic_filter: str = ""
    tags: List[str] = field(default_factory=list)

    @property
    def dynamic(self) -> bool:
        return bool(self.dynamic_filter) or not self.members


@dataclass
class ServiceObject:
    name: str
    protocol: str
    port: str
    source_port: str = ""
    tags: List[str] = field(default_factory=list)


@dataclass
class ObjectNamespace:
    name: str
    addresses: Dict[str, AddressObject] = field(default_factory=dict)
    address_groups: Dict[str, AddressGroup] = field(default_factory=dict)
    services: Dict[str, ServiceObject] = field(default_factory=dict)
    service_groups: Dict[str, List[str]] = field(default_factory=dict)
    application_groups: Dict[str, List[str]] = field(default_factory=dict)
    application_filters: Set[str] = field(default_factory=set)

    def counts(self) -> Dict[str, int]:
        return {"address": len(self.addresses), "address-group": len(self.address_groups),
                "service": len(self.services), "service-group": len(self.service_groups),
                "application-group": len(self.application_groups),
                "application-filter": len(self.application_filters)}

    def __len__(self) -> int:
        return sum(self.counts().values())

    def merge_container(self, tag: str, container: Optional[ET.Element]) -> None:
        """Add the entries of one object container element (<address>, <service>, ...)."""
        if container is None:
            return
        entries = container.findall("entry")
        if tag == "address":
            for entry in entries:
                name = entry.get("name")
                for kind in ("ip-netmask", "ip-range", "ip-wildcard", "fqdn"):
                    text = entry.findtext(kind)
                    if name and text:
                        self.addresses[name] = AddressObject(name, kind, text.strip(), _members(entry, "tag"),
                                                             (entry.findtext("description") or "").strip())
                        break
        elif tag == "address-group":
            for entry in entries:
                name = entry.get("name")
                if not name:
                    continue
                dynamic = entry.find("dynamic")
                self.address_groups[name] = AddressGroup(
                    name, _members(entry, "static"),
                    ((dynamic.findtext("filter") or "").strip() or "dynamic") if dynamic is not None else "",
                    _members(entry, "tag"))
        elif tag == "service":
            for entry in entries:
                name = entry.get("name")
                protocol = entry.find("protocol")
                if not name or protocol is None:
                    continue
                for proto in protocol:
                    self.services[name] = ServiceObject(name, proto.tag, (proto.findtext("port") or "").strip(),
                                                        (proto.findtext("source-port") or "").strip(),
                                                        _members(entry, "tag"))
                    break
        elif tag == "service-group":
            for entry in entries:
                if entry.get("name"):
                    self.service_groups[entry.get("name")] = _members(entry, "members") or _direct_members(entry)
        elif tag == "application-group":
            for entry in entries:
                if entry.get("name"):
                    self.application_groups[entry.get("name")] = _members(entry, "members") or _direct_members(entry)
        elif tag == "application-filter":
            self.application_filters.update(e.get("name") for e in entries if e.get("name"))

    @classmethod
    def from_element(cls, name: str, element: Optional[ET.Element]) -> "ObjectNamespace":
        """Namespace from a <vsys>/<device-group> entry or the <shared> element."""
        namespace = cls(name)
        if element is not None:
            for tag in OBJECT_CONTAINERS:
                namespace.merge_container(tag, element.find(tag))
        return namespace


def _members(entry: ET.Element, tag: str) -> List[str]:
    return [m.text.strip() for m in entry.findall(f"{tag}/member") if m.text and m.text.strip()]


def _direct_members(entry: ET.Element) -> List[str]:
    return [m.text.strip() for m in entry.findall("member") if m.text and m.text.strip()]


def container_from_response(root: ET.Element, tag: str) -> Optional[ET.Element]:
    """Locate an object container in an API/CLI response (with or without the <response>/<result> wrapper)."""
    if root.tag == tag:
        return root
    found = next(root.iter(tag), None)
    if found is not None:
        return found
    result = root.find("result") if root.tag == "response" else None
    if result is not None and result.findall("entry"):
        return result
    return None


def parse_dg_parents(root: ET.Element) -> Dict[str, str]:
    """Device-group parents from a Panorama config tree (PAN-OS 9+ and the 8.x dg-meta-data layout)."""
    parents: Dict[str, str] = {}
    paths = ("./readonly/devices/entry/device-group/entry", "./readonly/dg-meta-data/dg-info/entry",
             "./devices/entry/device-group/entry", "./device-group/entry", "./dg-info/entry", "./entry")
    base = root
    if root.tag == "response":
        base = root.find("result") if root.find("result") is not None else root
    for path in paths:
        for entry in base.findall(path):
            parent = (entry.findtext("parent-dg") or "").strip()
            if entry.get("name") and parent:
                parents.setdefault(entry.get("name"), parent)
    for entry in base.iter("entry"):
        parent = (entry.findtext("parent-dg") or "").strip()
        if entry.get("name") and parent:
            parents.setdefault(entry.get("name"), parent)
    return parents


class ObjectStore:
    """All namespaces of one device (or configuration file) plus the Panorama device-group hierarchy."""

    def __init__(self, device_type: str = "firewall"):
        self.device_type = device_type
        self.namespaces: Dict[str, ObjectNamespace] = {}
        self.parents: Dict[str, str] = {}
        self._resolvers: Dict[str, "StoreResolver"] = {}

    def add(self, namespace: ObjectNamespace) -> None:
        self.namespaces[namespace.name] = namespace
        self._resolvers.clear()

    def has(self, name: str) -> bool:
        return name in self.namespaces

    def chain(self, scope: str) -> List[str]:
        """Lookup order for a scope: itself, ancestor device groups, then shared."""
        if scope == "shared":
            return ["shared"]
        order, current = [], scope
        while current and current not in order and current != "shared" and len(order) < MAX_DEPTH:
            order.append(current)
            current = self.parents.get(current, "")
        return order + ["shared"]

    def resolver(self, scope: str) -> "StoreResolver":
        if scope not in self._resolvers:
            chain = [self.namespaces.get(name) or ObjectNamespace(name) for name in self.chain(scope)]
            self._resolvers[scope] = StoreResolver(chain)
        return self._resolvers[scope]

    def fingerprint(self) -> str:
        """SHA-256 of every namespace and the hierarchy: evidence of exactly which objects were used."""
        payload = {"namespaces": {name: asdict(ns) for name, ns in sorted(self.namespaces.items())},
                   "parents": dict(sorted(self.parents.items()))}
        return hashlib.sha256(json.dumps(payload, sort_keys=True, default=sorted).encode()).hexdigest()

    def summary(self, scope: Optional[str] = None) -> Dict[str, object]:
        names = self.chain(scope) if scope else sorted(self.namespaces)
        totals: Dict[str, int] = {tag: 0 for tag in OBJECT_CONTAINERS}
        for name in names:
            namespace = self.namespaces.get(name)
            if namespace is not None:
                for tag, count in namespace.counts().items():
                    totals[tag] += count
        return {"namespaces": [n for n in names if n in self.namespaces], "objects": totals,
                "inheritance": {k: v for k, v in self.parents.items()} if self.device_type == "panorama" else {}}


Resolution = Tuple[Optional[object], bool]


class StoreResolver:
    """Resolve rule values to address, port and application sets for one scope's lookup chain."""

    fields = frozenset({"source", "destination", "service", "application"})
    name = "objects"

    def __init__(self, chain: List[ObjectNamespace]):
        self.chain = chain
        self._memo: Dict[Tuple[str, str, int], Resolution] = {}

    def resolve(self, field_name: str, token: str) -> Resolution:
        if field_name in ("source", "destination"):
            return self.address(token)
        if field_name == "service":
            return self.service(token)
        if field_name == "application":
            return self.application(token)
        return None, False

    # ----- lookups -----
    def _find(self, table: str, name: str, start: int):
        for index in range(start, len(self.chain)):
            entry = getattr(self.chain[index], table).get(name) if table != "application_filters" else (
                name if name in self.chain[index].application_filters else None)
            if entry is not None:
                return index, entry
        return None, None

    def _union(self, members: Iterable[str], start: int, method, stack, empty) -> Resolution:
        lower, exact, count = empty, True, 0
        for member in members:
            space, complete = method(member, start, stack)
            count += 1
            if space is not None:
                lower = lower.union(space)
            exact = exact and complete and space is not None
        if not count or not lower:
            return None, False
        return lower, exact

    def address(self, token: str, start: int = 0, stack: Optional[Set] = None) -> Resolution:
        key = ("address", token, start)
        if key in self._memo:
            return self._memo[key]
        stack = set() if stack is None else stack
        result: Resolution = (None, False)
        if (token, start) not in stack and len(stack) < MAX_DEPTH:
            stack = stack | {(token, start)}
            index, obj = self._find("addresses", token, start)
            group_index, group = self._find("address_groups", token, start)
            if obj is not None and (group is None or index <= group_index):
                if obj.kind in ("ip-netmask", "ip-range"):
                    space = parse_address_literal(obj.value)
                    result = (space, True) if space is not None else (None, False)
            elif group is not None:
                if not group.dynamic:
                    result = self._union(group.members, group_index, self.address, stack, EMPTY_KEYED)
            else:
                space = parse_address_literal(token)
                if space is not None:
                    result = (space, True)
        self._memo[key] = result
        return result

    def service(self, token: str, start: int = 0, stack: Optional[Set] = None) -> Resolution:
        key = ("service", token, start)
        if key in self._memo:
            return self._memo[key]
        stack = set() if stack is None else stack
        result: Resolution = (None, False)
        if token != "application-default" and (token, start) not in stack and len(stack) < MAX_DEPTH:
            stack = stack | {(token, start)}
            index, obj = self._find("services", token, start)
            group_index, members = self._find("service_groups", token, start)
            if obj is not None and (members is None or index <= group_index):
                if not obj.source_port:
                    space = port_space(obj.protocol, obj.port)
                    result = (space, True) if space is not None else (None, False)
            elif members is not None:
                result = self._union(members, group_index, self.service, stack, EMPTY_KEYED)
            elif token in PREDEFINED_SERVICES:
                result = (port_space(*PREDEFINED_SERVICES[token]), True)
        self._memo[key] = result
        return result

    def application(self, token: str, start: int = 0, stack: Optional[Set] = None) -> Resolution:
        key = ("application", token, start)
        if key in self._memo:
            return self._memo[key]
        stack = set() if stack is None else stack
        result: Resolution = (None, False)
        if (token, start) not in stack and len(stack) < MAX_DEPTH:
            stack = stack | {(token, start)}
            group_index, members = self._find("application_groups", token, start)
            filter_index, found = self._find("application_filters", token, start)
            if members is not None and (found is None or group_index <= filter_index):
                result = self._union(members, group_index, self.application, stack, EMPTY_NAMES)
            elif found is None:
                result = (NameSpace([token]), True)
        self._memo[key] = result
        return result

    # ----- presentation -----
    def describe(self, field_name: str, token: str) -> str:
        """Human-readable resolution of one value, for the rule detail view."""
        if token == "any":
            return "any"
        space, exact = self.resolve(field_name, token)
        if space is None:
            return "not resolvable (dynamic, FQDN, filter or unknown name)"
        text = describe_space(space)
        return text if exact else text + " … (partially known)"


def describe_space(space, limit: int = 12) -> str:
    import ipaddress
    if isinstance(space, NameSpace):
        names = sorted(space.names)
        return ", ".join(names[:limit]) + (f" … (+{len(names) - limit})" if len(names) > limit else "")
    pieces: List[str] = []
    for key in sorted(space.parts, key=str):
        for start, end in space.parts[key].spans:
            if key in (4, 6):
                address = ipaddress.IPv4Address if key == 4 else ipaddress.IPv6Address
                first, last = address(start), address(end)
                networks = list(ipaddress.summarize_address_range(first, last))
                pieces.extend(str(n) for n in networks[:limit])
            else:
                pieces.append(f"{key}/{start}" if start == end else f"{key}/{start}-{end}")
    shown = pieces[:limit]
    return ", ".join(shown) + (f" … (+{len(pieces) - limit})" if len(pieces) > limit else "")
