import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import Mock

import pytest

from config_reader import ConfigFileError, ConfigXMLReader
from estate import analyze_estate, export_estate
from netspace import (FULL_IPV4, IntervalSet, KeyedSpace, NameSpace, field_covers, field_info, fields_may_overlap,
                      is_effectively_any, parse_address_literal, parse_ports)
from objects import AddressGroup, AddressObject, ObjectNamespace, ObjectStore, ServiceObject, parse_dg_parents
from panos_reader import APIError, PanOSReader
from policy_core import Analyzer, analyze, covers_values
from ssh_reader import SSHPolicyReader, cli_object_xpath
from test_policy_core import rule

FIXTURES = Path(__file__).parent / "fixtures"
FIREWALL = FIXTURES / "firewall_config.xml"
PANORAMA = FIXTURES / "panorama_config.xml"


# ----- set arithmetic -----
def test_interval_set_merges_and_contains():
    spans = IntervalSet([(10, 20), (21, 30), (40, 50)])
    assert spans.spans == ((10, 30), (40, 50))
    assert spans.contains(IntervalSet([(12, 29), (45, 45)]))
    assert not spans.contains(IntervalSet([(25, 41)]))
    assert spans.overlaps(IntervalSet([(30, 35)])) and not spans.overlaps(IntervalSet([(31, 39)]))


def test_union_containment_of_adjacent_networks():
    two_halves = ["10.0.0.0/25", "10.0.0.128/25"]
    assert covers_values(two_halves, ["10.0.0.0/24"], address=True)
    assert covers_values(["10.0.0.0/24"], ["10.0.0.10-10.0.0.200"], address=True)
    assert not covers_values(["10.0.0.0/25"], ["10.0.0.0/24"], address=True)
    assert not covers_values(["10.0.0.0/24"], ["2001:db8::/64"], address=True)


@pytest.mark.parametrize("text,ok", [("10.0.0.1", True), ("10.0.0.0/8", True), ("2001:db8::/32", True),
                                     ("10.0.0.9-10.0.0.1", False), ("10.0.0.1-2001:db8::1", False),
                                     ("web-server", False), ("any", False), ("", False)])
def test_address_literals(text, ok):
    assert (parse_address_literal(text) is not None) is ok


@pytest.mark.parametrize("spec,expected", [("80", ((80, 80),)), ("80,443,8000-8080", ((80, 80), (443, 443), (8000, 8080))),
                                           ("1-65535", ((1, 65535),)), ("70000", None), ("a-b", None), ("", None), ("80,", None)])
def test_port_parsing(spec, expected):
    parsed = parse_ports(spec)
    assert (parsed.spans if parsed is not None else None) == expected


def test_field_semantics_never_assume_unknown_values():
    store = ObjectStore()
    ns = ObjectNamespace("vsys1")
    ns.addresses["fq"] = AddressObject("fq", "fqdn", "x.example.com")
    ns.addresses["net"] = AddressObject("net", "ip-netmask", "10.0.0.0/24")
    ns.address_groups["mixed"] = AddressGroup("mixed", ["net", "fq"])
    store.add(ns)
    resolver = store.resolver("vsys1")
    mixed = field_info("source", frozenset({"mixed"}), resolver)
    assert not mixed.unresolved == frozenset() and mixed.lower.contains(parse_address_literal("10.0.0.0/24"))
    # A partially known group still guarantees its known part when it is the covering rule...
    assert field_covers(mixed, field_info("source", frozenset({"10.0.0.5"}), resolver))
    # ...but can never be covered unless the same group appears on the earlier rule.
    assert not field_covers(field_info("source", frozenset({"10.0.0.0/8"}), resolver), mixed)
    assert field_covers(field_info("source", frozenset({"mixed", "10.9.0.0/16"}), resolver), mixed)
    fqdn = field_info("source", frozenset({"fq"}), resolver)
    assert fields_may_overlap(fqdn, field_info("source", frozenset({"192.0.2.1"}), resolver), "source")


def test_effectively_any_and_disjoint_services():
    store = ObjectStore()
    ns = ObjectNamespace("vsys1")
    ns.addresses["all"] = AddressObject("all", "ip-netmask", "0.0.0.0/0")
    ns.services["web"] = ServiceObject("web", "tcp", "80")
    ns.services["tls"] = ServiceObject("tls", "tcp", "443")
    store.add(ns)
    resolver = store.resolver("vsys1")
    assert is_effectively_any(field_info("source", frozenset({"all"}), resolver))
    assert not is_effectively_any(field_info("source", frozenset({"10.0.0.0/8"}), resolver))
    assert FULL_IPV4.contains(parse_address_literal("192.0.2.0/24"))
    web, tls = (field_info("service", frozenset({name}), resolver) for name in ("web", "tls"))
    assert not fields_may_overlap(web, tls, "service")
    default = field_info("service", frozenset({"application-default"}), resolver)
    assert fields_may_overlap(default, tls, "service")


# ----- object resolution -----
def test_resolution_order_overrides_and_group_namespaces():
    store = ObjectStore("panorama")
    shared, parent, child = ObjectNamespace("shared"), ObjectNamespace("P"), ObjectNamespace("C")
    shared.addresses["web"] = AddressObject("web", "ip-netmask", "203.0.113.0/24")
    shared.address_groups["web-grp"] = AddressGroup("web-grp", ["web"])
    parent.addresses["pnet"] = AddressObject("pnet", "ip-netmask", "10.50.0.0/16")
    child.addresses["web"] = AddressObject("web", "ip-netmask", "10.99.0.0/16")
    for ns in (shared, parent, child):
        store.add(ns)
    store.parents = {"C": "P"}
    assert store.chain("C") == ["C", "P", "shared"] and store.chain("shared") == ["shared"]
    resolver = store.resolver("C")
    assert resolver.address("pnet")[0] == parse_address_literal("10.50.0.0/16")
    assert resolver.address("web")[0] == parse_address_literal("10.99.0.0/16")
    # A shared group's members resolve from shared, not from the child's override.
    assert resolver.address("web-grp")[0] == parse_address_literal("203.0.113.0/24")
    assert store.resolver("shared").address("web")[0] == parse_address_literal("203.0.113.0/24")


def test_unresolvable_objects_and_cycles():
    ns = ObjectNamespace("vsys1")
    ns.address_groups["a"] = AddressGroup("a", ["b"])
    ns.address_groups["b"] = AddressGroup("b", ["a"])
    ns.address_groups["dyn"] = AddressGroup("dyn", [], "'tag1'")
    ns.addresses["wild"] = AddressObject("wild", "ip-wildcard", "10.0.0.0/0.0.255.0")
    ns.services["sp"] = ServiceObject("sp", "tcp", "443", "1024-65535")
    ns.services["bad"] = ServiceObject("bad", "tcp", "99999")
    ns.application_groups["apps"] = ["ssl", "filt"]
    ns.application_filters.add("filt")
    store = ObjectStore()
    store.add(ns)
    resolver = store.resolver("vsys1")
    for name in ("a", "dyn", "wild", "unknown-name"):
        assert resolver.address(name) == (None, False)
    assert resolver.service("sp") == (None, False) and resolver.service("bad") == (None, False)
    assert resolver.service("application-default") == (None, False)
    assert resolver.service("service-https")[1] is True
    space, exact = resolver.application("apps")
    assert space == NameSpace(["ssl"]) and exact is False
    assert resolver.application("filt") == (None, False)
    assert resolver.application("web-browsing") == (NameSpace(["web-browsing"]), True)


def test_namespace_parsing_and_fingerprint():
    element = ET.fromstring('''<entry name="vsys1">
      <address><entry name="h"><ip-netmask>10.0.0.1</ip-netmask><tag><member>t</member></tag></entry></address>
      <address-group><entry name="g"><static><member>h</member></static></entry>
        <entry name="d"><dynamic><filter>'x'</filter></dynamic></entry></address-group>
      <service><entry name="s"><protocol><udp><port>53</port></udp></protocol></entry></service>
      <service-group><entry name="sg"><members><member>s</member></members></entry></service-group>
      <application-group><entry name="old-style"><member>dns</member></entry></application-group>
      <application-filter><entry name="f"/></application-filter></entry>''')
    ns = ObjectNamespace.from_element("vsys1", element)
    assert ns.counts() == {"address": 1, "address-group": 2, "service": 1, "service-group": 1,
                           "application-group": 1, "application-filter": 1}
    assert ns.address_groups["d"].dynamic and ns.application_groups["old-style"] == ["dns"]
    assert ns.services["s"].protocol == "udp"
    one, two = ObjectStore(), ObjectStore()
    one.add(ns)
    two.add(ObjectNamespace.from_element("vsys1", element))
    assert one.fingerprint() == two.fingerprint()
    ns.addresses["h"].value = "10.0.0.2"
    assert one.fingerprint() != two.fingerprint()


def test_dg_parents_both_layouts():
    modern = ET.fromstring("<config><readonly><devices><entry name='localhost.localdomain'><device-group>"
                           "<entry name='C'><parent-dg>P</parent-dg></entry><entry name='P'/></device-group></entry>"
                           "</devices></readonly></config>")
    legacy = ET.fromstring("<response status='success'><result><dg-info><entry name='C'><parent-dg>P</parent-dg></entry>"
                           "</dg-info></result></response>")
    assert parse_dg_parents(modern) == {"C": "P"} == parse_dg_parents(legacy)


# ----- configuration file reader -----
def test_firewall_config_reader():
    reader = ConfigXMLReader(FIREWALL)
    info = reader.fetch_system_info()
    assert info["device_type"] == "firewall" and info["hostname"] == "fw-lab-01" and info["sw-version"] == "11.1.4"
    assert reader.discover_scopes() == ["vsys1", "vsys2"]
    assert len(reader.fetch_rules_for("vsys1", "local")) == 12
    assert reader.fetch_hit_counts_for("vsys1", "local") == {}
    assert len(reader.evidence["sha256"]) == 64 and reader.collection.records[0]["operation"] == "read configuration file"
    with pytest.raises(ConfigFileError, match="not in the configuration"):
        reader.fetch_rules_for("vsys9", "local")


def test_object_aware_estate_from_firewall_config():
    reader = ConfigXMLReader(FIREWALL)
    estate = analyze_estate(reader, "fw-lab-01")
    vsys1 = estate.scopes[0].result
    shadows = {(s.shadowed_rule, s.shadowing_rule) for s in vsys1.shadows}
    assert shadows == {("allow-web-a", "allow-web-grp"), ("deny-range", "allow-web-grp"),
                       ("allow-dns-net-a", "allow-partial-group"), ("allow-443-only", "allow-svc-group")}
    assert [f.rule for f in vsys1.findings if f.category == "Action conflict"] == ["deny-range"]
    assert [i.rule for i in vsys1.hygiene.items if i.code == "SEC007"] == ["allow-all-v4"]
    resolution = vsys1.metadata["object_resolution"]
    assert resolution["mode"] == "objects" and "fqdn-host" in resolution["unresolved_examples"]
    assert vsys1.metadata["source"] == "PAN-OS: fw-lab-01 | vsys1/local | configuration file"
    assert len(vsys1.metadata["objects_sha256"]) == 64
    vsys2 = estate.scopes[1].result
    assert [(s.shadowed_rule, s.shadowing_rule) for s in vsys2.shadows] == [("v2-allow-host", "v2-allow-shared")]
    assert any("no rule hit counters" in w for w in vsys2.warnings)
    assert estate.provenance["evidence"]["sha256"] == reader.sha256 and estate.transport == "config"


def test_literal_mode_draws_no_object_conclusions():
    estate = analyze_estate(ConfigXMLReader(FIREWALL), "fw-lab-01", objects=False)
    assert all(not s.result.shadows for s in estate.scopes)
    assert estate.scopes[0].result.metadata["object_resolution"]["mode"] == "literal"


def test_panorama_config_hierarchy_and_override():
    reader = ConfigXMLReader(PANORAMA)
    assert reader.fetch_dg_parents() == {"Child-DG": "Parent-DG"}
    estate = analyze_estate(reader, "panorama-lab")
    assert [s.scope for s in estate.scopes] == ["shared", "Parent-DG", "Child-DG"]
    child = estate.scopes[2].result
    assert [(s.shadowed_rule, s.shadowing_rule) for s in child.shadows] == [("child-allow-child-net", "child-allow-parent-net")]
    assert {r.location for r in child.rules} == {"pre", "post"}
    assert child.metadata["object_resolution"]["namespaces"] == ["Child-DG", "Parent-DG", "shared"]


def test_config_export_contains_provenance(tmp_path):
    folder = export_estate(analyze_estate(ConfigXMLReader(PANORAMA), "panorama-lab"), tmp_path)
    assert (folder / "03_Child-DG" / "report.html").is_file()


@pytest.mark.parametrize("content,match", [
    ('<!DOCTYPE x [<!ENTITY a "b">]><config/>', "DTD"),
    ("<config><devices>", "well-formed"),
    ("<policy/>", "root element"),
    ("<config/>", "devices/entry"),
    ('<response status="success"><result/></response>', "does not contain"),
])
def test_config_reader_rejects_unsafe_or_invalid_files(tmp_path, content, match):
    path = tmp_path / "bad.xml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigFileError, match=match):
        ConfigXMLReader(path)


def test_config_reader_accepts_api_response_wrapper(tmp_path):
    inner = FIREWALL.read_text(encoding="utf-8").split("?>", 1)[1]
    path = tmp_path / "running.xml"
    path.write_text(f'<response status="success"><result>{inner}</result></response>', encoding="utf-8")
    assert ConfigXMLReader(path).discover_scopes() == ["vsys1", "vsys2"]


# ----- live readers: object reads and collection log -----
def _api_object_responses(xpath):
    if xpath.endswith("/address"):
        return ET.fromstring('<response status="success"><result><address><entry name="n"><ip-netmask>10.0.0.0/24</ip-netmask>'
                             '</entry></address></result></response>')
    if xpath.endswith("/service"):
        raise APIError("PAN-OS rejected the read request (code 7)")
    return ET.fromstring('<response status="success"><result/></response>')


def test_api_object_namespace_partial_failure_warns():
    reader = PanOSReader("fw.example", "k")
    reader._request = Mock(side_effect=lambda p: _api_object_responses(p["xpath"]))
    namespace = reader.fetch_object_namespace("vsys1", "firewall")
    assert namespace.addresses["n"].value == "10.0.0.0/24"
    xpaths = [c.args[0]["xpath"] for c in reader._request.call_args_list]
    assert xpaths[0] == "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address"
    assert all(c.args[0]["action"] == "show" for c in reader._request.call_args_list)
    assert "could not read service" in reader.warnings[0]
    reader._request = Mock(side_effect=APIError("denied"))
    with pytest.raises(APIError):
        reader.fetch_object_namespace("shared", "panorama")


def test_api_collection_log_records_reads_without_secrets():
    reader = PanOSReader("fw.example", "super-secret-key")
    import panos_reader
    original = panos_reader.post_xml
    try:
        panos_reader.post_xml = lambda *a, **k: (k["stats"].update(bytes=42, attempts=1),
                                                 ET.fromstring('<response status="success"><result/></response>'))[1]
        reader.fetch_rules_for("vsys1", "local")
        reader._request({"type": "op", "cmd": "<show><system><info/></system></show>"})
    finally:
        panos_reader.post_xml = original
    records = reader.collection.records
    assert [r["operation"] for r in records] == ["config show", "op"]
    assert records[1]["target"] == "show system info" and records[0]["bytes"] == 42
    assert "super-secret-key" not in repr(records)


class _Session:
    def __init__(self, responses):
        self.responses, self.commands = responses, []

    def run(self, command):
        self.commands.append(command)
        return self.responses.get(command, "No such node")

    def close(self):
        pass


def test_ssh_object_namespace_and_hierarchy():
    xpath = cli_object_xpath("DG-A", "panorama", "address")
    assert xpath == "devices/entry[@name='localhost.localdomain']/device-group/entry[@name='DG-A']/address"
    responses = {f'show config running xpath "{xpath}"':
                 '<response status="success"><result><address><entry name="h"><ip-netmask>10.1.1.1</ip-netmask>'
                 '</entry></address></result></response>',
                 "show config running xpath \"readonly/devices/entry[@name='localhost.localdomain']/device-group\"":
                 "<device-group><entry name='DG-A'><parent-dg>Top</parent-dg></entry></device-group>"}
    session = _Session(responses)
    reader = SSHPolicyReader("pano.example", "ro", "pw", session_factory=lambda: session)
    namespace = reader.fetch_object_namespace("DG-A", "panorama")
    assert namespace.addresses["h"].value == "10.1.1.1" and not reader.warnings
    assert reader.fetch_dg_parents() == {"DG-A": "Top"}
    assert all(c.startswith(("set cli", "show ")) for c in session.commands)
    assert reader.collection.records[0]["operation"] == "login"
    with pytest.raises(ValueError):
        cli_object_xpath("DG'; configure", "panorama", "address")


def test_analyzer_with_objects_resolves_and_reports_summary():
    store = ObjectStore()
    ns = ObjectNamespace("vsys1")
    ns.address_groups["grp"] = AddressGroup("grp", ["10.0.0.0/24", "10.0.1.0/24"])
    store.add(ns)
    rules = [rule("wide", 1, source=["grp"]), rule("narrow", 2, source=["10.0.1.7"])]
    assert Analyzer([r for r in rules]).find_shadowed_rules() == []
    result = analyze(rules, objects=store)
    assert [s.shadowed_rule for s in result.shadows] == ["narrow"]
    assert result.metadata["object_resolution"]["resolved"] >= 2 and result.objects is store
