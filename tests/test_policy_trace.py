"""Offline policy trace and regression suite contracts."""
import json
from dataclasses import asdict, replace
from itertools import product
from pathlib import Path

import pytest

from config_reader import ConfigXMLReader
from estate import analyze_estate
from objects import AddressGroup, AddressObject, ObjectNamespace, ObjectStore, ServiceObject
from policy_core import analyze
from policy_trace import Flow, Scenario, load_suite, rulebases, run_suite, save_suite, trace_flow
from test_policy_core import rule


FIXTURES = Path(__file__).parent / "fixtures"
FLOW = Flow("trust", "untrust", "10.0.0.1", "192.0.2.1", "tcp", 443, "ssl")
CASE = Scenario("Corporate TLS", "vsys1", "local", FLOW, "allow", "permit")


def policy(**changes):
    return analyze([replace(rule("permit", service=["any"]), **changes)], hygiene=False)


@pytest.fixture(scope="module")
def vsys1():
    estate = analyze_estate(ConfigXMLReader(FIXTURES / "firewall_config.xml"), "lab")
    return estate.scopes[0].result


def test_object_trace_and_counterfactual_preserve_policy(vsys1):
    flow = Flow("trust", "dmz", "10.1.1.7", "10.3.0.20", "tcp", 443, "ssl")
    trace = trace_flow(vsys1, flow, "vsys1")
    assert (trace.status, trace.action, trace.rule, trace.position) == ("match", "allow", "allow-svc-group", 8)
    assert [s.status for s in trace.steps] == ["miss"] * 7 + ["match"]
    assert all(value in trace.steps[-1].reason for value in ("net-b", "dmz-srv", "web-svcs", "tcp/443"))
    changed = trace_flow(vsys1, flow, "vsys1", exclude=trace.rule)
    assert changed.steps[7].status == "excluded" and changed.rule == "allow-443-only"
    assert trace_flow(vsys1, flow, "vsys1") == trace
    assert json.loads(json.dumps(asdict(trace)))["steps"][-1]["rule"] == trace.rule


def test_possible_before_match_with_same_action_is_still_uncertain(vsys1):
    flow = Flow("trust", "dmz", "10.1.1.7", "10.3.0.20", "tcp", 443, "web-browsing")
    trace = trace_flow(vsys1, flow, "vsys1")
    assert (trace.status, trace.action, trace.rule, trace.position) == ("uncertain", "", "", None)
    assert [step.status for step in trace.steps[-2:]] == ["possible", "match"]
    assert "application-default" in trace.steps[-2].reason
    assert "allow-all-v4" in trace.summary and "allow-svc-group" in trace.summary


def test_isolated_panorama_rulebases_and_ancestor_objects():
    estate = analyze_estate(ConfigXMLReader(FIXTURES / "panorama_config.xml"), "lab")
    child = estate.scopes[-1].result
    assert rulebases(child) == [("Child-DG", "pre"), ("Child-DG", "post")]
    trace = trace_flow(child, replace(FLOW, source="10.50.1.2"), "Child-DG", "pre")
    assert trace.steps[0].status == "possible" and trace.status == "uncertain"
    assert trace_flow(child, FLOW, "Child-DG", "pre").status == "no-match"
    assert trace_flow(child, FLOW, "Child-DG", "post").action == "deny"
    with pytest.raises(ValueError, match="No rules"):
        trace_flow(child, FLOW, "Parent-DG", "pre")
    with pytest.raises(ValueError, match="Unknown rule"):
        trace_flow(child, FLOW, "Child-DG", "pre", exclude="child-post-deny")


def test_exact_literal_scope_position_order_and_disabled_rules():
    result = analyze([
        rule("last", 30, action="allow", service=["any"], location=None),
        rule("winner", 12, action="drop", service=["any"], location=None),
        rule("retired", 4, disabled=True, service=["any"], location=None),
        rule("winner", 1, scope="vsys2", service=["any"]),
    ])
    result.rules.reverse()
    assert rulebases(result) == [("vsys1", "local"), ("vsys2", "local")]
    trace = trace_flow(result, FLOW, "vsys1")
    assert trace.position == 12 and trace.action == "drop"
    assert [s.status for s in trace.steps] == ["disabled", "match"]
    assert trace_flow(result, FLOW, "vsys1", exclude="winner").rule == "last"
    assert trace_flow(result, FLOW, "vsys2").action == "allow"


def test_no_match_is_distinct_from_missing_or_ambiguous_input():
    unmatched = trace_flow(policy(), replace(FLOW, fromzone="other"), "vsys1")
    assert unmatched.status == "no-match" and not unmatched.action
    with pytest.raises(ValueError, match="No rules"):
        trace_flow(analyze([]), FLOW, "vsys1")
    with pytest.raises(ValueError, match="Ambiguous"):
        trace_flow(analyze([rule("a", 1, location=None), rule("b", 2)]), FLOW, "vsys1")


def test_ipv6_ranges_and_negated_literals():
    flow = replace(FLOW, source="2001:db8::f", destination="::1")
    result = policy(source=["2001:db8::/64"], destination=["::2-::ff"], negate_destination=True)
    assert trace_flow(result, flow, "vsys1").status == "match"
    assert trace_flow(result, replace(flow, destination="::ff"), "vsys1").status == "no-match"
    assert trace_flow(result, replace(flow, source="2001:db8:1::f"), "vsys1").status == "no-match"


@pytest.mark.parametrize("negated", [False, True])
def test_partial_group_uses_guaranteed_subset_only(negated):
    store = ObjectStore()
    ns = ObjectNamespace("vsys1")
    ns.addresses["cloud"] = AddressObject("cloud", "fqdn", "api.example.invalid")
    ns.address_groups["mixed"] = AddressGroup("mixed", ["10.0.0.1-10.0.0.10", "cloud"])
    store.add(ns)
    result = analyze([rule(source=["mixed"], service=["any"], negate_source=negated)], objects=store)
    hit = trace_flow(result, FLOW, "vsys1")
    assert hit.status == ("no-match" if negated else "match")
    maybe = trace_flow(result, replace(FLOW, source="10.0.0.11"), "vsys1")
    assert maybe.status == "uncertain" and "mixed" in maybe.summary


def test_application_and_service_groups_protocol_and_ports():
    store = ObjectStore()
    ns = ObjectNamespace("vsys1")
    ns.services["custom"] = ServiceObject("custom", "sctp", "3000-3500")
    ns.services["restricted"] = ServiceObject("restricted", "tcp", "443", "3000-3500")
    ns.service_groups["ports"] = ["custom", "service-https"]
    ns.application_groups["web"] = ["ssl", "web-browsing"]
    ns.application_filters.add("filter")
    store.add(ns)
    result = analyze([rule(application=["web"], service=["ports"])], objects=store)
    assert trace_flow(result, FLOW, "vsys1").status == "match"
    assert trace_flow(result, replace(FLOW, protocol="sctp", port=3500), "vsys1").status == "match"
    assert trace_flow(result, replace(FLOW, protocol="udp"), "vsys1").status == "no-match"
    assert trace_flow(result, replace(FLOW, application="dns"), "vsys1").status == "no-match"
    assert trace_flow(result, replace(FLOW, application=""), "vsys1").status == "uncertain"
    unresolved = analyze([rule(application=["filter"], service=["restricted"])], objects=store)
    trace = trace_flow(unresolved, FLOW, "vsys1")
    assert trace.status == "uncertain" and all(t in trace.summary for t in ("filter", "restricted"))


@pytest.mark.parametrize("changes,detail", [
    (dict(application=["app-group"]), "app-group"),
    (dict(service=["application-default"]), "application-default"),
    (dict(service=["tcp-443"]), "tcp-443"),
    (dict(source=["external-list"]), "external-list"),
    (dict(source_user=["engineers"]), "engineers"),
    (dict(url_category=["work"]), "work"),
    (dict(source_device=["managed"]), "managed"),
    (dict(destination_device=["server"]), "server"),
    (dict(schedule="weekend"), "weekend"),
    (dict(extra_qualifiers={"target": "<devices/>"}), "target"),
    (dict(rule_type="unknown"), "unknown"),
    (dict(incomplete_fields=["Schedule", "Type"]), "Schedule, Type"),
    (dict(incomplete_fields=["NegateSource"], source=["192.0.2.0/24"]), "NegateSource"),
    (dict(incomplete_fields=["Negated display addresses"], destination=["10.0.0.0/8"]), "Negated display"),
])
def test_unknowns_do_not_override_known_misses(changes, detail):
    result = policy(**changes)
    uncertain = trace_flow(result, FLOW, "vsys1")
    assert uncertain.status == "uncertain" and detail in uncertain.steps[0].reason
    assert trace_flow(result, replace(FLOW, fromzone="partners"), "vsys1").status == "no-match"


def test_identity_facts_can_be_provided_but_membership_is_never_guessed():
    result = policy(source_user=["engineering"], url_category=["work"], source_device=["managed"])
    flow = replace(FLOW, source_user="engineering", url_category="work", source_device="managed")
    assert trace_flow(result, flow, "vsys1").status == "match"
    assert trace_flow(result, replace(flow, source_user="someone"), "vsys1").status == "uncertain"


def test_rule_types():
    same = replace(FLOW, tozone=FLOW.fromzone)
    assert trace_flow(policy(rule_type="intrazone"), same, "vsys1").status == "match"
    assert trace_flow(policy(rule_type="intrazone"), FLOW, "vsys1").status == "no-match"
    assert trace_flow(policy(rule_type="interzone", tozone=["any"]), same, "vsys1").status == "no-match"
    assert trace_flow(policy(rule_type="interzone"), FLOW, "vsys1").status == "match"


def test_first_match_agrees_with_all_assignments_of_unknowns():
    # If an earlier unresolved rule can win under any realization of its
    # dynamic condition, the trace must not assign the later rule's identity.
    choices = (True, False, None)
    for flags in product(choices, repeat=3):
        rules = [rule(f"r{i}", i, service=["any"], source=[{True: "any", False: "192.0.2.0/24",
                                                          None: f"dynamic-{i}"}[flag]])
                 for i, flag in enumerate(flags, 1)]
        trace = trace_flow(analyze(rules, hygiene=False), FLOW, "vsys1")
        outcomes = set()
        for assignment in product((True, False), repeat=flags.count(None)):
            values = iter(assignment)
            concrete = [next(values) if v is None else v for v in flags]
            outcomes.add(concrete.index(True) + 1 if any(concrete) else None)
        if len(outcomes) > 1:
            assert trace.status == "uncertain" and not trace.action
        elif outcomes == {None}:
            assert trace.status == "no-match"
        else:
            assert trace.position in outcomes and trace.status == "match"


@pytest.mark.parametrize("resolve", [True, False])
def test_indexed_batch_agrees_with_full_traces(resolve):
    store = ObjectStore()
    ns = ObjectNamespace("vsys1")
    ns.address_groups["partial"] = AddressGroup("partial", ["192.0.2.1", "unresolved"])
    ns.services["tls"] = ServiceObject("tls", "tcp", "443,8443-8445")
    ns.services["dns"] = ServiceObject("dns", "udp", "53")
    ns.application_groups["web"] = ["ssl", "web-browsing"]
    store.add(ns)
    rules = [
        rule(f"allow-{i}", i + 1, source=[f"10.0.{i}.0/24"], service=["tls"], application=["web"],
             destination=["192.0.2.0/24"], negate_destination=i % 7 == 0)
        for i in range(256)
    ]
    rules += [
        rule("dns", 257, source=["10.0.0.0/16"], service=["dns"], application=["dns"]),
        rule("incomplete", 258, fromzone=["lab"], incomplete_fields=["NegateSource"], service=["any"]),
        rule("ipv6", 259, source=["2001:db8::1-2001:db8::10"], destination=["::1"], service=["any"]),
        rule("same", 260, rule_type="intrazone", fromzone=["inside"], source=["any"], service=["any"]),
        rule("mixed", 261, fromzone=["other"], source=["partial"], service=["any"]),
        rule("fallback", 262, source=["any"], destination=["any"], application=["any"], service=["any"],
             action="reset-both"),
    ]
    result = analyze(rules, objects=store if resolve else None, hygiene=False)
    flows = [replace(FLOW, source=f"10.0.{i}.255", port=port, application=app)
             for i in (0, 1, 7, 125, 255) for port in (442, 443, 8443, 8445, 8446)
             for app in ("", "ssl", "dns", "web-browsing")]
    flows += [
        replace(FLOW, protocol="udp", port=53, application="dns"),
        replace(FLOW, source="2001:db8::10", destination="::1"),
        replace(FLOW, source="2001:db8::11", destination="::1"),
        replace(FLOW, fromzone="inside", tozone="inside"),
        replace(FLOW, fromzone="lab", source="198.51.100.2"),
        replace(FLOW, fromzone="other", source="198.51.100.2"),
        replace(FLOW, source="10.0.7.1", destination="198.51.100.5"),
    ]
    traces = [trace_flow(result, flow, "vsys1") for flow in flows]
    cases = [Scenario(str(i), "vsys1", "local", tr.flow, tr.action or "no-match", tr.rule)
             for i, tr in enumerate(traces)]
    checks = run_suite([result], cases)
    assert [c.status for c in checks] == ["uncertain" if tr.status == "uncertain" else "pass" for tr in traces]


@pytest.mark.parametrize("changes", [
    dict(source="host-name"), dict(destination="192.0.2.1/32"), dict(source="::1"),
    dict(source="fe80::1%en0", destination="::1"), dict(port=0), dict(port=65536),
    dict(port=True), dict(port=443.0), dict(protocol="icmp"), dict(source_user=None),
    dict(fromzone=""), dict(tozone="any"), dict(application="*"), dict(application="ssl\n"),
])
def test_flow_rejects_nonconcrete_input(changes):
    with pytest.raises(ValueError):
        replace(FLOW, **changes)


def test_suite_round_trip_and_distinct_statuses(tmp_path):
    cases = [
        CASE, replace(CASE, name="Wrong rule", expect_rule="other"),
        replace(CASE, name="Wrong action", expect_rule="", expect_action="deny"),
        replace(CASE, name="No supplied rule", flow=replace(FLOW, tozone="lab"),
                expect_action="no-match", expect_rule=""),
        replace(CASE, name="Unspecified app", flow=replace(FLOW, application="")),
        replace(CASE, name="Missing rulebase", rulebase="post"),
    ]
    path = tmp_path / "suite.json"
    save_suite(path, cases)
    loaded = load_suite(path)
    assert loaded == cases
    checks = run_suite([policy()], loaded)
    assert [check.status for check in checks] == ["pass", "fail", "fail", "pass", "uncertain", "error"]
    assert checks[3].action == "no-match" and not checks[4].action
    assert run_suite([policy(), policy()], [CASE])[0].status == "error"
    with pytest.raises(ValueError, match="Duplicate"):
        save_suite(path, [CASE, CASE])
    assert load_suite(path) == cases


@pytest.mark.parametrize("entry", [
    {**asdict(CASE), "unexpected": True},
    {**asdict(CASE), "exclude": "deny-all"},
    {**asdict(CASE), "expect_rule": None},
    {**asdict(CASE), "expect_action": "no-match"},
    {**asdict(CASE), "expect_action": "uncertain"},
    {**asdict(CASE), "flow": {**asdict(FLOW), "extra": "bad"}},
    {**asdict(CASE), "flow": {**asdict(FLOW), "port": "443"}},
    {**asdict(CASE), "flow": []}, {}, "case",
])
def test_suite_fails_as_a_unit_on_bad_input(tmp_path, entry):
    path = tmp_path / "suite.json"
    path.write_text(json.dumps({"version": 1, "cases": [asdict(CASE), entry]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Case 2"):
        load_suite(path)


@pytest.mark.parametrize("content", [
    '{"version":1,"version":1,"cases":[]}', '{"version":true,"cases":[]}',
    '{"version":2,"cases":[]}', '{"version":1,"cases":[]}', '{"version":1,"cases":{}}',
    '{"version":1,"cases":[],"unknown":null}', "[]", "not json",
])
def test_reject_bad_suite_documents(tmp_path, content):
    path = tmp_path / "suite.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_suite(path)
