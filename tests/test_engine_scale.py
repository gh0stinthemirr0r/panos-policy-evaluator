"""The indexed shadow search must return exactly what a brute-force pairwise search returns, and stay fast."""
import random
import time

import pytest

from netspace import field_covers
from objects import AddressGroup, AddressObject, ObjectNamespace, ObjectStore, ServiceObject
from policy_core import COVER_ORDER, Analyzer, analyze
from test_policy_core import rule

ZONES = ["trust", "untrust", "any", "any"]
APPS = ["ssl", "web-browsing", "any", "any", "web-apps"]
SERVICES = ["application-default", "any", "any", "tcp-443", "web-svcs", "service-http"]
SOURCES = [["any"], ["any"], ["10.0.0.0/8"], ["10.1.0.0/16"], ["10.1.2.0/24"], ["10.1.2.0/25", "10.1.2.128/25"],
           ["10.1.2.10-10.1.2.20"], ["corp"], ["net-a"], ["fqdn-x"], ["mixed"], ["2001:db8::/32"]]


def store():
    ns = ObjectNamespace("vsys1")
    ns.addresses.update({"net-a": AddressObject("net-a", "ip-netmask", "10.1.2.0/24"),
                         "net-b": AddressObject("net-b", "ip-netmask", "10.1.3.0/24"),
                         "fqdn-x": AddressObject("fqdn-x", "fqdn", "x.example.com")})
    ns.address_groups.update({"corp": AddressGroup("corp", ["net-a", "net-b"]),
                              "mixed": AddressGroup("mixed", ["net-b", "fqdn-x"])})
    ns.services.update({"tcp-443": ServiceObject("tcp-443", "tcp", "443"), "tcp-80": ServiceObject("tcp-80", "tcp", "80")})
    ns.service_groups["web-svcs"] = ["tcp-80", "tcp-443"]
    ns.application_groups["web-apps"] = ["ssl", "web-browsing"]
    result = ObjectStore()
    result.add(ns)
    return result


def random_rules(count, seed):
    rnd = random.Random(seed)
    rules = []
    for index in range(1, count + 1):
        rules.append(rule(f"r{index}", index, fromzone=[rnd.choice(ZONES)], tozone=[rnd.choice(ZONES)],
                          source=list(rnd.choice(SOURCES)), destination=list(rnd.choice(SOURCES)),
                          application=[rnd.choice(APPS)], service=[rnd.choice(SERVICES)],
                          action=rnd.choice(["allow", "deny"]), disabled=rnd.random() < 0.05,
                          negate_source=rnd.random() < 0.03, schedule=rnd.choice([None] * 6 + ["work"]),
                          location=rnd.choice(["pre", "post"]), scope=rnd.choice(["vsys1", "vsys1", "vsys2"])))
    return rules


def brute_force(analyzer):
    cover = {}
    for later, b in enumerate(analyzer.rules):
        if not analyzer._eligible(b):
            continue
        for earlier in range(later):
            a = analyzer.rules[earlier]
            if not analyzer.same_scope(a, b) or not analyzer._eligible(a):
                continue
            if a.extra_qualifiers != b.extra_qualifiers or not (a.rule_type == "universal" or a.rule_type == b.rule_type):
                continue
            if a.schedule and a.schedule != b.schedule:
                continue
            if all(field_covers(analyzer.field(earlier, f), analyzer.field(later, f)) for f in COVER_ORDER):
                cover[later] = earlier
                break
    return cover


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
@pytest.mark.parametrize("with_objects", [False, True])
def test_indexed_search_equals_brute_force(seed, with_objects):
    analyzer = Analyzer(random_rules(350, seed), objects=store() if with_objects else None)
    expected = brute_force(analyzer)
    assert analyzer._cover_map() == expected
    assert len(expected) > 5  # the generator really produces shadows


def test_objects_only_add_proven_coverage():
    rules = random_rules(300, 9)
    literal = {(s.shadowed_rule, s.scope) for s in Analyzer([r for r in rules]).find_shadowed_rules()}
    resolved = {(s.shadowed_rule, s.scope) for s in Analyzer([r for r in random_rules(300, 9)], objects=store()).find_shadowed_rules()}
    assert literal <= resolved


def test_large_rulebase_completes_quickly():
    rules = random_rules(3000, 5)
    started = time.perf_counter()
    result = analyze(rules, hygiene=False)
    assert time.perf_counter() - started < 30
    assert result.metadata["rule_count"] == 3000
