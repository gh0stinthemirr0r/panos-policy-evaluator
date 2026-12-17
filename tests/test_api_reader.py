import io
import ssl
import urllib.error
import urllib.parse
import xml.etree.ElementTree as ET
from unittest.mock import Mock

import pytest

from panos_reader import PanOSReader, APIError, NoRedirect, normalize_endpoint, parse_rule_entries


XML = '''<response status="success"><result><rules><entry name="allow-web" uuid="123">
<from><member>trust</member></from><to><member>untrust</member></to>
<source><member>10.0.0.0/24</member></source><destination><member>any</member></destination>
<application><member>ssl</member></application><service><member>application-default</member></service>
<action>allow</action><log-end>yes</log-end><log-start>no</log-start><negate-source>yes</negate-source>
<profile-setting><group><member>strict</member></group></profile-setting>
<source-hip><member>managed</member></source-hip><schedule>business</schedule>
<tag><member>prod</member></tag><description>Owned by IT</description>
</entry></rules></result></response>'''


@pytest.mark.parametrize("host", ["http://fw", "https://user:key@fw", "https://fw/custom", "https://fw?a=1", "https://fw#fragment", "https://fw:99999"])
def test_invalid_endpoints(host):
    with pytest.raises(ValueError):
        normalize_endpoint(host)


def test_endpoint_and_tls_defaults():
    client = PanOSReader("fw.example:8443", "test-key")
    assert client.endpoint == "https://fw.example:8443/api/"
    assert client.context.verify_mode == ssl.CERT_REQUIRED
    assert client.context.check_hostname


def test_exact_running_scope_and_no_discovery():
    client = PanOSReader("fw.example", "test-key", vsys="vsys9")
    client._request = Mock(return_value=ET.fromstring(XML))
    rules = client.fetch_rules()
    params = client._request.call_args.args[0]
    assert params["type"] == "config" and params["action"] == "show"
    assert "entry[@name='vsys9']" in params["xpath"]
    assert len(rules) == 1 and rules[0].scope == "vsys9"
    assert client._request.call_count == 1


def test_parsing_preserves_qualifiers_without_nested_fake_rules():
    rules = parse_rule_entries(ET.fromstring(XML), "vsys1", "local")
    assert len(rules) == 1
    r = rules[0]
    assert r.negate_source and r.log_end and r.schedule == "business"
    assert r.source_device == ["managed"] and r.tags == ["prod"]
    assert "strict" in r.profile_setting and r.description == "Owned by IT"


def test_unknown_xml_fields_retained():
    xml = XML.replace("<action>", "<new-qualifier>limited</new-qualifier><action>")
    assert "new-qualifier" in parse_rule_entries(ET.fromstring(xml), "v", "local")[0].extra_qualifiers


def test_panorama_scope_and_unknown_counters():
    client = PanOSReader("panorama.example", "test-key", "Production", "pre")
    client._request = Mock(return_value=ET.fromstring(XML))
    client.fetch_rules()
    assert "/device-group/entry[@name='Production']/pre-rulebase/" in client._request.call_args.args[0]["xpath"]
    assert client.fetch_hit_counts() == {}
    assert client._request.call_count == 1


def test_hit_xml_scope_and_reset_semantics():
    client = PanOSReader("fw.example", "test-key", "vsys1")
    response = '''<response status="success"><result><rule-hit-count><vsys><entry name="vsys1"><rule-base><entry name="security"><rules>
    <entry name="r1"><hit-count>0</hit-count><last-hit-timestamp>10</last-hit-timestamp><last-reset-timestamp>20</last-reset-timestamp><time-queried>99</time-queried></entry>
    </rules></entry></rule-base></entry><entry name="vsys2"><rule-base><entry name="security"><rules><entry name="r1"><hit-count>999</hit-count></entry></rules></entry></rule-base></entry></vsys></rule-hit-count></result></response>'''
    client._request = Mock(return_value=ET.fromstring(response))
    hits = client.fetch_hit_counts()
    assert hits["r1"]["total"] == 0 and hits["r1"]["since"] == "20"
    command = ET.fromstring(client._request.call_args.args[0]["cmd"])
    assert command.find("./rule-hit-count/vsys/vsys-name/entry[@name='vsys1']/rule-base/entry[@name='security']/rules/all") is not None


def test_counter_failure_is_visible():
    client = PanOSReader("fw.example", "test-key")
    client._request = Mock(side_effect=APIError("denied"))
    assert client.fetch_hit_counts() == {}
    assert "Counters unavailable" in client.warnings[0]


def test_write_operations_rejected():
    client = PanOSReader("fw.example", "test-key")
    for params in [{"type": "config", "action": "set"}, {"type": "commit"}, {"type": "op", "cmd": "<clear/>"}]:
        with pytest.raises(APIError, match="Only running"):
            client._request(params)


def test_key_is_only_in_header():
    client = PanOSReader("fw.example", "test-key")
    client.opener.open = Mock(return_value=io.BytesIO(XML.encode()))
    client.fetch_rules()
    request = client.opener.open.call_args.args[0]
    assert request.get_header("X-pan-key") == "test-key"
    assert b"test-key" not in request.data and "test-key" not in request.full_url


@pytest.mark.parametrize("response", [b"not xml", b'<response status="error" code="403"><msg>test-key</msg></response>',
                                    b'<!DOCTYPE x><response status="success"/>'])
def test_bad_api_responses_and_secret_redaction(response):
    client = PanOSReader("fw.example", "test-key")
    client.opener.open = Mock(return_value=io.BytesIO(response))
    with pytest.raises(APIError) as error:
        client.fetch_rules()
    assert "test-key" not in str(error.value)


def test_redirect_refused():
    with pytest.raises(APIError, match="redirects"):
        NoRedirect().redirect_request(None, None, 302, None, None, "https://other.example")


def test_retry_transient_error():
    client = PanOSReader("fw.example", "test-key")
    client.cancel.wait = Mock(return_value=False)
    error = urllib.error.HTTPError(client.endpoint, 503, "busy", {}, None)
    client.opener.open = Mock(side_effect=[error, io.BytesIO(XML.encode())])
    assert len(client.fetch_rules()) == 1
    assert client.opener.open.call_count == 2
