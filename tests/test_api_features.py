import io
import json
import urllib.error
import urllib.parse
import xml.etree.ElementTree as ET
from unittest.mock import Mock, patch

import pytest

import policy_cli
import panos_reader
from connections import Connection, ConnectionManager
from panos_reader import APIError, PanOSReader, generate_api_key, is_read_only, parse_scope_names, parse_system_info
from test_connections import FakeStore
from test_policy_core import rule

KEY_XML = b'<response status="success"><result><key>LUFRPT1generated==</key></result></response>'
FW_INFO = '''<response status="success"><result><system><hostname>fw01</hostname><model>PA-3220</model>
<serial>0123</serial><sw-version>11.1.2</sw-version><family>3200</family><multi-vsys>off</multi-vsys></system></result></response>'''
PANO_INFO = '''<response status="success"><result><system><hostname>pano</hostname><model>Panorama</model>
<sw-version>11.1.0</sw-version><system-mode>panorama</system-mode></system></result></response>'''


def keygen_with(response):
    opener = Mock()
    opener.open = Mock(side_effect=response if isinstance(response, Exception) else None,
                       return_value=None if isinstance(response, Exception) else io.BytesIO(response))
    with patch.object(panos_reader, "build_opener", return_value=(None, opener)):
        return opener, (lambda: generate_api_key("fw.example", "admin", "S3cret!pw"))


def test_keygen_posts_credentials_in_body_only():
    opener, run = keygen_with(KEY_XML)
    with patch.object(panos_reader, "build_opener", return_value=(None, opener)):
        assert generate_api_key("fw.example", "admin", "S3cret!pw") == "LUFRPT1generated=="
    request = opener.open.call_args.args[0]
    assert request.full_url == "https://fw.example/api/"
    assert "S3cret" not in request.full_url and "admin" not in request.full_url
    body = urllib.parse.parse_qs(request.data.decode())
    assert body == {"type": ["keygen"], "user": ["admin"], "password": ["S3cret!pw"]}
    assert request.get_header("X-pan-key") is None


def test_keygen_authentication_failure_is_redacted():
    opener = Mock()
    opener.open = Mock(side_effect=urllib.error.HTTPError("https://fw.example/api/", 403, "no", {}, None))
    with patch.object(panos_reader, "build_opener", return_value=(None, opener)):
        with pytest.raises(APIError, match="Authentication failed") as error:
            generate_api_key("fw.example", "admin", "S3cret!pw")
    assert "S3cret" not in str(error.value)


def test_keygen_rejection_never_echoes_device_message():
    body = b'<response status="error" code="403"><result><msg>Invalid credentials S3cret!pw</msg></result></response>'
    opener = Mock()
    opener.open = Mock(return_value=io.BytesIO(body))
    with patch.object(panos_reader, "build_opener", return_value=(None, opener)):
        with pytest.raises(APIError, match="rejected key generation") as error:
            generate_api_key("fw.example", "admin", "S3cret!pw")
    assert "S3cret" not in str(error.value)


@pytest.mark.parametrize("host,user,password", [("http://fw", "admin", "pw"), ("fw", "", "pw"), ("fw", "admin", ""),
                                                ("fw", "ad\nmin", "pw")])
def test_keygen_input_validation(host, user, password):
    with pytest.raises(ValueError):
        generate_api_key(host, user, password)


def test_keygen_missing_key_in_success_response():
    opener = Mock()
    opener.open = Mock(return_value=io.BytesIO(b'<response status="success"><result/></response>'))
    with patch.object(panos_reader, "build_opener", return_value=(None, opener)):
        with pytest.raises(APIError, match="no key"):
            generate_api_key("fw.example", "admin", "pw")


def test_system_info_device_detection():
    fw = parse_system_info(ET.fromstring(FW_INFO))
    assert fw["device_type"] == "firewall" and fw["hostname"] == "fw01" and fw["sw-version"] == "11.1.2"
    assert parse_system_info(ET.fromstring(PANO_INFO))["device_type"] == "panorama"
    assert parse_system_info(ET.fromstring(PANO_INFO.replace("Panorama", "M-600").replace("<system-mode>panorama</system-mode>", "")))["device_type"] == "panorama"
    with pytest.raises(APIError):
        parse_system_info(ET.fromstring('<response status="success"><result/></response>'))


def test_scope_names_only_direct_entries():
    names = parse_scope_names(ET.fromstring('<response status="success"><result count="2"><entry name="vsys1"/><entry name="vsys2"/></result></response>'))
    assert names == ["vsys1", "vsys2"]
    nested = '''<response status="success"><result><vsys><entry name="vsys1"><zone><entry name="trust"/></zone></entry>
    <entry name="vsys3"/></vsys></result></response>'''
    assert parse_scope_names(ET.fromstring(nested)) == ["vsys1", "vsys3"]


def test_discover_scopes_panorama_and_fallback():
    client = PanOSReader("pano.example", "k", "DG", "pre")
    empty = ET.fromstring('<response status="success"><result/></response>')
    full = ET.fromstring('<response status="success"><result><device-group><entry name="DG-A"/><entry name="DG-B"/></device-group></result></response>')
    client._request = Mock(side_effect=[empty, full])
    assert client.discover_scopes("panorama") == ["DG-A", "DG-B"]
    first, second = (call.args[0] for call in client._request.call_args_list)
    assert first["action"] == "get" and first["xpath"].endswith("/device-group/entry/@name")
    assert second["action"] == "show" and second["xpath"].endswith("/device-group")


def test_test_connection_reports_device_and_mismatch():
    rules_xml = ET.fromstring('<response status="success"><result><rules/></result></response>')
    client = PanOSReader("pano.example", "k", "vsys1", "local")
    client._request = Mock(side_effect=lambda p: ET.fromstring(PANO_INFO) if p["type"] == "op" else rules_xml)
    outcome = client.test_connection()
    assert outcome["device"]["device_type"] == "panorama" and outcome["rule_count"] == 0
    assert outcome["notes"] and isinstance(outcome["latency_ms"], int)


@pytest.mark.parametrize("params,allowed", [
    ({"type": "op", "cmd": "<show><system><info/></system></show>"}, True),
    ({"type": "op", "cmd": "<show><system><info><x/></info></system></show>"}, False),
    ({"type": "op", "cmd": "<show><system><info/><resources/></system></show>"}, False),
    ({"type": "op", "cmd": "<request><restart><system/></restart></request>"}, False),
    ({"type": "config", "action": "get", "xpath": "/config"}, True),
    ({"type": "config", "action": "set", "xpath": "/config"}, False),
    ({"type": "config", "action": "show", "xpath": "/config", "element": "<x/>"}, False),
    ({"type": "keygen", "user": "a", "password": "b"}, False),
    ({"type": "commit"}, False),
])
def test_read_only_allowlist(params, allowed):
    assert is_read_only(params) is allowed


def test_hit_counts_capture_rule_dates():
    client = PanOSReader("fw.example", "k", "vsys1")
    response = '''<response status="success"><result><rule-hit-count><vsys><entry name="vsys1"><rule-base><entry name="security"><rules>
    <entry name="r1"><hit-count>5</hit-count><rule-creation-timestamp>1700000000</rule-creation-timestamp>
    <rule-modification-timestamp>1710000000</rule-modification-timestamp></entry></rules></entry></rule-base></entry></vsys></rule-hit-count></result></response>'''
    client._request = Mock(return_value=ET.fromstring(response))
    hits = client.fetch_hit_counts()
    assert hits["r1"]["created"] == "1700000000" and hits["r1"]["modified"] == "1710000000"


# ----- CLI with saved connections -----
class FakeReader:
    transport = "api"

    def __init__(self, name, rules=None):
        self.name, self.warnings, self._rules = name, [], rules

    def fetch_system_info(self):
        return {"hostname": self.name, "model": "PA-VM", "device_type": "firewall"}

    def fetch_rules_for(self, scope, rulebase):
        return [rule(f"{scope}-allow", 1, scope=scope, source=["any"], destination=["any"], application=["any"])]

    def fetch_hit_counts_for(self, scope, rulebase):
        return {}

    def fetch_rules(self):
        return self._rules if self._rules is not None else [rule(source=["any"], destination=["any"], application=["any"])]

    def fetch_hit_counts(self):
        return {}

    def test_connection(self):
        return {"latency_ms": 5, "device": {"hostname": self.name, "device_type": "firewall"}, "rule_count": 1, "notes": []}

    def discover_scopes(self, device_type=None):
        return ["vsys1", "vsys2"]


@pytest.fixture
def saved(tmp_path, monkeypatch):
    path = tmp_path / "connections.json"
    store = FakeStore()
    m = ConnectionManager(path, store, {})
    a = m.add(Connection(name="Alpha", host="alpha.example"))
    b = m.add(Connection(name="Beta", host="beta.example"))
    m.add(Connection(name="Gamma", host="gamma.example", enabled=False))
    m.set_key(a.id, "alpha-key", remember=True)
    m.set_key(b.id, "beta-key", remember=True)
    m.save()
    monkeypatch.setattr(policy_cli, "ConnectionManager", lambda p, *a, **k: ConnectionManager(p, store, {}))
    monkeypatch.setattr(ConnectionManager, "open_reader",
                        lambda self, cid, cancel=None, transport=None: FakeReader(self.get(cid).name))
    return path


def test_cli_all_scopes_one_report_per_vsys(saved, tmp_path, capsys):
    code = policy_cli.main(["--connection", "Alpha", "--all-scopes", "--connections-file", str(saved),
                            "--output", str(tmp_path / "estate")])
    entry = json.loads(capsys.readouterr().out)
    assert code == 0 and entry["status"] == "ok" and entry["transport"] == "api"
    assert [s["scope"] for s in entry["scopes"]] == ["vsys1", "vsys2"]
    assert all(s["hygiene_score"] is not None for s in entry["scopes"])
    folder = tmp_path / "estate" / entry["output"].split("\\")[-1].split("/")[-1]
    assert (folder / "01_vsys1" / "report.html").is_file() and (folder / "index.html").is_file()


def test_cli_scopes_subset_and_csv_rejection(saved, tmp_path, capsys):
    policy_cli.main(["--connection", "Alpha", "--scopes", "vsys2", "--connections-file", str(saved), "--output", str(tmp_path)])
    assert [s["scope"] for s in json.loads(capsys.readouterr().out)["scopes"]] == ["vsys2"]
    assert policy_cli.main(["--csv", str(tmp_path / "x.csv"), "--all-scopes"]) == 1
    assert "require an API or SSH target" in capsys.readouterr().err


def test_cli_trust_host_key_pins_connection(saved, monkeypatch, capsys):
    fingerprint = "SHA256:" + "B" * 43
    monkeypatch.setattr(policy_cli, "fetch_host_key", lambda host, port, timeout: (fingerprint, "ecdsa-sha2-nistp256"))
    assert policy_cli.main(["--connection", "Beta", "--trust-host-key", "--connections-file", str(saved)]) == 0
    assert json.loads(capsys.readouterr().out)["fingerprint"] == fingerprint
    beta = next(c for c in json.loads(saved.read_text())["connections"] if c["name"] == "Beta")
    assert beta["ssh_host_fingerprint"] == fingerprint


def test_cli_save_ssh_password_to_connection(saved, monkeypatch, capsys):
    monkeypatch.setenv("PANOS_SSH_PASSWORD", "Ssh-Secret-9")
    assert policy_cli.main(["--connection", "Alpha", "--save-ssh-password", "--ssh-username", "readonly",
                            "--connections-file", str(saved)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["ssh_username"] == "readonly" and "not trusted" in output["host_key"]
    text = saved.read_text()
    assert "Ssh-Secret-9" not in text
    alpha = next(c for c in json.loads(text)["connections"] if c["name"] == "Alpha")
    assert alpha["ssh_password_blob"] and alpha["ssh_username"] == "readonly" and alpha["ssh_remember_password"]
    assert policy_cli.main(["--host", "fw.example", "--save-ssh-password"]) == 1
    assert "requires --connection" in capsys.readouterr().err


def test_cli_ssh_transport_requires_username(capsys):
    assert policy_cli.main(["--host", "fw.example", "--transport", "ssh"]) == 1
    assert "--ssh-username" in capsys.readouterr().err


def test_cli_lists_connections_without_secrets(saved, capsys):
    assert policy_cli.main(["--list-connections", "--connections-file", str(saved)]) == 0
    output = capsys.readouterr().out
    rows = json.loads(output)
    assert [r["name"] for r in rows] == ["Alpha", "Beta", "Gamma"]
    assert rows[0]["credential"] == "saved" and rows[0]["active"]
    assert "alpha-key" not in output and "key_blob" not in output


def test_cli_all_enabled_runs_each_connection(saved, tmp_path, capsys):
    code = policy_cli.main(["--all-enabled", "--connections-file", str(saved), "--output", str(tmp_path / "out"), "--fail-on", "High"])
    rows = json.loads(capsys.readouterr().out)
    assert code == 2 and [r["target"] for r in rows] == ["Alpha", "Beta"]
    assert all(r["threshold_exceeded"] and "hygiene_score" in r for r in rows)
    assert len(list((tmp_path / "out").glob("panos_*"))) == 2


def test_cli_connection_test_records_status(saved, capsys):
    assert policy_cli.main(["--connection", "beta", "--test", "--connections-file", str(saved)]) == 0
    assert json.loads(capsys.readouterr().out)["device"]["hostname"] == "Beta"
    stored = json.loads(saved.read_text())["connections"]
    assert next(c for c in stored if c["name"] == "Beta")["last_test_ok"] is True


def test_cli_discover_and_min_health(saved, tmp_path, capsys):
    assert policy_cli.main(["--connection", "Alpha", "--discover", "--connections-file", str(saved)]) == 0
    assert json.loads(capsys.readouterr().out)["scopes"] == ["vsys1", "vsys2"]
    assert policy_cli.main(["--connection", "Alpha", "--connections-file", str(saved), "--output", str(tmp_path / "o"),
                            "--min-health", "99.9"]) == 2
    assert json.loads(capsys.readouterr().out)["health_below_minimum"] is True


def test_cli_unknown_connection(saved, capsys):
    assert policy_cli.main(["--connection", "nope", "--connections-file", str(saved)]) == 1
    assert "No saved connection" in capsys.readouterr().err


def test_cli_keygen_prints_only_on_request(monkeypatch, capsys):
    monkeypatch.setenv("PANOS_PASSWORD", "S3cret!pw")
    monkeypatch.setattr(policy_cli, "generate_api_key", lambda *a, **k: "GENERATED-KEY")
    assert policy_cli.main(["--host", "fw.example", "--username", "admin", "--keygen"]) == 0
    assert "GENERATED-KEY" not in capsys.readouterr().out
    assert policy_cli.main(["--host", "fw.example", "--username", "admin", "--keygen", "--print-key"]) == 0
    assert json.loads(capsys.readouterr().out)["api_key"] == "GENERATED-KEY"


def test_cli_keygen_saves_to_connection(saved, monkeypatch, capsys):
    monkeypatch.setenv("PANOS_PASSWORD", "S3cret!pw")
    monkeypatch.setattr(policy_cli, "generate_api_key", lambda *a, **k: "NEW-KEY")
    assert policy_cli.main(["--connection", "Gamma", "--username", "svc", "--keygen", "--save-key",
                            "--connections-file", str(saved)]) == 0
    text = saved.read_text()
    assert "NEW-KEY" not in text and "S3cret" not in text
    gamma = next(c for c in json.loads(text)["connections"] if c["name"] == "Gamma")
    assert gamma["key_blob"] and gamma["username"] == "svc" and gamma["auth_method"] == "credentials"


def test_cli_api_errors_redact_password(monkeypatch, capsys):
    monkeypatch.setenv("PANOS_PASSWORD", "S3cret!pw")

    def boom(*args, **kwargs):
        raise APIError("failure mentioning S3cret!pw")
    monkeypatch.setattr(policy_cli, "generate_api_key", boom)
    assert policy_cli.main(["--host", "fw.example", "--username", "admin"]) == 1
    assert "S3cret" not in capsys.readouterr().err
