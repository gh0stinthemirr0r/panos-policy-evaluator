import base64
import hashlib
import socket
import threading

import paramiko
import pytest

from panos_reader import APIError
from policy_core import AnalysisCancelled
from ssh_reader import (FallbackReader, HostKeyMismatch, HostKeyUnknown, PROMPT_LINE, SSHError, SSHPolicyReader,
                        cli_rulebase_xpath, extract_xml, host_key_fingerprint, rules_from_output, scope_names_from_output,
                        system_info_from_output)
from test_api_reader import XML

RULES_XML = XML.replace('<response status="success"><result><rules>', '<response status="success"><result total-count="1" count="1"><security><rules>').replace(
    "</rules></result></response>", "</rules></security></result></response>")
TEXT_INFO = "hostname: pano-01\nip-address: 10.0.0.5\nmodel: Panorama\nsw-version: 11.1.2\nuptime: 5 days, 1:02:03\n"
HITS_XML = '''<response status="success"><result><rule-hit-count><vsys><entry name="vsys2"><rule-base><entry name="security"><rules>
<entry name="allow-web"><hit-count>7</hit-count><last-hit-timestamp>1700000000</last-hit-timestamp></entry></rules></entry></rule-base></entry></vsys></rule-hit-count></result></response>'''


class FakeSession:
    def __init__(self, responses):
        self.responses, self.commands, self.closed = responses, [], False

    def run(self, command):
        self.commands.append(command)
        response = self.responses.get(command, "")
        return response(command) if callable(response) else response

    def close(self):
        self.closed = True


def reader_with(responses, **kwargs):
    session = FakeSession(responses)
    return SSHPolicyReader("fw.example", "admin", "pw", session_factory=lambda: session, **kwargs), session


def show(xpath):
    return f'show config running xpath "{xpath}"'


def test_rules_parse_from_cli_output_with_ansi_and_fragments():
    rules = rules_from_output("\x1b[0m" + RULES_XML.replace("\n", "\r\n"), "vsys1", "local")
    assert len(rules) == 1 and rules[0].name == "allow-web" and rules[0].negate_source
    bare = RULES_XML.split("<result total-count=\"1\" count=\"1\">")[1].split("</result>")[0]
    assert rules_from_output(bare, "DG", "pre")[0].location == "pre"
    assert rules_from_output('<response status="success"><result/></response>', "DG", "pre") == []
    with pytest.raises(SSHError, match="rejected"):
        rules_from_output("Invalid syntax.", "DG", "pre")
    with pytest.raises(SSHError, match="DTD"):
        extract_xml('<!DOCTYPE x><response status="success"/>')


def test_relative_then_absolute_xpath():
    relative, absolute = cli_rulebase_xpath("DG A", "pre"), cli_rulebase_xpath("DG A", "pre", True)
    assert relative == "devices/entry[@name='localhost.localdomain']/device-group/entry[@name='DG A']/pre-rulebase/security"
    assert absolute.startswith("/config/devices/")
    reader, session = reader_with({show(relative): "Invalid syntax.", show(absolute): RULES_XML})
    assert len(reader.fetch_rules_for("DG A", "pre")) == 1
    assert session.commands[:3] == ["set cli pager off", "set cli config-output-format xml", "set cli op-command-xml-output on"]
    assert session.commands[-2:] == [show(relative), show(absolute)]


def test_shared_and_missing_rulebase_nodes():
    assert cli_rulebase_xpath("shared", "post") == "shared/post-rulebase/security"
    reader, _ = reader_with({})
    reader_nodes, _ = reader_with({show(cli_rulebase_xpath("shared", "pre")): "No such node",
                                   show(cli_rulebase_xpath("shared", "pre", True)): "No such node"})
    assert reader_nodes.fetch_rules_for("shared", "pre") == []
    assert "treated as empty" in reader_nodes.warnings[0]
    with pytest.raises(ValueError):
        cli_rulebase_xpath("shared", "local")


@pytest.mark.parametrize("scope", ['DG" ; configure', "DG\nshow", "../x", "", "a'b", "x" * 80])
def test_unsafe_scope_names_rejected(scope):
    reader, session = reader_with({})
    with pytest.raises(ValueError):
        reader.fetch_rules_for(scope, "pre")
    assert not session.commands


@pytest.mark.parametrize("command", ["configure", "set deviceconfig system hostname x", "request restart system",
                                     'show config running xpath "x"; delete', "show system info\nconfigure",
                                     "clear session all", "show jobs all"])
def test_command_allowlist(command):
    reader, session = reader_with({})
    with pytest.raises(SSHError, match="read-only"):
        reader._run(command)
    assert not session.commands


def test_system_info_text_and_xml():
    reader, _ = reader_with({"show system info": TEXT_INFO})
    info = reader.fetch_system_info()
    assert info["hostname"] == "pano-01" and info["device_type"] == "panorama" and info["uptime"].startswith("5 days")
    xml = '<response status="success"><result><system><hostname>fw1</hostname><model>PA-440</model></system></result></response>'
    assert system_info_from_output(xml)["device_type"] == "firewall"
    with pytest.raises(SSHError):
        system_info_from_output("% nothing useful")


def test_hit_counts_xml_and_text_fallback():
    reader, _ = reader_with({"show rule-hit-count vsys vsys-name vsys2 rule-base security rules all": HITS_XML})
    assert reader.fetch_hit_counts_for("vsys2", "local")["allow-web"]["total"] == 7
    text_reader, _ = reader_with({"show rule-hit-count vsys vsys-name vsys1 rule-base security rules all": "Rule  Hits\nallow 3"})
    assert text_reader.fetch_hit_counts_for("vsys1", "local") == {}
    assert "did not return XML" in text_reader.warnings[0]
    assert text_reader.fetch_hit_counts_for("DG", "pre") == {}


def test_discover_device_groups_and_vsys():
    groups = '<response status="success"><result><devicegroups><entry name="DG-A"><devices><entry name="0123"/></devices></entry><entry name="DG-B"/></devicegroups></result></response>'
    reader, _ = reader_with({"show devicegroups": groups})
    assert reader.discover_scopes("panorama") == ["DG-A", "DG-B"]
    container = show("devices/entry[@name='localhost.localdomain']/vsys")
    vsys = '<response status="success"><result><vsys><entry name="vsys1"><zone><entry name="trust"/></zone></entry><entry name="vsys2"/></vsys></result></response>'
    fw, _ = reader_with({"set cli op-command-xml-output on": "Invalid syntax.", container: vsys})
    assert fw.discover_scopes("firewall") == ["vsys1", "vsys2"] and fw.xml_operational is False
    assert scope_names_from_output("garbage", "vsys") == []


def test_ssh_test_connection_skips_mismatched_rulebase():
    reader, session = reader_with({"show system info": TEXT_INFO})
    outcome = reader.test_connection()
    assert outcome["rule_count"] == 0 and outcome["notes"] and outcome["transport"] == "ssh"
    assert not any("rulebase" in c for c in session.commands)


def test_cancel_before_command():
    cancel = threading.Event()
    reader, session = reader_with({}, cancel=cancel)
    cancel.set()
    with pytest.raises(AnalysisCancelled):
        reader.fetch_system_info()


@pytest.mark.parametrize("line,match", [("admin@PA-VM> ", True), ("admin@fw01(active)> ", True), ("admin@pano# ", True),
                                        ("<member>user@corp</member>", False), ("hostname: fw", False)])
def test_prompt_detection(line, match):
    assert bool(PROMPT_LINE.match(line)) is match


def test_fingerprint_format():
    class Key:
        def asbytes(self):
            return b"public-key-blob"
    expected = "SHA256:" + base64.b64encode(hashlib.sha256(b"public-key-blob").digest()).decode().rstrip("=")
    assert host_key_fingerprint(Key()) == expected and len(expected) == 50


def test_reader_validation():
    with pytest.raises(ValueError, match="password or private key"):
        SSHPolicyReader("fw", "admin")
    with pytest.raises(ValueError, match="port"):
        SSHPolicyReader("fw", "admin", "pw", port=70000)
    with pytest.raises(ValueError, match="hostname"):
        SSHPolicyReader("user@fw", "admin", "pw")


class StubReader:
    def __init__(self, transport, error=None):
        self.transport, self.error, self.warnings, self.closed = transport, error, [], False

    def fetch_system_info(self):
        if self.error:
            raise self.error
        return {"device_type": "firewall", "via": self.transport}

    def close(self):
        self.closed = True


def test_fallback_switches_once_on_api_error():
    ssh = StubReader("ssh")
    reader = FallbackReader(StubReader("api", APIError("HTTP 403")), lambda: ssh)
    assert reader.fetch_system_info()["via"] == "ssh"
    assert reader.transport == "ssh" and "continued over the SSH" in reader.warnings[0]
    assert reader.warnings is ssh.warnings
    reader.close()
    assert ssh.closed


def test_fallback_without_ssh_or_for_other_errors_reraises():
    with pytest.raises(APIError):
        FallbackReader(StubReader("api", APIError("denied"))).fetch_system_info()
    with pytest.raises(ValueError):
        FallbackReader(StubReader("api", ValueError("bad")), lambda: StubReader("ssh")).fetch_system_info()


# ----- real SSH protocol against an in-process PAN-OS-like server -----
class _Server(paramiko.ServerInterface):
    def __init__(self):
        self.shell = threading.Event()

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ("admin", "S3cret!") else paramiko.AUTH_FAILED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.shell.set()
        return True


@pytest.fixture(scope="module")
def host_key():
    return paramiko.ECDSAKey.generate()


def fake_panos(host_key, responses):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    received = []

    def serve():
        connection, _ = listener.accept()
        transport = paramiko.Transport(connection)
        transport.add_server_key(host_key)
        server = _Server()
        try:
            transport.start_server(server=server)
            channel = transport.accept(10)
            if channel is None or not server.shell.wait(10):
                return
            channel.sendall(b"Last login: today\r\n\r\nadmin@PA-VM> ")
            buffer = b""
            while True:
                data = channel.recv(4096)
                if not data:
                    break
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    command = line.decode().strip()
                    received.append(command)
                    body = responses.get(command, "")
                    channel.sendall((command + "\r\n" + body.replace("\n", "\r\n") + "\r\n\r\nadmin@PA-VM> ").encode())
        except Exception:
            pass
        finally:
            transport.close()
            listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1], received


def test_real_ssh_unknown_host_key_refused_before_auth(host_key):
    port, received = fake_panos(host_key, {})
    reader = SSHPolicyReader("127.0.0.1", "admin", "S3cret!", port=port, timeout=10)
    with pytest.raises(HostKeyUnknown) as error:
        reader.fetch_system_info()
    assert error.value.fingerprint == host_key_fingerprint(host_key)
    assert not received


def test_real_ssh_changed_host_key_refused(host_key):
    port, _ = fake_panos(host_key, {})
    other = host_key_fingerprint(paramiko.ECDSAKey.generate())
    with pytest.raises(HostKeyMismatch, match="CHANGED"):
        SSHPolicyReader("127.0.0.1", "admin", "S3cret!", port=port, fingerprint=other, timeout=10).fetch_system_info()


def test_real_ssh_session_reads_policy(host_key):
    xpath = cli_rulebase_xpath("vsys1", "local")
    port, received = fake_panos(host_key, {"show system info": "hostname: PA-VM\nmodel: PA-VM\nsw-version: 11.1.2",
                                           show(xpath): RULES_XML})
    reader = SSHPolicyReader("127.0.0.1", "admin", "S3cret!", port=port, fingerprint=host_key_fingerprint(host_key), timeout=10)
    try:
        assert reader.fetch_system_info()["hostname"] == "PA-VM"
        rules = reader.fetch_rules_for("vsys1", "local")
        assert [r.name for r in rules] == ["allow-web"]
    finally:
        reader.close()
    assert received[:4] == ["set cli pager off", "set cli config-output-format xml", "set cli op-command-xml-output on",
                            "show system info"]


def test_real_ssh_bad_password(host_key):
    port, _ = fake_panos(host_key, {})
    reader = SSHPolicyReader("127.0.0.1", "admin", "wrong", port=port, fingerprint=host_key_fingerprint(host_key), timeout=10)
    with pytest.raises(SSHError, match="authentication failed") as error:
        reader.fetch_system_info()
    assert "wrong" not in str(error.value)
