import base64
import json
import sys

import pytest

from connections import Connection, ConnectionManager
from credential_store import CredentialStoreError, MemoryOnlyStore, default_store


class FakeStore:
    available = True
    description = "test store"

    def protect(self, secret):
        return base64.b64encode(("enc:" + secret[::-1]).encode()).decode()

    def unprotect(self, blob):
        text = base64.b64decode(blob).decode()
        if not text.startswith("enc:"):
            raise CredentialStoreError("bad blob")
        return text[4:][::-1]


def manager(tmp_path, store=None, environ=None):
    return ConnectionManager(tmp_path / "connections.json", store or FakeStore(), environ or {})


def test_add_validate_and_unique_names(tmp_path):
    m = manager(tmp_path)
    first = m.add(Connection(name="HQ", host="fw.example"))
    assert m.active_id == first.id
    with pytest.raises(ValueError, match="already exists"):
        m.add(Connection(name="hq", host="fw2.example"))
    with pytest.raises(ValueError, match="Firewalls use the local"):
        m.add(Connection(name="bad", host="fw.example", rulebase="pre"))
    with pytest.raises(ValueError, match="HTTPS"):
        m.add(Connection(name="plain", host="http://fw.example"))
    with pytest.raises(ValueError, match="Username"):
        m.add(Connection(name="creds", host="fw.example", auth_method="credentials"))
    m.add(Connection(name="Pano", host="pano.example", device_type="panorama", scope="DG1", rulebase="pre"))


def test_toggle_enabled_moves_active(tmp_path):
    m = manager(tmp_path)
    a = m.add(Connection(name="A", host="a.example"))
    b = m.add(Connection(name="B", host="b.example"))
    assert m.active_id == a.id
    m.set_enabled(a.id, False)
    assert m.active_id == b.id and [c.name for c in m.enabled_connections()] == ["B"]
    with pytest.raises(ValueError, match="Enable"):
        m.set_active(a.id)
    m.set_enabled(b.id, False)
    assert m.active_id == "" and m.active is None
    m.set_enabled(a.id, True)
    m.set_active(a.id)
    assert m.active.name == "A"


def test_saved_key_is_encrypted_and_reloads(tmp_path):
    store = FakeStore()
    m = manager(tmp_path, store)
    c = m.add(Connection(name="HQ", host="fw.example", auth_method="credentials", username="admin"))
    assert "saved" in m.set_key(c.id, "LUFRPT1secretKEY==", remember=True).lower()
    m.save()
    text = (tmp_path / "connections.json").read_text()
    assert "LUFRPT1secretKEY==" not in text
    assert not {"password", "api_key"} & set(json.loads(text)["connections"][0])
    reloaded = manager(tmp_path, store)
    reloaded.load()
    assert reloaded.get_key(c.id) == "LUFRPT1secretKEY=="
    assert reloaded.credential_source(c.id) == "saved"
    assert reloaded.find("hq").username == "admin"


def test_session_key_not_persisted(tmp_path):
    m = manager(tmp_path)
    c = m.add(Connection(name="HQ", host="fw.example"))
    m.set_key(c.id, "session-only-key")
    m.save()
    assert "session-only-key" not in (tmp_path / "connections.json").read_text()
    assert m.credential_source(c.id) == "session"
    fresh = manager(tmp_path)
    fresh.load()
    assert fresh.get_key(c.id) == "" and fresh.credential_source(c.id) == "missing"
    m.forget_key(c.id)
    assert m.get_key(c.id) == ""


def test_environment_fallback_and_memory_only_store(tmp_path):
    m = manager(tmp_path, MemoryOnlyStore(), {"PANOS_API_KEY": "env-key"})
    c = m.add(Connection(name="HQ", host="fw.example"))
    assert m.credential_source(c.id) == "environment" and m.get_key(c.id) == "env-key"
    message = m.set_key(c.id, "typed-key", remember=True)
    assert "DPAPI" in message and not c.key_blob and not c.remember_key
    assert m.get_key(c.id) == "typed-key"


def test_undecryptable_blob_is_reported(tmp_path):
    m = manager(tmp_path)
    c = m.add(Connection(name="HQ", host="fw.example", key_blob=base64.b64encode(b"garbage").decode()))
    assert m.get_key(c.id) == "" and any("bad blob" in w for w in m.warnings)


def test_reader_requires_key_and_uses_profile(tmp_path):
    m = manager(tmp_path)
    c = m.add(Connection(name="Pano", host="pano.example:8443", device_type="panorama", scope="Prod", rulebase="post", timeout=12))
    with pytest.raises(ValueError, match="No API key"):
        m.reader_for(c.id)
    m.set_key(c.id, "abc")
    reader = m.reader_for(c.id)
    assert reader.endpoint == "https://pano.example:8443/api/" and reader.vsys == "Prod"
    assert reader.rulebase == "post" and reader.timeout == 12


def test_corrupt_file_moved_aside(tmp_path):
    (tmp_path / "connections.json").write_text("{not json", encoding="utf-8")
    m = manager(tmp_path)
    warnings = m.load()
    assert warnings and not m.connections
    assert list(tmp_path.glob("connections.json.corrupt-*"))


def test_invalid_saved_profile_is_disabled_not_dropped(tmp_path):
    payload = {"connections": [{"name": "Old", "host": "http://insecure", "enabled": True}]}
    (tmp_path / "connections.json").write_text(json.dumps(payload), encoding="utf-8")
    m = manager(tmp_path)
    assert m.load() and m.connections[0].enabled is False


def test_legacy_import_and_record_test(tmp_path):
    m = manager(tmp_path)
    c = m.import_legacy({"api_url": "pano.example", "vsys": "Prod", "rulebase": "pre", "timeout": "20"})
    assert c.device_type == "panorama" and c.timeout == 20 and m.active_id == c.id
    assert m.import_legacy({"api_url": "other.example"}) is None
    m.record_test(c.id, True, "ok", {"hostname": "pano1"})
    assert c.last_test_ok and c.device_info["hostname"] == "pano1"
    assert "key_blob" not in c.public_dict()


FP = "SHA256:" + "A" * 43


def test_transport_and_ssh_validation(tmp_path):
    m = manager(tmp_path)
    with pytest.raises(ValueError, match="Transport"):
        m.add(Connection(name="x", host="fw.example", transport="telnet"))
    with pytest.raises(ValueError, match="SSH username"):
        m.add(Connection(name="x", host="fw.example", transport="ssh"))
    with pytest.raises(ValueError, match="SSH port"):
        m.add(Connection(name="x", host="fw.example", ssh_port=0))
    with pytest.raises(ValueError, match="fingerprint"):
        m.add(Connection(name="x", host="fw.example", ssh_host_fingerprint="md5:aa"))
    with pytest.raises(ValueError, match="private key file"):
        m.add(Connection(name="x", host="fw.example", transport="auto", ssh_username="a", ssh_auth="key_file"))
    ok = m.add(Connection(name="ok", host="fw.example", transport="auto", ssh_username="audit", ssh_host_fingerprint=FP))
    with pytest.raises(ValueError):
        m.pin_host_key(ok.id, "nope")


def test_ssh_password_persistence_and_sources(tmp_path):
    store = FakeStore()
    m = manager(tmp_path, store)
    c = m.add(Connection(name="HQ", host="fw.example", transport="ssh", ssh_username="audit"))
    assert m.ssh_missing(c.id) == ["no SSH password"] and m.ssh_credential_source(c.id) == "missing"
    assert "saved" in m.set_ssh_password(c.id, "Ssh-Secret-1", remember=True).lower()
    m.save()
    text = (tmp_path / "connections.json").read_text()
    assert "Ssh-Secret-1" not in text
    reloaded = manager(tmp_path, store)
    reloaded.load()
    assert reloaded.get_ssh_password(c.id) == "Ssh-Secret-1" and reloaded.ssh_credential_source(c.id) == "saved"
    assert "ssh_password_blob" not in reloaded.get(c.id).public_dict()
    reloaded.forget_ssh_password(c.id)
    assert reloaded.get_ssh_password(c.id) == ""
    env = manager(tmp_path, store, {"PANOS_SSH_PASSWORD": "from-env"})
    env.load()
    env.forget_ssh_password(c.id)
    assert env.get_ssh_password(c.id) == "from-env" and env.ssh_credential_source(c.id) == "environment"


def test_open_reader_by_transport(tmp_path):
    from panos_reader import PanOSReader
    from ssh_reader import FallbackReader, SSHPolicyReader
    m = manager(tmp_path)
    api = m.add(Connection(name="api", host="fw.example"))
    m.set_key(api.id, "k")
    assert isinstance(m.open_reader(api.id), PanOSReader)
    ssh = m.add(Connection(name="ssh", host="fw.example:8443", transport="ssh", ssh_username="audit", ssh_port=2222,
                           ssh_host_fingerprint=FP))
    m.set_ssh_password(ssh.id, "pw")
    reader = m.open_reader(ssh.id)
    assert isinstance(reader, SSHPolicyReader) and reader.endpoint == "ssh://fw.example:2222"
    auto = m.add(Connection(name="auto", host="fw.example", transport="auto", ssh_username="audit"))
    with pytest.raises(ValueError, match="SSH fallback is not ready"):
        m.open_reader(auto.id)
    m.set_ssh_password(auto.id, "pw")
    no_key = m.open_reader(auto.id)
    assert isinstance(no_key, SSHPolicyReader) and "SSH CLI fallback" in no_key.warnings[0]
    m.set_key(auto.id, "k")
    assert isinstance(m.open_reader(auto.id), FallbackReader)
    assert isinstance(m.open_reader(auto.id, transport="api"), PanOSReader)


def test_ssh_only_profile_needs_no_api_credentials(tmp_path):
    m = manager(tmp_path)
    c = m.add(Connection(name="ssh", host="fw.example", transport="ssh", auth_method="credentials", ssh_username="ro"))
    assert m.credential_source(c.id) == "missing" and m.ssh_missing(c.id) == ["no SSH password"]


def test_changing_ssh_endpoint_clears_pinned_host_key(tmp_path):
    from dataclasses import replace
    other = "SHA256:" + "B" * 43
    m = manager(tmp_path)
    c = m.add(Connection(name="edge", host="fw.example", transport="ssh", ssh_username="ro", ssh_host_fingerprint=FP))
    assert m.update(replace(c, notes="renamed")).ssh_host_fingerprint == FP
    assert m.update(replace(m.get(c.id), host="https://fw.example:8443")).ssh_host_fingerprint == FP
    assert m.update(replace(m.get(c.id), host="fw2.example")).ssh_host_fingerprint == ""
    assert m.update(replace(m.get(c.id), ssh_host_fingerprint=FP)).ssh_host_fingerprint == FP
    assert m.update(replace(m.get(c.id), ssh_port=2222)).ssh_host_fingerprint == ""
    assert m.update(replace(m.get(c.id), host="fw3.example", ssh_host_fingerprint=other)).ssh_host_fingerprint == other


def test_forget_credentials_clears_api_and_ssh(tmp_path):
    m = manager(tmp_path)
    c = m.add(Connection(name="auto", host="fw.example", transport="auto", ssh_username="ro", ssh_host_fingerprint=FP))
    m.set_key(c.id, "k", remember=True)
    m.set_ssh_password(c.id, "pw", remember=True)
    m.forget_credentials(c.id)
    assert m.get_key(c.id) == "" and m.get_ssh_password(c.id) == ""
    assert not c.key_blob and not c.ssh_password_blob and c.ssh_host_fingerprint == FP


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI")
def test_real_dpapi_round_trip():
    store = default_store()
    blob = store.protect("LUFRPT-real-key")
    assert "LUFRPT" not in blob and store.unprotect(blob) == "LUFRPT-real-key"
    with pytest.raises(CredentialStoreError):
        store.unprotect(base64.b64encode(b"not a dpapi blob").decode())
