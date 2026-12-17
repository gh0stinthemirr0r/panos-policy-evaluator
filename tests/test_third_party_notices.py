"""Check notice assembly against a tiny synthetic wheel without requiring a particular venv."""
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

import pytest

import third_party_notices as notices


@pytest.fixture
def wheel(tmp_path, monkeypatch):
    lock = tmp_path / "requirements-lock.txt"
    lock.write_text("example==1.0\n", encoding="utf-8")
    info = Message()
    info["Author-email"] = "Example Team <dev@example.org>"
    info["License-Expression"] = "MIT"
    info["License-File"] = "LICENSE"
    files = {
        "example-1.0.dist-info/licenses/LICENSE": "Example license text",
        "example/fonts/font-copying.txt": "Bundled font notice",
        "example-1.0.dist-info/direct_url.json": "local data",
    }
    for name, content in files.items():
        file = tmp_path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content, encoding="utf-8")
    dist = SimpleNamespace(metadata=info, files=list(files), locate_file=tmp_path.joinpath,
                           name="example", version="1.0")
    monkeypatch.setattr(notices.metadata, "distribution", lambda _: dist)
    monkeypatch.setattr(notices, "_python_license", lambda: "Interpreter notice")
    return lock, dist


def test_portable_deterministic_inventory(wheel):
    lock, dist = wheel
    contents = notices.generate_notices(lock)
    dist.files.reverse()
    assert contents == notices.generate_notices(lock)
    for expected in ("Interpreter notice", "example 1.0", "Example Team", "MIT",
                     "Example license text", "Bundled font notice"):
        assert expected in contents
    assert str(lock.parent) not in contents and "local data" not in contents


def test_pin_and_license_checks(wheel):
    lock, dist = wheel
    dist.version = "2.0"
    with pytest.raises(ValueError, match="Expected example"):
        notices.generate_notices(lock)
    dist.version = "1.0"
    dist.files = ["example/fonts/font-copying.txt"]
    with pytest.raises(ValueError, match="Missing license"):
        notices.generate_notices(lock)
    dist.files = ["../LICENSE"]
    with pytest.raises(ValueError, match="Out-of-tree"):
        notices.generate_notices(lock)


@pytest.mark.parametrize("private", [r"C:\Users\example\private", "file:///local", "password=sample"])
def test_reject_sensitive_text(wheel, private):
    lock, dist = wheel
    Path(dist.locate_file(dist.files[0])).write_text(private, encoding="utf-8")
    with pytest.raises(ValueError, match="local path or credential"):
        notices.generate_notices(lock)
