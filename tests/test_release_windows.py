"""Distribution packaging must never pick up the operator's sibling files."""
import hashlib
import zipfile

import pytest

import release_windows as release


def _build(path):
    for name in release.BINARIES:
        (path / name).write_bytes(name.encode("ascii"))
    for name in ("connections.json", "evaluator.conf", "waivers.json", "customer.xml", "real-policy.csv"):
        (path / name).write_text("private")
    (path / "logs").mkdir()
    (path / "logs" / "app.log").write_text("private")


def test_portable_zip_contents_and_hashes(tmp_path, monkeypatch):
    _build(tmp_path)
    checked = []

    def inspect(folder):
        assert (folder / "examples" / "flows.json").is_file()
        assert (folder / "examples" / "firewall_config.xml").is_file()
        assert not (folder / "connections.json").exists()
        checked.append(folder)
        (folder / "local-only.txt").write_text("runtime file")
        return {}

    monkeypatch.setattr(release, "_check_release", inspect)
    path = release.package(tmp_path, tmp_path)
    assert checked and not checked[0].exists()
    with zipfile.ZipFile(path) as package:
        assert set(package.namelist()) == {
            *release.BINARIES, "README.md", "QUICKSTART.md", "THIRD_PARTY_NOTICES.txt", "SCREENSHOTS/qt_traffic_compare.png",
            "examples/flows.json", "examples/firewall_config.xml", "SHA256SUMS.txt", "hygiene.conf.example.json"}
        for row in package.read("SHA256SUMS.txt").decode().splitlines():
            sha, name = row.split("  ")
            assert sha == hashlib.sha256(package.read(name)).hexdigest()
    assert path.with_suffix(".zip.sha256").read_text().split()[0] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_failed_smoke_check_does_not_replace_previous_release(tmp_path, monkeypatch):
    _build(tmp_path)
    previous = tmp_path / f"panos-evaluator-{release.APP_VERSION}-windows.zip"
    previous.write_bytes(b"previous release")

    def fail(_):
        raise RuntimeError("check failed")

    monkeypatch.setattr(release, "_check_release", fail)
    with pytest.raises(RuntimeError, match="check failed"):
        release.package(tmp_path, tmp_path)
    assert previous.read_bytes() == b"previous release"
    assert not list(tmp_path.glob(".release-*"))
