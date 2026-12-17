"""Build a portable ZIP from completed PyInstaller builds, then test the extracted copies offline."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

from app_info import APP_NAME, APP_VERSION
from integrity import sha256_file

ROOT = Path(__file__).resolve().parent
BINARIES = ("panos-evaluator.exe", "panos-policy-cli.exe")
# Explicit allowlist. Never walk dist or collect operator settings or real policy exports.
RESOURCES = {
    "README.md": "README.md",
    "QUICKSTART.md": "QUICKSTART.md",
    "THIRD_PARTY_NOTICES.txt": "THIRD_PARTY_NOTICES.txt",
    "examples/firewall_config.xml": "tests/fixtures/firewall_config.xml",
    "examples/flows.json": "examples/flows.json",
    "SCREENSHOTS/qt_traffic_compare.png": "SCREENSHOTS/qt_traffic_compare.png",
    "hygiene.conf.example.json": "hygiene.conf.example.json",
}


def _check_release(folder: Path) -> dict:
    def invoke(executable, *args):
        execution = subprocess.run([folder / executable, *args], cwd=folder, capture_output=True,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=180)
        if execution.returncode:
            raise RuntimeError(f"{executable} exited with {execution.returncode}. "
                               f"{execution.stderr.decode(errors='replace')[-600:]}")
        return execution.stdout

    gui, cli = BINARIES
    receipt = folder / "desktop.json"
    invoke(gui, "--self-test", receipt)
    desktop = json.loads(receipt.read_text(encoding="utf-8"))
    if desktop.get("status") != "passed" or desktop.get("version") != APP_VERSION:
        raise RuntimeError("Desktop build did not pass self-test at the requested version")
    if not invoke(cli, "--version").decode().startswith(f"{APP_NAME} {APP_VERSION} "):
        raise RuntimeError("The CLI version does not match the desktop")
    tests = ("--flow-tests", "examples/flows.json")
    audit = json.loads(invoke(cli, "--config-xml", "examples/firewall_config.xml", "--output", "reports",
                              "--no-waivers", "--xlsx", "--pdf", *tests))
    report = Path(audit["output"])
    replay = json.loads(invoke(cli, "--verify-report", report, "--manifest-sha256", audit["manifest_sha256"],
                               "--junit", "traffic.xml", *tests))
    if (audit["flow_tests"]["pass"] != 3 or replay["flow_tests"] != audit["flow_tests"] or not replay["ok"]
            or not (report / "executive_summary.pdf").is_file()
            or not (folder / "traffic.xml").is_file()
            or len(list(report.glob("*/analysis.xlsx"))) != 2):
        raise RuntimeError("Packaged audit export or offline replay failed")
    return {"desktop": desktop, "verified_files": replay["checked"], "traffic_tests_passed": replay["flow_tests"]["pass"]}


def package(binaries: Path, output: Path) -> Path:
    files = {name: binaries / name for name in BINARIES}
    files.update({name: ROOT / source for name, source in RESOURCES.items()})
    output.mkdir(parents=True, exist_ok=True)
    target = output / f"panos-evaluator-{APP_VERSION}-windows.zip"
    with tempfile.TemporaryDirectory(prefix=".release-", dir=output) as tmp:
        archive = Path(tmp) / target.name
        hashes = {name: sha256_file(path) for name, path in files.items()}
        with zipfile.ZipFile(archive, "w") as package_file:
            for name, path in files.items():
                package_file.write(path, name, compress_type=zipfile.ZIP_STORED if name in BINARIES else zipfile.ZIP_DEFLATED)
            package_file.writestr("SHA256SUMS.txt", "".join(f"{value}  {name}\n" for name, value in hashes.items()))
        extracted = Path(tmp) / "extracted"
        with zipfile.ZipFile(archive) as package_file:
            package_file.extractall(extracted)
        if any(sha256_file(extracted / name) != digest for name, digest in hashes.items()):
            raise RuntimeError("An archived file differs from the build")
        receipt = _check_release(extracted.resolve())
        digest = sha256_file(archive)
        os.replace(archive, target)
        target.with_suffix(".zip.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
        print(json.dumps({"archive": str(target), "sha256": digest, **receipt}, indent=2))
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, default=ROOT / "dist")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    package(args.binaries, args.output)
