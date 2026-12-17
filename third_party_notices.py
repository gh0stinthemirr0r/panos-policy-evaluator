"""Generate a portable inventory from the locked Windows build environment, entirely offline."""
from __future__ import annotations

import argparse
from email.utils import getaddresses
from importlib import metadata
from pathlib import Path, PurePosixPath
import re
import sys


LOCKFILE = Path(__file__).resolve().with_name("requirements-lock.txt")
_PIN = re.compile(r"([\w.-]+)==([\w.+-]+)", re.ASCII)
_NOTICE = re.compile(r"(?:^|[-_.])(?:licen[cs]e|copying|notice|authors|copyright)(?:$|[-_.])", re.I)
_PRIVATE = re.compile(
    r"(?i)(?<![a-z])[a-z]:[\\/]|/(?:home|users|tmp)/|file://|https?://[^/\s]+@|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:password|api_key|access_token)\s*[:=]\s*\S+"
)
_RULE = "=" * 76


def _pins(lockfile):
    pins = []
    for number, line in enumerate(Path(lockfile).read_text(encoding="utf-8-sig").splitlines(), 1):
        line = line.partition("#")[0].strip()
        if line:
            pin = _PIN.fullmatch(line)
            if not pin:
                raise ValueError(f"Expected an exact package pin on line {number} of the lockfile")
            pins.append(pin.groups())
    if not pins:
        raise ValueError("The lockfile contains no dependency pins")
    return pins


def _read(path):
    text = path.read_text(encoding="utf-8-sig")
    if not text.strip() or "\x00" in text:
        raise ValueError(f"Missing or non-text notice for {path.name}")
    return text.rstrip("\n")


def _python_license():
    root = Path(sys.base_prefix)
    for name in ("LICENSE.txt", "LICENSE", "lib/python%d.%d/LICENSE.txt" % sys.version_info[:2]):
        candidate = root / name
        if candidate.is_file():
            return _read(candidate)
    raise FileNotFoundError("Install Python with its LICENSE.txt before generating notices")


def _documents(dist):
    """Read only recorded license material within the installation directory."""
    root = Path(dist.locate_file("")).resolve()
    declared = set(dist.metadata.get_all("License-File", []))
    documents = {}
    for file in sorted(dist.files or (), key=str):
        rel = PurePosixPath(str(file).replace("\\", "/"))
        # New wheels use dist-info/licenses, older wheels use dist-info directly.
        # Also include notices distributed alongside fonts and vendored libraries.
        label = rel.as_posix()
        if rel.parts and rel.parts[0].endswith(".dist-info"):
            label = "/".join(rel.parts[1:]).removeprefix("licenses/")
        if label not in declared and ".dist-info/licenses/" not in rel.as_posix() and not _NOTICE.search(rel.name):
            continue
        path = Path(dist.locate_file(file)).resolve()
        if rel.is_absolute() or ".." in rel.parts or not path.is_relative_to(root):
            raise ValueError(f"Out-of-tree notice in {dist.name}")
        text = _read(path)
        documents.setdefault(text, []).append(label)
        declared.discard(label)
    if declared or not documents:
        raise ValueError(f"Missing license documents for {dist.name}. Reinstall from the pinned wheel.")
    return documents


def _attribution(info):
    author = info.get("Author")
    if not author:
        author = ", ".join(name for name, _ in getaddresses(info.get_all("Author-email", [])) if name)
    license_name = info.get("License-Expression") or info.get("License", "")
    if not license_name or "\n" in license_name or len(license_name) > 250:
        license_name = " / ".join(c.split(" :: ")[-1] for c in info.get_all("Classifier", [])
                                  if c.startswith("License :: "))
    return [field for field in (author, license_name) if field and field != "UNKNOWN"]


def generate_notices(lockfile=LOCKFILE) -> str:
    """Return UTF-8-ready notices for Python and the exact installed runtime, build and test pins."""
    pins = _pins(lockfile)
    python = "Python %d.%d.%d" % sys.version_info[:3]
    lines = [
        "THIRD-PARTY NOTICES", _RULE,
        "This inventory covers the Python interpreter and the packages pinned in",
        "requirements-lock.txt, including development, testing and packaging tools.",
        "Package metadata and accompanying documents come from the installed wheels.",
        "",
        "Qt for Python includes PySide6, Addons, Essentials and Shiboken6. Their",
        "metadata lists the license alternatives. The installed wheels supply a",
        "Qt commercial notice. The GNU texts also appear in the following sections.",
        "  LGPL version 3   PySideSix-Frameless-Window",
        "  GPL version 3    PySide6-Fluent-Widgets (QFluentWidgets)",
        "  GPL version 2    reportlab (DarkGarden font files)",
        "", "CONTENTS", python,
        *(f"{name} {version}" for name, version in pins),
        "", _RULE, python, "Python Software Foundation", "https://www.python.org/", _RULE, "", _python_license(),
    ]
    for name, version in pins:
        dist = metadata.distribution(name)
        if dist.version != version:
            raise ValueError(f"Expected {name}=={version}. Install requirements-lock.txt before packaging.")
        lines.extend(["", _RULE, f"{name} {version}", *_attribution(dist.metadata),
                      f"https://pypi.org/project/{name}/{version}/", _RULE])
        for text, labels in _documents(dist).items():
            lines.extend(["", " · ".join(labels), "-" * 76, text])
    output = "\n".join(lines) + "\n"
    if _PRIVATE.search(output):
        raise ValueError("Review notice sources for a local path or credential before distribution")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("THIRD_PARTY_NOTICES.txt"))
    args = parser.parse_args()
    content = generate_notices()
    args.output.write_text(content, encoding="utf-8", newline="\n")
    print(f"Wrote {args.output.name} ({len(content.encode('utf-8')):,} bytes)")


if __name__ == "__main__":
    main()
