"""Verify the SHA-256 inventory of an offline audit bundle or estate.

The selected directory is the trust boundary. Only hash files discovered on disk,
never a path supplied by a manifest. An estate inventories each scope manifest,
which in turn inventories its own files. A match establishes consistency with the
manifest. Authenticating the publisher requires a trusted digest or signature.
"""
from __future__ import annotations

import hashlib
import json
import re
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class Issue:
    code: str
    path: str
    message: str
    expected: str = ""
    actual: str = ""

    def __str__(self):
        return f"{self.path} — {self.message}"


@dataclass
class Verification:
    root: str
    checked: int = 0
    manifest_sha256: str = ""
    issues: list[Issue] = field(default_factory=list)

    @property
    def status(self) -> str:
        if not self.issues:
            return "verified"
        if all(i.code == "no_manifest" for i in self.issues):
            return "unverified"
        return "invalid"

    @property
    def ok(self) -> bool:
        return self.status == "verified"

    @property
    def summary(self) -> str:
        if self.ok:
            return f"Verified {self.checked:,} file{'s' if self.checked != 1 else ''} against SHA-256 manifests."
        if self.status == "unverified":
            return "Unverified. This report has no root manifest.json."
        total = len(self.issues)
        return f"Integrity check failed. {total:,} issue{'s' if total != 1 else ''}, {self.checked:,} files checked."

    def to_dict(self) -> dict:
        return {**asdict(self), "status": self.status, "ok": self.ok, "summary": self.summary}


def entry_kind(path: Path) -> str:
    """Classify one child of a checked directory without following links or junctions."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "missing"
    if (stat.S_ISLNK(info.st_mode) or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"Unsafe link or reparse point {path.name!r}")
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISREG(info.st_mode):
        return "file"
    raise ValueError(f"Unsupported special file {path.name!r}")


def _safe_name(name: str) -> bool:
    """One portable path component. Also exclude Windows drive, device and stream paths."""
    return (isinstance(name, str) and bool(name) and not name.endswith((" ", "."))
            and not re.search(r'[\x00-\x1f<>:"/\\|?*]', name)
            and not re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]",
                                 name.split(".", 1)[0].rstrip(), re.I))


def _unique_keys(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f"Duplicate JSON key {key!r}")
        data[key] = value
    return data


def _invalid_constant(name):
    raise ValueError(f"Invalid JSON number {name}")


def read_document(path: Path, *, digests: dict[Path, str] | None = None) -> dict | None:
    """Read an optional JSON object in a checked directory.

    During verification, hash exactly the bytes used to decide the inventory
    and scope names. A second open could pick up a different document.
    """
    kind = entry_kind(path)
    if kind == "missing":
        return None
    if kind != "file":
        raise ValueError(f"Expected a file for {path.name}")
    try:
        if digests is None:
            text = path.read_text(encoding="utf-8-sig")
        else:
            raw = path.read_bytes()
            digests[path] = hashlib.sha256(raw).hexdigest()
            text = raw.decode("utf-8-sig")
        data = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_invalid_constant)
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"Cannot read {path.name} in {path.parent.name}. {exc}") from None
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {path.name}")
    return data


def estate_rows(summary: dict | None) -> list[dict]:
    """Validate scope references before joining any supplied names onto a path."""
    if not summary or not isinstance(summary.get("scopes"), list):
        raise ValueError("Missing or invalid scopes in estate_summary.json")
    seen = set()
    rows = summary["scopes"]
    for index, row in enumerate(rows, 1):
        if (not isinstance(row, dict) or not isinstance(row.get("scope"), str) or not row["scope"]
                or row.get("status") not in ("ok", "failed")
                or not isinstance(row.get("rulebases", ""), str) or not isinstance(row.get("error", ""), str)):
            raise ValueError(f"Invalid scope record {index} in estate_summary.json")
        name = row.get("folder")
        if row["status"] == "failed":
            if name is not None:
                raise ValueError(f"Unexpected folder for failed scope {index}")
            continue
        if not _safe_name(name):
            raise ValueError(f"Unsafe scope folder {name!r} in estate_summary.json")
        if name.casefold() in seen:
            raise ValueError(f"Duplicate scope folder {name!r} in estate_summary.json")
        seen.add(name.casefold())
    counts = {"scope_count": len(rows), "successful": len(seen), "failed": len(rows) - len(seen)}
    for key, count in counts.items():
        if key in summary and summary[key] != count:
            raise ValueError(f"Inconsistent {key} in estate_summary.json")
    return rows


def _manifest(path: Path, folders: set[str], result: Verification, prefix: str,
              digests: dict[Path, str]) -> dict | None:
    try:
        inventory = read_document(path, digests=digests)
        if inventory is None:
            result.issues.append(Issue("no_manifest", prefix + path.name, "No SHA-256 manifest found."))
            return None
        if not inventory:
            raise ValueError("Empty manifest")
        if not prefix:
            result.manifest_sha256 = digests[path]
    except (OSError, ValueError) as exc:
        result.issues.append(Issue("invalid_manifest", prefix + path.name, str(exc)))
        return None
    valid = {}
    seen = set()
    for name, digest in inventory.items():
        parts = name.split("/")
        direct = len(parts) == 1 and name.casefold() != "manifest.json"
        child = len(parts) == 2 and parts[0] in folders and parts[1] == "manifest.json"
        if not (direct or child) or not _safe_name(parts[0]):
            result.issues.append(Issue("unsafe_path", prefix + path.name, f"Unexpected inventory path {name!r}"))
        elif name.casefold() in seen:
            result.issues.append(Issue("duplicate", prefix + name, "Duplicate inventory path."))
        elif not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            result.issues.append(Issue("invalid_digest", prefix + name, "Expected a SHA-256 digest."))
        else:
            seen.add(name.casefold())
            valid[name] = digest.lower()
    return valid


def _verify_folder(folder: Path, result: Verification, digests: dict[Path, str], prefix: str = "") -> None:
    # The only allowed nesting is an estate containing individual scope bundles.
    entries = {}
    for path in sorted(folder.iterdir()):
        try:
            entries[path.name] = entry_kind(path)
        except (OSError, ValueError) as exc:
            result.issues.append(Issue("unsafe_entry", prefix + path.name, str(exc)))
    scopes = set()
    if not prefix and "estate_summary.json" in entries:
        try:
            rows = estate_rows(read_document(folder / "estate_summary.json", digests=digests))
            scopes = {row["folder"] for row in rows if row["status"] == "ok"}
        except (OSError, ValueError) as exc:
            result.issues.append(Issue("invalid_summary", "estate_summary.json", str(exc)))
        if "analysis.json" in entries:
            result.issues.append(Issue("ambiguous", "analysis.json", "Both estate and scope records are present."))
    elif "estate_summary.json" in entries:
        result.issues.append(Issue("ambiguous", prefix + "estate_summary.json", "Unexpected nested estate."))
    elif entries.get("analysis.json") != "file":
        result.issues.append(Issue("missing_analysis", prefix + "analysis.json", "Missing scope analysis."))

    inventory = _manifest(folder / "manifest.json", scopes, result, prefix, digests)
    files = {name: folder / name for name, kind in entries.items() if kind == "file" and name != "manifest.json"}
    for name, kind in entries.items():
        if kind == "directory" and name not in scopes:
            result.issues.append(Issue("unlisted", prefix + name + "/", "Unexpected directory."))
    for name in sorted(scopes):
        if entries.get(name) != "directory":
            result.issues.append(Issue("missing_scope", name, "Missing scope directory."))
            continue
        child = folder / name
        try:
            if entry_kind(child / "manifest.json") == "file":
                files[name + "/manifest.json"] = child / "manifest.json"
            elif inventory is not None and name + "/manifest.json" not in inventory:
                result.issues.append(Issue("missing", name + "/manifest.json", "Scope lacks an inventoried manifest."))
            _verify_folder(child, result, digests, name + "/")
        except (OSError, ValueError) as exc:
            result.issues.append(Issue("unreadable", name, str(exc)))

    if inventory is None:
        return
    for name in sorted(inventory.keys() - files.keys()):
        result.issues.append(Issue("missing", prefix + name, "File listed in the manifest is missing."))
    for name in sorted(files.keys() - inventory.keys()):
        result.issues.append(Issue("unlisted", prefix + name, "File absent from the manifest."))
    for name in sorted(files.keys() & inventory.keys()):
        try:
            actual = digests.get(files[name]) or sha256_file(files[name])
        except OSError as exc:
            result.issues.append(Issue("unreadable", prefix + name, str(exc)))
            continue
        result.checked += 1
        if inventory[name] != actual:
            result.issues.append(Issue("modified", prefix + name, "SHA-256 mismatch.", inventory[name], actual))


def verify_report(path) -> Verification:
    """Check a bundle folder or any file inside one. Never modify the selected report."""
    folder = Path(path)
    result = Verification(str(folder))
    try:
        if entry_kind(folder) == "file":
            folder = folder.parent
            result.root = str(folder)
        if entry_kind(folder) != "directory":
            raise ValueError("Report folder not found.")
        _verify_folder(folder, result, {})
    except (OSError, ValueError) as exc:
        result.issues.append(Issue("unreadable", ".", str(exc)))
    return result
