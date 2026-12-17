"""Evaluate every Panorama device group (plus shared) or firewall VSYS as its own scope-aware result."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import tempfile
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

import hygiene
from integrity import sha256_file
from objects import ObjectNamespace, ObjectStore
from panos_reader import PANORAMA_COUNTER_NOTE, SCOPE_NOTE
from policy_core import AnalysisCancelled, analyze, export_bundle
from provenance import build_provenance, utc_now

PANORAMA_NOTE = ("Panorama device-group rules only; shared and parent device-group rules are evaluated on their own "
                 "tabs and are not merged into effective device order.")


def host_label(host: str) -> str:
    text = (host or "").strip()
    return urllib.parse.urlsplit(text if "://" in text else "https://" + text).hostname or text


def policy_source(host: str, scope: str, rulebases: List[str], origin: str = "running configuration") -> str:
    return f"PAN-OS: {host_label(host)} | {scope}/{'+'.join(rulebases)} | {origin}"


def describe_error(exc: BaseException) -> str:
    text = str(exc).strip()
    if isinstance(exc, (ValueError, OSError, RuntimeError)):
        return text or exc.__class__.__name__
    return f"{exc.__class__.__name__}: {text}" if text else exc.__class__.__name__


@dataclass
class ScopeResult:
    scope: str
    rulebases: List[str]
    result: object = None
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.result is not None

    def summary(self) -> Dict[str, object]:
        row = {"scope": self.scope, "rulebases": "+".join(self.rulebases), "status": "ok" if self.ok else "failed",
               "error": self.error}
        if self.ok:
            r = self.result
            row.update({"rule_count": len(r.rules), "finding_count": len(r.findings),
                        "high": sum(f.severity == "High" for f in r.findings), "merge_candidates": len(r.merges),
                        "hygiene_score": r.metadata.get("hygiene_score"), "hygiene_grade": r.metadata.get("hygiene_grade"),
                        "hygiene_score_adjusted": r.metadata.get("hygiene_score_adjusted"),
                        "waived": (r.metadata.get("waived_findings") or 0) + (r.metadata.get("waived_hygiene") or 0)})
            if getattr(r, "changes", None):
                row["changes"] = dict(r.changes["summary"])
        return row


@dataclass
class EstateResult:
    host: str
    device: Dict[str, str]
    transport: str
    scopes: List[ScopeResult]
    warnings: List[str] = field(default_factory=list)
    generated_at: str = field(default_factory=lambda: dt.datetime.now(dt.timezone.utc).isoformat())
    provenance: Optional[Dict[str, object]] = None

    @property
    def successful(self) -> List[ScopeResult]:
        return [s for s in self.scopes if s.ok]

    def summary(self) -> Dict[str, object]:
        return {"host": self.host, "device": self.device, "transport": self.transport, "generated_at": self.generated_at,
                "scope_count": len(self.scopes), "successful": len(self.successful),
                "failed": len(self.scopes) - len(self.successful), "warnings": self.warnings}


def plan_scopes(device_type: str, names: List[str], include_shared: bool = True):
    if device_type == "panorama":
        plans = [("shared", ["pre", "post"])] if include_shared and "shared" not in names else []
        return plans + [(name, ["pre", "post"]) for name in names]
    return [(name, ["local"]) for name in names]


def load_namespaces(reader, store: ObjectStore, scope: str, device_type: str, warnings: List[str]) -> None:
    """Read the object namespaces a scope resolves through (itself, ancestors, shared) that are not loaded yet."""
    for name in store.chain(scope):
        if store.has(name):
            continue
        try:
            store.add(reader.fetch_object_namespace(name, device_type))
        except AnalysisCancelled:
            raise
        except Exception as exc:
            store.add(ObjectNamespace(name))
            warnings.append(f"Objects for {name} could not be read ({describe_error(exc)}); its object names are "
                            f"compared as literal identities.")


def build_object_store(reader, scopes: List[str], device_type: str, warnings: List[str]) -> Optional[ObjectStore]:
    """Object database for the given scopes (and their ancestors and shared), or None if the reader has no objects."""
    if not hasattr(reader, "fetch_object_namespace"):
        return None
    store = ObjectStore(device_type)
    if device_type == "panorama" and hasattr(reader, "fetch_dg_parents"):
        try:
            store.parents = reader.fetch_dg_parents()
        except AnalysisCancelled:
            raise
        except Exception as exc:
            warnings.append(f"Device-group hierarchy unavailable ({describe_error(exc)}); ancestor device-group "
                            f"objects are not resolved.")
    for scope in ["shared"] + list(scopes):
        load_namespaces(reader, store, scope, device_type, warnings)
    return store


def analyze_scope(reader, host, scope, rulebases, device_type, hygiene_config=None, cancel=None, hygiene_enabled=True,
                  store: Optional[ObjectStore] = None, origin: Optional[str] = None):
    before = len(reader.warnings)
    log = getattr(reader, "collection", None)
    if log is not None:
        log.scope = scope
    object_notes: List[str] = []
    if store is not None:
        load_namespaces(reader, store, scope, device_type, object_notes)
    rules, hits = [], {}
    for rulebase in rulebases:
        rules += reader.fetch_rules_for(scope, rulebase)
        for name, counter in reader.fetch_hit_counts_for(scope, rulebase).items():
            hits[(scope, rulebase, name)] = counter
    if origin is None:
        origin = getattr(reader, "origin", "running configuration")
    live = origin == "running configuration"
    notes = ([SCOPE_NOTE] if live else []) + (
        ([PANORAMA_NOTE] + ([PANORAMA_COUNTER_NOTE] if live else [])) if device_type == "panorama" else [])
    warnings: List[str] = []
    for warning in notes + reader.warnings[before:] + object_notes:
        if warning not in warnings:
            warnings.append(warning)
    return analyze(rules, hits, policy_source(host, scope, rulebases, origin), warnings, cancel,
                   hygiene_config=hygiene_config, hygiene=hygiene_enabled, objects=store)


def analyze_estate(reader, host: str, scopes: Optional[List[str]] = None, include_shared: bool = True,
                   hygiene_config=None, cancel=None, progress: Optional[Callable[[int, int, str], None]] = None,
                   hygiene: bool = True, objects: bool = True) -> EstateResult:
    """Discover every scope (unless given) and analyze each independently; one failing scope never aborts the rest.

    With `objects`, address/service/application objects are read for each scope's lookup chain (the scope,
    ancestor device groups and shared) so containment is evaluated on resolved values.
    """
    def checkpoint():
        if cancel is not None and cancel.is_set():
            raise AnalysisCancelled("Analysis cancelled")

    started_at = utc_now()
    device = reader.fetch_system_info()
    device_type = device.get("device_type", "firewall")
    checkpoint()
    names = list(scopes) if scopes is not None else reader.discover_scopes(device_type)
    plans = plan_scopes(device_type, names, include_shared)
    warnings: List[str] = []
    if not plans:
        warnings.append("No device groups or VSYS were discovered; verify the account's read permissions.")
    store: Optional[ObjectStore] = None
    if objects and plans:
        store = build_object_store(reader, [], device_type, warnings)
    results: List[ScopeResult] = []
    for index, (scope, rulebases) in enumerate(plans, 1):
        checkpoint()
        if progress:
            progress(index, len(plans), scope)
        try:
            result = analyze_scope(reader, host, scope, rulebases, device_type, hygiene_config, cancel, hygiene, store)
            result.provenance = build_provenance(reader, started_at, scope=scope)
            results.append(ScopeResult(scope, rulebases, result))
        except AnalysisCancelled:
            raise
        except Exception as exc:  # one unreadable scope never aborts the others
            results.append(ScopeResult(scope, rulebases, error=describe_error(exc)))
    for warning in reader.warnings:
        if warning not in warnings and warning not in (SCOPE_NOTE, PANORAMA_COUNTER_NOTE):
            warnings.append(warning)
    log = getattr(reader, "collection", None)
    if log is not None:
        log.scope = ""
    estate = EstateResult(host_label(host), device, getattr(reader, "transport", "api"), results, warnings)
    estate.provenance = build_provenance(reader, started_at)
    return estate


def attach_estate_trends(estate: EstateResult, output_dir) -> None:
    for scope in estate.successful:
        hygiene.attach_trend(scope.result, output_dir)


def attach_estate_changes(estate: EstateResult, output_dir) -> None:
    """Drift of every scope against its latest earlier bundle in `output_dir` (same source label)."""
    from compare import attach_changes
    for scope in estate.successful:
        try:
            attach_changes(scope.result, output_dir=output_dir)
        except (OSError, ValueError) as exc:
            scope.result.warnings.append(f"Baseline comparison skipped: {exc}")


def apply_estate_waivers(estate: EstateResult, register, hygiene_config=None) -> None:
    for scope in estate.successful:
        register.apply(scope.result, hygiene_config)


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._")[:60] or "scope"


def render_estate_index(summary: Dict[str, object]) -> str:
    from report_html import render_estate_index as render
    return render(summary)


def export_estate(estate: EstateResult, directory, xlsx: bool = False, pdf: bool = False) -> Path:
    """Publish one folder per scope plus an index, summary, provenance, SARIF and manifest, using a staging directory."""
    destination = Path(directory)
    destination.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".panos-estate-staging-", dir=destination))
    final = destination / ("panos_estate_" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    try:
        if xlsx:
            from reporting import export_audit_bundle

            def exporter(result, folder):
                return export_audit_bundle(result, folder, pdf=False)
        else:
            exporter = export_bundle
        rows = []
        for index, scope in enumerate(estate.scopes, 1):
            row = scope.summary()
            if scope.ok:
                folder = exporter(scope.result, staging)
                target = staging / f"{index:02d}_{_slug(scope.scope)}"
                os.replace(folder, target)
                row["folder"] = target.name
            rows.append(row)
        summary = {**estate.summary(), "scopes": rows, "provenance": {
            k: v for k, v in (estate.provenance or {}).items() if k != "collection"}}
        (staging / "estate_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        (staging / "index.html").write_text(render_estate_index(summary), encoding="utf-8")
        if estate.provenance:
            (staging / "provenance.json").write_text(json.dumps(estate.provenance, indent=2, ensure_ascii=False, default=str),
                                                     encoding="utf-8")
        from ci_formats import write_sarif
        write_sarif([s.result for s in estate.successful], staging / "results.sarif")
        from review_queue import write_estate_queue
        write_estate_queue(estate, staging / "review_queue.csv")
        if pdf:
            try:
                from pdf_report import write_estate_pdf
                write_estate_pdf(estate, staging / "executive_summary.pdf")
            except ImportError:
                pass
        manifest = {p.name: sha256_file(p) for p in sorted(staging.iterdir()) if p.is_file()}
        for folder in sorted(p for p in staging.iterdir() if p.is_dir()):
            manifest[f"{folder.name}/manifest.json"] = sha256_file(folder / "manifest.json")
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        os.replace(staging, final)
        return final
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
