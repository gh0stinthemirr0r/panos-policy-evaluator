"""Read-only policy evaluation suitable for repeatable local/CI assessments."""
import argparse
import getpass
import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, List, Optional

import app_logging
import hygiene
from app_info import APP_NAME, APP_VERSION
from config_reader import ConfigXMLReader
from connections import CONNECTIONS_FILE, ConnectionManager
from estate import analyze_estate, attach_estate_trends, build_object_store, export_estate, host_label, policy_source
from panos_reader import APIError, PanOSReader, generate_api_key, normalize_endpoint
from policy_core import CSVReader, VERSION, analyze, export_bundle
from provenance import build_provenance, utc_now
from ssh_reader import NO_KEY_NOTE, FallbackReader, SSHPolicyReader, fetch_host_key
from waivers import WAIVERS_FILE, WaiverRegister

RANK = {"Critical": -1, "High": 0, "Medium": 1, "Low": 2, "Info": 3}
HYGIENE_CONF = "hygiene.conf.json"
SECRET_VARIABLES = ("PANOS_API_KEY", "PANOS_PASSWORD", "PANOS_SSH_PASSWORD")
log = app_logging.get_logger("cli")


@dataclass
class Target:
    name: str
    make_reader: Callable
    host: Optional[str] = None
    scope: str = ""
    rulebase: str = ""
    connection_id: Optional[str] = None
    estate: bool = False

    @property
    def source(self):
        return f"CSV: {self.name}" if self.host is None else policy_source(self.host, self.scope, [self.rulebase])


def app_directory():
    return Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent


def _secret(variable, label):
    value = os.environ.get(variable, "")
    if value:
        return value
    if sys.stdin is not None and sys.stdin.isatty():
        return getpass.getpass(label)
    raise ValueError(f"Provide the password through {variable} or an interactive terminal")


def _password(user, host):
    return _secret("PANOS_PASSWORD", f"Password for {user}@{host}: ")


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION} (engine {VERSION})")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--csv", type=Path, help="PAN-OS CSV export")
    inputs.add_argument("--config-xml", type=Path,
                        help="PAN-OS configuration file (firewall or Panorama XML); every VSYS / device group is a scope")
    inputs.add_argument("--host", help="Management host; API key from PANOS_API_KEY or --username")
    inputs.add_argument("--connection", help="Saved connection name or id")
    inputs.add_argument("--all-enabled", action="store_true", help="Run every enabled saved connection")
    inputs.add_argument("--list-connections", action="store_true", help="Print saved connections (no secrets)")
    inputs.add_argument("--list-waivers", action="store_true", help="Print the accepted-risk register with status")
    inputs.add_argument("--verify-report", type=Path, help="Check every file in an audit or estate export offline")
    parser.add_argument("--manifest-sha256", help="Require a trusted root manifest digest with --verify-report")
    parser.add_argument("--flow-tests", type=Path,
                        help="Run traffic regression cases from JSON on each target or a verified report")
    parser.add_argument("--fail-on-new", choices=list(RANK),
                        help="Fail on new, unwaived findings or hygiene items at this severity. Requires --baseline")
    parser.add_argument("--connections-file", type=Path, help=f"Connection profile file (default: {CONNECTIONS_FILE} beside the program)")
    parser.add_argument("--scope", default="vsys1", help="VSYS or Panorama device group (with --host)")
    parser.add_argument("--rulebase", choices=["local", "pre", "post"], default="local")
    parser.add_argument("--ca-file", help="Trusted CA bundle in PEM format (with --host)")
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--all-scopes", action="store_true",
                        help="Analyze every Panorama device group (plus shared) or firewall VSYS, one report per scope")
    parser.add_argument("--scopes", help="Comma-separated device groups or VSYS to analyze as separate reports")
    parser.add_argument("--no-shared", action="store_true", help="Skip the Panorama shared rulebase with --all-scopes")
    parser.add_argument("--no-objects", action="store_true",
                        help="Do not read address/service/application objects; compare object names as literal identities")
    parser.add_argument("--transport", choices=["api", "auto", "ssh"],
                        help="XML API, API with SSH fallback, or SSH CLI (default: the connection's setting, or api)")
    parser.add_argument("--ssh-username", help="SSH username (with --host); password from PANOS_SSH_PASSWORD or prompt")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--ssh-key-file", help="SSH private key file (with --host); passphrase from PANOS_SSH_PASSWORD")
    parser.add_argument("--ssh-fingerprint", help="Pinned SSH host key fingerprint, e.g. SHA256:... (with --host)")
    parser.add_argument("--save-ssh-password", action="store_true",
                        help="With --connection: save the SSH password (PANOS_SSH_PASSWORD or prompt) with Windows DPAPI")
    parser.add_argument("--trust-host-key", action="store_true",
                        help="Print the SSH host key fingerprint; with --connection, pin it to the profile")
    parser.add_argument("--username", help="Generate an API key with this administrator; password from PANOS_PASSWORD or prompt")
    parser.add_argument("--keygen", action="store_true", help="Only generate and verify an API key")
    parser.add_argument("--save-key", action="store_true", help="Save the generated key to the connection with Windows DPAPI")
    parser.add_argument("--print-key", action="store_true", help="Write the generated key to standard output")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--test", action="store_true", help="Test connectivity: system info and a rulebase read")
    actions.add_argument("--discover", action="store_true", help="List VSYS or device-group names")
    parser.add_argument("--output", type=Path, default=Path("reports"))
    parser.add_argument("--xlsx", action="store_true", help="Include a styled workbook (requires openpyxl)")
    parser.add_argument("--pdf", action="store_true", help="Include an executive summary PDF (requires reportlab)")
    parser.add_argument("--sarif", type=Path, help="Also write all findings as SARIF 2.1.0 to this file (CI code scanning)")
    parser.add_argument("--junit", type=Path, help="Also write a JUnit XML report (one test case per rule) to this file")
    parser.add_argument("--baseline", help="Compare with an earlier audit bundle: a folder, analysis.json, an estate folder, "
                                           "or 'auto' for the latest earlier run of the same source in --output")
    parser.add_argument("--waivers", type=Path, help=f"Accepted-risk register (default: {WAIVERS_FILE} beside the program if present)")
    parser.add_argument("--no-waivers", action="store_true", help="Ignore the accepted-risk register")
    parser.add_argument("--fail-on", choices=["High", "Medium", "Low", "Info"],
                        help="Exit 2 if any unwaived finding meets this severity or higher")
    parser.add_argument("--fail-on-hygiene", choices=["Critical", "High", "Medium", "Low", "Info"],
                        help="Exit 2 if any unwaived hygiene item meets this severity or higher")
    parser.add_argument("--min-health", type=float, help="Exit 2 if a hygiene score is below this value (0-100)")
    parser.add_argument("--hygiene-config", type=Path, help=f"Hygiene thresholds JSON (default: {HYGIENE_CONF} beside the program if present)")
    parser.add_argument("--no-hygiene", action="store_true", help="Skip policy hygiene analysis")
    parser.add_argument("--log-file", type=Path, help="Write a redacted operational log to this file")
    parser.add_argument("--verbose", action="store_true", help="Debug logging (to --log-file and standard error)")
    return parser


def _thresholds(args, result):
    """(findings threshold exceeded, health below minimum, hygiene threshold exceeded) — waived items never count."""
    exceeded = args.fail_on is not None and any(
        RANK[f.severity] <= RANK[args.fail_on] and not getattr(f, "waiver", "") for f in result.findings)
    score = result.metadata.get("hygiene_score")
    low_health = args.min_health is not None and (score is None or score < args.min_health)
    report = getattr(result, "hygiene", None)
    hygiene_exceeded = bool(args.fail_on_hygiene and report is not None and any(
        RANK.get(i.severity, 9) <= RANK[args.fail_on_hygiene] and not getattr(i, "waiver", "") for i in report.items))
    return exceeded, low_health, hygiene_exceeded


def _list_waivers(register):
    rows = []
    for waiver in register.waivers:
        rows.append({"id": waiver.id, "status": waiver.status(), "days_left": waiver.days_left(), "target": waiver.target_label(),
                     "owner": waiver.owner, "approved_by": waiver.approved_by, "ticket": waiver.ticket,
                     "expires": waiver.expires, "justification": waiver.justification})
    print(json.dumps({"register": str(register.path), **register.counts(), "waivers": rows}, indent=2))
    return 0


def _postprocess(results, args, register, config):
    """Waivers, drift and trends for each result before export."""
    verified = {}
    if not results and (args.fail_on_new or args.fail_on or args.fail_on_hygiene or args.min_health is not None):
        raise ValueError("No readable scopes available for the requested CI checks.")
    for result in results:
        if register is not None:
            register.apply(result, config)
        if args.baseline:
            from compare import attach_changes, verified_baseline
            spec = (verified_baseline(args.baseline, result.metadata["source"], args.output, verified)
                    if args.fail_on_new else args.baseline)
            attach_changes(result, spec, args.output)
            if args.fail_on_new and (not result.changes or result.changes.get("source_mismatch")):
                raise ValueError(f"No matching baseline for {result.metadata['source']}.")
        hygiene.attach_trend(result, args.output)


def _result_entry(result, args):
    exceeded, low_health, hygiene_exceeded = _thresholds(args, result)
    entry = {"threshold_exceeded": exceeded, "health_below_minimum": low_health,
             "hygiene_threshold_exceeded": hygiene_exceeded}
    if result.changes:
        entry["changes"] = result.changes["summary"]
    if args.fail_on_new:
        new_ids = []
        for kind, items in (("findings", result.findings), ("hygiene", result.hygiene.items if result.hygiene else [])):
            active = {item.id for item in items if not item.waiver and RANK[item.severity] <= RANK[args.fail_on_new]}
            new_ids.extend(row["id"] for row in result.changes[kind] if row["change"] == "new" and row["id"] in active)
            new_ids.extend(row["id"] for row in result.changes.get("escalations", ())
                           if row["kind"] == kind and row["id"] in active and
                           (row["prior_waiver"] or RANK.get(row["prior_severity"], 9) > RANK[args.fail_on_new]))
        entry["new_threshold_exceeded"] = bool(new_ids)
        entry["new_issue_ids"] = new_ids
    if result.waivers:
        entry["waivers"] = {k: result.waivers[k] for k in ("active", "expired", "waived_findings", "waived_hygiene")}
    return entry, exceeded or low_health or hygiene_exceeded or entry.get("new_threshold_exceeded", False)


def _test_flows(results, scenarios, entry, suites, target):
    from policy_trace import run_suite
    checks = run_suite(results, scenarios)
    suites.append((target, checks))
    counts = {s: sum(c.status == s for c in checks) for s in ("pass", "fail", "uncertain", "error")}
    entry["flow_tests"] = {"total": len(checks), **counts, "cases": [asdict(c) for c in checks]}
    return 1 if counts["error"] else 2 if counts["fail"] or counts["uncertain"] else 0


def _verify(args, scenarios):
    from integrity import Issue, verify_report
    from bundle_loader import load_report
    verification = verify_report(args.verify_report)
    if args.manifest_sha256 is not None and (not verification.manifest_sha256 or
                                           args.manifest_sha256.lower() != verification.manifest_sha256):
        verification.issues.append(Issue("digest", "manifest.json", "Root manifest differs from the supplied digest.",
                                         args.manifest_sha256, verification.manifest_sha256))
    entry = verification.to_dict()
    code = 0 if verification.ok else 1
    if scenarios and verification.ok:
        estate = load_report(args.verify_report)
        suites = []
        code = _test_flows([s.result for s in estate.successful], scenarios, entry, suites, estate.host)
        if args.junit:
            from ci_formats import write_junit
            write_junit([], args.junit, flow_suites=suites)
    print(json.dumps(entry, indent=2))
    return code


def _validate_paths(args):
    """Protect input files and existing audit inventories before opening the log."""
    inputs = {p.resolve() for p in (args.csv, args.config_xml, args.flow_tests, args.connections_file, args.waivers,
                                     args.hygiene_config) if p}
    outputs = set()
    for p in (args.log_file, args.sarif, args.junit):
        if not p:
            continue
        path = p.resolve()
        if path in inputs or path in outputs:
            raise ValueError(f"Use a separate path for each input and output file: {p}")
        outputs.add(path)
        for parent in path.parents:
            if ((parent / "analysis.json").is_file() or (parent / "estate_summary.json").is_file()) and (
                    (parent / "manifest.json").is_file() or args.verify_report):
                raise ValueError(f"Choose an output outside the saved report: {p}")
        if args.verify_report:
            report = args.verify_report.resolve()
            if path.is_relative_to(report.parent if report.is_file() else report):
                raise ValueError(f"Choose an output outside the saved report: {p}")


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    secrets = []
    try:
        _validate_paths(args)
        app_logging.configure(args.log_file, args.verbose, console=args.verbose)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Evaluation failed: {exc}", file=sys.stderr)
        return 1
    log.info("%s %s started: %s", APP_NAME, APP_VERSION, " ".join(a for a in (argv or sys.argv[1:])))
    manager = ConnectionManager(args.connections_file or app_directory() / CONNECTIONS_FILE)
    estate_mode = bool(args.all_scopes or args.scopes or args.config_xml)

    def redact(message):
        for secret in secrets + [os.environ.get(name, "") for name in SECRET_VARIABLES]:
            if secret:
                message = message.replace(secret, "[redacted]")
        return app_logging.redact(message)

    def fail(message):
        log.error("Evaluation failed: %s", redact(message))
        print(f"Evaluation failed: {redact(message)}", file=sys.stderr)
        return 1

    register = None
    try:
        if args.min_health is not None and not 0 <= args.min_health <= 100:
            raise ValueError("--min-health must be between 0 and 100")
        if args.no_hygiene and (args.fail_on_hygiene or args.min_health is not None):
            raise ValueError("--no-hygiene cannot be combined with hygiene thresholds")
        if args.scopes is not None and not any(s.strip() for s in args.scopes.split(",")):
            raise ValueError("--scopes must name at least one scope")
        if args.flow_tests and (args.test or args.discover or args.keygen or args.trust_host_key or args.save_ssh_password
                                or args.list_connections or args.list_waivers):
            raise ValueError("--flow-tests requires a policy analysis or --verify-report")
        if args.fail_on_new and (not args.baseline or args.test or args.discover or args.verify_report or
                                 args.list_connections or args.list_waivers or args.keygen or args.trust_host_key or
                                 args.save_ssh_password):
            raise ValueError("--fail-on-new requires a policy analysis with --baseline")
        if args.manifest_sha256 is not None and not args.verify_report:
            raise ValueError("--manifest-sha256 requires --verify-report")
        scenarios = None
        if args.flow_tests:
            from policy_trace import load_suite
            scenarios = load_suite(args.flow_tests)
        if args.verify_report:
            if (args.test or args.discover or args.keygen or args.trust_host_key or args.save_ssh_password or
                    args.fail_on or args.fail_on_hygiene or args.min_health is not None or args.sarif or
                    args.baseline or (args.junit and not scenarios)):
                raise ValueError("--verify-report accepts offline --flow-tests with optional --junit, and --manifest-sha256")
            return _verify(args, scenarios)
        if not args.no_waivers:
            path = args.waivers or app_directory() / WAIVERS_FILE
            if args.waivers and not path.is_file():
                raise ValueError(f"Risk register not found: {path}")
            if path.is_file() or args.list_waivers:
                register = WaiverRegister(path).load()
                for note in register.warnings:
                    print(f"Warning: {note}", file=sys.stderr)
        if args.list_waivers:
            return _list_waivers(register or WaiverRegister(app_directory() / WAIVERS_FILE))
        if (args.connection or args.all_enabled or args.list_connections
                or ((args.keygen or args.trust_host_key) and not args.host)):
            for warning in manager.load():
                print(f"Warning: {warning}", file=sys.stderr)
        if args.list_connections:
            rows = [{**c.public_dict(), "active": c.id == manager.active_id, "credential": manager.credential_source(c.id),
                     "ssh_credential": manager.ssh_credential_source(c.id)} for c in manager.connections]
            print(json.dumps(rows, indent=2))
            return 0
        if not (args.csv or args.config_xml or args.host or args.connection or args.all_enabled):
            parser.error("one of --csv, --config-xml, --host, --connection, --all-enabled, --list-connections or "
                         "--list-waivers is required")
        if args.save_ssh_password:
            return _save_ssh_password(args, manager, secrets)
        if args.keygen:
            return _keygen(args, manager, secrets)
        if args.trust_host_key:
            return _trust_host_key(args, manager)
        if args.csv and (args.test or args.discover or estate_mode or args.transport):
            raise ValueError("--test, --discover, --all-scopes, --scopes and --transport require an API or SSH target")
        if args.config_xml and (args.test or args.transport):
            raise ValueError("--test and --transport do not apply to a configuration file")
        config = None
        if not args.no_hygiene:
            path = args.hygiene_config or app_directory() / HYGIENE_CONF
            if args.hygiene_config and not path.is_file():
                raise ValueError(f"Hygiene configuration not found: {path}")
            config, notes = hygiene.load_config(path)
            for note in notes:
                print(f"Warning: {note}", file=sys.stderr)
        targets = _targets(args, manager, secrets)
    except KeyError as exc:
        return fail(str(exc.args[0]))
    except (ValueError, OSError, RuntimeError, ImportError) as exc:
        return fail(str(exc))

    entries, failed_any, threshold_any = [], False, False
    all_results: List = []
    flow_suites = []
    for target in targets:
        entry = {"target": target.name}
        reader = None
        started_at = utc_now()
        log.info("Target %s: starting", target.name)
        try:
            reader = target.make_reader()
            if args.test:
                outcome = reader.test_connection()
                entry.update({"status": "ok", "source": target.source, **outcome})
                if target.connection_id:
                    manager.record_test(target.connection_id, True,
                                        f"{outcome['rule_count']} rules · {outcome['latency_ms']} ms · {reader.transport}",
                                        outcome["device"])
            elif args.discover:
                entry.update({"status": "ok", "scopes": reader.discover_scopes()})
            elif estate_mode or target.estate:
                scopes = list(dict.fromkeys(s.strip() for s in args.scopes.split(",") if s.strip())) if args.scopes else None
                host = target.host
                if args.config_xml:
                    host = reader.fetch_system_info().get("hostname") or target.name
                estate = analyze_estate(reader, host, scopes, include_shared=not args.no_shared,
                                        hygiene_config=config, hygiene=not args.no_hygiene, objects=not args.no_objects)
                results = [s.result for s in estate.successful]
                _postprocess(results, args, register, config)
                attach_estate_trends(estate, args.output)
                folder = export_estate(estate, args.output, xlsx=args.xlsx, pdf=args.pdf)
                all_results += results
                rows, failed_scopes = [], []
                for scope in estate.scopes:
                    row = scope.summary()
                    if scope.ok:
                        extra, over = _result_entry(scope.result, args)
                        row.update(extra)
                        threshold_any = threshold_any or over
                    else:
                        row["error"] = redact(row["error"])
                        failed_scopes.append(scope.scope)
                    rows.append(row)
                entry.update({"status": "partial" if failed_scopes else "ok", "output": str(folder.resolve()),
                              "transport": estate.transport, "device": estate.device, "scopes": rows,
                              "warnings": [redact(w) for w in estate.warnings]})
                if failed_scopes:
                    failed_any = True
                    print(f"Evaluation incomplete: {target.name}: could not read {', '.join(failed_scopes)}", file=sys.stderr)
            else:
                rules = reader.fetch_rules()
                hits = reader.fetch_hit_counts()
                store = None
                warnings = list(reader.warnings)
                if target.host is not None and not args.no_objects:
                    device_type = "firewall" if target.rulebase == "local" else "panorama"
                    store = build_object_store(reader, [target.scope], device_type, warnings)
                result = analyze(rules, hits, target.source, warnings, hygiene_config=config, hygiene=not args.no_hygiene,
                                 objects=store, provenance=build_provenance(reader, started_at))
                _postprocess([result], args, register, config)
                if args.xlsx:
                    from reporting import export_audit_bundle
                    folder = export_audit_bundle(result, args.output, pdf=args.pdf)
                else:
                    folder = export_bundle(result, args.output, pdf=args.pdf)
                all_results.append(result)
                results = [result]
                extra, over = _result_entry(result, args)
                threshold_any = threshold_any or over
                entry.update({"output": str(folder.resolve()), **result.metadata, **extra})
                if result.hygiene is not None and result.hygiene.trend:
                    entry["hygiene_trend"] = result.hygiene.trend
            if scenarios:
                flow_code = _test_flows(results, scenarios, entry, flow_suites, target.name)
                failed_any |= flow_code == 1
                threshold_any |= flow_code == 2
            if "output" in entry:
                from integrity import sha256_file
                entry["manifest_sha256"] = sha256_file(Path(entry["output"]) / "manifest.json")
            if target.host is not None:
                entry["transport"] = getattr(reader, "transport", "api")
            log.info("Target %s: %s", target.name, entry.get("status", "ok"))
        except (ValueError, OSError, RuntimeError, ImportError, KeyError) as exc:
            failed_any = True
            message = redact(str(exc.args[0]) if isinstance(exc, KeyError) else str(exc))
            entry.update({"status": "failed", "error": message})
            log.error("Target %s failed: %s", target.name, message)
            print(f"Evaluation failed: {target.name}: {message}" if len(targets) > 1 else f"Evaluation failed: {message}", file=sys.stderr)
            if target.connection_id and args.test:
                manager.record_test(target.connection_id, False, message)
        finally:
            close = getattr(reader, "close", None)
            if close:
                try:
                    close()
                except Exception:
                    pass
        entries.append(entry)
    if args.test and any(t.connection_id for t in targets):
        manager.save()
    try:
        artifact = str(args.csv or args.config_xml or "") or None
        if args.sarif:
            from ci_formats import write_sarif
            write_sarif(all_results, args.sarif, artifact and Path(artifact).name)
        if args.junit:
            from ci_formats import write_junit
            write_junit(all_results, args.junit, args.fail_on or "High", flow_suites=flow_suites)
    except OSError as exc:
        failed_any = True
        print(f"Evaluation failed: could not write CI report: {exc}", file=sys.stderr)
    if not (len(entries) == 1 and entries[0].get("status") == "failed"):
        print(json.dumps(entries[0] if len(entries) == 1 else entries, indent=2, default=str))
    code = 1 if failed_any else 2 if threshold_any else 0
    log.info("Finished with exit code %s", code)
    return code


def _targets(args, manager, secrets):
    if args.csv:
        return [Target(args.csv.name, lambda: CSVReader(args.csv))]
    if args.config_xml:
        return [Target(args.config_xml.name, lambda: ConfigXMLReader(args.config_xml), estate=True)]
    if args.host:
        return [Target(args.host, lambda: _host_reader(args, secrets), args.host, args.scope, args.rulebase)]
    connections = [manager.find(args.connection)] if args.connection else manager.enabled_connections()
    if not connections:
        raise ValueError("No enabled saved connections")
    return [Target(c.name, lambda c=c: _connection_reader(args, manager, c, secrets), c.host, c.scope, c.rulebase, c.id)
            for c in connections]


def _host_reader(args, secrets):
    transport = args.transport or "api"
    ssh_factory = None
    if transport in ("ssh", "auto") and args.ssh_username:
        def ssh_factory():
            password = os.environ.get("PANOS_SSH_PASSWORD", "")
            if not password and not args.ssh_key_file:
                password = _secret("PANOS_SSH_PASSWORD", f"SSH password for {args.ssh_username}@{host_label(args.host)}: ")
            if password:
                secrets.append(password)
            return SSHPolicyReader(args.host, args.ssh_username, password, args.ssh_key_file or "", args.ssh_port,
                                   args.ssh_fingerprint or "", args.scope, args.rulebase, args.timeout)
    if transport == "ssh":
        if ssh_factory is None:
            raise ValueError("--transport ssh requires --ssh-username")
        return ssh_factory()
    key = os.environ.get("PANOS_API_KEY", "")
    if args.username:
        password = _password(args.username, args.host)
        secrets.append(password)
        try:
            key = generate_api_key(args.host, args.username, password, args.ca_file, args.timeout)
            secrets.append(key)
        except APIError:
            if transport != "auto" or ssh_factory is None:
                raise
            key = ""
    if transport == "auto":
        if key:
            return FallbackReader(PanOSReader(args.host, key, args.scope, args.rulebase, args.ca_file, args.timeout), ssh_factory)
        if ssh_factory is None:
            raise ValueError("No API key available and no SSH fallback configured (--ssh-username)")
        reader = ssh_factory()
        reader.warnings.append(NO_KEY_NOTE)
        return reader
    return PanOSReader(args.host, key, args.scope, args.rulebase, args.ca_file, args.timeout)


def _connection_reader(args, manager, connection, secrets):
    transport = args.transport or connection.transport
    if transport != "ssh":
        user = args.username or (connection.username if connection.auth_method == "credentials" else "")
        if args.username or (user and not manager.get_key(connection.id)):
            password = _password(user, connection.host)
            secrets.append(password)
            try:
                key = generate_api_key(connection.host, user, password, connection.ca_file or None, connection.timeout)
                secrets.append(key)
                remember = args.save_key or connection.remember_key
                manager.set_key(connection.id, key, remember=remember)
                if remember:
                    manager.save()
            except APIError:
                if transport != "auto" or not connection.ssh_username:
                    raise
        key = manager.get_key(connection.id)
        if key:
            secrets.append(key)
    needs_ssh = transport == "ssh" or (transport == "auto" and not manager.get_key(connection.id))
    if (needs_ssh and connection.ssh_username and connection.ssh_auth == "password"
            and not manager.get_ssh_password(connection.id)):
        prompt = f"SSH password for {connection.ssh_username}@{host_label(connection.host)}: "
        manager.set_ssh_password(connection.id, _secret("PANOS_SSH_PASSWORD", prompt), remember=False)
    if transport != "api" and manager.get_ssh_password(connection.id):
        secrets.append(manager.get_ssh_password(connection.id))
    return manager.open_reader(connection.id, transport=transport)


def _save_ssh_password(args, manager, secrets):
    if not args.connection:
        raise ValueError("--save-ssh-password requires --connection")
    connection = manager.find(args.connection)
    if args.ssh_username:
        connection.ssh_username = args.ssh_username.strip()
    if not connection.ssh_username:
        raise ValueError("Set --ssh-username (or save one on the connection) first")
    manager.update(connection)
    password = _secret("PANOS_SSH_PASSWORD", f"SSH password for {connection.ssh_username}@{host_label(connection.host)}: ")
    secrets.append(password)
    message = manager.set_ssh_password(connection.id, password, remember=True)
    manager.save()
    print(json.dumps({"status": "ok", "connection": connection.name, "ssh_username": connection.ssh_username,
                      "message": message, "transport": connection.transport,
                      "host_key": connection.ssh_host_fingerprint or "not trusted yet; run --trust-host-key"}, indent=2))
    return 0


def _trust_host_key(args, manager):
    if not (args.host or args.connection):
        raise ValueError("--trust-host-key requires --host or --connection")
    connection = manager.find(args.connection) if args.connection else None
    host = args.host or connection.host
    port = args.ssh_port if args.host else connection.ssh_port
    fingerprint, key_type = fetch_host_key(host, port, args.timeout)
    output = {"host": host_label(host), "port": port, "key_type": key_type, "fingerprint": fingerprint,
              "message": "Verify this fingerprint with the device administrator before trusting it."}
    if connection:
        previous = connection.ssh_host_fingerprint
        if previous and previous != fingerprint:
            output["previous_fingerprint"] = previous
            output["warning"] = "The host key differs from the pinned fingerprint."
        manager.pin_host_key(connection.id, fingerprint)
        manager.save()
        output["message"] = f"Pinned to connection '{connection.name}'. " + output["message"]
    print(json.dumps(output, indent=2))
    return 0


def _keygen(args, manager, secrets):
    if not (args.host or args.connection):
        raise ValueError("--keygen requires --host or --connection")
    connection = manager.find(args.connection) if args.connection else None
    host = args.host or connection.host
    user = args.username or (connection.username if connection else "")
    if not user:
        raise ValueError("--keygen requires --username (or a connection with a saved username)")
    password = _password(user, host)
    secrets.append(password)
    key = generate_api_key(host, user, password, args.ca_file if args.host else (connection.ca_file or None),
                           args.timeout if args.host else connection.timeout)
    secrets.append(key)
    output = {"status": "ok", "host": normalize_endpoint(host), "username": user}
    if connection:
        output["message"] = manager.set_key(connection.id, key, remember=args.save_key)
        if connection.auth_method != "credentials" or connection.username != user:
            connection.auth_method, connection.username = "credentials", user
        manager.save()
    elif args.save_key:
        output["message"] = "--save-key requires --connection; key not stored"
    else:
        output["message"] = "API key generated" + ("" if args.print_key else "; add --print-key to output it")
    if args.print_key:
        output["api_key"] = key
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
