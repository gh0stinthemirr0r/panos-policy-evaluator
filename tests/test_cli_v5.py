import datetime as dt
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import policy_cli
from waivers import Waiver, WaiverRegister

FIXTURES = Path(__file__).parent / "fixtures"
FIREWALL = str(FIXTURES / "firewall_config.xml")


def run(capsys, *args):
    code = policy_cli.main(list(args))
    captured = capsys.readouterr()
    return code, (json.loads(captured.out) if captured.out.strip() else None), captured.err


def register_file(tmp_path, **kwargs):
    register = WaiverRegister(tmp_path / "waivers.json")
    values = dict(justification="Accepted for the redesign window", owner="web-team",
                  expires=(dt.date.today() + dt.timedelta(days=60)).isoformat(), rule="allow-all-v4", code="SEC007")
    values.update(kwargs)
    register.add(Waiver(**values))
    register.save()
    return register.path


def test_version(capsys):
    try:
        policy_cli.main(["--version"])
    except SystemExit:
        pass
    assert policy_cli.APP_VERSION in capsys.readouterr().out


def test_config_xml_every_scope_with_objects(tmp_path, capsys):
    code, out, _ = run(capsys, "--config-xml", FIREWALL, "--output", str(tmp_path), "--no-waivers")
    assert code == 0 and out["status"] == "ok" and out["transport"] == "config"
    assert [s["scope"] for s in out["scopes"]] == ["vsys1", "vsys2"]
    folder = Path(out["output"])
    analysis = json.loads((folder / "01_vsys1" / "analysis.json").read_text(encoding="utf-8"))
    assert analysis["metadata"]["object_resolution"]["mode"] == "objects"
    assert {s["shadowed_rule"] for s in analysis["shadows"]} >= {"allow-web-a", "deny-range"}
    code, out, _ = run(capsys, "--config-xml", FIREWALL, "--output", str(tmp_path / "literal"), "--no-objects", "--no-waivers")
    literal = json.loads((Path(out["output"]) / "01_vsys1" / "analysis.json").read_text(encoding="utf-8"))
    assert literal["shadows"] == [] and literal["metadata"]["object_resolution"]["mode"] == "literal"


def test_config_xml_rejects_device_options(capsys):
    code, _, err = run(capsys, "--config-xml", FIREWALL, "--test")
    assert code == 1 and "do not apply to a configuration file" in err


def test_ci_gates_respect_waivers(tmp_path, capsys):
    path = register_file(tmp_path)
    code, out, _ = run(capsys, "--config-xml", FIREWALL, "--output", str(tmp_path / "o"), "--waivers", str(path),
                       "--fail-on-hygiene", "High", "--scopes", "vsys1")
    vsys1 = out["scopes"][0]
    assert code == 2 and vsys1["hygiene_threshold_exceeded"] and vsys1["waivers"]["waived_hygiene"] == 1
    narrow = register_file(tmp_path / "all", rule="*", code="*", justification="Lab firewall, everything accepted")
    code, out, _ = run(capsys, "--config-xml", FIREWALL, "--output", str(tmp_path / "o2"), "--waivers", str(narrow),
                       "--fail-on", "Low", "--fail-on-hygiene", "Info", "--scopes", "vsys1")
    assert code == 0 and not out["scopes"][0]["threshold_exceeded"] and not out["scopes"][0]["hygiene_threshold_exceeded"]


def test_baseline_auto_sarif_junit_and_pdf(tmp_path, capsys):
    output = tmp_path / "reports"
    run(capsys, "--config-xml", FIREWALL, "--output", str(output), "--no-waivers")
    sarif, junit = tmp_path / "r.sarif", tmp_path / "r.xml"
    code, out, _ = run(capsys, "--config-xml", FIREWALL, "--output", str(output), "--no-waivers", "--baseline", "auto",
                       "--sarif", str(sarif), "--junit", str(junit), "--pdf")
    assert code == 0
    assert all(s["changes"]["total_rule_changes"] == 0 for s in out["scopes"])
    assert (Path(out["output"]) / "executive_summary.pdf").is_file()
    runs = json.loads(sarif.read_text(encoding="utf-8"))["runs"]
    assert len(runs) == 2 and runs[0]["artifacts"][0]["location"]["uri"] == "firewall_config.xml"
    assert ET.parse(junit).getroot().get("tests") == "14"


def test_list_waivers_and_missing_register(tmp_path, capsys):
    path = register_file(tmp_path)
    code, out, _ = run(capsys, "--list-waivers", "--waivers", str(path))
    assert code == 0 and out["active"] == 1 and out["waivers"][0]["status"] == "active"
    code, _, err = run(capsys, "--config-xml", FIREWALL, "--waivers", str(tmp_path / "nope.json"))
    assert code == 1 and "Risk register not found" in err


def test_csv_pdf_and_log_file(tmp_path, capsys):
    from test_policy_core import rule, write_csv
    policy = write_csv(tmp_path / "p.csv", [rule().to_row()])
    log = tmp_path / "run.log"
    code, out, _ = run(capsys, "--csv", str(policy), "--output", str(tmp_path / "o"), "--pdf", "--no-waivers",
                       "--log-file", str(log))
    assert code == 0 and (Path(out["output"]) / "executive_summary.pdf").is_file()
    provenance = json.loads((Path(out["output"]) / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["evidence"]["file"] == "p.csv" and provenance["transport"] == "csv"
    assert "Finished with exit code 0" in log.read_text(encoding="utf-8")
