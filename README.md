# PAN-OS Policy Evaluator

[**Download v6.0 for Windows x64**](https://github.com/gh0stinthemirr0r/panos-policy-evaluator/releases/tag/v6.0) · [Portable quickstart](QUICKSTART.md) · [Changelog](https://github.com/gh0stinthemirr0r/panos-policy-evaluator/blob/main/CHANGELOG.md)

Find shadowed rules, trace a proposed connection and review policy changes across PAN-OS firewalls and Panorama device groups. The Windows desktop and command-line tools share the same **read-only** analysis engine. Neither tool edits or deploys policy, clears counters or sends test packets.

Use a configuration XML file for offline analysis with object resolution, a CSV export for a single rulebase, or a live connection over the XML API or SSH. Each VSYS or device group gets its own results. The evaluator can prioritize findings, track accepted risks, compare audits and run repeatable traffic tests in CI.

| I want to… | Start here |
|---|---|
| Try the application without a firewall | [Windows download and offline demo](#try-60-offline) |
| Predict which rule matches a flow | [Traffic Lab](#traffic-lab) and [sample cases](examples/flows.json) |
| Review findings and share a report | [Review queue](#review-queue-and-saved-evidence) and [audit files](#audit-artifacts) |
| Analyze my policy | [Desktop workflow](#desktop-workflow), [input options](#sources-and-transports) and [credentials](#connections-keys-and-credentials) |
| Enforce a baseline or test changes | [CLI and CI](#cli-and-ci) |
| Run or build the Python project | [Source setup](#run-from-source) and [build instructions](#develop-verify-and-build) |

## Try 6.0 offline

Download **`panos-evaluator-6.0-windows.zip`** and its **`.zip.sha256`** file from [Releases](https://github.com/gh0stinthemirr0r/panos-policy-evaluator/releases/tag/v6.0). The portable ZIP contains both executables, sample data and documentation. The GitHub source archives contain the Python project. The packaged tools need no Python installation.

From the download folder, check the archive against its companion checksum and extract it to a new, writable folder.

```powershell
$zip = "panos-evaluator-6.0-windows.zip"
$expected = ((Get-Content -LiteralPath "$zip.sha256" -Raw) -split '\s+')[0]
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) {
    throw "The downloaded ZIP does not match the published checksum."
}
Expand-Archive -LiteralPath $zip -DestinationPath .\panos-evaluator-6.0
```

Open **`panos-evaluator.exe`** in the extracted folder and choose **Try offline demo**. The demo loads a synthetic configuration with two VSYS and leaves your connection and input settings alone. To try the CLI instead, follow the [portable quickstart](QUICKSTART.md).

1. **Trace a flow.** In Traffic Lab, the sample TLS flow from `10.1.1.7` to `10.3.0.20` on TCP 443 first matches rule 8, `allow-svc-group`. Select **Skip selected rule**. Rule 9 now matches. **Restore** returns to the original trace. No packets are sent.
2. **Test a policy.** Choose **Traffic tests → Run all tests**. Double-click the third case to open the trace on the second VSYS. Save the suite as JSON to run it again in CI.
3. **Decide what to review.** Open **Review Queue** (Ctrl+J). Select a rule to read the evidence and suggested steps, then use **Rule 360** or **Copy ticket**. Copying a ticket puts text on the clipboard.
4. **Verify an audit.** Export with Ctrl+E. On Analyze, select **Verify files…** and choose the exported folder. **Open report…** checks integrity before loading it.

![A simulated exclusion in Traffic Lab](SCREENSHOTS/qt_traffic_compare.png)

## Traffic Lab

Select a single supplied scope and rulebase. Enter two concrete IP addresses of the same family, source and destination zones, a protocol (`tcp`, `udp` or `sctp`) and destination port 1–65535. The application, user, URL category and device attributes are optional. A blank optional field means unknown. From **Rules**, right-click **Try a flow…** to start with suggested inputs. Review suggested values, especially for negated, unrestricted or unresolved fields.

| Verdict | Interpretation |
|---|---|
| A named action | The first definite match has no possible match ahead of it in this rulebase. |
| Uncertain | An earlier candidate could match. Select its row for the missing information. A later definite match is conditional. |
| No match | No supplied rule matches. Default policy and inheritance remain outside this trace. |

Traffic Lab follows the supplied rule order and handles disabled rules, rule types, IP ranges and negation, object groups, explicit services and applications. Conditions such as a runtime schedule, unresolved group membership, missing CSV qualifiers or `application-default` without port data can yield uncertainty. It does not evaluate routing, NAT, runtime identity, application dependencies or the complete effective policy on a device. **Skip selected rule** excludes one rule in memory for this flow only. **Copy JSON** includes both traces during a comparison.

Use **Add test** from an original trace to record an expected action and optionally an exact rule name. **New suite** clears the working list after a discard prompt for unsaved edits. **Save as…** writes the suite. Test cases are matched by exact scope and rulebase across all loaded scopes. A missing or ambiguous rulebase is an error.

The UTF-8 [example suite](examples/flows.json) contains three cases. Suites use version 1, contain 1–1,000 uniquely named cases and are limited to 4 MiB. Each case has this shape inside the `cases` array.

```json
{
  "version": 1,
  "cases": [{
    "name": "Corporate TLS to DMZ",
    "scope": "vsys1",
    "rulebase": "local",
    "flow": {
      "fromzone": "trust", "tozone": "dmz",
      "source": "10.1.1.7", "destination": "10.3.0.20",
      "protocol": "tcp", "port": 443, "application": "ssl"
    },
    "expect_action": "allow",
    "expect_rule": "allow-svc-group"
  }]
}
```

The other optional flow keys are `source_user`, `url_category`, `source_device` and `destination_device`. Supported expectations are `allow`, `deny`, `drop`, `reset-client`, `reset-server`, `reset-both` and `no-match`. Omit `expect_rule` for `no-match`. An uncertain result always fails the test.

## Review queue and saved evidence

The queue groups open findings and hygiene items by scope, rulebase, position and rule name. Highest open severity comes first. Within that severity, rules with new items at that level come first, then higher issue counts at that level, then total open items. Accepted items are counted separately. Rules with no open items are omitted. New counts require a comparison to the same source.

Desktop filters can isolate unknown or zero usage, disabled rules, partial acceptance and new issues. **Export CSV…** saves the filtered selection in view order with the original ranks. The full estate CSV preserves both estate and scope rank. Each scope's HTML, workbook and PDF include the queue or its top entries.

Object-aware exports contain `resolution.json` with the resolved match sets of values referenced in that scope, including known portions of incomplete groups. This supports Rule 360, re-scoring, comparison and traffic replay after reopening. It omits unrelated object definitions and the original XML. Older exports without this file reopen with literal matching. **Treat exported reports, clipboard traces and test suites as sensitive** because they can include internal addresses, topology, usernames and rule details.

**Verify files…** checks the root manifest, every referenced scope manifest, and the files in each directory. A mismatch, an unsafe path or an unexpected file stops normal opening and leaves the prior view intact. A legacy bundle without a root manifest is marked unverified. A valid manifest confirms consistency. For independent verification, retain the original `manifest_sha256` separately and supply it to the CLI when checking the report. A person who can replace both evidence and manifests can otherwise recompute the hashes.

Reopening a saved audit preserves its historical risk decisions. Re-scoring or changing the register applies current local waivers. The Risk Register page manages the local register.

## Run from source

The release was built on Windows x64 with CPython 3.13.14. Start with 64-bit Python 3.13, Git and PowerShell. The lock file includes the runtime, tests and packaging tools.

```powershell
git clone https://github.com/gh0stinthemirr0r/panos-policy-evaluator.git
Set-Location panos-policy-evaluator
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe evaluator_qt.py
```

For runtime dependencies alone, install `requirements.txt` in the virtual environment. `requirements-dev.txt` adds pytest and PyInstaller with version ranges. The [build instructions](#develop-verify-and-build) assume the locked environment. Use `.\.venv\Scripts\python.exe policy_cli.py --help` to inspect all command-line options.

## Desktop workflow

1. **Choose a source on Analyze.**
   - **Live Device (API / SSH):** add a connection on **Connections** (see below), then pick **Every device group / VSYS** or **Connection's scope only** and click **Fetch & Analyze**.
   - **Configuration File (XML):** browse to the XML and click **Analyze Config**.
   - **CSV Import:** browse to a CSV export and click **Import & Analyze**.
2. **Set the options.** **Resolve address, service and application objects** and **Compare with the previous run of the same source** are on by default.
3. **Review.** A multi-scope result opens on **Device Groups**; a single scope opens on **Dashboard**. Use the **SCOPE** tabs on any results page to switch scopes.
4. **Accept risk where it is justified.** Right-click a finding or hygiene item and choose **Accept risk…**. Manage waivers on **Risk Register**.
5. **Export Reports** (Ctrl+E) writes the audit bundle(s), including the workbook and the executive PDF.

### Connections

1. On **Connections**, choose **Add Connection**. Enter the management host and pick a transport.
   - **XML API:** paste a key, or use **Username & password → Generate API key**. **Discover** detects firewall vs. Panorama and lists the scopes.
   - **SSH:** fill in the **SSH CLI** card (username, password or private key), click **Fetch & Trust Host Key**, compare the fingerprint with your device administrator, then **Test SSH**.
2. Click a row's **Enabled** cell to toggle it. **Set Active** chooses the connection Analyze uses.

`local` is a firewall VSYS rulebase; `pre` and `post` are Panorama device-group rulebases. An empty rulebase is a valid result, not proof of a complete effective policy.

### Keyboard shortcuts

| Keys | Action |
|---|---|
| Ctrl+R / F5 | Run the analysis |
| Esc | Cancel a running analysis |
| Ctrl+E | Export reports |
| Ctrl+O | Open a saved audit report |
| Ctrl+F | Search the current page |
| Ctrl+D / Ctrl+K | Dashboard / Risk register |
| Ctrl+J / Ctrl+T | Review queue / Traffic Lab |
| Ctrl+Shift+V | Verify report files |
| F1 | Shortcut list |

In the tables, double-click a finding, hygiene item or rule to open its **Rule 360** detail, and right-click to accept risk, filter or copy. On the dashboard, click a dimension bar or a severity segment to drill into the matching items.

## Sources and transports

| Source | Behavior |
|---|---|
| **XML API** | HTTPS XML API with an API key |
| **API → SSH fallback** | Uses the API when a key is available. If there's no key, it reads over SSH. If an API call fails mid-run, it continues over SSH and records a warning on the affected scopes |
| **SSH CLI** | Reads policy through the PAN-OS CLI only |
| **Configuration file** | Offline. Every VSYS or device group, plus Panorama shared, becomes a scope. Objects and the device-group hierarchy come from the file. There are no hit counters, so usage stays unknown |
| **CSV export** | One rulebase. Object names stay literal identities |

**What the configuration-file reader accepts.**
- **Content:** a root `<config>` element (firewall or Panorama), or a `<response><result><config>` wrapper.
- **Size limit:** files up to 512 MiB.
- **Safety:** DTD and entity declarations are refused.
- **Device groups:** the hierarchy is read from `readonly/devices/…/device-group/entry/parent-dg` (PAN-OS 9+) or `readonly/dg-meta-data` (8.x).

**What the SSH session sends.** The evaluator opens an interactive CLI session and sends only an allowlist of commands:
- **Display settings:** `set cli pager off`, `set cli config-output-format xml` and `set cli op-command-xml-output on`. These change session output, not configuration.
- **Reads:**
  - `show system info`
  - `show devicegroups`
  - `show config running xpath "<rulebase or object container>"`
  - `show rule-hit-count vsys vsys-name <vsys> rule-base security rules all`

**SSH limits.**
- Scope names are restricted to letters, digits, space, `.`, `_` and `-`.
- Commands containing line breaks are refused.
- Hit counters are read only when the CLI returns them as XML; otherwise usage remains unknown.
- SSH needs an administrator allowed to use the CLI.
- The output format varies across PAN-OS versions, so run a live acceptance test on each version you use.

**Host keys.** Before the first SSH login, the evaluator negotiates key exchange only and shows the host key fingerprint (`SHA256:…`). Trust it only after confirming it with the device administrator. The fingerprint is pinned to the connection. An unknown key, or one that no longer matches, aborts the connection before any credential is sent.

## Object-aware analysis

**Resolution order.** Objects are looked up in the rule's own VSYS or device group, then its ancestor device groups, then `shared`. A group's members are resolved from the namespace that defines the group. For example, a shared group always uses shared objects, even when a child device group overrides a name.

**What resolves:**

| Resolved exactly | Never resolved (compared only as the same literal name) |
|---|---|
| `ip-netmask`, `ip-range`, IP literals, CIDRs and ranges in rules | FQDN objects, `ip-wildcard`, dynamic address groups, EDLs, regions, unknown names |
| Static address groups (recursively, with cycle protection) | Address groups with any unresolvable member: their *known* part still counts when they are the earlier, covering rule |
| Service objects with `tcp`/`udp`/`sctp` ports, service groups, `service-http`, `service-https` | Services with a source port, `application-default` |
| Application groups | Application filters |

**Coverage.** A later rule is shadowed on a dimension only if two things hold:
- every value it can match is contained in the union of what the earlier rule guarantees (two /25s cover a /24, for example);
- every unresolved value appears literally on the earlier rule.

**Merge ordering.** Intervening rules block a merge unless they are provably disjoint on zones, addresses or services.

**Recording.** Each scope records which namespaces and how many objects were used, how many values resolved, the unresolved names, and an `objects_sha256` fingerprint.

**Turning it off.** Disable it with the Analyze option or `--no-objects`. Live object reads cost six read-only `config show` requests per namespace; ancestors and shared are read once.

**SEC007** flags allow rules whose address object resolves to the whole IPv4 or IPv6 space, which is "any" under another name.

## Accepted-risk register (waivers)

Waivers live in `waivers.json` beside the program, or in the file given with `--waivers`.

**Matching.** A waiver matches one exact finding or hygiene item id. Alternatively it matches a rule, scope, code or category, or source pattern, with `*` and `?` wildcards; every field that is filled in must match.

**Required fields.** Every waiver needs:
- a justification of at least 10 characters
- an owner
- an expiry, at most 1,095 days out

The approver, ticket and notes are recorded when given.

**Effects:**
- **Reports.** Waived items stay in every report, marked `accepted · W-…`. Hide them with **Hide accepted risks** in the app or the HTML report.
- **CI thresholds.** `--fail-on` and `--fail-on-hygiene` ignore waived items. `--min-health` uses the raw score.
- **Score.** A **risk-adjusted** hygiene score (without waived items) is shown next to the raw score.
- **Expiry.** Expired waivers stop applying and add a notice. The app warns at startup about waivers that expire within 30 days.
- **Revocation.** Revoking a waiver keeps the record (revoked date and user) for the audit trail.
- **Exports.** SARIF emits waived results as suppressions with the justification; JUnit marks them skipped.

## Drift (changes since a baseline)

**Choosing a baseline.**
- **Automatic:** with **Compare with the previous run** on, or `--baseline auto`, each result is compared with the newest earlier bundle in the output folder that has the same source label. That includes scope folders inside estate exports.
- **Explicit:** use **Changes → Compare with…** or `--baseline PATH`. A bundle folder, an `analysis.json` or an estate folder all work.

**What is compared.**
- **Rules** are matched by scope, rulebase and name. A rule that disappears and reappears under a new name with the same UUID is reported as **renamed**.
- **Modified** lists the changed fields with before and after values.
- **Object drift** compares the resolved values for references present in both snapshots when available. An unchanged rule that references a changed group is marked modified. An inventory fingerprint change can also reflect an unused or dynamic object. That alone cannot establish a change in access.
- **Escalations** identify existing items with higher severity or a waiver that no longer applies.
- **Findings and hygiene items** are matched by their stable ids.

Output goes to `changes.json`, `changes.csv`, the workbook's **Changes** sheet, the HTML report and the PDF. Bundles written by 4.x load as baselines.

## Connections, keys and credentials

| Item | Where it lives |
|---|---|
| Connection profiles | `connections.json` beside the program (atomic writes; an unreadable file is moved aside) |
| API key | Memory for the session; a Windows DPAPI blob only when "Remember" is chosen; or `PANOS_API_KEY` |
| API password (key generation) | Never stored. Sent once in the TLS POST body of `type=keygen` |
| SSH password or key passphrase | Memory for the session; a Windows DPAPI blob only when "Remember" is chosen; or `PANOS_SSH_PASSWORD` |
| SSH private key | Referenced by path; never copied |
| SSH host key | Pinned SHA-256 fingerprint in the profile |
| Accepted-risk register | `waivers.json` beside the program |
| Operational log | `logs/panos-evaluator.log` beside the program (rotated at 5 MB × 5; secrets redacted) |

**Connection manager behavior.** SSH connections are handled the same way as API connections:
- **Toggles:** enable, disable and set active.
- **Testing:** Test and Test All Enabled.
- **Discovery:** over SSH when the transport is SSH, or when an API → SSH connection has no API credentials.
- **Credentials:** **Credentials…** prompts for an API key, or for the SSH password followed by host-key trust. **Forget Credentials** clears both the API key and the SSH password but keeps the trusted host key.
- **Host key re-trust:** changing a connection's host or SSH port clears its pinned host key.

**Secrets.** DPAPI blobs can be decrypted only by the same Windows user on the same machine. API keys go in the `X-PAN-KEY` header; secrets never appear in URLs and are redacted from error messages and logs.

**XML API safety.**
- Hostname and certificate verification are always on; supply a PEM bundle for a private CA.
- Redirects are refused, and responses are capped at 32 MiB.
- DTD and entity declarations are rejected.
- HTTP 429/502/503/504 get up to two bounded retries.
- The client accepts only `type=keygen`, `type=config` with `show`/`get`, and the operational commands `show system info` and `show rule-hit-count`.

## Scope-by-scope analysis

| Device | Scopes (one tab each) | Rulebases per scope | Hit counters |
|---|---|---|---|
| Panorama | `shared` (optional) and every device group | `pre` + `post` together | Unknown (not aggregated across managed firewalls) |
| Firewall | Every VSYS | `local` | Read per VSYS |

- **No cross-scope conclusions.** Shared and parent device-group *rules* aren't merged into effective device order; objects are inherited.
- **Pre and post stay separate.** They are analyzed as separate rulebase locations, so a pre rule never shadows a post rule.
- **Per-scope scores.** Each scope has its own hygiene score, trend and drift.

## Policy hygiene

Hygiene items are **review prompts**, not change approvals. Unknown counters are never treated as unused, and missing dates are never guessed.

| Analysis | Checks (codes) |
|---|---|
| Usage | Never hit since creation (USE001), zero hits (USE002), dead ≥ `delete_days` (USE003), stale ≥ `disable_days` (USE004), entering cold period (USE005), low activity (USE006). Protected tags and names, excluded actions and rules younger than `min_rule_age_days` are skipped. A counter window shorter than `min_observation_days` downgrades severity and confidence |
| Lint | Naming regex (NAME001), description (DOC001), allow with any source, destination, service or application (SEC001–004, with a service exemption tag), any→any zones (SEC005), no security profile (SEC006), **effectively-any address object (SEC007)**, no logging (LOG001), disabled (CFG001), member-count limits (PERF001–003), identical match criteria (DUP001), contradicting actions (CON001) |
| Lifecycle | Temporary rules by tag or name (LIF001), test rules (LIF002), temporary rule without expiration (LIF003), expired, expiring or unreadable `exp:YYYY-MM-DD` tags (LIF004–006), no owner tag (LIF007), no ticket tag (LIF008), long-disabled rules (LIF010) |
| Compliance | PCI DSS v4.0 1.3.1 / 1.4.2, HIPAA 164.312(b) / (e)(1), NIST AC-4 / SI-3 / AU-12 / CM-7, CIS-style sensitive-service and any-service exposure, SOX change reference (off by default). Zones match whole words from configurable keyword lists. These are heuristic control mappings, rolled up per control in the compliance matrix, not an audit or certification |
| Tag catalog | Classification (TEMP, TEST, OWNER, TICKET, EXPIRATION, PROTECTED, STANDARD), spelling-variant consolidation, disabled-only, single-use and expired tags |
| Density | Object reuse, zero-hit ratio, overlap density, lint violation rate, conditions per rule, complexity index, security debt and top recommendations |

**Scoring.**
- Each dimension (shadow, usage, lint, lifecycle, compliance, security) scores 0–100 from per-rule severity penalties.
- A dimension that can't be rated from the data shows **N/A** and is left out of the weighted overall score.
- Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, F below 60.
- The **risk-adjusted** score applies the same formula without waived items.
- Later runs of the same scope report a trend.

**Configuration.** Thresholds, regexes, keyword lists, framework toggles and weights live in `hygiene.conf.json` beside the program. Edit them from **Policy Hygiene → Settings**, then click **Re-score**, or copy `hygiene.conf.example.json`.

## CSV validation and limitations

**Format.** CSV files use UTF-8 (an optional BOM is fine).

**Columns.**
- **Required:** `Name`, `Action`, `Source Zone`, `Destination Zone`, `Source Address`, `Destination Address`, `Application` and `Service`.
- **Hygiene inputs:** `Created`, `Modified` and `Tags` feed the age and lifecycle checks.

**Validation.** Invalid rows fail the whole import with row-level errors; rules are never silently dropped.

**Incomplete exports.** When a standard export omits negation, schedule or URL-category qualifiers, shadow and merge conclusions are suppressed, and the hygiene shadow score shows N/A. Prefer a configuration file or a live read for complete data.

The tool doesn't:
- expand dynamic objects or EDLs
- simulate App-ID dependencies or application containers
- assemble effective device order from rule inheritance
- prove that several earlier rules together cover a later one

## Audit artifacts

CSV imports and a direct single-scope CLI read produce a `panos_<timestamp>` folder. Configuration XML, live desktop reads and CLI scope collections produce a `panos_estate_<timestamp>` folder, even when the collection has only one scope. The estate folder contains the following files.

| Artifact | Contents |
|---|---|
| `index.html` | Every scope with rules, findings, high severity, hygiene, merge candidates, accepted risks, rule changes and status, linked to each scope's report |
| `executive_summary.pdf` | Estate summary, then one section per scope (desktop export, or CLI `--pdf`) |
| `results.sarif` | Every scope as one SARIF run |
| `provenance.json` | Operator, workstation, tool and engine versions, evidence file hash, and the full collection log |
| `estate_summary.json` | Device, transport, per-scope status, errors, drift and warnings |
| `review_queue.csv` | Prioritized open work across all successful scopes with both estate and scope ranks |
| `NN_<scope>/` | A complete audit bundle for that scope (below) |
| `manifest.json` | SHA-256 of every file and of each scope's manifest |

Each audit bundle holds:

| Artifact | Contents |
|---|---|
| `report.html` | Navigable report: summary, findings, hygiene, compliance, changes, accepted risk, tags, density, merges, evidence and collection log |
| `analysis.json` | The authoritative snapshot (schema 3): rules, findings, shadows, merges and metadata (object resolution, hashes, adjusted score) |
| `resolution.json` | Per-reference address, service and application match sets when object resolution was enabled |
| `review_queue.csv` | Ranked rules with open issues, next steps, evidence and waiver references |
| `hygiene.json`, `hygiene_summary.json` | Full hygiene report and the trend summary |
| `rules.csv`, `findings.csv`, `merges.csv`, `hygiene.csv`, `tags.csv` | Tables (formula-injection safe); findings and hygiene include the waiver id |
| `changes.json`, `changes.csv` | Drift against the baseline, when one was found |
| `waivers_applied.json` | Which waivers matched, adjusted scores and expiry notices |
| `provenance.json` | Chain of custody for this scope |
| `results.sarif` | SARIF 2.1.0 |
| `analysis.xlsx` | Overview, Review Queue, Findings, Rules, Merge Candidates, Hygiene, Tag Catalog, Policy Density, Compliance, plus Changes, Accepted Risk and Collection Log when present (desktop, or CLI `--xlsx`) |
| `executive_summary.pdf` | Desktop export, or CLI `--pdf` |
| `manifest.json` | SHA-256 of every file in the bundle |

Staging directories keep incomplete exports from appearing as completed folders. **Open Report…** (Ctrl+O) reopens any bundle or estate folder for offline review, comparison and re-scoring.

## CLI and CI

The standalone `panos-policy-cli.exe` accepts the same arguments as `python policy_cli.py`. From a source checkout, run this PowerShell example to export a sample audit, verify it, replay three traffic cases and check the unchanged policy for new High or Critical issues. Keep logs, JUnit and extra outputs outside the verified audit folder.

```powershell
$python = ".\.venv\Scripts\python.exe"
$config = ".\tests\fixtures\firewall_config.xml"
$cases = ".\examples\flows.json"
$run = & $python policy_cli.py --config-xml $config --flow-tests $cases --no-waivers --xlsx --pdf --output .\reports | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw "Sample audit failed" }
& $python policy_cli.py --verify-report $run.output --manifest-sha256 $run.manifest_sha256 --flow-tests $cases --junit .\traffic.xml
if ($LASTEXITCODE -ne 0) { throw "Verified replay failed" }
& $python policy_cli.py --config-xml $config --no-waivers --baseline $run.output --fail-on-new High --output .\reports
if ($LASTEXITCODE -ne 0) { throw "Baseline check failed" }
```

For the extracted release, follow the [CLI quickstart](QUICKSTART.md#try-the-cli). Its sample configuration is under `examples`. The remaining `python policy_cli.py` examples assume the virtual environment is active. Substitute your own host names, profile names and paths.

**Choosing a CI baseline.** Pin an approved report folder to enforce a stable comparison across retries. `--baseline auto` is a rolling comparison against the latest export and can select a previous failed run. The new-issue gate requires a matching, verified baseline for every analyzed scope. It checks unwaived findings and hygiene items that are new, have crossed the chosen severity threshold, or are active again after a waiver. Prior active issues already over the threshold do not trip this gate.

**Reading JUnit.** Analysis runs include policy checks per rule at `--fail-on` severity (default High) and an additional suite per target when flow tests are requested. JUnit can flag existing policy issues even if the selected CLI gates pass. For traffic-only JUnit use `--verify-report` with `--flow-tests`. The CLI JSON lists individual results under `flow_tests.cases`.

```powershell
# CSV
python policy_cli.py --csv .\policy-export.csv --output .\reports --xlsx --pdf --fail-on High --min-health 70

# Offline configuration file: every VSYS / device group, objects resolved
python policy_cli.py --config-xml .\running-config.xml --output .\reports --xlsx --pdf

# CI gate with drift, SARIF and JUnit; waived items never fail the build
python policy_cli.py --config-xml .\panorama.xml --baseline auto --sarif .\panos.sarif --junit .\panos-junit.xml --fail-on High --fail-on-hygiene Critical

# Every device group on a Panorama (one report per scope), API key from PANOS_API_KEY
python policy_cli.py --host panorama.example.com --all-scopes --output .\reports

# Selected device groups, skipping shared and object resolution
python policy_cli.py --connection "Panorama Prod" --scopes "HQ,Branches" --no-shared --no-objects

# API with SSH fallback; SSH password from PANOS_SSH_PASSWORD or an interactive prompt
python policy_cli.py --host fw.example.com --transport auto --ssh-username readonly --ssh-fingerprint SHA256:... --all-scopes

# SSH only, trusting the host key first
python policy_cli.py --connection "Branch Edge" --trust-host-key
python policy_cli.py --connection "Branch Edge" --save-ssh-password --ssh-username readonly
python policy_cli.py --connection "Branch Edge" --transport ssh --all-scopes

# Saved connections, keys and the risk register
python policy_cli.py --list-connections
python policy_cli.py --connection "HQ Edge" --test
python policy_cli.py --connection "HQ Edge" --keygen --username svc-audit --save-key
python policy_cli.py --list-waivers --waivers .\waivers.json
python policy_cli.py --all-enabled --all-scopes --output .\reports --fail-on High --log-file .\logs\nightly.log
```

| Option | Purpose |
|---|---|
| `--csv`, `--config-xml`, `--host`, `--connection`, `--all-enabled` | Input: CSV export, configuration file (always per scope), live host, saved profile(s) |
| `--all-scopes` / `--scopes A,B` / `--no-shared` | Analyze every device group or VSYS, a chosen set, or skip Panorama shared |
| `--no-objects` | Compare object names as literal identities (no object reads) |
| `--transport api\|auto\|ssh` | Override the transport (default: the connection's setting, or `api` with `--host`) |
| `--ssh-username`, `--ssh-port`, `--ssh-key-file`, `--ssh-fingerprint` | SSH settings with `--host` |
| `--trust-host-key` | Print the SSH host key fingerprint; with `--connection`, pin it to the profile |
| `--save-ssh-password` | With `--connection`: save the SSH password (from `PANOS_SSH_PASSWORD` or a prompt) to the profile with DPAPI; `--ssh-username` also sets the username |
| `--username`, `--keygen`, `--save-key`, `--print-key` | API key generation |
| `--test` / `--discover` | Connectivity test (updates the saved status) / list VSYS or device groups |
| `--xlsx`, `--pdf` | Add the workbook and the executive summary PDF to each bundle |
| `--sarif FILE`, `--junit FILE` | Write all results as SARIF 2.1.0 / JUnit XML (JUnit fails a rule with an unwaived item at or above `--fail-on`, default High) |
| `--baseline PATH\|auto` | Report drift against a bundle, an estate folder, or the latest earlier run of the same source in `--output` |
| `--fail-on-new SEVERITY` | Gate new or newly active items at this severity or higher. Requires `--baseline` |
| `--flow-tests FILE` | Evaluate a JSON suite separately on each analysis target or replay it against a verified report |
| `--verify-report PATH` | Check all SHA-256 manifests offline and return the root digest and any issues as JSON |
| `--manifest-sha256 DIGEST` | Require the supplied root digest when verifying |
| `--waivers PATH` / `--no-waivers` / `--list-waivers` | Accepted-risk register (default: `waivers.json` beside the program if present) |
| `--fail-on SEVERITY` / `--fail-on-hygiene SEVERITY` / `--min-health SCORE` | Exit 2 when any unwaived finding or hygiene item meets the severity, or a raw score is below the minimum |
| `--hygiene-config PATH` / `--no-hygiene` | Hygiene thresholds / skip hygiene |
| `--log-file PATH`, `--verbose` | Redacted operational log; debug output |

There are deliberately no key or password arguments.

### Exit codes

- **0** indicates that the command completed and all selected gates passed.
- **1** indicates an input, API, SSH, export or verification failure, a missing required baseline, or a test that could not run.
- **2** indicates a threshold violation, traffic mismatch or uncertain test outcome.

## Troubleshooting

| Symptom | What to check |
|---|---|
| No executable in the download | Use the Windows ZIP under the release assets. The source archives require a local Python environment. |
| The demo works but a personal suite cannot find its target | Compare `scope` and `rulebase` with the loaded policy. A suite needs one exact match per case. |
| A trace is uncertain | Inspect the first possible match. Supply missing flow attributes or load XML with object definitions. Treat unresolved runtime conditions as unknown. |
| The baseline gate returns exit code 1 | Choose a verified report for the same source and every scope being analyzed. Check the error in the CLI output. |
| A saved report fails verification | Keep the original folder intact. Compare with a trusted copy and the separately retained manifest digest. Store extra evidence outside the bundle. |
| Reports cannot be created | Pick a writable output folder, check available disk space and close open copies of exported spreadsheets. |

## Develop, verify and build

Run the following from the repository root after [source setup](#run-from-source). Regenerate the third-party notices from the locked environment when preparing a release.

```powershell
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python -m PyInstaller --noconfirm evaluator_qt.spec
.\.venv\Scripts\python -m PyInstaller --noconfirm policy_cli.spec
.\.venv\Scripts\python third_party_notices.py --output THIRD_PARTY_NOTICES.txt
.\.venv\Scripts\python release_windows.py
.\dist\panos-evaluator.exe --self-test "$PWD\self-test.json"
```

**Portable release.** `release_windows.py` bundles only the two executables and explicitly named examples and documentation. It extracts the ZIP into a temporary folder, checks the file hashes, runs the desktop self-test, then confirms the packaged CLI can export, verify and replay the demo. A successful run produces `dist/panos-evaluator-6.0-windows.zip` and a companion `.sha256` file.

**Packaged self-test.** It runs 25 checks offline.
- **6.0 workflows** cover the demo, review queue, first match, single-rule exclusion, nested manifests, saved traffic tests and detection of changed evidence.
- **Startup and core views:** Qt startup, analysis, the findings view and scope tabs (including a failed scope), the hygiene and connections views, and a connection toggle.
- **5.0 views:** the dashboard, the accepted-risk register and the rule detail view.
- **Configuration files:** a configuration-file analysis that needs object resolution to find its shadow.
- **Exports:** the workbook and executive PDF, SARIF, a baseline comparison, reopening a saved report, and a per-scope export with the estate PDF.
- **Bundling:** that the SSH library is included.

The self-test runs without saved settings or a live device. Use `.\.venv\Scripts\python.exe qt_visual_check.py --demo` to render the synthetic demo, including the minimum window size, in `SCREENSHOTS/`.

Tests live under `tests/` and never contact a real device. They cover:
- **Policy engine:** CIDR and union containment, first-match conflicts, merges, CSV validation, and a property test proving that the indexed shadow search equals a brute-force pairwise search (with and without objects) and stays fast at 3,000 rules.
- **Objects and configuration files:** resolution order, overrides, cycles, unresolvable kinds, firewall and Panorama fixtures, and unsafe-file rejection.
- **XML API and SSH:** TLS, redirects, the read-only allowlist, key generation, discovery, object reads, collection logs, and real SSH sessions against an in-process server.
- **Governance:** waiver validation, matching, expiry, revocation and adjusted scores; drift classification (added, removed, modified, moved, renamed); baseline discovery; provenance; log redaction.
- **Reports:** SARIF and JUnit structure, HTML escaping, compliance matrix, PDF, manifests, and reopening bundles and estates.
- **CLI and desktop:** batch runs, exit codes, CI gates, the Tk legacy workflows, and the Qt window driven offscreen (configuration analysis, drill-down, accept and revoke risk, rule detail, compare and reopen).

The legacy Tkinter interface (`evaluator.py`) still runs from source for compatibility. It isn't shipped as an executable and doesn't include the newer desktop pages.

## PAN-OS references

- [Security policy first-match behavior](https://docs.paloaltonetworks.com/network-security/security-policy/administration/security-rules)
- [View policy rule usage and counter windows](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/view-policy-rule-usage)
- [Get your API key](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/get-your-api-key)
- [Running configuration XML API](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/configuration-api)
- [API key header authentication](https://docs.paloaltonetworks.com/ngfw/api/getting-started/explore-xmlapi)
- [Official SDK hit-count XML structure](https://github.com/PaloAltoNetworks/pan-os-python/blob/develop/panos/policies.py)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

## Reporting issues and contributing

Use [synthetic examples when reporting bugs](https://github.com/gh0stinthemirr0r/panos-policy-evaluator/blob/main/CONTRIBUTING.md). Keep real configurations, connection profiles, audit bundles and unredacted screenshots out of public issues. Follow the [security policy](https://github.com/gh0stinthemirr0r/panos-policy-evaluator/security/policy) for sensitive reports.

## Credits and licensing

Aaron Stovall wrote the original evaluator. The policy hygiene model is adapted from the CNTRL project. This is an independent project.

No project license has been specified. Third-party components retain their own terms. See the [third-party notices](THIRD_PARTY_NOTICES.txt) for the Python interpreter and the dependencies in the release environment.
