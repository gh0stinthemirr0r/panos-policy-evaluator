# Contributing

## Reproduce an issue

Start with the [offline demo](README.md#try-60-offline) or the two synthetic XML fixtures under `tests/fixtures/`. Include the tool version, input type, expected result and observed result. For incorrect matches, describe rule order, the scope and the smallest synthetic flow that demonstrates the behavior.

Use [private reporting](SECURITY.md) for vulnerabilities. Public issues and patches must exclude connection settings, private keys, real XML and CSV exports, logs, audit reports and identifying screenshots.

## Develop and test

Follow the [Windows setup](README.md#run-from-source) and run these commands from the repository root.

```powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest
```

The test suite uses synthetic data and local test servers. No device is required. Add a focused regression case for behavior changes. Keep policy reads read-only, preserve uncertainty for incomplete inputs and check how a change affects both the CLI and desktop.

| Area | Start with |
|---|---|
| Device and file inputs | `panos_reader.py`, `ssh_reader.py`, `config_reader.py` |
| Rule analysis and traffic | `policy_core.py`, `objects.py`, `policy_trace.py` |
| Risk, scoring and drift | `hygiene.py`, `waivers.py`, `review_queue.py`, `compare.py` |
| Reports and verification | `estate.py`, `reporting.py`, `integrity.py`, `bundle_loader.py` |
| User interfaces | `evaluator_qt.py`, `qt_traffic.py`, `qt_review.py`, `policy_cli.py` |
| Windows distribution | `evaluator_qt.spec`, `policy_cli.spec`, `release_windows.py` |

## Prepare a change

Review `git diff --cached` and `git status --short` before publishing. Check any new fixture or screenshot by hand. Keep compiled output in release assets. Use the [packaging instructions](README.md#develop-verify-and-build) for changes to the Windows distribution and update the notices if dependency versions change.
