# PAN-OS Policy Evaluator 6.0

Download `panos-evaluator-6.0-windows.zip` and the matching `.sha256` file from [the Windows x64 release](https://github.com/gh0stinthemirr0r/panos-policy-evaluator/releases/tag/v6.0). [Verify and extract the ZIP](README.md#try-60-offline) to a writable Windows folder. If you cloned this repository, use [Run from source](README.md#run-from-source) instead.

Keep the two executables together if you want the desktop and CLI to use the same local connection profiles and waivers. Both tools work without installing Python.

## Try a trace

1. Open **panos-evaluator.exe** and choose **Try offline demo**.
2. In Traffic Lab, the first TLS flow matches **allow-svc-group**. Choose **Skip selected rule** to see the fallback rule, then **Restore**. This simulates one exclusion in memory.
3. Choose **Traffic tests → Run all tests**. Expect three passes across two VSYS.
4. Press **Ctrl+J** for the review queue. Select a rule to inspect its issues and copy a ticket.
5. Press **Ctrl+E** to export reports. From Analyze, use **Verify files…** or **Open report…** to check the export.

The demo reads synthetic policy data and sends no traffic. Each trace covers a single supplied rulebase. It excludes inherited rules, default rules and runtime state. An uncertain result calls for further review.

## Try the CLI

Run the following in PowerShell from the extracted folder. The last command writes a JUnit report for the three traffic cases.

~~~powershell
$cli = ".\panos-policy-cli.exe"
$run = & $cli --config-xml .\examples\firewall_config.xml --flow-tests .\examples\flows.json --no-waivers --xlsx --pdf --output .\reports | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw "Sample analysis failed" }
$run.output
$run.flow_tests
& $cli --verify-report $run.output --manifest-sha256 $run.manifest_sha256 --flow-tests .\examples\flows.json --junit .\traffic.xml
~~~

**Use your own rules** by selecting Configuration File (XML), CSV Import, or a configured live connection in Analyze. Before creating your own tests, choose **Traffic tests → New suite**. Trace an example, choose **Add test**, check the expected action and rule, and save the suite as JSON.

Keep the manifest digest in a trusted location outside the audit folder. Reports and flow tests can expose policy names, network addresses and identities. Treat them as confidential. See [the full guide](README.md) for diagnostics, CI gates and connection settings.
