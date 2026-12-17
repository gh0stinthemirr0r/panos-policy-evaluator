# Security policy

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/gh0stinthemirr0r/panos-policy-evaluator/security/advisories/new) for suspected vulnerabilities. Include the affected version, Windows and Python versions if relevant, the input type, steps to reproduce with synthetic data, and the impact you observed.

Keep credentials, device addresses, real configuration files, policy exports, support bundles and operator identities out of reports. If a secret was exposed, revoke or rotate it through your organization's normal process.

## Working with policy data

- Run the offline demo with the bundled synthetic inputs first. Use an authorized account with only the permissions needed for live reads.
- Verify SSH fingerprints through an independent channel before trusting a host. Use a trusted CA for HTTPS.
- Restrict access to local profiles, waivers, logs, traffic suites and exported reports. Even a report with no passwords can include network topology and operator details.
- Retain the root manifest digest separately from each audit bundle. An integrity check alone cannot establish who created a report.

The current release and its checksums are on the [Releases page](https://github.com/gh0stinthemirr0r/panos-policy-evaluator/releases/latest).
