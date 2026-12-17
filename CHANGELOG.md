# Changelog

## Release 6.0 — 2026-12-17

The project now ships separate desktop and command-line executables for Windows. Both share the read-only analysis engine 4.1.0, analysis schema 3 and hygiene engine 1.1.0. No device write operations or new runtime dependencies were introduced.

### Verification

- The packaged CLI exported the two-VSYS demo, verified all 36 manifest entries and replayed three passing traffic tests. An unchanged repeat passed the High new-issue gate.
- The Qt demo screens were inspected at 1440 × 900 and Traffic Lab at 1160 × 780. All checks were offline. Live firewall and Panorama acceptance remains environment-specific.

### Traffic Lab

- Trace a concrete flow in one scope and rulebase, inspect the ordered explanations, then simulate skipping one rule. Possible earlier matches keep the verdict uncertain. The trace includes no default or inherited policy.
- Start from Rule 360, the Rules context menu, a saved case or the bundled demonstration. A synthetic two-VSYS configuration and three expected outcomes run entirely offline.
- Create, open and save versioned JSON suites. The CLI runs them with `--flow-tests` against fresh analyses and verified saved reports. Both per-case JSON and JUnit output are available. An indexed path handles large batches while preserving the same uncertainty rules.

### Review workflow

- Review Queue combines unwaived findings and hygiene by rule, separates accepted counts, and ranks active work by severity, new issues and counts. It includes searchable evidence, filters, Rule 360, clipboard tickets and filtered CSV export.
- Audit exports now include the queue in HTML and Excel, top entries in PDF, and a ranked CSV per scope and for the whole estate.
- Labeled navigation on wide windows, reorganized Analyze controls, shortcuts, and a built-in demo make the workflows discoverable. A saved report keeps its historical waiver decisions until a local register update or re-score.

### Evidence and change control

- `resolution.json` records the referenced match sets and completeness flags per scope. It restores resolved values offline and reveals changes behind unchanged object names. IPv6 values at the bottom of the address range retain their family in Rule 360.
- Drift reports now include changed UUIDs and incomplete qualifiers, object inventory changes, existing issues that increase in severity and prior waivers that no longer apply. Repeated UUIDs no longer produce ambiguous renames.
- `--fail-on-new` checks newly actionable findings and hygiene items against a verified matching baseline. An unchanged over-threshold issue stays out of this gate. Use a pinned report for repeatable CI.
- The desktop verifies saved reports before opening them. `--verify-report` checks nested inventories and supports an independently stored `--manifest-sha256`. Invalid or missing evidence, unsafe paths and unexpected files are identified. Older reports without root manifests remain available for unverified desktop review.
- The portable ZIP uses a fixed file list. Packaging checks extracted hashes, runs the desktop self-test and exercises command-line export and verified replay in a temporary folder.

## Release 5.0 — 2026-11-05

- Added offline firewall and Panorama configuration analysis with object resolution, device-group inheritance and support for shared objects.
- Introduced an accepted-risk register, baseline comparisons, a dashboard and Rule 360.
- Added PDF summaries, SARIF and JUnit exports, collection provenance and an indexed search for shadowed rules.

## Release 4.1.1

- Added SSH profile configuration and testing to the connection manager.

## Release 4.1

- Added per-scope tabs and exports for device groups and VSYS.
- Added SSH collection, host key pinning and fallback when API collection is unavailable.

## Release 4.0

- Introduced policy hygiene checks and scoring.
- Added live XML API collection, connection management and API key generation.
